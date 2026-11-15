//! Device-local key custody for ck-engram.
//!
//! Holds the §4.1 secrets: BMK epochs, the device Ed25519 seed, and
//! account identity. The design's end-state custodian is the subc
//! VAULT; the vault surface is manifest-declared fleet-wide but not
//! yet callable, so custody is a 0600 file in engram's own data dir
//! until it lands (the manifest already declares the grant). Two
//! structural protections hold either way:
//! - the keystore lives OUTSIDE every catalog root, so it can never be
//!   captured into a backup (vault-excluded-structurally rule);
//! - the file is unreadable by other users (0600, checked on load —
//!   a loosened mode refuses to load rather than serve).
//!
//! Serialization is serde_json (local config posture, never wire).

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

use engram_core::account::GenesisOutput;

/// Serializes only this process's keystore read-modify-write sections. The
/// guard covers a local file load and replacement measured in microseconds; it
/// is never held across Argon2, network I/O, or a long-running module operation.
/// A second ck-engram process is excluded by the store lease, not this mutex.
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

#[derive(serde::Serialize, serde::Deserialize)]
pub struct Keystore {
    pub account_id: [u8; 16],
    pub keyset_id: [u8; 16],
    pub device_pseudonym: [u8; 16],
    /// Ed25519 seed for the device key (ROSTER_REKEY rotates it).
    pub device_seed: [u8; 32],
    /// Fresh operational key held before its ROSTER_REKEY is sent. The keystore
    /// is the existing 0600 plaintext secret custodian; SQLite witnesses only
    /// the public signed record and never receives this seed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_device_seed: Option<[u8; 32]>,
    /// BMK epochs, ascending. Never leaves this file unencrypted.
    pub bmks: Vec<(u32, [u8; 32])>,
    /// The §12.4 opaque wrapper locator (non-secret, cached).
    pub wrapper_locator: [u8; 32],
    /// Last-seen control-chain head + seq (the §2 persisted root).
    pub control_head: [u8; 32],
    pub control_seq: u64,
    /// Last-known account generation (bumped by DO_RESEED). Signed ops
    /// carry it and the executor fence demands equality, so the mint
    /// path must use the live value: a hardcoded 0 would fail-closed
    /// break unattended publish after any reseed.
    #[serde(default)]
    pub account_generation: u32,
    /// Human-authorized initial cloud quota sent with v2 genesis.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cloud_quota_bytes: Option<u64>,
    /// This enrollment belongs to an account the cloud holds. Only the device
    /// that created the account records a quota, so a device that joined an
    /// existing account (approval ceremony or recovery) is told apart from a
    /// local-only enrollment by this field instead. It is set when such a
    /// device joins, and on any device the first time the cloud mints it a
    /// worker token, which the cloud does only for a device on an account it
    /// holds. Read it through [`Keystore::is_cloud_enrollment`].
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub cloud_account: bool,
    /// The GENESIS record's wire bytes — kept until the cloud half
    /// publishes it (engram.cloud-init), then retained as provenance.
    #[serde(default)]
    pub genesis_wire: Vec<u8>,
    /// The recovery wrapper's wire bytes — uploaded at first cloud
    /// contact (total-loss recovery depends on the cloud copy).
    #[serde(default)]
    pub wrapper_wire: Vec<u8>,
    /// Roster devices (pubkey, pseudonym) at the persisted head —
    /// manifest signatures verify against ANY member (a recovered
    /// machine restores generations signed by the lost device).
    #[serde(default)]
    pub roster_devices: Vec<([u8; 32], [u8; 16])>,
    /// Cloud deletion is terminal, but local staged data remains usable in
    /// local-only mode until the user explicitly enrolls again.
    #[serde(default)]
    pub cloud_purged: bool,
    /// True only after the caller explicitly re-entered the genesis recovery
    /// code. Older keystores lack this field and therefore remain honestly
    /// unconfirmed instead of pretending their unjournalled code is recoverable.
    #[serde(default)]
    pub genesis_recovery_confirmed: bool,
    /// Fields written by a NEWER build than this one, preserved verbatim.
    ///
    /// Every mutation here is a read-modify-REWRITE: the whole struct is
    /// serialized and renamed over the file. Without this catch-all, serde's
    /// default of ignoring unknown fields means a build that predates a field
    /// DELETES it on the next ordinary write -- and the ordinary writes are the
    /// control-root advances that happen on every publish, so the loss is
    /// immediate rather than rare.
    ///
    /// That matters because the fields carry secrets. `pending_device_seed`
    /// holds the operational key between a ROSTER_REKEY being sent and its
    /// readback promoting it; stripping it strands the device holding a key the
    /// roster no longer names, with no copy anywhere -- permanent loss of that
    /// device's authority rather than a stall.
    ///
    /// SCOPE, stated because it is easy to over-read: this protects downgrades
    /// to any build carrying the catch-all. It cannot protect a downgrade to a
    /// build that predates it, since that binary has no code to preserve
    /// anything. It closes the class from here forward, not retroactively.
    #[serde(flatten)]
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
    /// from memory on drop (audit #9 — defense in depth; the on-disk
    /// 0600 file is the primary custody, this closes the residual
    /// in-memory copy). Non-secret fields need no scrubbing.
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
    /// Whether this enrollment backs up to a cloud account, as opposed to a
    /// local-only enrollment. Reuse planning depends on it: a cloud device may
    /// reuse only objects the cloud already holds for it, while a local-only
    /// device reuses its own staged objects.
    pub fn is_cloud_enrollment(&self) -> bool {
        self.cloud_quota_bytes.is_some() || self.cloud_account
    }

    /// The (epoch, BMK) pair to SEAL new objects under: always the
    /// current (highest) epoch and ITS BMK. Returns the pair together
    /// so a caller can never seal under one epoch's key while stamping
    /// another's (audit #10 — the write path used bmks.first() for the
    /// key but bmks.last() for the stamp; identical at one epoch, silent
    /// corruption the moment KEY_ROTATE adds a second).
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
        self.bmks.iter().find(|(e, _)| *e == epoch).map(|(_, b)| *b)
    }
}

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
}

impl From<std::io::Error> for KeystoreError {
    fn from(e: std::io::Error) -> Self {
        KeystoreError::Io(e)
    }
}

#[derive(Clone)]
pub struct KeystoreFile {
    path: PathBuf,
    /// Engram-private locations that startup repair could not make owner-only.
    /// While any remain, loading refuses so no secret is served from a data
    /// directory another account may read.
    unrepaired_private_data: Vec<String>,
}

impl KeystoreFile {
    pub fn new(data_dir: &Path) -> Self {
        Self {
            path: data_dir.join("keystore.json"),
            unrepaired_private_data: Vec::new(),
        }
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
    pub fn store_genesis(
        &self,
        out: &GenesisOutput,
        account_id: [u8; 16],
        keyset_id: [u8; 16],
        device_pseudonym: [u8; 16],
        control_head: [u8; 32],
        cloud_quota_bytes: Option<u64>,
    ) -> Result<(), KeystoreError> {
        if self.exists() {
            return Err(KeystoreError::AlreadyEnrolled);
        }
        let ks = Keystore {
            unknown: Default::default(),
            account_id,
            keyset_id,
            device_pseudonym,
            device_seed: out.device_key.to_bytes(),
            pending_device_seed: None,
            bmks: vec![(0, *out.bmk)],
            wrapper_locator: out.wrapper_locator,
            control_head,
            control_seq: 0,
            genesis_wire: crate::keystore_genesis_wire(out),
            wrapper_wire: out.wrapper_wire.clone(),
            roster_devices: vec![(out.device_key.verifying_key().to_bytes(), device_pseudonym)],
            cloud_purged: false,
            genesis_recovery_confirmed: false,
            account_generation: 0,
            cloud_quota_bytes,
            cloud_account: false,
        };
        self.write_new(&ks)
    }

    /// Atomically install a 0600 fresh keystore without replacing an existing
    /// enrollment. The hard link is the no-clobber commit point: exactly one
    /// concurrent creator can bind the final path.
    fn write_new(&self, ks: &Keystore) -> Result<(), KeystoreError> {
        let mut body = serde_json::to_vec_pretty(ks).expect("keystore serializes");
        let tmp = self.write_temp(&body)?;
        // The serialized buffer held plaintext secrets — scrub it (#9).
        use zeroize::Zeroize;
        body.zeroize();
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

    /// Replace an existing keystore through the shared durable-replace helper:
    /// write and flush a private temporary file, rename it over the keystore,
    /// then confirm the directory. An error means the change is not committed,
    /// even when the new name may already be visible.
    fn write_existing(&self, ks: &Keystore) -> Result<(), KeystoreError> {
        let mut body = serde_json::to_vec_pretty(ks).expect("keystore serializes");
        let result = self.replace_with(&body);
        // The serialized buffer held plaintext secrets — scrub it (#9).
        use zeroize::Zeroize;
        body.zeroize();
        result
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

    /// Load for a read-modify-write: a mutation of an absent keystore is a
    /// typed refusal, not a parse failure.
    fn load_enrolled(&self) -> Result<Keystore, KeystoreError> {
        self.load()?.ok_or(KeystoreError::NotEnrolled)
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

    /// Load, refusing loosened file modes (a keystore another user can
    /// read is treated as absent-with-alarm, never silently used).
    pub fn load(&self) -> Result<Option<Keystore>, KeystoreError> {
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
        if !self.exists() {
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
        // The read buffer holds the plaintext keystore (secrets). The guard
        // scrubs it on every exit, including a parse failure, which returns
        // before any explicit scrub could run.
        let body = zeroize::Zeroizing::new(fs::read(&self.path)?);
        let ks = serde_json::from_slice(&body).map_err(|_| KeystoreError::Malformed)?;
        Ok(Some(ks))
    }

    /// Persist a RECOVERED enrollment (total loss: this file replaces
    /// nothing — the machine had no keystore).
    pub fn store_recovered(&self, ks: &Keystore) -> Result<(), KeystoreError> {
        if self.exists() {
            return Err(KeystoreError::AlreadyEnrolled);
        }
        self.write_new(ks)
    }

    /// Persist the new epoch and wrapper after a KEY_ROTATE. This writes
    /// the matched BMK pair and control root together so a crash cannot make
    /// future seals stamp an epoch whose key is absent. Reapplying the exact
    /// epoch/key pair is idempotent so rotation-WAL recovery can finish after
    /// a crash immediately following this replacement.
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
        let _guard = mutation_guard();
        let mut ks = self.load_enrolled()?;
        match ks.bmks.iter().find(|(existing, _)| *existing == epoch) {
            Some((_, existing_bmk)) if *existing_bmk != bmk => {
                return Err(KeystoreError::Conflict(
                    "a different BMK is already held for this epoch",
                ))
            }
            Some(_) => {}
            None => {
                ks.bmks.push((epoch, bmk));
                ks.bmks.sort_by_key(|(stored_epoch, _)| *stored_epoch);
            }
        }
        check_control_advance(&ks, control_head, control_seq)?;
        ks.wrapper_locator = wrapper_locator;
        ks.wrapper_wire = wrapper_wire;
        ks.control_head = control_head;
        ks.control_seq = control_seq;
        ks.roster_devices = roster_devices;
        self.write_existing(&ks)
    }

    pub fn mark_cloud_purged(&self) -> Result<(), KeystoreError> {
        let _guard = mutation_guard();
        let mut ks = self.load_enrolled()?;
        ks.cloud_purged = true;
        self.write_existing(&ks)
    }

    /// Record that the cloud holds this enrollment's account (see
    /// `Keystore::cloud_account`). Idempotent; a keystore enrolled in another
    /// account is refused rather than marked.
    pub fn mark_cloud_account(&self, account_id: [u8; 16]) -> Result<(), KeystoreError> {
        let _guard = mutation_guard();
        let mut ks = self.load_enrolled()?;
        if ks.account_id != account_id {
            return Err(KeystoreError::Conflict(
                "the keystore is enrolled in another account",
            ));
        }
        if ks.cloud_account {
            return Ok(());
        }
        ks.cloud_account = true;
        self.write_existing(&ks)
    }

    /// Delete the enrollment after its account-bound store and staging state
    /// have already been removed. Syncing the parent makes the absence durable
    /// before the destructive management operation reports success.
    pub fn remove(&self) -> Result<(), KeystoreError> {
        let _guard = mutation_guard();
        fs::remove_file(&self.path)?;
        self.sync_parent()
    }

    /// Persist typed confirmation before the SQLite pending row is removed.
    /// Reapplying confirmation is idempotent so a failed row cleanup can retry.
    pub fn confirm_genesis_recovery(&self, account_id: [u8; 16]) -> Result<(), KeystoreError> {
        let _guard = mutation_guard();
        let mut ks = self.load_enrolled()?;
        if ks.account_id != account_id {
            return Err(KeystoreError::Conflict(
                "the keystore is enrolled in another account",
            ));
        }
        if ks.genesis_recovery_confirmed {
            return Ok(());
        }
        ks.genesis_recovery_confirmed = true;
        self.write_existing(&ks)
    }

    /// Custody a freshly random operational device key before its public
    /// ROSTER_REKEY witness can be sent. Reapplying the same seed is idempotent;
    /// replacing it would make an already witnessed public key unrecoverable.
    pub fn prepare_device_rekey(
        &self,
        bootstrap_seed: [u8; 32],
        operational_seed: [u8; 32],
    ) -> Result<(), KeystoreError> {
        let _guard = mutation_guard();
        let mut ks = self.load_enrolled()?;
        if ks.device_seed != bootstrap_seed {
            return Err(KeystoreError::Conflict(
                "the device seed is not the rekey's bootstrap seed",
            ));
        }
        match ks.pending_device_seed {
            Some(existing) if existing != operational_seed => Err(KeystoreError::Conflict(
                "a different operational seed is already pending",
            )),
            Some(_) => Ok(()),
            None => {
                ks.pending_device_seed = Some(operational_seed);
                self.write_existing(&ks)
            }
        }
    }

    /// Promote the prepared operational key only after exact chain readback has
    /// proved its ROSTER_REKEY landed. The already-promoted shape is accepted so
    /// a crash between this write and SQLite cleanup can finish idempotently.
    pub fn complete_device_rekey(
        &self,
        old_pubkey: [u8; 32],
        new_seed: [u8; 32],
        head: [u8; 32],
        seq: u64,
        roster_devices: Vec<([u8; 32], [u8; 16])>,
    ) -> Result<(), KeystoreError> {
        let _guard = mutation_guard();
        let mut ks = self.load_enrolled()?;
        let current_pubkey = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed)
            .verifying_key()
            .to_bytes();
        let new_pubkey = ed25519_dalek::SigningKey::from_bytes(&new_seed)
            .verifying_key()
            .to_bytes();
        if current_pubkey == old_pubkey && ks.pending_device_seed == Some(new_seed) {
            ks.device_seed = new_seed;
            ks.pending_device_seed = None;
        } else if current_pubkey != new_pubkey || ks.pending_device_seed.is_some() {
            return Err(KeystoreError::Conflict(
                "the rekey's keys match neither the pending nor the promoted shape",
            ));
        }
        check_control_advance(&ks, head, seq)?;
        ks.control_head = head;
        ks.control_seq = seq;
        ks.roster_devices = roster_devices;
        self.write_existing(&ks)
    }

    /// Advance the persisted control root without a roster: the shape the
    /// keystore and agent-sync tests use to stage a head. Production writes go
    /// through `advance_synced_root` or `advance_control_root_with_roster`.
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
    pub fn advance_synced_root(
        &self,
        head: [u8; 32],
        seq: u64,
        generation: u32,
        roster_devices: Vec<([u8; 32], [u8; 16])>,
    ) -> Result<(), KeystoreError> {
        let _guard = mutation_guard();
        let mut ks = self.load_enrolled()?;
        check_control_advance(&ks, head, seq)?;
        ks.control_head = head;
        ks.control_seq = seq;
        ks.account_generation = generation;
        if !roster_devices.is_empty() {
            ks.roster_devices = roster_devices;
        }
        self.write_existing(&ks)
    }

    /// Persist one account generation in keystore mutation tests.
    #[cfg(test)]
    pub fn advance_account_generation(&self, generation: u32) -> Result<(), KeystoreError> {
        let _guard = mutation_guard();
        let mut ks = self.load_enrolled()?;
        if ks.account_generation == generation {
            return Ok(());
        }
        ks.account_generation = generation;
        self.write_existing(&ks)
    }

    pub fn advance_control_root_with_roster(
        &self,
        head: [u8; 32],
        seq: u64,
        roster_devices: Vec<([u8; 32], [u8; 16])>,
    ) -> Result<(), KeystoreError> {
        let _guard = mutation_guard();
        let mut ks = self.load_enrolled()?;
        check_control_advance(&ks, head, seq)?;
        ks.control_head = head;
        ks.control_seq = seq;
        if !roster_devices.is_empty() {
            ks.roster_devices = roster_devices;
        }
        self.write_existing(&ks)
    }
}

/// The one rule every control-root write obeys (§2: a device persists its
/// last-seen head, and regression is rollback evidence). A lower sequence
/// number moves the root backwards. A DIFFERENT head at the SAME sequence
/// number is a fork of the chain the device already accepted, which is the
/// same evidence, so it is refused too. Rewriting the identical root is an
/// idempotent replay and is allowed.
fn check_control_advance(ks: &Keystore, head: [u8; 32], seq: u64) -> Result<(), KeystoreError> {
    if seq < ks.control_seq || (seq == ks.control_seq && head != ks.control_head) {
        return Err(KeystoreError::ControlRootRollback {
            held_seq: ks.control_seq,
            offered_seq: seq,
        });
    }
    Ok(())
}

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
        file.write_existing(&wide).unwrap();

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
            serde_json::to_value(&loaded)
                .unwrap()
                .get("a_field_from_a_newer_build")
                .is_some(),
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

fn hard_link(original: &Path, link: &Path) -> std::io::Result<()> {
    #[cfg(test)]
    if let Some(kind) = FAIL_HARD_LINK.with(std::cell::Cell::get) {
        return Err(std::io::Error::new(kind, "injected hard-link failure"));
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
