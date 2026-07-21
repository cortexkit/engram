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

use engram_core::account::GenesisOutput;

#[derive(Debug, serde::Serialize, serde::Deserialize)]
pub struct Keystore {
    pub account_id: [u8; 16],
    pub keyset_id: [u8; 16],
    pub device_pseudonym: [u8; 16],
    /// Ed25519 seed for the device key (ROSTER_REKEY rotates it).
    pub device_seed: [u8; 32],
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
}

impl Drop for Keystore {
    /// Scrub the secret key material (device seed + every epoch's BMK)
    /// from memory on drop (audit #9 — defense in depth; the on-disk
    /// 0600 file is the primary custody, this closes the residual
    /// in-memory copy). Non-secret fields need no scrubbing.
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.device_seed.zeroize();
        for (_, bmk) in self.bmks.iter_mut() {
            bmk.zeroize();
        }
    }
}

impl Keystore {
    /// The (epoch, BMK) pair to SEAL new objects under: always the
    /// current (highest) epoch and ITS BMK. Returns the pair together
    /// so a caller can never seal under one epoch's key while stamping
    /// another's (audit #10 — the write path used bmks.first() for the
    /// key but bmks.last() for the stamp; identical at one epoch, silent
    /// corruption the moment KEY_ROTATE adds a second).
    pub fn write_key(&self) -> Option<(u32, [u8; 32])> {
        self.bmks.iter().max_by_key(|(e, _)| *e).copied()
    }

    /// The BMK to OPEN an object stamped with `epoch`. A stamped epoch
    /// with no matching BMK is unopenable — return None, never a wrong
    /// key (which would fail AEAD anyway, but this is the honest miss).
    #[allow(dead_code)]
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
    Malformed,
    AlreadyEnrolled,
}

impl From<std::io::Error> for KeystoreError {
    fn from(e: std::io::Error) -> Self {
        KeystoreError::Io(e)
    }
}

pub struct KeystoreFile {
    path: PathBuf,
}

impl KeystoreFile {
    pub fn new(data_dir: &Path) -> Self {
        Self {
            path: data_dir.join("keystore.json"),
        }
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
    ) -> Result<(), KeystoreError> {
        if self.exists() {
            return Err(KeystoreError::AlreadyEnrolled);
        }
        let ks = Keystore {
            account_id,
            keyset_id,
            device_pseudonym,
            device_seed: out.device_key.to_bytes(),
            bmks: vec![(0, *out.bmk)],
            wrapper_locator: out.wrapper_locator,
            control_head,
            control_seq: 0,
            genesis_wire: crate::keystore_genesis_wire(out),
            wrapper_wire: out.wrapper_wire.clone(),
            roster_devices: vec![(out.device_key.verifying_key().to_bytes(), device_pseudonym)],
            cloud_purged: false,
            account_generation: 0,
        };
        self.write_new(&ks)
    }

    /// Atomic 0600 write of a fresh keystore file.
    fn write_new(&self, ks: &Keystore) -> Result<(), KeystoreError> {
        self.write_existing(ks)
    }

    fn write_existing(&self, ks: &Keystore) -> Result<(), KeystoreError> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut body = serde_json::to_vec_pretty(ks).expect("keystore serializes");
        let tmp = self.path.with_extension("tmp");
        {
            let mut fh = fs::File::create(&tmp)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fh.set_permissions(fs::Permissions::from_mode(0o600))?;
            }
            fh.write_all(&body)?;
            fh.sync_all()?;
        }
        // The serialized buffer held plaintext secrets — scrub it (#9).
        use zeroize::Zeroize;
        body.zeroize();
        fs::rename(&tmp, &self.path)?;
        Ok(())
    }

    /// Load, refusing loosened file modes (a keystore another user can
    /// read is treated as absent-with-alarm, never silently used).
    pub fn load(&self) -> Result<Option<Keystore>, KeystoreError> {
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
        let mut body = fs::read(&self.path)?;
        let ks = serde_json::from_slice(&body).map_err(|_| KeystoreError::Malformed)?;
        // The read buffer held the plaintext keystore (secrets) — scrub
        // it before it drops (audit #9).
        use zeroize::Zeroize;
        body.zeroize();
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

    /// Persist the new epoch and wrapper after a KEY_ROTATE.  This writes
    /// the matched BMK pair and control root together so a crash cannot make
    /// future seals stamp an epoch whose key is absent.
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
        let Some(mut ks) = self.load()? else {
            return Err(KeystoreError::Malformed);
        };
        if ks.bmks.iter().any(|(existing, _)| *existing == epoch) {
            return Err(KeystoreError::Malformed);
        }
        ks.bmks.push((epoch, bmk));
        ks.bmks.sort_by_key(|(stored_epoch, _)| *stored_epoch);
        ks.wrapper_locator = wrapper_locator;
        ks.wrapper_wire = wrapper_wire;
        ks.control_head = control_head;
        ks.control_seq = control_seq;
        ks.roster_devices = roster_devices;
        self.write_existing(&ks)
    }

    pub fn mark_cloud_purged(&self) -> Result<(), KeystoreError> {
        let Some(mut ks) = self.load()? else {
            return Err(KeystoreError::Malformed);
        };
        ks.cloud_purged = true;
        self.write_existing(&ks)
    }

    /// Advance the persisted control root (§2: devices persist their
    /// last-seen head; regression is rollback evidence, refused here).
    /// The cloud sync loop consumes this; tests exercise it today.
    #[allow(dead_code)]
    pub fn advance_control_root(&self, head: [u8; 32], seq: u64) -> Result<(), KeystoreError> {
        self.advance_control_root_with_roster(head, seq, Vec::new())
    }

    /// Advance the root AND refresh the roster snapshot (chain sync).
    /// Persist the account generation learned from a successful cloud
    /// read. The mint path signs with this value (the §2A fence demands
    /// equality), and post-reseed the daemon has no credential to read
    /// /state until it can mint — so the persisted value is the only
    /// bootstrap source after restart.
    pub fn advance_account_generation(&self, generation: u32) -> Result<(), KeystoreError> {
        let Some(mut ks) = self.load()? else {
            return Err(KeystoreError::Malformed);
        };
        if ks.account_generation == generation {
            return Ok(());
        }
        ks.account_generation = generation;
        let body = serde_json::to_vec_pretty(&ks).expect("keystore serializes");
        self.write_atomic(&body)
    }

    pub fn advance_control_root_with_roster(
        &self,
        head: [u8; 32],
        seq: u64,
        roster_devices: Vec<([u8; 32], [u8; 16])>,
    ) -> Result<(), KeystoreError> {
        let Some(mut ks) = self.load()? else {
            return Err(KeystoreError::Malformed);
        };
        if seq < ks.control_seq {
            return Err(KeystoreError::Malformed);
        }
        ks.control_head = head;
        ks.control_seq = seq;
        if !roster_devices.is_empty() {
            ks.roster_devices = roster_devices;
        }
        let body = serde_json::to_vec_pretty(&ks).expect("keystore serializes");
        self.write_atomic(&body)
    }

    /// 0600 atomic write (temp + fsync + rename) — the single write path
    /// for every keystore mutation.
    fn write_atomic(&self, body: &[u8]) -> Result<(), KeystoreError> {
        let tmp = self.path.with_extension("tmp");
        {
            let mut fh = fs::File::create(&tmp)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fh.set_permissions(fs::Permissions::from_mode(0o600))?;
            }
            fh.write_all(body)?;
            fh.sync_all()?;
        }
        fs::rename(&tmp, &self.path)?;
        Ok(())
    }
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

    #[test]
    fn roundtrip_no_overwrite_and_root_advance() {
        let dir = tempdir();
        let kf = KeystoreFile::new(&dir);
        assert!(kf.load().unwrap().is_none());

        let out = genesis();
        kf.store_genesis(&out, [0xAA; 16], [0xBB; 16], [0x01; 16], [0xC1; 32])
            .unwrap();
        let ks = kf.load().unwrap().unwrap();
        assert_eq!(ks.bmks, vec![(0, [0x42; 32])]);
        assert_eq!(ks.control_head, [0xC1; 32]);

        // Second enrollment refused.
        assert!(matches!(
            kf.store_genesis(&out, [0xAA; 16], [0xBB; 16], [0x01; 16], [0xC1; 32]),
            Err(KeystoreError::AlreadyEnrolled)
        ));

        // Root advances forward, never backward.
        kf.advance_control_root([0xC2; 32], 3).unwrap();
        assert!(kf.advance_control_root([0xC1; 32], 1).is_err());
        assert_eq!(kf.load().unwrap().unwrap().control_seq, 3);
    }

    #[cfg(unix)]
    #[test]
    fn loosened_mode_refuses_to_load() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempdir();
        let kf = KeystoreFile::new(&dir);
        kf.store_genesis(&genesis(), [0xAA; 16], [0xBB; 16], [0x01; 16], [0xC1; 32])
            .unwrap();
        fs::set_permissions(dir.join("keystore.json"), fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(kf.load(), Err(KeystoreError::BadMode(_))));
    }
}
