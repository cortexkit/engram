//! Give a computer that fell out of the backup a new enrollment in the place of
//! its old one, in steps that survive a crash.
//!
//! The new state file is written first, under a name of its own, while its keys
//! wait in the vault's ceremony item. That file is the note: from the moment it
//! exists, this computer goes on to the new enrollment, whatever happens. Until
//! the replacement is done it counts as having no enrollment, so nothing uses
//! the old one halfway. Renaming the note to `keystore.json` ends the
//! replacement, in one step that can't be seen half done.
//!
//! The old state file is kept beside the new one. It holds no secrets.

use super::ceremony::{Ceremonies, CeremonyGuard, CeremonyKey};
use super::keys_item::{KeysItem, KEYS_ITEM_NAME};
use super::{
    crash_point, hard_link, listed_keys, mutation_guard, CrashPoint, Keystore, KeystoreError,
    KeystoreFile, PersistedState,
};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::ErrorKind;
use std::path::PathBuf;
use zeroize::Zeroizing;

/// The device key of this computer's earlier entry on the account's list, as
/// long as the computer still has to take that entry off.
const OLD_ENTRY: &str = "replaced_device_key";

/// What this computer last saw of that entry.
const OLD_ENTRY_QUIET: &str = "replaced_entry_quiet";

/// Another computer goes on with the identity that this enrollment replaces.
const SHARED: &str = "replaced_shared_identity";

/// What this computer knows about the use of its earlier entry since it got a
/// new one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct QuietEntry {
    /// When the first look was, by the cloud's clock.
    pub(crate) since_ms: u64,
    /// The number of its newest backup and the ID of the manifest. `None` if there
    /// is no backup.
    pub(crate) newest: Option<(u64, [u8; 16])>,
    /// On how many days since then the entry was found quiet, and the last such
    /// day, counted from 1970. Older versions didn't count.
    #[serde(default)]
    pub(crate) days: Option<(u32, u64)>,
}

impl PersistedState {
    pub(crate) fn old_entry(&self) -> Option<[u8; 32]> {
        serde_json::from_value(self.unknown.fields().get(OLD_ENTRY)?.clone()).ok()
    }
}

impl Keystore {
    pub(crate) fn note_shared_identity(&mut self) {
        self.unknown.insert(SHARED.into(), true.into());
    }

    pub(crate) fn replaces_shared_identity(&self) -> bool {
        self.unknown
            .get(SHARED)
            .is_some_and(|shared| *shared == true)
    }

    pub(crate) fn old_entry(&self) -> Option<[u8; 32]> {
        serde_json::from_value(self.unknown.get(OLD_ENTRY)?.clone()).ok()
    }

    pub(crate) fn old_entry_quiet(&self) -> Option<QuietEntry> {
        serde_json::from_value(self.unknown.get(OLD_ENTRY_QUIET)?.clone()).ok()
    }

    /// Note in a new enrollment that `key` is this computer's earlier entry.
    pub(crate) fn note_old_entry(&mut self, key: [u8; 32]) {
        self.unknown
            .insert(OLD_ENTRY.into(), serde_json::json!(key));
    }
}

pub(super) fn replacement_file(path: &std::path::Path) -> PathBuf {
    path.with_extension("replacing.json")
}

impl KeystoreFile {
    fn replacement_path(&self) -> PathBuf {
        replacement_file(&self.path)
    }

    pub(crate) fn replacement_pending(&self) -> Result<bool, KeystoreError> {
        match fs::symlink_metadata(self.replacement_path()) {
            Ok(_) => Ok(true),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error.into()),
        }
    }

    /// Whether the replacement that has begun is one of an identity that
    /// another computer goes on with.
    pub(crate) fn replaces_shared_identity(&self) -> Result<bool, KeystoreError> {
        let note = fs::read(self.replacement_path())?;
        let note: serde_json::Value =
            serde_json::from_slice(&note).map_err(|_| KeystoreError::Malformed)?;
        Ok(note[SHARED] == true)
    }

    /// The account that will be installed when a pending replacement finishes.
    pub(crate) fn replacement_account(&self) -> Result<[u8; 16], KeystoreError> {
        let note = fs::read(self.replacement_path())?;
        let note: PersistedState =
            serde_json::from_slice(&note).map_err(|_| KeystoreError::Malformed)?;
        Ok(note.account_id)
    }

    pub(crate) fn require_no_replacement(&self) -> Result<(), KeystoreError> {
        if self.replacement_pending()? {
            return Err(KeystoreError::ReplacementPending);
        }
        Ok(())
    }

    /// The vault has to start over saying that it has no keys.
    pub(crate) fn vault_did_not_answer(&self) {
        self.custody.retry.record(None);
    }

    /// The path of the state file that a replacement set aside.
    pub(super) fn replaced_path(&self) -> PathBuf {
        self.path.with_extension("replaced.json")
    }

    /// The earlier entry is off the account's list, or belongs to another
    /// computer.
    pub(crate) fn forget_old_entry(&self, key: [u8; 32]) -> Result<(), KeystoreError> {
        self.update_state(|state| {
            let known = state.unknown.remove_if(OLD_ENTRY, &serde_json::json!(key));
            if known {
                state.unknown.remove(OLD_ENTRY_QUIET);
            }
            Ok(known)
        })
    }

    /// As after this computer lost its keys and got a new entry.
    #[cfg(test)]
    pub(crate) fn note_old_entry_for_test(&self, key: [u8; 32]) {
        self.update_state(|state| {
            state.unknown.insert(OLD_ENTRY, serde_json::json!(key));
            Ok(true)
        })
        .unwrap();
    }

    /// Note what was seen of the earlier entry `key`.
    pub(crate) fn note_quiet_entry(
        &self,
        key: [u8; 32],
        quiet: &QuietEntry,
    ) -> Result<(), KeystoreError> {
        self.update_state(|state| {
            if state.old_entry() != Some(key) {
                return Ok(false);
            }
            let quiet = serde_json::to_value(quiet).expect("fixed fields");
            state.unknown.insert(OLD_ENTRY_QUIET, quiet);
            Ok(true)
        })
    }
}

impl Ceremonies<'_> {
    /// Keep the keys of `ks` in the vault until it is installed. Without the
    /// note, the next ceremony removes them again.
    pub(crate) fn hold_replacement(&mut self, ks: &Keystore) -> Result<(), KeystoreError> {
        // One that an attempt without a note left behind.
        self.remove([CeremonyKey::Replacement])?;
        self.insert_replacement(ks.keys().encode())?;
        crash_point(CrashPoint::ReplacementKeys)
    }
}

impl CeremonyGuard {
    /// Commit to replacing this computer's enrollment by `ks`, whose keys the
    /// vault holds already. If this fails without a note, the old enrollment is
    /// untouched.
    ///
    /// `clear` removes the records about the old enrollment's backups. It runs
    /// in the same step, so that nothing sees them without an enrollment.
    pub(crate) fn begin_replacement(
        &self,
        file: &KeystoreFile,
        ks: &Keystore,
        clear: impl FnOnce() -> Result<(), KeystoreError>,
    ) -> Result<(), KeystoreError> {
        file.require_no_erasure()?;
        file.require_no_replacement()?;
        let mut state = ks.persisted();
        state
            .unknown
            .remove(crate::enrollment::recovery_lock::OBSERVATION_FIELD);
        let body = serde_json::to_vec_pretty(&state).expect("keystore state serializes");
        let _mutation = mutation_guard();
        let temporary = file.write_temp(&body)?;
        file.commit_enrollment_change(|| {
            hard_link(temporary.path(), &file.replacement_path())?;
            file.custody.forget();
            file.custody.retry.record(None);
            file.sync_parent()?;
            crash_point(CrashPoint::ReplacementNote)?;
            clear()
        })
    }

    /// Finish what `begin_replacement` committed to. The caller has removed the
    /// old enrollment's records and files. Every step can be repeated.
    /// Returns whether the new enrollment is installed.
    pub(crate) fn finish_replacement(
        &self,
        file: &KeystoreFile,
        ceremonies: &mut Ceremonies<'_>,
    ) -> Result<bool, KeystoreError> {
        // The note may be one whose first directory barrier failed.
        file.sync_parent()?;
        let Some(encoded) = ceremonies.replacement() else {
            // The new keys are gone, too, if the vault was emptied once more.
            // But a vault that is just starting could say so by mistake.
            file.custody.retry.record(Some(&KeystoreError::KeysMissing));
            if !file.keys_lost() {
                return Err(KeystoreError::KeysUnavailable(
                    "the vault doesn't list the new backup keys".into(),
                ));
            }
            // Go back, so that the person can start over.
            return self.give_up_replacement(file).map(|()| false);
        };
        let encoded = Zeroizing::new(encoded.to_vec());
        let keys = KeysItem::decode(&encoded).map_err(|error| {
            KeystoreError::VaultConflict(format!("the new backup keys are unreadable ({error:?})"))
        })?;
        let _mutation = mutation_guard();
        let mut session = file.custody.vault.open()?;
        let listed = listed_keys(session.as_mut())?;
        let stored = match listed {
            Some(_) => Some(session.get(KEYS_ITEM_NAME)?),
            None => None,
        };
        let version = match stored {
            Some(stored) if *stored.value == *encoded => stored.version,
            old => {
                // Another keyset means that the account started again, and then
                // nobody else has the keys that are overwritten here.
                if let Some(earlier) = old
                    .as_ref()
                    .and_then(|old| KeysItem::decode(&old.value).ok())
                    .filter(|earlier| earlier.keyset_id != keys.keyset_id)
                {
                    super::earlier_keys::keep(session.as_mut(), &earlier)?;
                }
                session.put(
                    KEYS_ITEM_NAME,
                    Zeroizing::new(encoded.to_vec()),
                    old.map(|old| old.version),
                )?;
                let written = session.get(KEYS_ITEM_NAME)?;
                if *written.value != *encoded {
                    return Err(KeystoreError::VaultConflict(
                        "the vault returned other bytes than the new backup keys".into(),
                    ));
                }
                written.version
            }
        };
        crash_point(CrashPoint::ReplacementVault)?;
        file.commit_enrollment_change(|| {
            match fs::rename(&file.path, file.replaced_path()) {
                // Moved aside before a crash.
                Err(error) if error.kind() == ErrorKind::NotFound => {}
                moved => moved?,
            }
            crash_point(CrashPoint::ReplacementAside)?;
            fs::rename(file.replacement_path(), &file.path)?;
            file.sync_parent()?;
            file.custody.remember(&keys, version);
            Ok(())
        })?;
        crash_point(CrashPoint::ReplacementInstalled)?;
        ceremonies.remove([CeremonyKey::Replacement])?;
        Ok(true)
    }

    fn give_up_replacement(&self, file: &KeystoreFile) -> Result<(), KeystoreError> {
        let _mutation = mutation_guard();
        file.commit_enrollment_change(|| {
            if !file.path.try_exists()? {
                fs::rename(file.replaced_path(), &file.path)?;
            }
            fs::remove_file(file.replacement_path())?;
            file.sync_parent()
        })
    }
}
