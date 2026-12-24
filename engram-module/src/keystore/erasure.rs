use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::ceremony::{self, CeremonyGuard};
use super::{crash_point, mutation_guard, CrashPoint, KeystoreError, KeystoreFile, KEYS_ITEM_NAME};

#[derive(Deserialize, Serialize)]
pub(crate) struct ErasureMarker {
    pub(crate) account_id: [u8; 16],
    pub(crate) keyset_id: [u8; 16],
}

#[cfg(test)]
thread_local! {
    pub(crate) static BEFORE_VAULT_DELETES: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

pub(crate) fn erasure_failure(error: KeystoreError) -> (String, String) {
    let detail = match error {
        KeystoreError::ErasurePending => "local key erasure is pending".to_owned(),
        other => format!("could not finish erasing local keys: {other:?}"),
    };
    (
        "keys_not_erased".into(),
        format!("{detail}; retry engram.unenroll"),
    )
}

impl KeystoreFile {
    fn erasure_path(&self) -> PathBuf {
        erasure_path(&self.path)
    }

    pub(crate) fn erasure_pending(&self) -> Result<bool, KeystoreError> {
        match fs::symlink_metadata(self.erasure_path()) {
            Ok(_) => Ok(true),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
            Err(error) => Err(error.into()),
        }
    }

    pub(crate) fn require_no_erasure(&self) -> Result<(), KeystoreError> {
        if self.erasure_pending()? {
            return Err(KeystoreError::ErasurePending);
        }
        Ok(())
    }
}

pub(crate) fn erasure_path(keystore_path: &Path) -> PathBuf {
    keystore_path.with_extension("erasing.json")
}

impl CeremonyGuard {
    pub(crate) fn erasure_marker(
        &self,
        file: &KeystoreFile,
    ) -> Result<Option<ErasureMarker>, KeystoreError> {
        if !file.erasure_pending()? {
            return Ok(None);
        }
        let bytes = fs::read(file.erasure_path())?;
        let marker = serde_json::from_slice(&bytes).map_err(|_| KeystoreError::Malformed)?;
        Ok(Some(marker))
    }

    pub(crate) fn begin_erasure(
        &self,
        file: &KeystoreFile,
        marker: &ErasureMarker,
    ) -> Result<(), KeystoreError> {
        let _mutation = mutation_guard();
        let body = serde_json::to_vec(marker).expect("erasure marker serializes");
        let temp = file.write_temp(&body)?;
        file.commit_enrollment_change(|| {
            fs::hard_link(temp.path(), file.erasure_path())?;
            file.custody.forget();
            file.custody.retry.record(None);
            file.sync_parent()
        })
    }

    pub(crate) fn finish_erasure(&self, file: &KeystoreFile) -> Result<(), KeystoreError> {
        // A retry may see a marker whose first directory barrier failed.
        // Confirm it before any deletion, without opening a vault value.
        file.sync_parent()?;
        file.custody.forget();
        file.custody.retry.record(None);
        #[cfg(test)]
        BEFORE_VAULT_DELETES.with(|hook| hook.borrow_mut().take().map(|hook| hook()));
        let mut vault = file.custody.vault.open()?;
        let items = vault.list()?;
        for (name, point) in [
            (ceremony::ITEM, CrashPoint::EraseCeremony),
            (KEYS_ITEM_NAME, CrashPoint::EraseKeys),
        ] {
            if let Some(item) = items.iter().find(|item| item.name == name) {
                vault.delete(name, Some(item.version))?;
            }
            crash_point(point)?;
        }
        let _mutation = mutation_guard();
        unlink(&file.path)?;
        unlink(&file.replaced_path())?;
        file.sync_parent()?;
        crash_point(CrashPoint::RemoveFile)?;
        unlink(&file.erasure_path())?;
        file.sync_parent()
    }
}

fn unlink(path: &Path) -> Result<(), KeystoreError> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}
