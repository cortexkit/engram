//! The count-only result that stays with a kept copy after acknowledgement.

use std::{
    fs, io,
    io::{Read, Write},
    path::{Path, PathBuf},
};

use cortexkit_store::{
    repair::{acknowledge_lost_commits, acknowledge_repair},
    SqliteStore,
};
use cortexkit_store_types::{StorageBackend, StorageDescriptor};

use super::{is_anything_missing, Counts};

pub const DAMAGED_COPIES: &str = "damaged-store";
const SUMMARY: &str = "engram-repair.json";
const TEMP: &str = "engram-repair.json.tmp";

impl crate::EngramStore {
    /// This open found evidence that the SQLite log lost commits.
    pub fn lost_commits_seen(&self) -> bool {
        self.inner.lost_commits_seen()
    }
}

#[derive(Clone, Copy, Debug, serde::Serialize, serde::Deserialize)]
pub struct SavedRepair {
    pub counts: Counts,
    pub is_anything_missing: bool,
}

fn copy_dir(data: &Path, name: &str) -> Option<PathBuf> {
    use std::path::Component;

    let mut parts = Path::new(name).components();
    match (parts.next(), parts.next()) {
        (Some(Component::Normal(part)), None) => Some(data.join(DAMAGED_COPIES).join(part)),
        _ => None,
    }
}

pub fn saved_repair(data: &Path, name: &str) -> Option<SavedRepair> {
    let mut bytes = Vec::new();
    fs::File::open(copy_dir(data, name)?.join(SUMMARY))
        .ok()?
        .take(4096)
        .read_to_end(&mut bytes)
        .ok()?;
    serde_json::from_slice(&bytes).ok()
}

pub fn save_repair(data: &Path, name: &str, repair: SavedRepair) -> io::Result<()> {
    let copy = copy_dir(data, name)
        .filter(|dir| dir.symlink_metadata().is_ok_and(|meta| meta.is_dir()))
        .ok_or_else(|| io::Error::other("the kept copy is missing"))?;
    let bytes = serde_json::to_vec(&repair)?;
    let temp = copy.join(TEMP);
    match fs::remove_file(&temp) {
        Ok(()) => (),
        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
        Err(error) => return Err(error),
    }
    engram_core::durability::replace(&temp, &copy.join(SUMMARY), |file| file.write_all(&bytes))
}

/// Remove the summary files after the library deletes the damaged copy.
pub fn remove_saved_repair(data: &Path, name: &str) {
    if let Some(copy) =
        copy_dir(data, name).filter(|dir| dir.symlink_metadata().is_ok_and(|meta| meta.is_dir()))
    {
        let _ = fs::remove_file(copy.join(SUMMARY));
        let _ = fs::remove_file(copy.join(TEMP));
        let _ = fs::remove_dir(copy);
        let _ = fs::remove_dir(data.join(DAMAGED_COPIES));
    }
}

pub(crate) fn after_open(descriptor: &StorageDescriptor, store: &SqliteStore) {
    if let Some(lost) = store.lost_commits() {
        tracing::warn!(
            certain = lost.certain,
            kept = lost.kept,
            "the local database may have lost recent changes"
        );
        if let Some(name) = &lost.name {
            if acknowledge_lost_commits(descriptor, name).is_err() {
                tracing::warn!("could not acknowledge the lost local database changes");
            }
        }
    }
    match store.finished_repair() {
        Ok(Some(report)) => {
            let counts = Counts::of(&report);
            tracing::info!(
                restored = counts.restored,
                texts_in_cloud = counts.texts_in_cloud,
                compared_with_cloud = counts.compared_with_cloud,
                only_in_cloud = counts.only_in_cloud,
                sent_again = counts.sent_again,
                missing_earlier_part = counts.missing_earlier_part,
                retired_backups = counts.retired_backups,
                "the local database was repaired"
            );
            if let StorageBackend::Sqlite { path } = &descriptor.backend {
                if let Some(data) = Path::new(path).parent() {
                    let saved = SavedRepair {
                        counts,
                        is_anything_missing: is_anything_missing(&report),
                    };
                    if save_repair(data, &report.kept.name, saved).is_err() {
                        tracing::warn!("could not save the local database repair summary");
                        return;
                    }
                }
            }
            if acknowledge_repair(descriptor, &report.kept.name).is_err() {
                tracing::warn!("could not acknowledge the local database repair");
            }
        }
        Ok(None) => (),
        Err(_) => tracing::warn!("could not read the local database repair report"),
    }
}
