//! Deletes the data objects of uploaded backups from local staging.
//!
//! A staging directory is the only copy of a backup until the cloud confirms
//! it. After that its chunks and slabs, nearly all of its bytes, are read again
//! only by a restore, an export or a verify, and those ask the cloud for
//! whatever staging doesn't hold. The manifest root, the index pieces, the page
//! maps and the journal stay: the next capture, `backup.status` and a restore
//! preview read them from here.

use crate::*;
use engram_core::envelope::{parse_header, ObjectType};
use engram_core::fmt::OBJECT_HEADER_LEN;
use std::io::ErrorKind;
use std::time::Duration;

/// Files the startup pass deletes under one claim of the run guard. A run
/// requested meanwhile is refused as busy, so each claim must stay short.
const BATCH: usize = 200;
/// Leaves the guard free between two claims.
const BATCH_PAUSE: Duration = Duration::from_millis(250);
/// How long the startup pass waits while another run holds the guard.
const BUSY_RETRY: Duration = Duration::from_secs(30);

/// The chunks and slabs in a staging directory. Each object names its type in
/// its header, so this needs neither a key nor the journal. A file that can't
/// be read or doesn't look like a sealed object is left out, and so is kept.
fn data_objects(dir: &Path) -> std::io::Result<Vec<PathBuf>> {
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error),
    };
    let mut found = Vec::new();
    for entry in entries {
        let entry = entry?;
        let is_object_name = entry.file_name().to_str().and_then(hex_to_16).is_some();
        if !is_object_name || !entry.file_type()?.is_file() {
            continue;
        }
        let path = entry.path();
        if is_data_object(&path) {
            found.push(path);
        }
    }
    Ok(found)
}

fn is_data_object(path: &Path) -> bool {
    use std::io::Read as _;
    let mut header = [0u8; OBJECT_HEADER_LEN];
    std::fs::File::open(path)
        .and_then(|mut file| file.read_exact(&mut header))
        .is_ok()
        && parse_header(&header)
            .is_ok_and(|header| matches!(header.object_type, ObjectType::Chunk | ObjectType::Slab))
}

/// Stopping halfway is safe: each deleted object reads as "ask the cloud", and
/// the next pass finds the ones that are left.
fn delete_objects(files: &[PathBuf]) {
    let mut failed = None;
    for file in files {
        match std::fs::remove_file(file) {
            Ok(()) => {}
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => {
                failed.get_or_insert((file, error));
            }
        }
    }
    if let Some((file, error)) = failed {
        tracing::warn!(
            path = %file.display(),
            error = %error,
            "could not remove the local copy of uploaded data; trying again later"
        );
    }
}

impl EngramState {
    /// The staging directories whose data objects the cloud holds: those of
    /// published generations, which the ledger marks only after the cloud
    /// confirmed the commit. Without cloud backup, or once the cloud copy was
    /// purged, staging may be the only copy and nothing qualifies.
    fn uploaded_staging_dirs(&self) -> Vec<PathBuf> {
        let (Some(store), Some(kf)) = (self.store.as_ref(), self.keystore.as_ref()) else {
            return Vec::new();
        };
        match self.reporting_enrollment(false) {
            Ok(Some(enrolled)) => {
                let state = enrolled.state;
                if state.cloud_purged || !(state.cloud_account || state.cloud_quota_bytes.is_some())
                {
                    return Vec::new();
                }
            }
            Ok(None) => return Vec::new(),
            Err(error) => {
                tracing::warn!(
                    reason = "setup_unreadable",
                    error = %error,
                    "the local copies of uploaded data are kept for now"
                );
                return Vec::new();
            }
        }
        let published = match store.published_pub_ids_before(i64::MAX as u64) {
            Ok(published) => published,
            Err(error) => {
                tracing::warn!(
                    reason = "database_unreadable",
                    error = %error,
                    "the local copies of uploaded data are kept for now"
                );
                return Vec::new();
            }
        };
        let staging_root = kf.data_dir().join("staging");
        published
            .iter()
            .map(|pub_id| staging_root.join(hex16(pub_id)))
            .filter(|dir| dir.is_dir())
            .collect()
    }

    fn uploaded_objects_in_staging(&self) -> Vec<(PathBuf, Vec<PathBuf>)> {
        self.uploaded_staging_dirs()
            .into_iter()
            .filter_map(|dir| match data_objects(&dir) {
                Ok(files) => (!files.is_empty()).then_some((dir, files)),
                Err(error) => {
                    tracing::warn!(
                        path = %dir.display(),
                        error = %error,
                        "could not look for local copies of uploaded data"
                    );
                    None
                }
            })
            .collect()
    }

    /// Delete every uploaded data object from staging. The caller holds the run
    /// guard, so no restore, export or verify is reading these directories.
    pub(crate) fn delete_uploaded_staging(&self) {
        for (_, files) in self.uploaded_objects_in_staging() {
            delete_objects(&files);
        }
    }

    /// Delete one batch under its own claim of the run guard. `Err` means
    /// another run holds the guard and nothing was deleted.
    pub(super) fn delete_uploaded_batch(&self, dir: &PathBuf, files: &[PathBuf]) -> Result<(), ()> {
        let _guard = RunGuard::acquire(self, RunKind::GarbageCollection).map_err(|_| ())?;
        // The list was made before the claim. Leaving the account or a purge
        // since then ends the permission to delete from it.
        if self.uploaded_staging_dirs().contains(dir) {
            delete_objects(files);
        }
        Ok(())
    }
}

/// Finish what an interrupted deletion left, and clean the directory an older
/// build kept whole. Runs after startup, in short claims of the run guard: a
/// large backup has tens of thousands of files, and neither the start nor a
/// person's request should wait for them. Then drop page maps cached for
/// databases that are no longer backed up.
pub(crate) async fn free_disk_at_startup(state: Arc<EngramState>) {
    let listing = Arc::clone(&state);
    let Ok(found) =
        tokio::task::spawn_blocking(move || listing.uploaded_objects_in_staging()).await
    else {
        return;
    };
    for (dir, files) in found {
        for batch in files.chunks(BATCH) {
            let (dir, batch) = (dir.clone(), batch.to_vec());
            if !once_idle(&state, move |state| {
                state.delete_uploaded_batch(&dir, &batch)
            })
            .await
            {
                return;
            }
            tokio::time::sleep(BATCH_PAUSE).await;
        }
    }
    // The walk over every module's catalog runs before the claim, so a start
    // with nothing to delete never makes another run wait.
    let listing = Arc::clone(&state);
    let unused = tokio::task::spawn_blocking(move || listing.unused_page_maps()).await;
    if unused.is_ok_and(|unused| !unused.is_empty()) {
        once_idle(&state, |state| {
            let _guard = RunGuard::acquire(state, RunKind::GarbageCollection).map_err(|_| ())?;
            state.delete_unused_page_maps();
            Ok(())
        })
        .await;
    }
}

/// Repeat `attempt` until no other run holds the guard. `false` means it
/// panicked, or the daemon is stopping.
async fn once_idle(
    state: &Arc<EngramState>,
    attempt: impl Fn(&EngramState) -> Result<(), ()> + Send + Sync + 'static,
) -> bool {
    let attempt = Arc::new(attempt);
    loop {
        let (state, attempt) = (Arc::clone(state), Arc::clone(&attempt));
        match tokio::task::spawn_blocking(move || attempt(&state)).await {
            Ok(Ok(())) => return true,
            Ok(Err(())) => tokio::time::sleep(BUSY_RETRY).await,
            Err(_) => return false,
        }
    }
}
