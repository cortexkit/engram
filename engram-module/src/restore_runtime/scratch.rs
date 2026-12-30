use super::RestoreRunLocations;
use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
};

/// A name that merely resembles a restore directory is not evidence that it is
/// ours. The journal binds the exact scratch path to the live target and run.
pub(crate) fn journaled_sibling_dirs(
    store: &engram_store::EngramStore,
    restore_root: &Path,
) -> Result<BTreeSet<PathBuf>, engram_store::EngramStoreError> {
    let mut existing = BTreeSet::new();
    for summary in store.restore_run_summaries()? {
        let run = RestoreRunLocations::load(store, summary.restore_id)?;
        let legacy = restore_root.join(crate::hex16(&summary.restore_id));
        existing.extend(run.work_dirs(&legacy).flatten().filter(|path| {
            path != &legacy
                && std::fs::symlink_metadata(path).is_ok_and(|metadata| {
                    metadata.is_dir() && !engram_core::native_paths::is_link(&metadata)
                })
        }));
    }
    Ok(existing)
}
