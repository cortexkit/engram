//! What a capture may build on after the account's backups were deleted.
//!
//! The data of an uploaded backup leaves staging as soon as the cloud confirms
//! it, so the deletion took the last copy. The rows about those backups stay,
//! and only what is still in staging may be reused or carried.

use crate::*;
use std::collections::BTreeSet;

/// The ids of all objects in staging. What can't be listed counts as absent,
/// which only means that it is encrypted again.
fn staged_objects(staging_root: &Path) -> BTreeSet<[u8; 16]> {
    let names = |dir: PathBuf| std::fs::read_dir(dir).into_iter().flatten().flatten();
    names(staging_root.to_path_buf())
        .flat_map(|backup| names(backup.path()))
        .filter_map(|object| object.file_name().to_str().and_then(hex_to_16))
        .collect()
}

/// Forget every known chunk whose object isn't in staging.
pub(super) fn keep_staged_rows(dedup: &mut engram_core::dedup::DedupMap, staging_root: &Path) {
    let staged = staged_objects(staging_root);
    let gone = dedup
        .rows
        .values()
        .map(|row| row.object_id)
        .filter(|id| !staged.contains(id))
        .collect();
    dedup.evict_object_ids(&gone);
}

/// Forget every entry that isn't in staging as a whole.
pub(super) fn keep_staged_entries(
    journal: &mut engram_core::staging::Journal,
    staging_root: &Path,
) {
    let staged = staged_objects(staging_root);
    journal.entries.retain(|_, items| {
        engram_core::staging::entry_closure(items).all(|object| staged.contains(&object.object_id))
    });
}
