use std::{
    collections::BTreeSet,
    path::{Path, PathBuf},
};

use engram_store::repair::notices::DAMAGED_COPIES;

pub(super) fn with_repair_files(
    data: &Path,
    mut directories: BTreeSet<PathBuf>,
) -> BTreeSet<PathBuf> {
    // These files can contain chats that the person deleted. A folder rule
    // can include any ancestor of the data directory, so an excluded entry
    // in the module's own backup list would not be enough.
    directories.insert(data.join(DAMAGED_COPIES));
    if let Ok(data) = data.canonicalize() {
        directories.insert(data.join(DAMAGED_COPIES));
    }
    directories
}
