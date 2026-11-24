use std::fs;
use std::path::{Path, PathBuf};

use super::{
    refuse_symlink_root, CaptureMechanism, CapturePlan, CaptureRoots, EntryRoot, StageError,
};

impl CaptureRoots<'_> {
    /// Remove the optional settings entry if its source is absent. The caller
    /// records the returned skip and reserves space only for the remaining
    /// entries, so settings created after this check wait for the next capture.
    pub fn take_absent_settings(self, plan: &mut CapturePlan) -> Option<(String, String)> {
        let index = plan
            .include
            .iter()
            .position(|entry| is_engram_settings(plan, entry))?;
        let entry = &plan.include[index];
        let reason = self
            .resolve(entry.root)
            .and_then(|base| filetree_source_root(base, &entry.rel_path))
            .err()?
            .settings_absence()?;
        Some((plan.include.remove(index).entry_id, reason))
    }
}

pub(super) fn is_engram_settings(plan: &CapturePlan, entry: &crate::catalog::PlannedEntry) -> bool {
    plan.module_id == "engram"
        && entry.entry_id == "engram/settings"
        && entry.root == EntryRoot::ConfigHome
        && entry.mechanism == CaptureMechanism::Filetree
        && entry.rel_path == Path::new("cortexkit")
}

pub(super) fn filetree_source_root(base: &Path, rel_path: &Path) -> Result<PathBuf, StageError> {
    refuse_symlink_root(base, rel_path).map_err(|error| error.at_source(&base.join(rel_path)))
}

#[derive(Debug, Default)]
pub(super) struct WalkedFiles {
    pub(super) regular: Vec<PathBuf>,
    pub(super) non_regular: Vec<PathBuf>,
    pub(super) unrepresentable: Vec<PathBuf>,
}

/// Depth-first file walk. Symlinks are never followed, so a backup can't reach
/// outside the tree it was asked to capture.
///
/// The type check happens before the later open, so it narrows rather than closes
/// the replacement race. Closing it requires opening safely and checking the
/// descriptor with `fstat` before reading it.
pub(super) fn walk_files(root: &Path) -> std::io::Result<WalkedFiles> {
    walk_files_with_handoff(root, false, |_| {})
}

/// Report skipped links together with other nodes a filetree cannot restore.
pub(super) fn walk_files_reporting_links(root: &Path) -> std::io::Result<WalkedFiles> {
    walk_files_with_handoff(root, true, |_| {})
}

pub(super) fn walk_files_with_handoff(
    root: &Path,
    report_links: bool,
    mut before_read_dir: impl FnMut(&Path),
) -> std::io::Result<WalkedFiles> {
    let mut walked = WalkedFiles::default();
    let root_type = match fs::symlink_metadata(root) {
        Ok(metadata) if crate::native_paths::is_link(&metadata) => return Ok(walked),
        Ok(metadata) => metadata.file_type(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(walked),
        Err(error) => return Err(error),
    };
    if root_type.is_file() {
        walked.regular.push(root.to_path_buf());
        return Ok(walked);
    }
    if !root_type.is_dir() {
        walked.non_regular.push(root.to_path_buf());
        return Ok(walked);
    }

    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        before_read_dir(&dir);
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        for entry in entries {
            let entry = match entry {
                Ok(entry) => entry,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error),
            };
            // Inspect the enumerated spelling before any metadata lookup: Win32
            // may resolve a trailing-dot name to a different, normalized file.
            if cfg!(windows)
                && crate::native_paths::protocol_path(Path::new(&entry.file_name())).is_none()
            {
                walked.unrepresentable.push(entry.path());
                continue;
            }
            let metadata = match fs::symlink_metadata(entry.path()) {
                Ok(metadata) => metadata,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error),
            };
            let file_type = metadata.file_type();
            if crate::native_paths::is_link(&metadata) {
                if report_links {
                    walked.non_regular.push(entry.path());
                }
            } else if file_type.is_dir() {
                stack.push(entry.path());
            } else if file_type.is_file() {
                walked.regular.push(entry.path());
            } else {
                walked.non_regular.push(entry.path());
            }
        }
    }
    walked.regular.sort();
    walked.non_regular.sort();
    Ok(walked)
}
