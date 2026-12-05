use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use super::{
    declared_filetree_basename, filetree_item_path, refuse_symlink_root, CaptureMechanism,
    CapturePlan, CaptureRoots, EntryRoot, PageDbClosureNeed, StageError,
};

type PrunedPaths = BTreeSet<Vec<OsString>>;

fn folded_components(path: &Path) -> Vec<OsString> {
    path.components()
        .map(|component| {
            let name = component.as_os_str();
            name.to_str().map_or_else(
                || name.to_os_string(),
                |name| crate::path_identity::filesystem_path_comparison_key(name).into(),
            )
        })
        .collect()
}

fn is_pruned(path: &Path, prunes: &PrunedPaths) -> bool {
    !prunes.is_empty() && prunes.contains(&folded_components(path))
}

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

    pub(super) fn filetree_prunes(self, plan: &CapturePlan, root: &Path) -> PrunedPaths {
        // Use the portable restore identity even on case-sensitive filesystems:
        // prefer omitting a reported alias to backing up excluded data.
        let root = folded_components(root);
        plan.excluded_filetrees
            .iter()
            .filter_map(|entry| {
                let path = self.resolve(entry.root).ok()?.join(&entry.rel_path);
                let path = folded_components(&path);
                path.starts_with(&root).then_some(path)
            })
            .collect()
    }

    pub(super) fn filetree_pack_reserve(
        self,
        plan: &CapturePlan,
        entry: &crate::catalog::PlannedEntry,
        now: std::time::SystemTime,
        is_settings: bool,
    ) -> Result<PageDbClosureNeed, StageError> {
        use crate::filetree_pack::{pack_bound, Temperature, PACK_MEMBER_MAX};
        let base = self.resolve(entry.root)?;
        let root = if is_settings {
            filetree_source_root(base, &entry.rel_path)?
        } else {
            refuse_symlink_root(base, &entry.rel_path)?
        };
        let mut bytes = [0u64; 2];
        let basename = declared_filetree_basename(&entry.rel_path)?;
        let prunes = self.filetree_prunes(plan, &root);
        let expected = crate::repo_backup::root_is_file(&entry.entry_id);
        for file in walk_files_pruning(&root, false, &prunes, expected)?.regular {
            if !filetree_item_path(&root, &file, &basename)
                .is_some_and(|path| crate::restore::validate_restore_path(&path))
            {
                continue;
            }
            let metadata = match fs::metadata(&file) {
                Ok(metadata) => metadata,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error.into()),
            };
            if (1..=PACK_MEMBER_MAX).contains(&metadata.len()) {
                let class = Temperature::of(metadata.modified().ok(), now);
                bytes[class.index()] += metadata.len();
            }
        }
        let packs = pack_bound(bytes);
        Ok(PageDbClosureNeed {
            floor: 0,
            estimate: packs,
            weight: packs,
        })
    }
}

pub(super) fn check_workspace_root_kind(
    root: &Path,
    kind: fs::FileType,
    expected_file: Option<bool>,
) -> Result<(), StageError> {
    let Some(file) = expected_file else {
        return Ok(());
    };
    if (file && !kind.is_file()) || (!file && !kind.is_dir()) {
        return Err(StageError::WorkspaceRootKindChanged {
            path: root.to_path_buf(),
            expected: if file { "file" } else { "directory" },
        });
    }
    Ok(())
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
    pub(super) pruned: Vec<PathBuf>,
}

pub(super) fn non_regular_skip_reason(root: &Path, basename: &str, paths: &[PathBuf]) -> String {
    const LIMIT: usize = 16 * 1024;
    // Reserve room for the omission count even when the path list is full.
    const COUNT_SPACE: usize = 64;
    let mut reason = String::from(
        "non-regular filesystem entries have no restorable file content and were skipped: ",
    );
    let mut listed = 0;
    for path in paths {
        let name = filetree_item_path(root, path, basename).unwrap_or_else(|| format!("{path:?}"));
        if reason.len() + name.len() + 4 + COUNT_SPACE > LIMIT {
            break;
        }
        if listed != 0 {
            reason.push_str(", ");
        }
        reason.push('\'');
        reason.push_str(&name);
        reason.push('\'');
        listed += 1;
    }
    if listed < paths.len() {
        use std::fmt::Write as _;
        if listed != 0 {
            reason.push_str("; ");
        }
        let _ = write!(reason, "{} additional paths omitted", paths.len() - listed);
    }
    reason
}

/// Depth-first file walk. Symlinks are never followed, so a backup can't reach
/// outside the tree it was asked to capture.
///
/// The type check happens before the later open, so it narrows rather than closes
/// the replacement race. Closing it requires opening safely and checking the
/// descriptor with `fstat` before reading it.
#[cfg(test)]
pub(super) fn walk_files(root: &Path) -> Result<WalkedFiles, StageError> {
    walk_files_with_handoff(root, false, |_| {})
}

pub(super) fn walk_files_pruning(
    root: &Path,
    report_links: bool,
    prunes: &PrunedPaths,
    expected_file: Option<bool>,
) -> Result<WalkedFiles, StageError> {
    walk_files_filtered(root, report_links, prunes, expected_file, |_| {})
}

#[cfg(test)]
pub(super) fn walk_files_with_handoff(
    root: &Path,
    report_links: bool,
    before_read_dir: impl FnMut(&Path),
) -> Result<WalkedFiles, StageError> {
    walk_files_filtered(root, report_links, &BTreeSet::new(), None, before_read_dir)
}

fn walk_files_filtered(
    root: &Path,
    report_links: bool,
    prunes: &PrunedPaths,
    expected_file: Option<bool>,
    mut before_read_dir: impl FnMut(&Path),
) -> Result<WalkedFiles, StageError> {
    let mut walked = WalkedFiles::default();
    if is_pruned(root, prunes) {
        walked.pruned.push(root.to_path_buf());
        return Ok(walked);
    }
    let root_type = match fs::symlink_metadata(root) {
        Ok(metadata) if crate::native_paths::is_link(&metadata) => return Ok(walked),
        Ok(metadata) => metadata.file_type(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(walked),
        Err(error) => return Err(error.into()),
    };
    check_workspace_root_kind(root, root_type, expected_file)?;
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
            Err(error) => return Err(error.into()),
        };
        for entry in entries {
            let entry = match entry {
                Ok(entry) => entry,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error.into()),
            };
            let path = entry.path();
            // Prune by the declared path before inspecting or entering it.
            if is_pruned(&path, prunes) {
                walked.pruned.push(path);
                continue;
            }
            // Inspect the enumerated spelling before any metadata lookup: Win32
            // may resolve a trailing-dot name to a different, normalized file.
            if cfg!(windows)
                && crate::native_paths::protocol_path(Path::new(&entry.file_name())).is_none()
            {
                walked.unrepresentable.push(path);
                continue;
            }
            let metadata = match fs::symlink_metadata(&path) {
                Ok(metadata) => metadata,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error.into()),
            };
            let file_type = metadata.file_type();
            if crate::native_paths::is_link(&metadata) {
                if report_links {
                    walked.non_regular.push(path);
                }
            } else if file_type.is_dir() {
                stack.push(path);
            } else if file_type.is_file() {
                walked.regular.push(path);
            } else {
                walked.non_regular.push(path);
            }
        }
    }
    walked.regular.sort();
    walked.non_regular.sort();
    walked.pruned.sort();
    Ok(walked)
}
