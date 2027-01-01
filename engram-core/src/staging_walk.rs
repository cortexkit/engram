use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs;
use std::path::{Component, Path, PathBuf};

use super::{
    refuse_symlink_root, CaptureMechanism, CapturePlan, CaptureRoots, EntryRoot, PageDbClosureNeed,
    StageError, StagedItem,
};

#[path = "staging_source.rs"]
mod source;
use source::{exceeds_plain_file_limit, in_use, refused_open, Kind};
pub(super) use source::{read_open_file, FiletreeSource, SealRead};

pub(super) type PrunedPaths = BTreeSet<Vec<OsString>>;

fn is_local_only_dir(path: &Path, dirs: &BTreeSet<PathBuf>) -> bool {
    dirs.contains(path)
        || path.file_name().is_some_and(|name| {
            dirs.iter().any(|dir| {
                // A folder rule may spell the same directory differently on a
                // case-insensitive disk. Don't exclude a different directory on
                // a disk that actually distinguishes the two names.
                dir.file_name()
                    .is_some_and(|part| name.eq_ignore_ascii_case(part))
                    && path.canonicalize().ok().is_some_and(|actual| {
                        dir.canonicalize().is_ok_and(|private| actual == private)
                    })
            })
        })
}

/// Whether the source is inside a directory that must stay on this computer.
pub fn path_is_local_only(path: &Path, dirs: &BTreeSet<PathBuf>) -> bool {
    path.ancestors()
        .any(|ancestor| is_local_only_dir(ancestor, dirs))
}

/// A zero-byte file: an item with no data references.
pub(super) fn empty_item(path: String) -> StagedItem {
    StagedItem {
        path,
        mode: 0o644,
        raw_len: 0,
        digest: *blake3::hash(&[]).as_bytes(),
        is_db: false,
        chunks: Vec::new(),
        closure_only: Vec::new(),
    }
}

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

/// How a report names a module's settings folder that wasn't read, because nobody
/// knows what the module keeps on this computer.
pub(super) const LIST_REJECTED: &str = "the list of its module was rejected";

pub(super) const SETTINGS_ENTRY: &str = "engram/settings";
/// The settings of all modules, inside the configuration folder.
const SETTINGS_FOLDER: &str = "cortexkit";

/// Paths in the settings folder that modules keep out of backups. Engram backs up
/// that folder for all modules, so a module's own list isn't at hand there. The
/// paths are relative to the configuration folder.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SettingsExclusions {
    paths: Vec<PathBuf>,
    /// The folders of modules whose list was rejected. Nobody knows then what in
    /// them has to stay on this computer, so they aren't read. What an earlier
    /// backup holds of them may stay.
    unread: Vec<PathBuf>,
    half_placed: Vec<PathBuf>,
}

impl SettingsExclusions {
    /// What the list of one module keeps out. That can only be in its own folder,
    /// `cortexkit/<module id>`, so that no module leaves the settings of another one
    /// without a backup. A module's data folder has the same name, and its list
    /// counts only if it names that folder.
    pub fn declared_by(plan: &CapturePlan) -> Self {
        let own = folded_components(&Path::new(SETTINGS_FOLDER).join(&plan.module_id));
        Self {
            paths: settings_paths(plan)
                .filter(|(_, path)| folded_components(path).starts_with(&own))
                .map(|(_, path)| path.to_path_buf())
                .collect(),
            unread: Vec::new(),
            half_placed: Vec::new(),
        }
    }

    pub fn paths(&self) -> &[PathBuf] {
        &self.paths
    }

    /// The folders of modules whose list was rejected.
    pub fn unread(&self) -> &[PathBuf] {
        &self.unread
    }

    pub fn for_backup<'a, 'b>(
        plans: impl IntoIterator<Item = &'a mut CapturePlan>,
        rejected: impl IntoIterator<Item = &'b str>,
        half_placed: &BTreeSet<String>,
    ) -> Self {
        let held_paths = half_placed
            .iter()
            .flat_map(|id| {
                [
                    Path::new(SETTINGS_FOLDER).join(id),
                    Path::new(SETTINGS_FOLDER).join(format!("{id}.jsonc")),
                ]
            })
            .filter(|path| is_below_settings_folder(path))
            .collect();
        share_settings_paths(plans, rejected, held_paths)
    }

    /// Settings files from an earlier backup that are under a half-placed
    /// module's settings directory, or are that module's own settings file.
    pub fn keeps_half_placed_item(&self, item: &super::StagedItem) -> bool {
        let path = folded_components(&Path::new(SETTINGS_FOLDER).join(&item.path));
        self.half_placed
            .iter()
            .any(|held| path.starts_with(&folded_components(held)))
    }

    /// Take them out of an earlier copy of the entry `entry_id`, which can be older
    /// than the module's wish.
    pub fn remove_from(&self, entry_id: &str, items: &mut Vec<super::StagedItem>) {
        if entry_id != SETTINGS_ENTRY || self.paths.is_empty() {
            return;
        }
        let excluded: Vec<_> = self
            .paths
            .iter()
            .map(|path| folded_components(path))
            .collect();
        items.retain(|item| {
            let path = folded_components(&Path::new(SETTINGS_FOLDER).join(&item.path));
            !excluded.iter().any(|excluded| path.starts_with(excluded))
        });
    }
}

/// Ends the report of a module's settings folder that the backup doesn't have at
/// all, not even in an earlier copy.
const NO_COPY: &str = "; no backup has a copy of it";

/// Why the settings folder of a module isn't in any backup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SettingsMissing {
    /// Its list was rejected, so nobody knows what it keeps on this computer.
    ListRejected,
    /// Its list keeps the whole folder on this computer.
    KeptHere,
}

/// The name of a settings folder that `report` says wasn't walked, if that is all
/// a module has there and not only a part of it.
fn module_folder(report: &str) -> Option<&str> {
    let (path, _) = report.strip_prefix("path '")?.rsplit_once("' ")?;
    let path = Path::new(path);
    let inside = path.parent()?.file_name()? == SETTINGS_FOLDER;
    path.file_name()?.to_str().filter(|_| inside)
}

/// The module whose settings folder no backup has, from the report of a skip of
/// `entry_id`. `None` for every other report, also of one that an earlier version
/// wrote.
pub fn settings_without_a_copy<'a>(
    entry_id: &str,
    report: &'a str,
) -> Option<(&'a str, SettingsMissing)> {
    if entry_id != SETTINGS_ENTRY {
        return None;
    }
    let module = module_folder(report.strip_suffix(NO_COPY)?)?;
    let why = if report.contains(LIST_REJECTED) {
        SettingsMissing::ListRejected
    } else {
        SettingsMissing::KeptHere
    };
    Some((module, why))
}

impl super::Journal {
    /// Say in the reports which modules' settings folders no backup has. This
    /// comes after earlier copies were filled in. Without `knows_earlier`, that
    /// one couldn't be read, so nothing is said about a folder that it may have.
    pub fn report_settings_without_a_copy(&mut self, knows_earlier: bool) {
        let Some(reports) = self.skip_reports.get_mut(SETTINGS_ENTRY) else {
            return;
        };
        let items = self.entries.get(SETTINGS_ENTRY);
        for (cause, report) in reports {
            if *cause != super::CaptureSkipCause::NonPortablePathPruned
                || report.ends_with(NO_COPY)
                || (!knows_earlier && report.contains(LIST_REJECTED))
            {
                continue;
            }
            let Some(module) = module_folder(report) else {
                continue;
            };
            let copied = items.into_iter().flatten().any(|item| {
                item.path
                    .strip_prefix(module)
                    .is_some_and(|rest| rest.starts_with('/'))
            });
            if !copied {
                report.push_str(NO_COPY);
            }
        }
    }
}

/// Whether `path` is inside the settings folder. The folder itself doesn't count:
/// left out, it would leave a backup without any settings.
fn is_below_settings_folder(path: &Path) -> bool {
    let folded = folded_components(path);
    let folder = folded_components(Path::new(SETTINGS_FOLDER));
    folded.len() > folder.len()
        && folded.starts_with(&folder)
        && path
            .components()
            .all(|component| matches!(component, Component::Normal(_)))
}

/// Every path in the settings folder that `plan` declares as not portable, with the
/// id of its entry.
fn settings_paths(plan: &CapturePlan) -> impl Iterator<Item = (&str, &Path)> {
    let folder = folded_components(Path::new(SETTINGS_FOLDER));
    plan.excluded_filetrees
        .iter()
        .filter(move |entry| {
            entry.root == EntryRoot::ConfigHome
                && folded_components(&entry.rel_path).starts_with(&folder)
        })
        .map(|entry| (entry.entry_id.as_str(), entry.rel_path.as_path()))
}

/// Declarations about the settings folder that don't count, because their path is
/// outside the module's own folder there.
pub(crate) fn foreign_settings_paths(plan: &CapturePlan) -> Vec<(&str, &Path)> {
    let own = SettingsExclusions::declared_by(plan);
    settings_paths(plan)
        .filter(|(_, path)| !own.paths.iter().any(|own| own == path))
        .collect()
}

/// Let the plan that backs up the settings folder leave out what the lists of all
/// `plans` keep out of it, and the folders of the modules in `rejected`, whose lists
/// can't be used. A file such as `cortexkit/<module id>.jsonc` is read as always,
/// because no list can keep it out. Returns all of that, for the earlier copies of
/// the entry.
pub fn share_settings_exclusions<'a, 'b>(
    plans: impl IntoIterator<Item = &'a mut CapturePlan>,
    rejected: impl IntoIterator<Item = &'b str>,
) -> SettingsExclusions {
    share_settings_paths(plans, rejected, Vec::new())
}

fn share_settings_paths<'a, 'b>(
    plans: impl IntoIterator<Item = &'a mut CapturePlan>,
    rejected: impl IntoIterator<Item = &'b str>,
    half_placed: Vec<PathBuf>,
) -> SettingsExclusions {
    let plans: Vec<_> = plans.into_iter().collect();
    let all = SettingsExclusions {
        paths: plans
            .iter()
            .flat_map(|plan| SettingsExclusions::declared_by(plan).paths)
            .filter(|path| is_below_settings_folder(path))
            .collect(),
        unread: rejected
            .into_iter()
            .map(|module_id| Path::new(SETTINGS_FOLDER).join(module_id))
            .filter(|path| is_below_settings_folder(path))
            .collect(),
        half_placed,
    };
    for plan in plans {
        if plan
            .include
            .iter()
            .any(|entry| is_engram_settings(plan, entry))
        {
            plan.settings_exclusions = all.clone();
        }
    }
    all
}

pub(super) fn is_pruned(path: &Path, prunes: &PrunedPaths) -> bool {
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
            .map(|entry| (entry.root, entry.rel_path.as_path()))
            .chain(
                plan.settings_exclusions
                    .paths
                    .iter()
                    .chain(&plan.settings_exclusions.unread)
                    .chain(&plan.settings_exclusions.half_placed)
                    .map(|path| (EntryRoot::ConfigHome, path.as_path())),
            )
            .filter_map(|(base, path)| {
                let path = folded_components(&self.resolve(base).ok()?.join(path));
                path.starts_with(&root).then_some(path)
            })
            .collect()
    }

    /// Half-placed paths are already reported by module, even when absent.
    pub(super) fn reportable_prunes<'a>(
        self,
        plan: &CapturePlan,
        pruned: &'a [PathBuf],
    ) -> std::borrow::Cow<'a, [PathBuf]> {
        if plan.settings_exclusions.half_placed.is_empty() {
            return std::borrow::Cow::Borrowed(pruned);
        }
        let held = self.settings_paths(&plan.settings_exclusions.half_placed);
        std::borrow::Cow::Owned(
            pruned
                .iter()
                .filter(|path| !is_pruned(path, &held))
                .cloned()
                .collect(),
        )
    }

    /// The part of [`filetree_prunes`](Self::filetree_prunes) that is left out only
    /// because the list of its module was rejected.
    pub(super) fn unread_settings(self, plan: &CapturePlan) -> PrunedPaths {
        self.settings_paths(&plan.settings_exclusions.unread)
    }

    fn settings_paths(self, paths: &[PathBuf]) -> PrunedPaths {
        let Ok(base) = self.resolve(EntryRoot::ConfigHome) else {
            return PrunedPaths::new();
        };
        paths
            .iter()
            .map(|path| folded_components(&base.join(path)))
            .collect()
    }

    /// Call `each` with the metadata of every file that capture would read for
    /// a filetree entry. Nothing is opened for reading.
    fn filetree_files(
        self,
        plan: &CapturePlan,
        entry: &crate::catalog::PlannedEntry,
        is_settings: bool,
        mut each: impl FnMut(&fs::Metadata),
    ) -> Result<(), StageError> {
        let base = self.resolve(entry.root)?;
        let root = filetree_source_root(base, &entry.rel_path)?;
        let basename = declared_filetree_basename(entry)?;
        let prunes = self.filetree_prunes(plan, &root);
        let expected = crate::repo_backup::root_is_file(&entry.entry_id);
        let source =
            FiletreeSource::open(base).map_err(|error| StageError::Io(error).at_source(base))?;
        let source = source.skipping_unreadable(
            is_settings || entry.filled_by_people || matches!(entry.root, EntryRoot::Workspace(_)),
        );
        let walked = walk_files_pruning(
            &source,
            &root,
            false,
            &prunes,
            &plan.local_only_dirs,
            expected,
        )
        .map_err(|error| error.at_source(&root))?;
        for file in walked.regular {
            if !filetree_item_path(&root, &file, basename.as_deref())
                .is_some_and(|path| crate::restore::validate_restore_path(&path))
            {
                continue;
            }
            let metadata = match fs::symlink_metadata(&file) {
                Ok(metadata) if crate::native_paths::is_link(&metadata) || !metadata.is_file() => {
                    continue;
                }
                Ok(metadata) => metadata,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => return Err(StageError::Io(error).at_source(&file)),
            };
            each(&metadata);
        }
        Ok(())
    }

    pub(super) fn filetree_pack_reserve(
        self,
        plan: &CapturePlan,
        entry: &crate::catalog::PlannedEntry,
        now: std::time::SystemTime,
        is_settings: bool,
    ) -> Result<PageDbClosureNeed, StageError> {
        use crate::filetree_pack::{pack_bound, Temperature, PACK_MEMBER_MAX};
        let mut bytes = [0u64; 2];
        self.filetree_files(plan, entry, is_settings, |metadata| {
            if (1..=PACK_MEMBER_MAX).contains(&metadata.len()) {
                let class = Temperature::of(metadata.modified().ok(), now);
                bytes[class.index()] += metadata.len();
            }
        })?;
        let packs = pack_bound(bytes);
        Ok(PageDbClosureNeed {
            floor: 0,
            estimate: packs,
            weight: packs,
        })
    }

    /// The size of a database with the changes that still wait in its log.
    fn database_bytes(self, entry: &crate::catalog::PlannedEntry) -> u64 {
        let Ok(database) = self
            .resolve(entry.root)
            .and_then(|base| refuse_symlink_root(base, &entry.rel_path))
        else {
            return 0;
        };
        let mut log = database.clone().into_os_string();
        log.push("-wal");
        [database, log.into()]
            .iter()
            .filter_map(|path| fs::symlink_metadata(path).ok())
            .map(|metadata| metadata.len())
            .fold(0, u64::saturating_add)
    }

    /// The bytes of the sources that must fit before a first backup starts.
    /// Folders that people fill take the disk space left after other entries.
    /// A source that can't be sized counts as nothing.
    pub fn source_bytes(self, plan: &CapturePlan) -> u64 {
        plan.include
            .iter()
            .filter(|entry| !entry.filled_by_people)
            .map(|entry| match entry.mechanism {
                CaptureMechanism::Filetree => {
                    let mut bytes = 0u64;
                    let _ = self.filetree_files(
                        plan,
                        entry,
                        is_engram_settings(plan, entry),
                        |metadata| {
                            if !exceeds_plain_file_limit(metadata.len()) {
                                bytes = bytes.saturating_add(metadata.len());
                            }
                        },
                    );
                    bytes
                }
                CaptureMechanism::WholeDb | CaptureMechanism::PageDb => self.database_bytes(entry),
                _ => 0,
            })
            .fold(0, u64::saturating_add)
    }

    /// Room for the largest temporary SQLite snapshot or file holding database
    /// pages before sealing. Only one exists at a time; a first PageDb capture can
    /// hold the whole database while it writes the sealed copy.
    pub fn largest_snapshot_bytes(self, plan: &CapturePlan, first_backup: bool) -> u64 {
        plan.include
            .iter()
            .filter(|entry| {
                entry.mechanism == CaptureMechanism::WholeDb
                    || (first_backup && entry.mechanism == CaptureMechanism::PageDb)
            })
            .map(|entry| self.database_bytes(entry))
            .max()
            .unwrap_or(0)
    }
}

pub(super) fn check_workspace_root_kind(
    root: &Path,
    kind: Kind,
    expected_file: Option<bool>,
) -> Result<(), StageError> {
    let Some(file) = expected_file else {
        return Ok(());
    };
    if kind != if file { Kind::File } else { Kind::Directory } {
        return Err(StageError::WorkspaceRootKindChanged {
            path: root.to_path_buf(),
            expected: if file { "file" } else { "directory" },
        });
    }
    Ok(())
}

pub(super) fn is_engram_settings(plan: &CapturePlan, entry: &crate::catalog::PlannedEntry) -> bool {
    plan.module_id == "engram"
        && entry.entry_id == SETTINGS_ENTRY
        && entry.root == EntryRoot::ConfigHome
        && entry.mechanism == CaptureMechanism::Filetree
        && entry.rel_path == Path::new(SETTINGS_FOLDER)
}

pub(super) fn filetree_source_root(base: &Path, rel_path: &Path) -> Result<PathBuf, StageError> {
    refuse_symlink_root(base, rel_path).map_err(|error| error.at_source(&base.join(rel_path)))
}

pub(super) fn declared_filetree_basename(
    entry: &crate::catalog::PlannedEntry,
) -> Result<Option<String>, StageError> {
    let declared_rel_path = &entry.rel_path;
    // A whole-folder repo entry starts at its bound workspace. It cannot be a
    // single file, so it has no declared basename to use as an item path.
    if declared_rel_path.as_os_str().is_empty()
        && matches!(entry.root, EntryRoot::Workspace(_))
        && crate::repo_backup::root_is_file(&entry.entry_id) == Some(false)
    {
        return Ok(None);
    }
    let basename = declared_rel_path
        .file_name()
        .and_then(|name| crate::native_paths::protocol_path(Path::new(name)))
        .ok_or_else(|| StageError::InvalidItemPath(declared_rel_path.to_path_buf()))?;
    if !crate::restore::validate_restore_path(&basename) {
        return Err(StageError::InvalidItemPath(declared_rel_path.to_path_buf()));
    }
    Ok(Some(basename))
}

pub(super) fn filetree_item_path(
    root: &Path,
    file: &Path,
    declared_basename: Option<&str>,
) -> Option<String> {
    if file == root {
        declared_basename.map(str::to_owned)
    } else {
        crate::native_paths::protocol_path(file.strip_prefix(root).ok()?)
    }
}

#[derive(Debug, Default)]
pub(super) struct WalkedFiles {
    pub(super) regular: Vec<PathBuf>,
    pub(super) non_regular: Vec<PathBuf>,
    pub(super) unrepresentable: Vec<PathBuf>,
    pub(super) pruned: Vec<PathBuf>,
    pub(super) refused: Vec<PathBuf>,
    /// Paths below the root that this account may not look into, if `source`
    /// leaves those out.
    pub(super) unreadable: Vec<PathBuf>,
}

pub(super) fn non_regular_skip_reason(
    root: &Path,
    basename: Option<&str>,
    paths: &[PathBuf],
) -> String {
    bounded_path_report(
        "non-regular filesystem entries have no restorable file content and were skipped: ",
        root,
        basename,
        paths,
    )
}

pub(super) fn bounded_path_report(
    prefix: &str,
    root: &Path,
    basename: Option<&str>,
    paths: &[PathBuf],
) -> String {
    bounded_name_report(
        prefix,
        paths.iter().map(|path| {
            filetree_item_path(root, path, basename).unwrap_or_else(|| format!("{path:?}"))
        }),
    )
}

pub(super) fn bounded_name_report(
    prefix: &str,
    names: impl ExactSizeIterator<Item = String>,
) -> String {
    let count = names.len();
    const LIMIT: usize = 16 * 1024;
    // Reserve room for the omission count even when the path list is full.
    const COUNT_SPACE: usize = 64;
    let mut reason = String::from(prefix);
    let mut listed = 0;
    for name in names {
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
    if listed < count {
        use std::fmt::Write as _;
        if listed != 0 {
            reason.push_str("; ");
        }
        let _ = write!(reason, "{} additional paths omitted", count - listed);
    }
    reason
}

#[cfg(test)]
pub(super) fn walk_files(root: &Path) -> Result<WalkedFiles, StageError> {
    walk_files_with_handoff(root, false, |_| {})
}

pub(super) fn walk_files_pruning(
    source: &FiletreeSource<'_>,
    root: &Path,
    report_links: bool,
    prunes: &PrunedPaths,
    local_only_dirs: &BTreeSet<PathBuf>,
    expected_file: Option<bool>,
) -> Result<WalkedFiles, StageError> {
    walk_files_filtered(
        source,
        root,
        report_links,
        prunes,
        local_only_dirs,
        expected_file,
        |_| {},
    )
}

#[cfg(test)]
pub(super) fn walk_files_with_handoff(
    root: &Path,
    report_links: bool,
    before_read_dir: impl FnMut(&Path),
) -> Result<WalkedFiles, StageError> {
    let base = root
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let source = FiletreeSource::open(base)?;
    walk_files_filtered(
        &source,
        root,
        report_links,
        &BTreeSet::new(),
        &BTreeSet::new(),
        None,
        before_read_dir,
    )
}

/// Walk and classify relative to no-follow directory handles. Candidates are
/// opened again for capture, so the file reader checks their handles too.
fn walk_files_filtered(
    source: &FiletreeSource<'_>,
    root: &Path,
    report_links: bool,
    prunes: &PrunedPaths,
    local_only_dirs: &BTreeSet<PathBuf>,
    expected_file: Option<bool>,
    mut before_read_dir: impl FnMut(&Path),
) -> Result<WalkedFiles, StageError> {
    let mut walked = WalkedFiles::default();
    if path_is_local_only(root, local_only_dirs) {
        return Ok(walked);
    }
    if is_pruned(root, prunes) {
        walked.pruned.push(root.to_path_buf());
        return Ok(walked);
    }
    let root_type = match source.kind(root) {
        Ok(Kind::Link) => return Err(StageError::SymlinkRoot(root.to_path_buf())),
        Ok(kind) => kind,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(walked),
        Err(error) if refused_open(&error) => {
            walked.refused.push(root.to_path_buf());
            return Ok(walked);
        }
        Err(error) => return Err(error.into()),
    };
    check_workspace_root_kind(root, root_type, expected_file)?;
    if root_type == Kind::File {
        walked.regular.push(root.to_path_buf());
        return Ok(walked);
    }
    if root_type != Kind::Directory {
        walked.non_regular.push(root.to_path_buf());
        return Ok(walked);
    }

    let unreadable = |error: &std::io::Error| {
        source.skips_unreadable()
            && (error.kind() == std::io::ErrorKind::PermissionDenied || in_use(error))
    };
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        before_read_dir(&dir);
        match source.visit_dir(&dir, |name, directory| {
            let path = dir.join(name);
            // Prune by the declared path before inspecting or entering it.
            if is_pruned(&path, prunes) {
                walked.pruned.push(path);
                return Ok(());
            }
            // Inspect the enumerated spelling before any metadata lookup: Win32
            // may resolve a trailing-dot name to a different, normalized file.
            if cfg!(windows) && crate::native_paths::protocol_path(Path::new(name)).is_none() {
                walked.unrepresentable.push(path);
                return Ok(());
            }
            match directory.child_kind(name) {
                Ok(Kind::Link) if !report_links => {}
                Ok(Kind::Link | Kind::Other) => walked.non_regular.push(path),
                Ok(Kind::Directory) if is_local_only_dir(&path, local_only_dirs) => {}
                Ok(Kind::Directory) => stack.push(path),
                Ok(Kind::File) => walked.regular.push(path),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) if refused_open(&error) => walked.refused.push(path),
                Err(error) if unreadable(&error) => walked.unreadable.push(path),
                Err(error) => return Err(error),
            }
            Ok(())
        }) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) if refused_open(&error) => {
                if dir == root && expected_file.is_some() {
                    // Attribute this to the repo entry, never publish an empty
                    // directory in place of a root whose open was refused.
                    if let Ok(actual) = source.kind(root) {
                        check_workspace_root_kind(root, actual, expected_file)?;
                    }
                }
                walked.refused.push(dir);
            }
            Err(error) if dir != root && unreadable(&error) => walked.unreadable.push(dir),
            Err(error) => return Err(error.into()),
        }
    }
    walked.regular.sort();
    walked.non_regular.sort();
    walked.pruned.sort();
    Ok(walked)
}

#[cfg(all(test, any(target_os = "macos", windows)))]
mod tests {
    use super::*;

    /// A project's list can name a parent of this folder in another spelling.
    #[test]
    fn a_folder_that_stays_here_is_recognised_in_another_spelling() {
        let tmp = std::env::temp_dir().join(format!("engram-spelling-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir(&tmp).unwrap();
        let kept = tmp.join("damaged-store");
        fs::create_dir(&kept).unwrap();
        fs::write(kept.join("store.db"), b"damaged").unwrap();
        let other = tmp.join("Damaged-Store");
        let is_same = other.exists(); // Some disks tell the two names apart.
        let dirs = BTreeSet::from([kept]);
        assert_eq!(path_is_local_only(&other.join("store.db"), &dirs), is_same);
        assert!(!path_is_local_only(&tmp.join("store.db"), &dirs));
        fs::remove_dir_all(tmp).unwrap();
    }
}
