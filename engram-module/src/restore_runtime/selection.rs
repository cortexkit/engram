use super::{database_names::DatabaseRestoreNames, restore_plan_error};
use crate::database_logs::{database_and_log_suffix, logs_of};
use engram_core::commit::{Entry, ItemKind};
use engram_core::native_paths::is_link;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};

type Refusal = (String, String);

const SELECTED_FILE_LEAF: &str = "selected-file";

#[derive(Default)]
struct Requested {
    whole: bool,
    children: BTreeMap<String, String>,
}

#[derive(Default)]
pub(super) struct RestoreSelection {
    entries: BTreeMap<String, Requested>,
}

fn unmatched(paths: &[impl AsRef<str>]) -> Refusal {
    let paths = paths.iter().map(AsRef::as_ref).collect::<Vec<_>>();
    (
        "restore_paths_unmatched".into(),
        format!("requested paths matched no manifest entries or items: {paths:?}"),
    )
}

fn beneath<'a>(path: &'a str, parent: &str) -> Option<&'a str> {
    path.strip_prefix(parent)?.strip_prefix('/')
}

/// A file at the target that belongs to the restored one by its name, and that the
/// restore leaves as it is.
#[derive(Debug, PartialEq)]
enum Neighbour {
    Log(PathBuf),
    Database(PathBuf),
}

#[derive(PartialEq, Eq)]
enum EntryMatch {
    Same,
    Different,
    Unknown,
}

fn entry_match(left: &Path, right: &Path) -> EntryMatch {
    if left == right {
        return EntryMatch::Same;
    }
    alternate_entry_match(left, right).unwrap_or(EntryMatch::Unknown)
}

fn alternate_entry_match(left: &Path, right: &Path) -> Option<EntryMatch> {
    let identity = file_identity(left)?;
    if identity != file_identity(right)? {
        return Some(EntryMatch::Different);
    }
    fn parent(path: &Path) -> Option<&Path> {
        let parent = path.parent()?;
        Some(if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        })
    }
    let directory = parent(left)?;
    let other_directory = parent(right)?;
    if directory != other_directory
        && directory_identity(directory)? != directory_identity(other_directory)?
    {
        return Some(EntryMatch::Different);
    }

    // Both lookups found the same file, but two names in the directory can be
    // hard links. Only a unique name proves that the spellings replace one entry.
    let names = [left.file_name()?, right.file_name()?];
    let mut count = 0;
    let mut both_literal = [false; 2];
    visit_entry_names(directory, identity, |name| {
        count += 1;
        for (i, spelling) in names.iter().enumerate() {
            both_literal[i] |= name == *spelling;
        }
    })?;
    match (count, both_literal) {
        (1, _) if file_identity(left)? == identity && file_identity(right)? == identity => {
            Some(EntryMatch::Same)
        }
        (_, [true, true]) => Some(EntryMatch::Different),
        _ => None,
    }
}

#[cfg(unix)]
type FileIdentity = (u64, u64);
#[cfg(windows)]
use engram_core::windows_file::FileIdentity;

#[cfg(unix)]
fn unix_identity(metadata: &fs::Metadata) -> FileIdentity {
    use std::os::unix::fs::MetadataExt;
    (metadata.dev(), metadata.ino())
}

#[cfg(unix)]
fn file_identity(path: &Path) -> Option<FileIdentity> {
    let metadata = fs::symlink_metadata(path).ok()?;
    (metadata.is_file() && !is_link(&metadata)).then(|| unix_identity(&metadata))
}

#[cfg(windows)]
fn file_identity(path: &Path) -> Option<FileIdentity> {
    use engram_core::windows_file::{handle_full_identity, open_file_no_follow};
    let file = open_file_no_follow(path).ok()?;
    let metadata = file.metadata().ok()?;
    (metadata.is_file() && !is_link(&metadata)).then_some(())?;
    handle_full_identity(&file).ok()
}

fn directory_identity(path: &Path) -> Option<FileIdentity> {
    let metadata = crate::repos::path_metadata(path).ok()??;
    if !metadata.is_dir() {
        return None;
    }
    #[cfg(unix)]
    return Some(unix_identity(&metadata));
    #[cfg(windows)]
    {
        use engram_core::windows_file::{handle_full_identity, open_directory_no_follow};
        handle_full_identity(&open_directory_no_follow(path).ok()?).ok()
    }
}

#[cfg(unix)]
fn visit_entry_names(
    directory: &Path,
    identity: FileIdentity,
    mut visit: impl FnMut(&OsStr),
) -> Option<()> {
    for entry in fs::read_dir(directory).ok()? {
        let entry = entry.ok()?;
        let metadata = entry.metadata().ok()?;
        if metadata.is_file() && !is_link(&metadata) && unix_identity(&metadata) == identity {
            visit(&entry.file_name());
        }
    }
    Some(())
}

#[cfg(windows)]
fn visit_entry_names(
    directory: &Path,
    identity: FileIdentity,
    mut visit: impl FnMut(&OsStr),
) -> Option<()> {
    use engram_core::windows_file::{
        handle_full_identity, open_directory_no_follow, visit_directory,
    };
    let directory = open_directory_no_follow(directory).ok()?;
    let volume = handle_full_identity(&directory).ok()?.0;
    visit_directory(&directory, |name, id| {
        if (volume, id) == identity {
            visit(name);
        }
        Ok(())
    })
    .ok()
}

/// Look for the logs of `file`, and for its database if `file` is a log. `replaced`
/// says whether the restore replaces that path, too.
fn neighbour_that_stays(
    file: &Path,
    replaced: impl Fn(&Path) -> bool,
) -> Result<Option<Neighbour>, Refusal> {
    // The name comes from the backup, where every name is text.
    let Some(name) = file.file_name().and_then(OsStr::to_str) else {
        return Ok(None);
    };
    let logs = logs_of(name).map(|log| Neighbour::Log(file.with_file_name(log)));
    let database = database_and_log_suffix(name).and_then(|(name, suffix)| {
        let lookup = file.with_file_name(format!("{name}{suffix}"));
        // A missing log might resolve under the lowercase name after installation.
        // Only a proven different entry lets us ignore an unselected database.
        (entry_match(file, &lookup) != EntryMatch::Different)
            .then(|| Neighbour::Database(file.with_file_name(name)))
    });
    for neighbour in logs.into_iter().chain(database) {
        let (Neighbour::Log(path) | Neighbour::Database(path)) = &neighbour;
        match fs::symlink_metadata(path) {
            Ok(_) if replaced(path) => {}
            // A folder is no database.
            Ok(metadata) if metadata.is_dir() => {}
            Ok(_) => return Ok(Some(neighbour)),
            // Something else can be in the place of the file's folder. A name
            // that is too long with the suffix can't exist.
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::NotFound
                        | std::io::ErrorKind::NotADirectory
                        | std::io::ErrorKind::InvalidFilename
                ) => {}
            Err(error) => {
                return Err((
                    "restore_failed".into(),
                    format!("{}: {error}", path.display()),
                ))
            }
        }
    }
    Ok(None)
}

/// Refuse to put `entry` back if it is a single file and the restore would mix a
/// database with a log that isn't its own. SQLite would replay the log over the
/// database, and the backup doesn't say which files are databases.
///
/// `targets` holds everything this restore replaces. The log of a program that
/// is still running can appear at any time, so the caller asks again right
/// before it installs the entry.
pub(super) fn refuse_mixed_database(
    entry: &str,
    targets: &BTreeMap<String, PathBuf>,
    labels: &ScopedPaths,
) -> Result<(), Refusal> {
    refuse_mixed_database_among(
        entry,
        targets,
        targets.values().map(PathBuf::as_path),
        labels,
    )
}

pub(super) fn refuse_mixed_database_among<'a>(
    entry: &str,
    targets: &BTreeMap<String, PathBuf>,
    replacements: impl Iterator<Item = &'a Path> + Clone,
    labels: &ScopedPaths,
) -> Result<(), Refusal> {
    let is_one_file = |id: &str| engram_core::repo_backup::file_basename(id).is_some();
    if !is_one_file(entry) {
        // A folder is swapped as a whole, and its old logs go with it.
        return Ok(());
    }
    let file = &targets[entry];
    let replaced = |path: &Path| {
        replacements.clone().any(|target| target == path)
            || replacements
                .clone()
                .any(|target| entry_match(target, path) == EntryMatch::Same)
    };
    let Some(neighbour) = neighbour_that_stays(file, replaced)? else {
        return Ok(());
    };
    // A project can have a single file as an entry. Restoring that entry moves
    // nothing else away.
    let folder = labels
        .0
        .get(entry)
        .map(|label| label.entry.as_str())
        .filter(|id| !is_one_file(id));
    let code = match folder {
        Some(_) => "restore_whole_entry_required",
        None => "restore_database_log_present",
    };
    let message = match (neighbour, folder) {
        // Only a restore of the whole folder moves the log away. It also
        // replaces or deletes the other files in it, so the caller has to ask
        // for it: they named only this file.
        (Neighbour::Log(_), Some(folder)) => format!(
            "The log of an old database lies where this file would go, and it could change the \
             restored file. Restore the whole entry {folder} instead. That moves the log away, and \
             it also replaces or deletes the other files in that folder."
        ),
        (Neighbour::Log(log), None) => format!(
            "{} is the log of an old database and could change the restored file. Close the \
             program that uses the database. If the log is still there, move it to another folder. \
             Then run the restore again.",
            log.display()
        ),
        (Neighbour::Database(database), _) => format!(
            "The log {} doesn't belong to the database {} that is here now, and could change it. \
             Restore the database together with its log, or leave the log out.",
            file.display(),
            database.display()
        ),
    };
    Err((code.into(), message))
}

/// The order in which the entries are installed, by their places in `entries`. A
/// database and the logs that SQLite finds by its name are one group, so that nothing
/// comes between them. Every other entry is alone.
pub(super) fn install_groups(
    entries: &[Entry],
    targets: &BTreeMap<String, PathBuf>,
) -> Vec<Vec<usize>> {
    let files: Vec<Option<&Path>> = entries
        .iter()
        .map(|entry| {
            engram_core::repo_backup::file_basename(&entry.entry_id)
                .map(|_| targets[&entry.entry_id].as_path())
        })
        .collect();
    let places: HashMap<&Path, usize> = files
        .iter()
        .enumerate()
        .filter_map(|(place, file)| Some(((*file)?, place)))
        .collect();
    let database_place = |place: usize| {
        let log = files[place]?;
        let (database, suffix) = database_and_log_suffix(log.file_name()?.to_str()?)?;
        let lookup = log.with_file_name(format!("{database}{suffix}"));
        let exact_database = places.get(log.with_file_name(database).as_path());
        if let Some(&database) = exact_database {
            // Before either spelling exists there is nothing to compare. Group
            // the potential log so one that appears during the swap is rechecked.
            let missing = |path: &Path| {
                fs::symlink_metadata(path)
                    .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
            };
            if entry_match(&lookup, log) == EntryMatch::Same || (missing(&lookup) && missing(log)) {
                return Some(database);
            }
        }
        // The remaining candidates require proof that two existing lookups
        // find the same log; don't probe them when the log doesn't exist.
        file_identity(log)?;
        files.iter().enumerate().find_map(|(other, file)| {
            let database = (*file)?;
            let name = database.file_name()?.to_str()?;
            let lookup = database.with_file_name(format!("{name}{suffix}"));
            (other != place && entry_match(&lookup, log) == EntryMatch::Same).then_some(other)
        })
    };
    let database_places: Vec<_> = (0..entries.len()).map(database_place).collect();
    let mut groups = BTreeMap::<usize, Vec<usize>>::new();
    for place in 0..entries.len() {
        let mut first = place;
        let mut chain = Vec::new();
        while let Some(database) = database_places[first] {
            // Filesystem aliases need not be shorter than the names that refer
            // to them. Use a single group even if a chain of aliases loops back.
            if let Some(at) = chain.iter().position(|&previous| previous == first) {
                first = *chain[at..].iter().min().expect("chain contains first");
                break;
            }
            chain.push(first);
            first = database;
        }
        groups.entry(first).or_default().push(place);
    }
    groups.into_values().collect()
}

impl RestoreSelection {
    /// `entry` limits the search to that one entry. A path alone can mean two
    /// things: `a/b/c` is the file `c` of the entry `a/b`, and also an entry of
    /// that name. Without `entry`, the longest matching entry ID wins.
    pub(super) fn resolve(
        ids: impl IntoIterator<Item = String>,
        paths: Option<&[String]>,
        entry: Option<&str>,
    ) -> Result<Self, Refusal> {
        let ids = ids
            .into_iter()
            .filter(|id| entry.is_none_or(|entry| id == entry))
            .collect::<BTreeSet<_>>();
        if ids.is_empty() {
            return Err(("not_found".into(), "no entries match".into()));
        }
        let mut entries = BTreeMap::<String, Requested>::new();
        if let Some(paths) = paths {
            if paths.is_empty() {
                return Err(unmatched(paths));
            }
            for path in paths {
                if ids.contains(path) {
                    entries.entry(path.clone()).or_default().whole = true;
                    continue;
                }
                // Every entry ID can include '/', so try complete prefixes
                // from the longest one down, never splitting at a fixed depth.
                let Some((id, child)) = path.rmatch_indices('/').find_map(|(end, _)| {
                    let id = &path[..end];
                    ids.contains(id).then_some((id, &path[end + 1..]))
                }) else {
                    return Err(unmatched(std::slice::from_ref(path)));
                };
                if child.contains('\0') || !engram_core::restore::validate_restore_path(child) {
                    return Err((
                        "invalid_request".into(),
                        format!("unsafe restore child path: {child:?}"),
                    ));
                }
                entries
                    .entry(id.into())
                    .or_default()
                    .children
                    .insert(child.into(), path.clone());
            }
        } else {
            entries.extend(ids.into_iter().map(|id| {
                (
                    id,
                    Requested {
                        whole: true,
                        children: BTreeMap::new(),
                    },
                )
            }));
        }
        Ok(Self { entries })
    }

    pub(super) fn entry_ids(&self) -> BTreeSet<String> {
        self.entries.keys().cloned().collect()
    }

    pub(super) fn has_children(&self) -> bool {
        self.entries
            .values()
            .any(|entry| !entry.children.is_empty())
    }

    pub(super) fn scope(
        &self,
        entries: Vec<Entry>,
        targets: &mut BTreeMap<String, PathBuf>,
        target_root: Option<&Path>,
        database_names: &DatabaseRestoreNames,
    ) -> Result<(Vec<Entry>, ScopedPaths), Refusal> {
        // Check the original manifest spelling before dropping prefixes or
        // siblings, which could otherwise hide an unsafe name or collision.
        engram_core::restore::validate_entries_for_restore(&entries).map_err(restore_plan_error)?;
        let mut scoped = Vec::new();
        let mut labels = ScopedPaths::default();
        for entry in entries {
            let request = &self.entries[&entry.entry_id];
            if database_names.current(&entry.entry_id).is_some() {
                for (child, path) in &request.children {
                    if !database_names.is_alias(&entry.entry_id, child) {
                        return Err(unmatched(std::slice::from_ref(path)));
                    }
                }
                // A database child names the whole database. Keep the
                // directory swap that parks its existing WAL companions.
                scoped.push(entry);
                continue;
            }
            if request.children.is_empty() {
                scoped.push(entry);
                continue;
            }
            let items = entry
                .items
                .iter()
                .filter(|item| item.kind != ItemKind::Tombstone);
            let exact = items
                .clone()
                .map(|item| (item.path.as_str(), item))
                .collect::<HashMap<_, _>>();
            let mut selected = Vec::new();
            for (child, path) in &request.children {
                if let Some(&file) = exact.get(child.as_str()) {
                    if file.kind == ItemKind::Symlink {
                        return Err(("invalid_request".into(), format!("unsafe restore child path: {child:?}; restore the containing folder to restore a symbolic link")));
                    }
                    let mut file = file.clone();
                    file.path = child
                        .rsplit('/')
                        .next()
                        .expect("nonempty child path")
                        .into();
                    selected.push((child, path, true, vec![file]));
                } else {
                    let items = items
                        .clone()
                        .filter_map(|item| {
                            let relative = beneath(&item.path, child)?;
                            let mut item = item.clone();
                            item.path = relative.into();
                            Some(item)
                        })
                        .collect::<Vec<_>>();
                    if items.is_empty() {
                        return Err(unmatched(std::slice::from_ref(path)));
                    }
                    selected.push((child, path, false, items));
                }
            }
            if request.whole {
                scoped.push(entry);
                continue;
            }
            let base = targets
                .remove(&entry.entry_id)
                .expect("resolved entry target");
            // A selected folder already includes its descendants. Avoid
            // journaling overlapping independent swaps of the same data.
            let dirs = selected
                .iter()
                .filter_map(|(child, _, file, _)| (!file).then_some(child.as_str()))
                .collect::<HashSet<_>>();
            // A project can have a single file as an entry. Such an entry is
            // that file, wherever it goes.
            let is_one_file = engram_core::repo_backup::file_basename(&entry.entry_id).is_some();
            for (child, selector, file, mut items) in selected {
                if child
                    .match_indices('/')
                    .any(|(end, _)| dirs.contains(&child[..end]))
                {
                    continue;
                }
                let target = if target_root.is_none() && file && is_one_file {
                    base.clone()
                } else {
                    base.join(child)
                };
                crate::repos::path_metadata_inside(target_root.unwrap_or(Path::new("")), &target)
                    .map_err(|(_, message)| ("restore_failed".into(), message))?;
                // Reuse the engine's persisted file/directory swap shape;
                // the key is private to the journal, not a manifest ID.
                let key = blake3::hash(selector.as_bytes()).to_hex();
                let mut original_leaf = None;
                let id = if file {
                    use engram_core::repo_backup::{parse, selected_file_id};
                    let leaf = &mut items[0].path;
                    // Version 0.1.0 uses the include-list grammar to recognize a
                    // file swap. Give its verifier a leaf it can decode, and use
                    // the same leaf in the recorded preparation and preimage.
                    if !parse(leaf)
                        .is_ok_and(|list| matches!(&list[..], [only] if only.path == *leaf))
                    {
                        original_leaf = Some(std::mem::replace(leaf, SELECTED_FILE_LEAF.into()));
                    }
                    selected_file_id(&key, leaf)
                } else {
                    format!("repo/restore-{key}/tree/00")
                };
                targets.insert(id.clone(), target);
                labels.0.insert(
                    id.clone(),
                    Label {
                        entry: entry.entry_id.clone(),
                        selector: selector.clone(),
                        original_leaf,
                        prefix: if file {
                            child
                                .rsplit_once('/')
                                .map_or("", |(parent, _)| parent)
                                .into()
                        } else {
                            child.clone()
                        },
                    },
                );
                scoped.push(Entry {
                    entry_id: id,
                    items,
                    adapter_version: entry.adapter_version,
                    class: entry.class,
                    capture_stamp: entry.capture_stamp,
                    cursor_authority: entry.cursor_authority,
                });
            }
        }
        refuse_overlapping_targets(targets.values())?;
        Ok((scoped, labels))
    }
}

pub(super) fn refuse_overlapping_targets<'a>(
    targets: impl IntoIterator<Item = &'a PathBuf>,
) -> Result<(), Refusal> {
    let mut seen = BTreeSet::new();
    for target in targets {
        let key =
            engram_core::path_identity::filesystem_path_comparison_key(&target.to_string_lossy());
        if !seen.insert(PathBuf::from(key)) {
            return Err(("invalid_request".into(), "restore targets overlap".into()));
        }
    }
    if seen
        .iter()
        .any(|target| target.ancestors().skip(1).any(|p| seen.contains(p)))
    {
        return Err(("invalid_request".into(), "restore targets overlap".into()));
    }
    Ok(())
}

#[derive(Default)]
pub(super) struct ScopedPaths(BTreeMap<String, Label>);

struct Label {
    entry: String,
    selector: String,
    prefix: String,
    original_leaf: Option<String>,
}

impl ScopedPaths {
    pub(super) fn original_entry<'a>(&'a self, id: &'a str) -> &'a str {
        self.0.get(id).map_or(id, |label| &label.entry)
    }

    pub(super) fn selector<'a>(&'a self, id: &'a str) -> &'a str {
        self.0.get(id).map_or(id, |label| &label.selector)
    }

    pub(super) fn item(&self, id: &str, path: &str) -> (String, String) {
        let path = self.display_leaf(id, path);
        match self.0.get(id) {
            Some(label) if !label.prefix.is_empty() => {
                (label.entry.clone(), format!("{}/{path}", label.prefix))
            }
            Some(label) => (label.entry.clone(), path.into()),
            None => (id.into(), path.into()),
        }
    }

    pub(super) fn display_leaf<'a>(&'a self, id: &str, path: &'a str) -> &'a str {
        if path == SELECTED_FILE_LEAF {
            if let Some(leaf) = self
                .0
                .get(id)
                .and_then(|label| label.original_leaf.as_deref())
            {
                return leaf;
            }
        }
        path
    }

    pub(super) fn report(&self, lines: Vec<String>) -> Vec<String> {
        lines
            .into_iter()
            .map(|line| {
                if let Some((id, message)) = line.split_once(": ") {
                    // A selected file can report that privileged mode bits were dropped.
                    if let Some((leaf, rest)) = message
                        .strip_prefix('\'')
                        .and_then(|message| message.split_once('\''))
                    {
                        let original = self.display_leaf(id, leaf);
                        if leaf != original {
                            return format!("{}: '{original}'{rest}", self.selector(id));
                        }
                    }
                    format!("{}: {message}", self.selector(id))
                } else {
                    line
                }
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn file_targets(root: &Path, names: &[&str]) -> (Vec<Entry>, BTreeMap<String, PathBuf>) {
        names
            .iter()
            .map(|&name| {
                let entry_id = engram_core::repo_backup::selected_file_id("test", name);
                (
                    Entry {
                        entry_id: entry_id.clone(),
                        adapter_version: 0,
                        class: 0,
                        capture_stamp: 0,
                        cursor_authority: 0,
                        items: Vec::new(),
                    },
                    (entry_id, root.join(name)),
                )
            })
            .unzip()
    }

    #[test]
    fn restore_database_logs_follow_the_target_directory_spelling() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path();
        let lower = root.join("ledger.db-wal");
        let upper = root.join("ledger.db-WAL");
        std::fs::write(root.join("ledger.db"), b"database").unwrap();
        std::fs::write(&lower, b"live log").unwrap();
        let (entries, targets) = file_targets(root, &["ledger.db", "other", "ledger.db-WAL"]);
        let database = &entries[0].entry_id;
        let log = &entries[2].entry_id;
        let labels = ScopedPaths::default();

        if upper.try_exists().unwrap() {
            // Both lookups find the one log, but only its uppercase spelling is selected.
            refuse_mixed_database(database, &targets, &labels).unwrap();
            refuse_mixed_database(log, &targets, &labels).unwrap();
            assert_eq!(install_groups(&entries, &targets), [vec![0, 2], vec![1]]);
            for entry in [database, log] {
                let only = BTreeMap::from([(entry.clone(), targets[entry].clone())]);
                assert_eq!(
                    refuse_mixed_database(entry, &only, &labels).unwrap_err().0,
                    "restore_database_log_present"
                );
            }
        } else {
            std::fs::write(&upper, b"not the log").unwrap();
            let only_upper = BTreeMap::from([(log.clone(), upper)]);
            refuse_mixed_database(log, &only_upper, &labels).unwrap();
            assert_eq!(
                install_groups(&entries, &targets),
                [vec![0], vec![1], vec![2]]
            );
            assert_eq!(
                refuse_mixed_database(database, &targets, &labels)
                    .unwrap_err()
                    .0,
                "restore_database_log_present"
            );
        }
    }

    #[test]
    fn restore_database_logs_do_not_match_distinct_hard_links() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path();
        let lower = root.join("ledger.db-wal");
        fs::write(&lower, b"live log").unwrap();
        let name = if root.join("ledger.db-WAL").try_exists().unwrap() {
            "spare.db-WAL"
        } else {
            "ledger.db-WAL"
        };
        let link = root.join(name);
        fs::hard_link(&lower, &link).unwrap();
        assert!(entry_match(&lower, &link) == EntryMatch::Different);

        fs::write(root.join("ledger.db"), b"database").unwrap();
        let (entries, targets) = file_targets(root, &["ledger.db", "other", name]);
        assert_eq!(
            install_groups(&entries, &targets),
            [vec![0], vec![1], vec![2]]
        );
        assert_eq!(
            refuse_mixed_database(&entries[0].entry_id, &targets, &ScopedPaths::default())
                .unwrap_err()
                .0,
            "restore_database_log_present"
        );
    }

    #[cfg(unix)]
    #[test]
    fn restore_database_logs_do_not_follow_symlinks() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path();
        let lower = root.join("ledger.db-wal");
        fs::write(&lower, b"live log").unwrap();
        let name = if root.join("ledger.db-WAL").try_exists().unwrap() {
            "spare.db-WAL"
        } else {
            "ledger.db-WAL"
        };
        let link = root.join(name);
        std::os::unix::fs::symlink(&lower, &link).unwrap();
        assert!(entry_match(&lower, &link) == EntryMatch::Unknown);

        let (entries, targets) = file_targets(root, &["ledger.db", "other", name]);
        assert_eq!(
            refuse_mixed_database(&entries[0].entry_id, &targets, &ScopedPaths::default())
                .unwrap_err()
                .0,
            "restore_database_log_present"
        );
    }

    #[test]
    fn restore_database_logs_with_missing_lookup_still_protect_the_live_database() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path();
        fs::write(root.join("ledger.db"), b"database").unwrap();
        let (entries, targets) = file_targets(root, &["ledger.db-JOURNAL"]);
        assert!(!root.join("ledger.db-journal").try_exists().unwrap());
        assert_eq!(
            refuse_mixed_database(&entries[0].entry_id, &targets, &ScopedPaths::default())
                .unwrap_err()
                .0,
            "restore_database_log_present"
        );

        let (entries, targets) = file_targets(root, &["ledger.db", "other", "ledger.db-JOURNAL"]);
        assert_eq!(install_groups(&entries, &targets), [vec![0, 2], vec![1]]);
    }

    #[test]
    fn restore_database_logs_late_check_requires_a_replacement_in_the_group() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path();
        fs::write(root.join("ledger.db"), b"database").unwrap();
        fs::write(root.join("ledger.db-wal"), b"new log").unwrap();
        let log = if root.join("ledger.db-WAL").try_exists().unwrap() {
            "ledger.db-WAL"
        } else {
            "ledger.db-wal"
        };
        let (entries, targets) = file_targets(root, &["ledger.db", log]);
        let database = &entries[0].entry_id;
        let labels = ScopedPaths::default();
        refuse_mixed_database(database, &targets, &labels).unwrap();
        assert_eq!(
            refuse_mixed_database_among(
                database,
                &targets,
                std::iter::once(targets[database].as_path()),
                &labels,
            )
            .unwrap_err()
            .0,
            "restore_database_log_present"
        );
    }

    #[test]
    fn restore_child_selector_uses_the_longest_complete_entry_id() {
        let ids = ["owner/entry", "owner/entry/nested"].map(str::to_owned);
        let paths = ["owner/entry/nested/file".to_owned()];
        let selected = RestoreSelection::resolve(ids, Some(&paths), None).unwrap();
        assert_eq!(
            selected.entry_ids(),
            ["owner/entry/nested".to_owned()].into()
        );
        assert!(selected.entries["owner/entry/nested"]
            .children
            .contains_key("file"));
    }

    #[test]
    fn a_file_whose_name_leaves_no_room_for_a_suffix_has_no_log() {
        let file = std::env::temp_dir().join("x".repeat(253));
        assert_eq!(neighbour_that_stays(&file, |_| false).unwrap(), None);
    }

    /// A folder can hold a file whose path is also the ID of another entry.
    #[test]
    fn an_entry_tells_a_file_from_another_entry_of_the_same_name() {
        let resolve = |path: &str, entry| {
            RestoreSelection::resolve(
                ["m/docs", "m/docs/index"].map(str::to_owned),
                Some(&[path.to_owned()]),
                entry,
            )
        };
        let selected = |path, entry| {
            let entries = resolve(path, entry).unwrap().entries;
            assert_eq!(entries.len(), 1);
            let (id, requested) = entries.into_iter().next().unwrap();
            let children: Vec<_> = requested.children.into_keys().collect();
            (id, requested.whole, children)
        };
        let file = |id: &str, path: &str| (id.to_owned(), false, vec![path.to_owned()]);
        let whole = |id: &str| (id.to_owned(), true, Vec::<String>::new());

        assert_eq!(
            selected("m/docs/index", Some("m/docs")),
            file("m/docs", "index")
        );
        assert_eq!(
            selected("m/docs/index", Some("m/docs/index")),
            whole("m/docs/index")
        );
        assert_eq!(
            selected("m/docs/index/page", Some("m/docs")),
            file("m/docs", "index/page")
        );
        // Without `entry`, the longest matching entry ID is selected.
        assert_eq!(selected("m/docs/index", None), whole("m/docs/index"));
        assert_eq!(
            selected("m/docs/index/page", None),
            file("m/docs/index", "page")
        );

        let refused = |path, entry| resolve(path, Some(entry)).err().unwrap().0;
        assert_eq!(refused("m/docs", "m/docs/index"), "restore_paths_unmatched");
        assert_eq!(refused("m/docs", "m/other"), "not_found");
    }
}
