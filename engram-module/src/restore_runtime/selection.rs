use super::{database_names::DatabaseRestoreNames, restore_plan_error};
use crate::database_logs::{database_of, logs_of};
use engram_core::commit::{Entry, ItemKind};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ffi::OsStr;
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
    let database = database_of(name).map(|name| Neighbour::Database(file.with_file_name(name)));
    for neighbour in logs.into_iter().chain(database) {
        let (Neighbour::Log(path) | Neighbour::Database(path)) = &neighbour;
        match std::fs::symlink_metadata(path) {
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
    let is_one_file = |id: &str| engram_core::repo_backup::file_basename(id).is_some();
    if !is_one_file(entry) {
        // A folder is swapped as a whole, and its old logs go with it.
        return Ok(());
    }
    let file = &targets[entry];
    let replaced = |path: &Path| targets.values().any(|target| target == path);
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
        let database = database_of(log.file_name()?.to_str()?)?;
        places.get(log.with_file_name(database).as_path()).copied()
    };
    let mut groups = BTreeMap::<usize, Vec<usize>>::new();
    for place in 0..entries.len() {
        let mut first = place;
        while let Some(database) = database_place(first) {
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
            let mut selected = BTreeMap::new();
            for (child, path) in &request.children {
                let items = entry
                    .items
                    .iter()
                    .filter(|item| item.kind != ItemKind::Tombstone);
                if let Some(file) = items.clone().find(|item| &item.path == child) {
                    if file.kind == ItemKind::Symlink {
                        return Err(("invalid_request".into(), format!("unsafe restore child path: {child:?}; restore the containing folder to restore a symbolic link")));
                    }
                    let mut file = file.clone();
                    file.path = child
                        .rsplit('/')
                        .next()
                        .expect("nonempty child path")
                        .into();
                    selected.insert(child, (true, vec![file]));
                } else {
                    let items = items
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
                    selected.insert(child, (false, items));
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
                .filter_map(|(&child, (file, _))| (!file).then_some(child.as_str()))
                .collect::<BTreeSet<_>>();
            // A project can have a single file as an entry. Such an entry is
            // that file, wherever it goes.
            let is_one_file = engram_core::repo_backup::file_basename(&entry.entry_id).is_some();
            for (child, (file, mut items)) in selected {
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
                let selector = &request.children[child];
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
        let mut seen = BTreeSet::new();
        for target in targets.values() {
            let key = engram_core::path_identity::filesystem_path_comparison_key(
                &target.to_string_lossy(),
            );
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
        Ok((scoped, labels))
    }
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
