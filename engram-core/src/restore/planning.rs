use super::{
    fingerprint_entry, fingerprint_node, path_ok, refuse_symlinks_beneath,
    validate_restore_entry_ids, validate_run_item_paths, PlannedAction, PlannedChange,
    PreparedEntry, RestoreError, RestoreRun,
};

struct PathSpelling<'a> {
    original: &'a str,
    child: Option<&'a str>,
}

/// The item paths of one entry that can all be restored side by side, also on a
/// computer that ignores case.
pub(crate) struct RestorableItemPaths<'a> {
    entry_id: &'a str,
    paths: BTreeMap<String, PathSpelling<'a>>,
}

impl<'a> RestorableItemPaths<'a> {
    pub(crate) fn new(entry_id: &'a str) -> Self {
        Self {
            entry_id,
            paths: BTreeMap::new(),
        }
    }

    /// Add `item_path`, or say which earlier path it collides with. A refused
    /// path leaves no trace, so the caller can go on without it.
    pub(crate) fn add(&mut self, item_path: &'a str) -> Result<(), RestoreError> {
        let collision = |first: &str, second: &str| RestoreError::ItemPathCollision {
            entry_id: self.entry_id.to_owned(),
            first: first.to_owned(),
            second: second.to_owned(),
        };
        if !path_ok(item_path) {
            return Err(RestoreError::HostilePath(item_path.to_owned()));
        }
        let key = crate::path_identity::filesystem_path_comparison_key(item_path);
        if let Some(first) = self.paths.get(&key) {
            return Err(collision(first.child.unwrap_or(first.original), item_path));
        }

        // Folding preserves separators. Check implicit directories as well as
        // leaves: distinct files can otherwise merge differently spelled parents.
        let mut prefix = item_path;
        let mut folded = key.as_str();
        let mut parents = Vec::new();
        while let Some((parent, _)) = prefix.rsplit_once('/') {
            let (parent_key, _) = folded
                .rsplit_once('/')
                .expect("folding preserves separators");
            if let Some(first) = self.paths.get(parent_key) {
                if first.child.is_none() {
                    return Err(collision(first.original, item_path));
                }
                if first.original != parent {
                    return Err(collision(first.original, parent));
                }
                // This spelling already introduced all of its ancestors.
                break;
            }
            parents.push((
                parent_key.to_owned(),
                PathSpelling {
                    original: parent,
                    child: Some(item_path),
                },
            ));
            prefix = parent;
            folded = parent_key;
        }
        self.paths.extend(parents);
        self.paths.insert(
            key,
            PathSpelling {
                original: item_path,
                child: None,
            },
        );
        Ok(())
    }
}

pub fn validate_restore_item_paths<'a>(
    entry_id: &'a str,
    item_paths: impl IntoIterator<Item = &'a str>,
) -> Result<(), RestoreError> {
    let mut paths = RestorableItemPaths::new(entry_id);
    item_paths
        .into_iter()
        .try_for_each(|item_path| paths.add(item_path))
}
use crate::commit::{Entry, ItemKind};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
};

impl Entry {
    /// Older capture could leave an oversized standalone project file in the
    /// entry table without any item to install. It is not a zero-byte file.
    pub fn legacy_empty_repo_file(&self) -> Option<String> {
        if !self.items.is_empty() {
            return None;
        }
        crate::repo_backup::file_basename(&self.entry_id)
    }
}

/// Validate the full manifest spelling before projecting any child subtree.
pub fn validate_entries_for_restore(entries: &[Entry]) -> Result<(), RestoreError> {
    validate_restore_entry_ids(entries.iter().map(|entry| entry.entry_id.as_str()))?;
    validate_run_item_paths(entries)?;
    for entry in entries {
        validate_restore_item_paths(
            &entry.entry_id,
            entry.items.iter().map(|item| item.path.as_str()),
        )?;
        if let Some(basename) = crate::repo_backup::file_basename(&entry.entry_id) {
            if entry.items.len() != 1
                || entry.items[0].path != basename
                || entry.items[0].kind != ItemKind::File
            {
                return Err(RestoreError::ValidationFailed(format!(
                    "{}: repo file entry must contain exactly its declared file",
                    entry.entry_id
                )));
            }
        }
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum ExpectedDigest {
    Content {
        digest: [u8; 32],
        symlink: bool,
    },
    /// An implicit directory. Install gives it the parked original's mode,
    /// so any live directory at that path is unchanged; a file or link in
    /// its place is replaced.
    Directory,
    #[cfg(feature = "capture-db")]
    UnconfirmedPageDb,
}

#[derive(Clone, Copy)]
struct ExpectedNode {
    digest: ExpectedDigest,
    bytes: u64,
}

fn ancestors<'a>(paths: impl Iterator<Item = &'a str>) -> BTreeSet<&'a str> {
    paths
        .flat_map(|path| path.match_indices('/').map(|(end, _)| &path[..end]))
        .collect()
}

impl RestoreRun<'_> {
    /// Plan file differences from the verified preparation, not by reading
    /// the prepared file contents again. Prepared directories must still
    /// exist as directories; they are compared with live by kind only.
    pub fn plan_prepared_entry(
        &self,
        entry_id: &str,
        preparation: &PreparedEntry,
    ) -> Result<Vec<PlannedChange>, RestoreError> {
        let live = self
            .targets
            .get(entry_id)
            .ok_or_else(|| RestoreError::ValidationFailed(format!("{entry_id}: no target")))?;
        let tmp = self.temp_root(entry_id)?;
        refuse_symlinks_beneath(self.scratch_dir(entry_id), &tmp)?;
        // A prepared tree that is gone (for example, discarded after a
        // rolled-back install) cannot be planned or installed again.
        if fs::symlink_metadata(&tmp).is_err() {
            return Err(RestoreError::PreparedContentChanged {
                entry_id: entry_id.into(),
                path: tmp,
            });
        }
        let mut nodes: BTreeMap<_, _> = preparation
            .nodes
            .iter()
            .map(|(path, node)| {
                (
                    path.clone(),
                    ExpectedNode {
                        digest: ExpectedDigest::Content {
                            digest: node.digest,
                            symlink: node.symlink,
                        },
                        bytes: node.bytes,
                    },
                )
            })
            .collect();
        for dir in ancestors(preparation.nodes.keys().map(String::as_str)) {
            let path = tmp.join(dir);
            let metadata = fs::symlink_metadata(&path)
                .ok()
                .filter(|metadata| metadata.is_dir() && !crate::native_paths::is_link(metadata))
                .ok_or_else(|| RestoreError::PreparedContentChanged {
                    entry_id: entry_id.into(),
                    path: path.clone(),
                })?;
            let actual = fingerprint_node(&path, &metadata, false, false)?;
            nodes.insert(
                dir.to_owned(),
                ExpectedNode {
                    digest: ExpectedDigest::Directory,
                    bytes: actual.bytes,
                },
            );
        }
        Ok(compare_live(entry_id, live, nodes)?.0)
    }
}

type UnconfirmedPageDbs = Vec<(String, String)>;

fn compare_live(
    entry_id: &str,
    live: &Path,
    nodes: BTreeMap<String, ExpectedNode>,
) -> Result<(Vec<PlannedChange>, UnconfirmedPageDbs), RestoreError> {
    let target_nodes = fingerprint_entry(entry_id, live, true)?;
    let mut plan = Vec::new();
    #[cfg(feature = "capture-db")]
    let mut unconfirmed = Vec::new();
    #[cfg(not(feature = "capture-db"))]
    let unconfirmed = Vec::new();
    for (path, node) in &nodes {
        let target = target_nodes.get(path);
        let action = match target {
            None => PlannedAction::Add,
            Some(target) => {
                let unchanged = match node.digest {
                    ExpectedDigest::Directory => target.directory,
                    ExpectedDigest::Content { digest, symlink } => {
                        target.content == Some((digest, symlink)) && target.bytes == node.bytes
                    }
                    #[cfg(feature = "capture-db")]
                    ExpectedDigest::UnconfirmedPageDb => {
                        if target.bytes == node.bytes
                            && target.content.is_some_and(|(_, symlink)| !symlink)
                        {
                            unconfirmed.push((entry_id.into(), path.clone()));
                        }
                        false
                    }
                };
                if unchanged {
                    PlannedAction::Unchanged
                } else {
                    PlannedAction::Replace
                }
            }
        };
        plan.push(PlannedChange {
            entry_id: entry_id.into(),
            path: path.clone(),
            action,
            bytes: node.bytes,
            target_fingerprint: target.map(|fingerprint| fingerprint.digest),
        });
    }
    for (path, target) in target_nodes {
        if !nodes.contains_key(&path) {
            plan.push(PlannedChange {
                entry_id: entry_id.into(),
                path,
                action: PlannedAction::Delete,
                bytes: target.bytes,
                target_fingerprint: Some(target.digest),
            });
        }
    }
    plan.sort_by(|a, b| a.path.cmp(&b.path));
    Ok((plan, unconfirmed))
}

/// A metadata-only plan. PageDb rows give a map digest rather than a file
/// digest, so an equal-length live database is a possible replacement.
pub struct RestorePreview {
    pub plan: Vec<PlannedChange>,
    pub report: Vec<String>,
    pub unconfirmed_page_dbs: Vec<(String, String)>,
}

/// Plan without creating scratch paths or opening any backup payload. Only
/// live paths and authenticated manifest entries are consulted.
pub fn plan_restore_preview(
    entries: &[Entry],
    targets: &BTreeMap<String, PathBuf>,
) -> Result<RestorePreview, RestoreError> {
    validate_entries_for_restore(entries)?;
    let mut preview = RestorePreview {
        plan: Vec::new(),
        report: Vec::new(),
        unconfirmed_page_dbs: Vec::new(),
    };
    for entry in entries {
        let live = targets.get(&entry.entry_id).ok_or_else(|| {
            RestoreError::ValidationFailed(format!("{}: no target", entry.entry_id))
        })?;
        if let Some(parent) = live.parent() {
            refuse_symlinks_beneath(parent, live)?;
        }
        let mut nodes = BTreeMap::new();
        for item in &entry.items {
            let node = match item.kind {
                ItemKind::Tombstone => continue,
                ItemKind::Symlink => {
                    let target = &item.symlink_target;
                    let symlink = cfg!(unix)
                        && !target.is_empty()
                        && !target.starts_with('/')
                        && !target.split('/').any(|part| part == "..");
                    if !symlink {
                        preview.report.push(format!(
                            "{}: symlink '{}' would be materialized as a placeholder",
                            entry.entry_id, item.path
                        ));
                    }
                    ExpectedNode {
                        digest: ExpectedDigest::Content {
                            digest: *blake3::hash(target.as_bytes()).as_bytes(),
                            symlink,
                        },
                        bytes: target.len() as u64,
                    }
                }
                _ => {
                    let dropped = item.mode & 0o7000;
                    if dropped != 0 {
                        preview.report.push(format!(
                            "{}: '{}' would drop privileged mode bits {dropped:05o}",
                            entry.entry_id, item.path
                        ));
                    }
                    let digest = ExpectedDigest::Content {
                        digest: item.digest,
                        symlink: false,
                    };
                    #[cfg(feature = "capture-db")]
                    let digest = if super::page_map_tip(item).is_some() {
                        ExpectedDigest::UnconfirmedPageDb
                    } else {
                        digest
                    };
                    ExpectedNode {
                        digest,
                        bytes: item.raw_len,
                    }
                }
            };
            nodes.insert(item.path.clone(), node);
        }
        let directories = ancestors(nodes.keys().map(String::as_str))
            .into_iter()
            .map(str::to_owned)
            .collect::<Vec<_>>();
        // The byte count matches what fingerprinting a prepared directory
        // reports: its mode word on Unix, two attribute bytes elsewhere.
        let directory_bytes = if cfg!(unix) { 4 } else { 2 };
        for dir in directories {
            nodes.insert(
                dir,
                ExpectedNode {
                    digest: ExpectedDigest::Directory,
                    bytes: directory_bytes,
                },
            );
        }
        let (plan, unconfirmed) = compare_live(&entry.entry_id, live, nodes)?;
        preview.plan.extend(plan);
        preview.unconfirmed_page_dbs.extend(unconfirmed);
    }
    Ok(preview)
}
