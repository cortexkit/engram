use super::{
    fingerprint_bytes, fingerprint_entry, fingerprint_node, refuse_symlinks_beneath,
    validate_restore_entry_ids, validate_restore_item_paths, validate_run_item_paths,
    PlannedAction, PlannedChange, PreparedEntry, RestoreError, RestoreRun,
};
use crate::commit::{Entry, ItemKind};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
};

pub(super) fn validate_entries_for_restore(entries: &[Entry]) -> Result<(), RestoreError> {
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
    Native([u8; 32]),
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
    /// the prepared file contents again. Keep directory metadata in the
    /// comparison, since a directory can differ even with the same leaves.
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
                    digest: ExpectedDigest::Native(actual.digest),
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
                    ExpectedDigest::Native(digest) => target.digest == digest,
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
        for dir in directories {
            #[cfg(unix)]
            let attributes = 0o40700_u32.to_le_bytes();
            #[cfg(not(unix))]
            let attributes = [1, 0];
            nodes.insert(
                dir,
                ExpectedNode {
                    digest: ExpectedDigest::Native(fingerprint_bytes(b"node\0", &attributes)),
                    bytes: attributes.len() as u64,
                },
            );
        }
        let (plan, unconfirmed) = compare_live(&entry.entry_id, live, nodes)?;
        preview.plan.extend(plan);
        preview.unconfirmed_page_dbs.extend(unconfirmed);
    }
    Ok(preview)
}
