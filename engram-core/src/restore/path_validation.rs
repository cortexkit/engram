use std::collections::{BTreeMap, BTreeSet};

use super::{path_ok, RestoreError};
use crate::{commit::Entry, path_identity::filesystem_path_comparison_key};

pub(crate) fn validate_restore_item_paths<'a>(
    entry_id: &str,
    item_paths: impl IntoIterator<Item = &'a str>,
) -> Result<(), RestoreError> {
    let mut paths_by_key = BTreeMap::new();
    for item_path in item_paths {
        if !path_ok(item_path) {
            return Err(RestoreError::HostilePath(item_path.to_owned()));
        }

        // Compare the complete protocol path so separator placement remains part
        // of its identity. Tombstones participate because absence at one spelling
        // cannot coexist with a materialized alias on a filesystem that treats
        // differently spelled paths as equal. Use the folded key only to check collisions.
        let comparison_key = filesystem_path_comparison_key(item_path);
        if let Some(first) = paths_by_key.insert(comparison_key, item_path) {
            return Err(RestoreError::ItemPathCollision {
                entry_id: entry_id.to_owned(),
                first: first.to_owned(),
                second: item_path.to_owned(),
            });
        }
    }
    for (key, path) in &paths_by_key {
        let mut prefix = key.as_str();
        while let Some((parent, _)) = prefix.rsplit_once('/') {
            if let Some(first) = paths_by_key.get(parent) {
                return Err(RestoreError::ItemPathCollision {
                    entry_id: entry_id.to_owned(),
                    first: (*first).to_owned(),
                    second: (*path).to_owned(),
                });
            }
            prefix = parent;
        }
    }
    Ok(())
}

pub(super) fn validate_restore_directory_prefixes<'a>(
    paths: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> Result<(), RestoreError> {
    let mut checked = BTreeSet::new();
    let mut folded = BTreeMap::new();
    for (entry_id, item_path) in paths {
        // Walk from the deepest parent up. If we've seen that spelling, all
        // shallower parents have already been checked as well.
        for (end, _) in item_path.rmatch_indices('/') {
            let prefix = &item_path[..end];
            if !checked.insert(prefix) {
                break;
            }
            let key = filesystem_path_comparison_key(prefix);
            if let Some(first) = folded.insert(key, prefix) {
                return Err(RestoreError::ItemPathCollision {
                    entry_id: entry_id.to_owned(),
                    first: first.to_owned(),
                    second: prefix.to_owned(),
                });
            }
        }
    }
    Ok(())
}

pub(super) fn validate_run_item_paths(entries: &[Entry]) -> Result<(), RestoreError> {
    // Protocol syntax is host independent and precedes host name restrictions.
    for entry in entries {
        for item in &entry.items {
            if !path_ok(&item.path) || (!cfg!(windows) && item.path.contains('\0')) {
                return Err(RestoreError::HostilePath(item.path.clone()));
            }
        }
    }
    #[cfg(windows)]
    {
        let offenses: Vec<_> = entries
            .iter()
            .flat_map(|entry| {
                entry
                    .items
                    .iter()
                    .filter(|item| {
                        !item
                            .path
                            .split('/')
                            .all(crate::native_paths::windows_component_ok)
                    })
                    .map(|item| format!("{}: {}", entry.entry_id, item.path))
            })
            .collect();
        if !offenses.is_empty() {
            return Err(RestoreError::HostilePath(offenses.join("; ")));
        }
    }
    Ok(())
}
