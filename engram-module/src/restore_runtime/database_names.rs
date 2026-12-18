use std::{collections::BTreeMap, path::Path};

use engram_core::{
    catalog::CaptureMechanism,
    commit::{Entry, ItemKind},
    restore::{self, RestoreError},
};

use crate::fleet::{self, ModuleCatalog};

struct Rename {
    recorded: String,
    current: String,
}

impl Rename {
    fn matches(&self, path: &str) -> bool {
        path == self.recorded || path == self.current
    }
}

#[derive(Default)]
pub(crate) struct DatabaseRestoreNames(BTreeMap<String, Rename>);

impl DatabaseRestoreNames {
    pub(super) fn discover(data_dir: &Path, entries: &[Entry]) -> Self {
        let mut candidates = entries
            .iter()
            .filter_map(|entry| {
                // WholeDb is stored as a regular file. Its entry id and the
                // current declaration distinguish it from a filetree item.
                let [item] = entry.items.as_slice() else {
                    return None;
                };
                (matches!(item.kind, ItemKind::Db | ItemKind::File)
                    && !entry.entry_id.starts_with("repo/"))
                .then_some((entry.entry_id.as_str(), item.path.as_str()))
            })
            .collect::<BTreeMap<_, _>>();
        let Some(data_home) = data_dir.parent().filter(|_| !candidates.is_empty()) else {
            return Self::default();
        };
        let mut renames = BTreeMap::new();
        for catalog in fleet::discover(data_home).modules {
            let ModuleCatalog::Enrolled { plan, .. } = catalog else {
                continue;
            };
            // Fleet discovery has already rejected absolute and escaping
            // catalog paths. Only the basename belongs under the restore root.
            let declared = plan
                .include
                .iter()
                .map(|e| (e.entry_id.as_str(), Some(e.mechanism), &e.rel_path))
                .chain(
                    plan.excluded_filetrees
                        .iter()
                        .map(|e| (e.entry_id.as_str(), e.mechanism, &e.rel_path)),
                );
            for (id, mechanism, path) in declared {
                if !matches!(
                    mechanism,
                    Some(CaptureMechanism::PageDb | CaptureMechanism::WholeDb)
                ) || path.to_str().is_none_or(|path| path.contains('\0'))
                {
                    continue;
                }
                if let (Some(recorded), Some(current)) = (
                    candidates.remove(id),
                    path.file_name().and_then(|name| name.to_str()),
                ) {
                    if recorded != current {
                        renames.insert(
                            id.to_owned(),
                            Rename {
                                recorded: recorded.to_owned(),
                                current: current.to_owned(),
                            },
                        );
                    }
                }
            }
        }
        Self(renames)
    }

    pub(crate) fn project(&self, entries: &mut [Entry]) -> Result<(), RestoreError> {
        for entry in entries {
            if let Some(rename) = self.0.get(&entry.entry_id) {
                // A new name cannot hide an unsafe recorded path. The usual
                // restore checks also validate the projected spelling.
                restore::validate_entries_for_restore(std::slice::from_ref(entry))?;
                entry.items[0].path.clone_from(&rename.current);
            }
        }
        Ok(())
    }

    pub(super) fn current(&self, entry_id: &str) -> Option<&str> {
        self.0.get(entry_id).map(|rename| rename.current.as_str())
    }

    pub(super) fn is_alias(&self, entry_id: &str, path: &str) -> bool {
        self.0
            .get(entry_id)
            .is_some_and(|rename| rename.matches(path))
    }
}
