//! Read-only coverage warnings for the catalog preflight, not capture or health.

use super::DESCRIPTOR_FILENAME;
use crate::catalog::{CaptureMechanism, CapturePlan, Descriptor, EntryRoot};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

const MAX_WARNINGS: usize = 20;

/// Files and folders created by the shared layout, not by the module's work.
fn shared_name(name: &str, is_file: bool) -> bool {
    matches!(name, DESCRIPTOR_FILENAME | "logs" | ".DS_Store")
        || (is_file
            && (name.ends_with(".lease")
                || name
                    .strip_prefix(DESCRIPTOR_FILENAME)
                    .is_some_and(|suffix| suffix.starts_with(".bak"))))
}

#[derive(Debug, Default)]
pub(super) struct Warnings(Vec<(OsString, bool)>);

type Named = BTreeMap<PathBuf, Option<CaptureMechanism>>;

impl Warnings {
    pub(super) fn check(data: &Path, plan: &CapturePlan, raw: &str) -> Self {
        // An entry about data that stays on this computer can name the whole
        // folder with `.`. Capture doesn't walk such an entry.
        if serde_json::from_str::<Descriptor>(raw).is_ok_and(|descriptor| {
            descriptor
                .entries
                .iter()
                .any(|entry| entry.root == EntryRoot::Data && entry.path.as_deref() == Some("."))
        }) {
            return Self::default();
        }
        let named: Named = plan
            .include
            .iter()
            .map(|entry| (entry.root, &entry.rel_path, Some(entry.mechanism)))
            .chain(
                plan.excluded_filetrees
                    .iter()
                    .map(|entry| (entry.root, &entry.rel_path, entry.mechanism)),
            )
            .filter(|(root, path, _)| *root == EntryRoot::Data && !path.as_os_str().is_empty())
            .map(|(_, path, mechanism)| (path.clone(), mechanism))
            .collect();
        let Ok(entries) = fs::read_dir(data) else {
            return Self::default();
        };
        let mut warnings = Vec::new();
        for entry in entries.flatten() {
            let Ok(kind) = entry.file_type() else {
                continue;
            };
            let name = entry.file_name();
            let relative = Path::new(&name);
            if name
                .to_str()
                .is_some_and(|name| shared_name(name, kind.is_file()))
                || is_named(&named, relative, kind.is_file())
            {
                continue;
            }
            let partial = kind.is_dir() && has_named_children(&named, relative);
            if !partial || has_unnamed_children(data, relative, &named) {
                warnings.push((name, partial));
            }
        }
        warnings.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        Self(warnings)
    }

    pub(super) fn write(&self, out: &mut String, owner: &str) {
        for (name, partial) in self.0.iter().take(MAX_WARNINGS) {
            let name = name.to_string_lossy();
            let name = name.escape_debug();
            if *partial {
                let _ = writeln!(out, "  WARNING {owner}: only parts of '{name}' are named by an entry; the rest isn't backed up");
            } else {
                let _ = writeln!(
                    out,
                    "  WARNING {owner}: '{name}' isn't named by any entry, so nobody backs it up"
                );
            }
        }
        let more = self.0.len().saturating_sub(MAX_WARNINGS);
        if more > 0 {
            let _ = writeln!(
                out,
                "  WARNING {owner}: {more} other names aren't fully covered by any entry"
            );
        }
    }
}

fn is_named(named: &Named, path: &Path, is_file: bool) -> bool {
    named.contains_key(path)
        || (is_file
            && sqlite_main_file(path).is_some_and(|db| {
                named.get(&db).is_some_and(|mechanism| {
                    matches!(
                        mechanism,
                        Some(CaptureMechanism::PageDb | CaptureMechanism::WholeDb)
                    ) || matches!(
                        db.extension().and_then(|ext| ext.to_str()),
                        Some("db" | "sqlite" | "sqlite3" | "db3")
                    )
                })
            }))
}

fn sqlite_main_file(path: &Path) -> Option<PathBuf> {
    let name = path.file_name()?.to_str()?;
    ["-wal", "-shm", "-journal"].iter().find_map(|suffix| {
        let (stem, end) = name.split_at_checked(name.len().checked_sub(suffix.len())?)?;
        (!stem.is_empty() && end.eq_ignore_ascii_case(suffix)).then(|| path.with_file_name(stem))
    })
}

fn has_named_children(named: &Named, path: &Path) -> bool {
    // The branch itself isn't named, so the first entry at or after it is
    // either a descendant or outside the branch entirely.
    named
        .range(path.to_path_buf()..)
        .next()
        .is_some_and(|(entry, _)| entry.starts_with(path))
}

/// Walk only branches with declared children, without following links. An
/// entirely named subtree needn't be read, and one unlisted child is enough.
fn has_unnamed_children(data: &Path, relative: &Path, named: &Named) -> bool {
    let Ok(entries) = fs::read_dir(data.join(relative)) else {
        return false;
    };
    entries.flatten().any(|entry| {
        let Ok(kind) = entry.file_type() else {
            return false;
        };
        let child = relative.join(entry.file_name());
        if is_named(named, &child, kind.is_file()) {
            return false;
        }
        !kind.is_dir()
            || !has_named_children(named, &child)
            || has_unnamed_children(data, &child, named)
    })
}
