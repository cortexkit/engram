use crate::private_data::Repair;
use std::os::windows::fs::MetadataExt;
use std::path::Path;

const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;

const REMEDY: &str = "make it owned by the current user with a protected DACL that grants \
    only that user, or remove it, then restart engram";

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Expect {
    File,
    Any,
}

/// Verify one entry without following it. Returns whether it is a
/// directory, so a tree walk knows to descend.
pub(super) fn verify_entry(path: &Path, expect: Expect) -> Result<bool, String> {
    let refuse = |reason: String| format!("{}: {reason}; {REMEDY}", path.display());
    let metadata = std::fs::symlink_metadata(path)
        .map_err(|error| refuse(format!("could not be inspected: {error}")))?;
    if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(refuse(
            "is a symlink, junction or mount point, which engram never follows".into(),
        ));
    }
    let directory = metadata.is_dir();
    if !(metadata.is_file() || directory && expect == Expect::Any) {
        return Err(refuse("is not a regular file or directory".into()));
    }
    cortexkit_lease::verify_private(path)
        .map_err(|error| refuse(format!("is not owner-only: {error}")))?;
    Ok(directory)
}

#[derive(Clone, Copy)]
enum Kind {
    /// A directory whose own DACL is repaired; its contents are never
    /// visited because they may be moved-aside originals or payload.
    Container,
    /// One engram-authored regular file.
    File,
    /// An engram-authored tree: every directory and file in it.
    Tree,
}

pub(super) fn repair(data: &Path, scratch_roots: &[std::path::PathBuf]) -> Repair {
    let mut repair = Repair::default();
    let Some(children) = directory_children(data, &mut repair) else {
        return repair;
    };
    for child in children {
        repair_entry(&child, Kind::Container, &mut repair);
    }
    for name in [
        "staging",
        "restore",
        "restore-backups",
        "restore-unconsented",
    ] {
        let container = data.join(name);
        let Some(runs) = directory_children(&container, &mut repair) else {
            continue;
        };
        for run in runs {
            repair_entry(&run, Kind::Container, &mut repair);
        }
        if name == "staging" {
            if let Some(handoffs) = directory_children(&container.join("restore-unit"), &mut repair)
            {
                for handoff in handoffs {
                    repair_entry(&handoff, Kind::Tree, &mut repair);
                }
            }
        }
    }
    repair_entry(&data.join("keystore.json"), Kind::File, &mut repair);
    repair_entry(&data.join("records"), Kind::Tree, &mut repair);
    repair_entry(&data.join("session-read-cache"), Kind::Tree, &mut repair);
    for root in scratch_roots {
        if !repair_entry(root, Kind::Container, &mut repair) {
            continue;
        }
        for name in ["restore-backups", "restore-unconsented"] {
            repair_entry(&root.join(name), Kind::Container, &mut repair);
        }
    }
    repair.changed.sort();
    repair.changed.dedup();
    repair
}

/// A successful read_dir can follow a junction, so vet the parent before
/// listing it and don't use a refused parent to look up named descendants.
fn directory_children(parent: &Path, repair: &mut Repair) -> Option<Vec<std::path::PathBuf>> {
    if !repair_entry(parent, Kind::Container, repair) {
        return None;
    }
    let entries = match std::fs::read_dir(parent) {
        Ok(entries) => entries,
        Err(error) => {
            unrepairable(parent, format!("could not be listed: {error}"), repair);
            return None;
        }
    };
    let mut children = Vec::new();
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                unrepairable(parent, format!("could not be listed: {error}"), repair);
                continue;
            }
        };
        let path = entry.path();
        match std::fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 => {
                unrepairable(
                    &path,
                    "is a symlink, junction or mount point, which engram never follows".into(),
                    repair,
                )
            }
            Ok(metadata) if metadata.is_dir() => children.push(path),
            Ok(_) => {}
            Err(error) => unrepairable(&path, format!("could not be inspected: {error}"), repair),
        }
    }
    children.sort();
    Some(children)
}

fn unrepairable(path: &Path, reason: String, repair: &mut Repair) {
    let item = format!("{}: {reason}; {REMEDY}", path.display());
    if !repair.unrepairable.contains(&item) {
        repair.unrepairable.push(item);
    }
}

fn repair_entry(path: &Path, kind: Kind, repair: &mut Repair) -> bool {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return false,
        Err(error) => {
            unrepairable(path, format!("could not be inspected: {error}"), repair);
            return false;
        }
    };
    if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        unrepairable(
            path,
            "is a symlink, junction or mount point, which engram never follows".into(),
            repair,
        );
        return false;
    }
    match kind {
        Kind::Container | Kind::Tree if metadata.is_dir() => {
            if !ensure(path, cortexkit_lease::protect_dir_only, repair) {
                return false;
            }
            if matches!(kind, Kind::Container) {
                return true;
            }
            let entries = match std::fs::read_dir(path) {
                Ok(entries) => entries,
                Err(error) => {
                    unrepairable(path, format!("could not be listed: {error}"), repair);
                    return false;
                }
            };
            for entry in entries {
                match entry {
                    Ok(entry) => {
                        repair_entry(&entry.path(), Kind::Tree, repair);
                    }
                    Err(error) => {
                        unrepairable(path, format!("could not be listed: {error}"), repair)
                    }
                }
            }
            true
        }
        Kind::File | Kind::Tree if metadata.is_file() => {
            ensure(path, cortexkit_lease::protect_file, repair)
        }
        kind => {
            let reason = match kind {
                Kind::Container => "is not a directory",
                Kind::File => "is not a regular file",
                Kind::Tree => "is not a regular file or directory",
            };
            unrepairable(path, reason.into(), repair);
            false
        }
    }
}

/// Reapply owner-only permissions only where verification fails, so the
/// changed list names exactly the paths that were widened.
fn ensure(path: &Path, protect: fn(&Path) -> std::io::Result<()>, repair: &mut Repair) -> bool {
    if cortexkit_lease::verify_private(path).is_ok() {
        return true;
    }
    match protect(path)
        .map_err(|error| error.to_string())
        .and_then(|()| cortexkit_lease::verify_private(path).map_err(|error| error.to_string()))
    {
        Ok(()) => {
            repair.changed.push(path.to_path_buf());
            true
        }
        Err(error) => {
            unrepairable(
                path,
                format!("could not be made owner-only: {error}"),
                repair,
            );
            false
        }
    }
}

// Windows-only: owner-only here means a protected DACL naming only the current
// user, where Unix expresses the same rule with mode bits (see the tests in
// `src/private_data.rs`).
//
// The fixtures start Windows helper programs, so they sit in their own file
// under `tests/`, where they read as what they are and the shipped-binary scan
// has no reason to look at them. Including it here keeps them beside the code
// they cover.
#[cfg(all(test, windows))]
pub(crate) mod windowstests {
    include!("../tests/private_data_windows.rs");
}
