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
    repair_entry(data, Kind::Container, &mut repair);
    for child in directory_children(data, &mut repair) {
        repair_entry(&child, Kind::Container, &mut repair);
    }
    for name in [
        "staging",
        "restore",
        "restore-backups",
        "restore-unconsented",
    ] {
        for run in directory_children(&data.join(name), &mut repair) {
            repair_entry(&run, Kind::Container, &mut repair);
        }
    }
    repair_entry(&data.join("keystore.json"), Kind::File, &mut repair);
    repair_entry(&data.join("records"), Kind::Tree, &mut repair);
    repair_entry(&data.join("session-read-cache"), Kind::Tree, &mut repair);
    for handoff in directory_children(&data.join("staging").join("restore-unit"), &mut repair) {
        repair_entry(&handoff, Kind::Tree, &mut repair);
    }
    for root in scratch_roots {
        repair_entry(root, Kind::Container, &mut repair);
        for name in ["restore-backups", "restore-unconsented"] {
            repair_entry(&root.join(name), Kind::Container, &mut repair);
        }
    }
    repair.changed.sort();
    repair.changed.dedup();
    repair
}

/// Directories directly inside `parent`. Links and junctions among them are
/// reported, never followed; files are not containers and are skipped.
fn directory_children(parent: &Path, repair: &mut Repair) -> Vec<std::path::PathBuf> {
    let entries = match std::fs::read_dir(parent) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Vec::new(),
        // A link or a file at the container path was already reported.
        Err(_)
            if std::fs::symlink_metadata(parent).is_ok_and(|metadata| {
                !metadata.is_dir() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
            }) =>
        {
            return Vec::new()
        }
        Err(error) => {
            unrepairable(parent, format!("could not be listed: {error}"), repair);
            return Vec::new();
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
    children
}

fn unrepairable(path: &Path, reason: String, repair: &mut Repair) {
    let item = format!("{}: {reason}; {REMEDY}", path.display());
    if !repair.unrepairable.contains(&item) {
        repair.unrepairable.push(item);
    }
}

fn repair_entry(path: &Path, kind: Kind, repair: &mut Repair) {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return,
        Err(error) => {
            return unrepairable(path, format!("could not be inspected: {error}"), repair)
        }
    };
    if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return unrepairable(
            path,
            "is a symlink, junction or mount point, which engram never follows".into(),
            repair,
        );
    }
    match kind {
        Kind::Container if metadata.is_dir() => {
            ensure(path, cortexkit_lease::protect_dir_only, repair)
        }
        Kind::File if metadata.is_file() => ensure(path, cortexkit_lease::protect_file, repair),
        Kind::Tree if metadata.is_dir() => {
            ensure(path, cortexkit_lease::protect_dir_only, repair);
            let entries = match std::fs::read_dir(path) {
                Ok(entries) => entries,
                Err(error) => {
                    return unrepairable(path, format!("could not be listed: {error}"), repair)
                }
            };
            for entry in entries {
                match entry {
                    Ok(entry) => repair_entry(&entry.path(), Kind::Tree, repair),
                    Err(error) => {
                        unrepairable(path, format!("could not be listed: {error}"), repair)
                    }
                }
            }
        }
        Kind::Tree if metadata.is_file() => ensure(path, cortexkit_lease::protect_file, repair),
        Kind::Container => unrepairable(path, "is not a directory".into(), repair),
        Kind::File => unrepairable(path, "is not a regular file".into(), repair),
        Kind::Tree => unrepairable(path, "is not a regular file or directory".into(), repair),
    }
}

/// Reapply owner-only permissions only where verification fails, so the
/// changed list names exactly the paths that were widened.
fn ensure(path: &Path, protect: fn(&Path) -> std::io::Result<()>, repair: &mut Repair) {
    if cortexkit_lease::verify_private(path).is_ok() {
        return;
    }
    match protect(path)
        .map_err(|error| error.to_string())
        .and_then(|()| cortexkit_lease::verify_private(path).map_err(|error| error.to_string()))
    {
        Ok(()) => repair.changed.push(path.to_path_buf()),
        Err(error) => unrepairable(
            path,
            format!("could not be made owner-only: {error}"),
            repair,
        ),
    }
}

// Windows-only: owner-only here means a protected DACL naming only the current
// user, which Unix expresses with the mode bits the tests above check.
// The test fixtures below start Windows helper programs, so they leave the
// shipped source and sit in their own file under `tests/`, where they read as
// what they are and no shipped-binary scan has to reason about them. They are
// included here so the tests can still be written next to the code they cover.
#[cfg(all(test, windows))]
#[path = "../tests/private_data_windows.rs"]
pub(crate) mod windowstests;
