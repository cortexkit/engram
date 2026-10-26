//! Upgrade the permission boundaries of data written by older engram versions.
use std::path::{Path, PathBuf};

/// What startup repair changed, and what it could not make owner-only.
#[derive(Debug, Default)]
pub struct Repair {
    /// Locations whose permissions repair narrowed, sorted.
    pub changed: Vec<PathBuf>,
    /// Locations left readable beyond their owner. Each item names the path,
    /// the reason and the remedy.
    pub unrepairable: Vec<String>,
}

/// Narrow the private-data inventory left by older engram versions.
///
/// Unix tightens directory modes (see `tighten_directories`); a failure there
/// is returned as an error and only costs one layer of defence, because every
/// file inside is created 0600. Windows reapplies owner-only DACLs to the same
/// containers, to the target-local restore scratch roots named by the restore
/// journal (`scratch_roots`) and the fallback backup directories inside them,
/// and to the engram-authored keystore, records, read cache and restore-unit
/// handoff trees. Windows reports what it cannot repair instead of failing,
/// so the caller can refuse to serve secrets from that data directory.
pub fn repair_inventory(data: &Path, scratch_roots: &[PathBuf]) -> std::io::Result<Repair> {
    #[cfg(windows)]
    {
        Ok(windows::repair(data, scratch_roots))
    }
    #[cfg(not(windows))]
    {
        let _ = scratch_roots;
        Ok(Repair {
            changed: tighten_directories(data)?,
            unrepairable: Vec::new(),
        })
    }
}

/// Refuse a keystore file that is not owner-only, is a link or reparse point,
/// or is not a regular file. The error names the path and the remedy.
#[cfg(windows)]
pub fn verify_private_file(path: &Path) -> Result<(), String> {
    windows::verify_entry(path, windows::Expect::File).map(|_| ())
}

/// Refuse a private tree unless every entry in it is owner-only and is a
/// regular file or directory. Reparse points are refused without following.
#[cfg(windows)]
pub fn verify_private_tree(root: &Path) -> Result<(), String> {
    let mut stack = vec![root.to_path_buf()];
    while let Some(path) = stack.pop() {
        if windows::verify_entry(&path, windows::Expect::Any)? {
            for entry in std::fs::read_dir(&path)
                .map_err(|error| format!("inspect private tree {}: {error}", path.display()))?
            {
                stack.push(
                    entry
                        .map_err(|error| {
                            format!("inspect private tree {}: {error}", path.display())
                        })?
                        .path(),
                );
            }
        }
    }
    Ok(())
}

#[cfg(windows)]
mod windows {
    use super::Repair;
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
                    !metadata.is_dir()
                        || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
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
                Err(error) => {
                    unrepairable(&path, format!("could not be inspected: {error}"), repair)
                }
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
}

/// Restrict the data root, every directory directly inside it, and the per-run
/// directories inside the staging, restore-work and backup containers. Restored
/// contents below those keep their own modes. Symlinks are not followed because
/// their targets may belong to another module.
#[cfg(not(windows))]
pub fn tighten_directories(data: &Path) -> std::io::Result<Vec<PathBuf>> {
    let mut tightened = Vec::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fn tighten(path: &Path, changed: &mut Vec<PathBuf>) -> std::io::Result<()> {
            let metadata = match std::fs::symlink_metadata(path) {
                Ok(metadata) => metadata,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
                Err(error) => return Err(error),
            };
            if metadata.is_dir() && metadata.permissions().mode() & 0o077 != 0 {
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
                changed.push(path.to_path_buf());
            }
            Ok(())
        }
        tighten(data, &mut tightened)?;
        if std::fs::symlink_metadata(data).is_ok_and(|metadata| metadata.is_dir()) {
            for child in std::fs::read_dir(data)? {
                tighten(&child?.path(), &mut tightened)?;
            }
        }
        for name in [
            "staging",
            "restore",
            "restore-backups",
            "restore-unconsented",
        ] {
            let root = data.join(name);
            let metadata = match std::fs::symlink_metadata(&root) {
                Ok(metadata) => metadata,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error),
            };
            if !metadata.is_dir() {
                continue;
            }
            for child in std::fs::read_dir(root)? {
                tighten(&child?.path(), &mut tightened)?;
            }
        }
    }
    #[cfg(not(unix))]
    let _ = data;
    tightened.sort();
    Ok(tightened)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn startup_tightening_is_idempotent_and_preserves_parked_modes() {
        let root = std::env::temp_dir().join(format!("engram-tighten-{}", std::process::id()));
        let parked = root.join("restore-backups/run/module");
        std::fs::create_dir_all(&parked).unwrap();
        std::fs::create_dir_all(root.join("staging/generation")).unwrap();
        std::fs::create_dir_all(root.join("restore/run")).unwrap();
        std::fs::create_dir_all(root.join("page-map-cache")).unwrap();
        for path in [
            &root,
            &root.join("staging"),
            &root.join("staging/generation"),
            &root.join("restore"),
            &root.join("restore/run"),
            &root.join("page-map-cache"),
            &root.join("restore-backups"),
            &root.join("restore-backups/run"),
            &parked,
        ] {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let original = parked.join("original");
        std::fs::write(&original, b"original").unwrap();
        std::fs::set_permissions(&original, std::fs::Permissions::from_mode(0o644)).unwrap();
        let unreadable = root.join("staging/unreadable");
        std::fs::create_dir(&unreadable).unwrap();
        std::fs::set_permissions(&unreadable, std::fs::Permissions::from_mode(0o000)).unwrap();
        let changed = tighten_directories(&root).unwrap();
        assert_eq!(changed.len(), 8);
        for path in changed {
            assert_eq!(
                std::fs::metadata(path).unwrap().permissions().mode() & 0o777,
                0o700
            );
        }
        assert!(tighten_directories(&root).unwrap().is_empty());
        assert_eq!(
            std::fs::metadata(parked).unwrap().permissions().mode() & 0o777,
            0o755
        );
        assert_eq!(
            std::fs::metadata(original).unwrap().permissions().mode() & 0o777,
            0o644
        );
        assert_eq!(
            std::fs::metadata(&unreadable).unwrap().permissions().mode() & 0o777,
            0o000
        );
        std::fs::set_permissions(unreadable, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }
}
