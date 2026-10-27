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

// Windows-only: owner-only here means a protected DACL naming only the current
// user, which Unix expresses with the mode bits the tests above check.
#[cfg(all(test, windows))]
pub(crate) mod windows_tests {
    use super::*;
    use cortexkit_lease::test_support::{grant_everyone, read_acl};

    pub(crate) fn unique_dir(label: &str) -> PathBuf {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "engram-private-{label}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Join a `/`-separated relative path one component at a time, so the
    /// result uses native separators in displayed text and command lines.
    pub(crate) fn at(base: &Path, relative: &str) -> PathBuf {
        relative
            .split('/')
            .fold(base.to_path_buf(), |path, component| path.join(component))
    }

    /// Start a Windows program with the variables it needs to run at all, and
    /// nothing else. An empty environment leaves the Windows host without a
    /// system root or a search path, so `powershell` cannot load its own
    /// library and `icacls` cannot be found. None of these variables is a
    /// secret; the path under test is passed as an argument instead. Call it
    /// after the call's own `env_clear()`, so the scan that checks every
    /// child's statement still sees that step.
    pub(crate) fn keep_windows_runtime_environment(command: &mut std::process::Command) {
        const KEEP: [&str; 16] = [
            "PATH",
            "PATHEXT",
            "SystemRoot",
            "SystemDrive",
            "WINDIR",
            "COMSPEC",
            "TEMP",
            "TMP",
            "USERPROFILE",
            "APPDATA",
            "LOCALAPPDATA",
            "PROGRAMDATA",
            "PSModulePath",
            "NUMBER_OF_PROCESSORS",
            "PROCESSOR_ARCHITECTURE",
            "PROGRAMFILES",
        ];
        for (name, value) in std::env::vars_os() {
            let name = name.to_string_lossy();
            if KEEP.iter().any(|keep| name.eq_ignore_ascii_case(keep)) {
                // A variable from the list above, read from this process; the
                // path under test arrives as an argument or a later variable.
                command.env(&*name, value);
            }
        }
    }

    fn icacls(path: &Path, grant: &str) {
        let mut command = std::process::Command::new("icacls");
        command.env_clear();
        command.arg(path);
        keep_windows_runtime_environment(&mut command);
        let output = command.args(["/grant", grant]).output().unwrap();
        assert!(
            output.status.success(),
            "icacls {} /grant {grant}: {}",
            path.display(),
            String::from_utf8_lossy(&output.stdout)
        );
    }

    /// Grant BUILTIN\Users read on one object.
    pub(crate) fn grant_users_read(path: &Path) {
        icacls(path, "*S-1-5-32-545:(R)");
    }

    /// Grant BUILTIN\Users read on a directory and everything created in it.
    pub(crate) fn grant_users_read_inherited(dir: &Path) {
        icacls(dir, "*S-1-5-32-545:(OI)(CI)(R)");
    }

    /// Replace an object's DACL with a protected null DACL, which grants
    /// everyone full access. The module forbids unsafe code, so the Win32
    /// call runs in PowerShell; .NET's ACL classes would rewrite a null DACL
    /// into an explicit Everyone entry instead.
    pub(crate) fn set_null_dacl(path: &Path) {
        const SCRIPT: &str = r#"Add-Type -TypeDefinition 'using System; using System.Runtime.InteropServices; public static class EngramNullDacl { [DllImport("advapi32.dll", CharSet = CharSet.Unicode)] public static extern uint SetNamedSecurityInfoW(string name, int type, int information, IntPtr owner, IntPtr group, IntPtr dacl, IntPtr sacl); }'; exit [EngramNullDacl]::SetNamedSecurityInfoW($env:ENGRAM_NULL_DACL_PATH, 1, 0x80000004, [IntPtr]::Zero, [IntPtr]::Zero, [IntPtr]::Zero, [IntPtr]::Zero)"#;
        let mut command = std::process::Command::new("powershell");
        command.env_clear();
        command.args(["-NoProfile", "-NonInteractive", "-Command", SCRIPT]);
        keep_windows_runtime_environment(&mut command);
        let output = command.env("ENGRAM_NULL_DACL_PATH", path).output().unwrap();
        assert!(
            output.status.success(),
            "set a null DACL on {}: {:?} {}",
            path.display(),
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
    }

    /// Create a directory junction; unlike a symlink it needs no privilege.
    pub(crate) fn junction(link: &Path, target: &Path) {
        let mut command = std::process::Command::new("cmd");
        command.env_clear();
        command.args(["/C", "mklink", "/J"]);
        keep_windows_runtime_environment(&mut command);
        let output = command.arg(link).arg(target).output().unwrap();
        assert!(
            output.status.success(),
            "mklink /J {}: {}",
            link.display(),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    fn private(path: &Path) -> bool {
        cortexkit_lease::verify_private(path).is_ok()
    }

    #[test]
    fn repair_narrows_widened_inventory_reports_each_path_and_keeps_originals() {
        let data = unique_dir("repair");
        let scratch_parent = unique_dir("repair-target");
        let scratch = scratch_parent.join(".target.engram-restore-run");
        for dir in [
            at(&data, "staging/generation"),
            at(&data, "staging/restore-unit/run/participant-0"),
            at(&data, "restore/run/undo/configs_tree"),
            at(&data, "restore-backups/run/configs_tree"),
            data.join("records"),
            data.join("session-read-cache"),
            at(&scratch, "restore-backups/configs_tree"),
        ] {
            std::fs::create_dir_all(dir).unwrap();
        }
        for file in [
            data.join("keystore.json"),
            at(&data, "records/row.json"),
            at(&data, "session-read-cache/object"),
            at(&data, "staging/restore-unit/run/participant-0/payload"),
        ] {
            std::fs::write(file, b"engram-authored").unwrap();
        }
        let originals = [
            at(&data, "restore/run/undo/configs_tree/original"),
            at(&data, "restore-backups/run/configs_tree/original"),
            at(&scratch, "restore-backups/configs_tree/original"),
        ];
        for original in &originals {
            std::fs::write(original, b"the user's original").unwrap();
        }
        // An older engram left every location readable by Users.
        grant_users_read_inherited(&data);
        grant_users_read_inherited(&scratch_parent);
        for original in &originals {
            grant_users_read(original);
        }
        let original_acls = originals
            .iter()
            .chain([
                &at(&data, "restore/run/undo/configs_tree"),
                &at(&data, "restore-backups/run/configs_tree"),
                &at(&scratch, "restore-backups/configs_tree"),
            ])
            .map(|path| (path.clone(), read_acl(path)))
            .collect::<Vec<_>>();

        let repair = repair_inventory(&data, std::slice::from_ref(&scratch)).unwrap();
        assert!(repair.unrepairable.is_empty(), "{:?}", repair.unrepairable);
        let mut expected = vec![
            data.clone(),
            data.join("keystore.json"),
            data.join("records"),
            at(&data, "records/row.json"),
            data.join("restore"),
            at(&data, "restore/run"),
            data.join("restore-backups"),
            at(&data, "restore-backups/run"),
            data.join("session-read-cache"),
            at(&data, "session-read-cache/object"),
            data.join("staging"),
            at(&data, "staging/generation"),
            at(&data, "staging/restore-unit"),
            at(&data, "staging/restore-unit/run"),
            at(&data, "staging/restore-unit/run/participant-0"),
            at(&data, "staging/restore-unit/run/participant-0/payload"),
            scratch.clone(),
            scratch.join("restore-backups"),
        ];
        expected.sort();
        assert_eq!(repair.changed, expected);
        for path in &expected {
            assert!(private(path), "{} must be owner-only", path.display());
        }
        for (path, acl) in &original_acls {
            assert_eq!(
                &read_acl(path),
                acl,
                "{} is a moved-aside original and keeps its own DACL",
                path.display()
            );
        }
        let again = repair_inventory(&data, std::slice::from_ref(&scratch)).unwrap();
        assert!(again.changed.is_empty(), "{:?}", again.changed);
        assert!(again.unrepairable.is_empty(), "{:?}", again.unrepairable);
        std::fs::remove_dir_all(data).unwrap();
        std::fs::remove_dir_all(scratch_parent).unwrap();
    }

    #[test]
    fn junctions_in_verified_trees_are_refused_and_never_followed() {
        let data = unique_dir("junction");
        let external = unique_dir("junction-external");
        std::fs::write(external.join("outside"), b"another program's file").unwrap();
        grant_everyone(&external);
        let external_acls = [read_acl(&external), read_acl(&external.join("outside"))];
        let handoff = at(&data, "staging/restore-unit/run");
        engram_core::private_fs::create_dir_all(&handoff).unwrap();
        engram_core::private_fs::write(handoff.join("payload"), b"private").unwrap();
        crate::private_data::verify_private_tree(&handoff).unwrap();
        let links = [
            data.join("linked-container"),
            at(&data, "staging/linked-run"),
            data.join("records"),
            handoff.join("linked"),
        ];
        for link in &links {
            junction(link, &external);
        }

        let repair = repair_inventory(&data, &[]).unwrap();
        for link in &links {
            assert!(
                repair
                    .unrepairable
                    .iter()
                    .any(|item| item.starts_with(&format!("{}: ", link.display()))
                        && item.contains("junction")),
                "{} must be reported: {:?}",
                link.display(),
                repair.unrepairable
            );
        }
        assert_eq!(
            [read_acl(&external), read_acl(&external.join("outside")),],
            external_acls,
            "repair must not follow a junction to change another directory"
        );
        let refusal = crate::private_data::verify_private_tree(&handoff).unwrap_err();
        assert!(
            refusal.contains(&handoff.join("linked").display().to_string()),
            "{refusal}"
        );
        assert_eq!(
            std::fs::read(external.join("outside")).unwrap(),
            b"another program's file"
        );
        for link in &links {
            std::fs::remove_dir(link).unwrap();
        }
        std::fs::remove_dir_all(data).unwrap();
        std::fs::remove_dir_all(external).unwrap();
    }

    #[test]
    fn private_tree_verification_refuses_widened_entries_and_special_permissions() {
        let root = unique_dir("tree");
        let tree = root.join("handoff");
        engram_core::private_fs::create_dir_all(tree.join("nested")).unwrap();
        engram_core::private_fs::write(at(&tree, "nested/file"), b"private").unwrap();
        verify_private_tree(&tree).unwrap();

        grant_users_read(&at(&tree, "nested/file"));
        let refusal = verify_private_tree(&tree).unwrap_err();
        assert!(
            refusal.contains(&at(&tree, "nested/file").display().to_string()),
            "{refusal}"
        );
        std::fs::remove_file(at(&tree, "nested/file")).unwrap();
        verify_private_tree(&tree).unwrap();

        set_null_dacl(&tree.join("nested"));
        let refusal = verify_private_tree(&tree).unwrap_err();
        assert!(refusal.contains("null DACL"), "{refusal}");
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn module_inventory_is_owner_only_from_creation_under_a_readable_parent() {
        let parent = unique_dir("creation");
        grant_users_read_inherited(&parent);
        let data = parent.join("data");
        let keystore = crate::keystore::KeystoreFile::new(&data);
        let temporary = keystore.write_temp_for_test(b"secret");
        let cache_root = data.join("session-read-cache");
        crate::session::read_cache::ReadCache::new(cache_root.clone(), [1; 16], [2; 16])
            .put([3; 16], b"ciphertext")
            .unwrap();
        let cached = std::fs::read_dir(&cache_root)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect::<Vec<_>>();
        assert_eq!(cached.len(), 1);
        for path in [&data, &cache_root, &temporary, &cached[0]] {
            assert!(private(path), "{} must be owner-only", path.display());
            assert!(
                read_acl(path)
                    .aces
                    .iter()
                    .all(|ace| ace.sid == cortexkit_lease::test_support::current_user_sid()),
                "{} must grant only its owner",
                path.display()
            );
        }
        // The owner keeps ordinary read and write access.
        std::fs::write(&cached[0], b"rewritten").unwrap();
        assert_eq!(std::fs::read(&cached[0]).unwrap(), b"rewritten");
        std::fs::remove_dir_all(parent).unwrap();
    }
}
