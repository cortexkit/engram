// Fixtures and tests for the Windows half of `private_data`, included into its
// test module. Several fixtures start Windows helper programs, and they live in
// their own file so that the scan checking every shipped child process clears
// its environment can tell test code from shipped code by where it sits.

use crate::private_data::{repair_inventory, verify_private_tree};
use crate::private_windows::*;
use cortexkit_lease::test_support::{grant_everyone, read_acl};
use std::path::PathBuf;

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
    // A helper program, not shipped code.
    let mut program = std::process::Command::new("icacls");
    program.env_clear();
    program.arg(path);
    keep_windows_runtime_environment(&mut program);
    let output = program.args(["/grant", grant]).output().unwrap();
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
    let mut program = std::process::Command::new("powershell");
    program.env_clear();
    program.args(["-NoProfile", "-NonInteractive", "-Command", SCRIPT]);
    keep_windows_runtime_environment(&mut program);
    let output = program.env("ENGRAM_NULL_DACL_PATH", path).output().unwrap();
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
    let mut program = std::process::Command::new("cmd");
    program.env_clear();
    program.args(["/C", "mklink", "/J"]);
    keep_windows_runtime_environment(&mut program);
    let output = program.arg(link).arg(target).output().unwrap();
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

fn security_descriptor_bytes(path: &Path) -> Vec<u8> {
    let mut program = std::process::Command::new("powershell");
    program.env_clear();
    program.args([
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        "[Convert]::ToBase64String((Get-Acl -LiteralPath $env:ENGRAM_ACL_PATH).GetSecurityDescriptorBinaryForm())",
    ]);
    keep_windows_runtime_environment(&mut program);
    let output = program.env("ENGRAM_ACL_PATH", path).output().unwrap();
    assert!(output.status.success(), "{:?}", output);
    assert!(!output.stdout.is_empty());
    output.stdout
}

#[test]
fn repair_does_not_enumerate_a_refused_staging_root() {
    let data = crate::session::TestDirectory(unique_dir("staging-junction"));
    let outside = crate::session::TestDirectory(unique_dir("staging-junction-target"));
    let child = outside.0.join("foreign-child");
    std::fs::create_dir(&child).unwrap();
    grant_everyone(&child);
    let original = security_descriptor_bytes(&child);
    let staging = data.0.join("staging");
    junction(&staging, &outside.0);

    let repair = repair_inventory(&data.0, &[]).unwrap();
    assert!(repair.unrepairable.iter().any(|entry| {
        entry.starts_with(&format!("{}: ", staging.display())) && entry.contains("junction")
    }));
    assert_eq!(security_descriptor_bytes(&child), original);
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
