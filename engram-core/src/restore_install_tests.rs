use super::{tests::*, *};

#[test]
fn rollback_failures_preserve_original_and_recovery_converges() {
    for fail_removal in [false, true] {
        let work = tempdir(if fail_removal {
            "rollback-remove-fault"
        } else {
            "rollback-rename-fault"
        });
        let live = work.join("live");
        fs::create_dir_all(live.join("nested")).unwrap();
        fs::write(live.join("nested/original"), b"original").unwrap();
        let (item, object) = item_for("new", b"replacement", [31; 16]);
        let source = MemSource(std::collections::HashMap::from([object]));
        let entries = vec![entry("m", vec![item])];
        let run = RestoreRun {
            work_dir: work.clone(),
            targets: BTreeMap::from([("m".into(), live.clone())]),
            scratch_dirs: BTreeMap::new(),
            source: &source,
            retain_backup_dir: None,
            unconsented_backup_dir: None,
        };
        let mut journal = MemJournal(BTreeMap::new());
        run.prepare(&entries, &mut journal).unwrap();
        let plan = run.plan_entry("m").unwrap();
        let undo = run.undo_root("m").unwrap();
        let original = fs::read(live.join("nested/original")).unwrap();
        let hook_live = live.clone();
        let hook_undo = undo.clone();
        let operations = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let error = run
            .install_entry("m", &plan, &mut journal, &|_| {
                let hook_live = hook_live.clone();
                let hook_undo = hook_undo.clone();
                let operations = operations.clone();
                crate::restore_fs::set_fault(Some(Box::new(
                    move |operation, path, destination| {
                        if path == hook_live || path == hook_undo {
                            operations.borrow_mut().push(operation.to_owned());
                        }
                        if (fail_removal && operation == "remove" && path == hook_live)
                            || (!fail_removal
                                && operation == "rename"
                                && path == hook_undo
                                && destination == Some(hook_live.as_path()))
                        {
                            if fail_removal {
                                // Simulate removal failing after deleting one
                                // replacement file, with the original still in undo.
                                fs::remove_file(path.join("new"))?;
                            }
                            Err(std::io::Error::from_raw_os_error(5))
                        } else {
                            Ok(())
                        }
                    },
                )));
                Err("offline validation rejects replacement".into())
            })
            .unwrap_err();
        crate::restore_fs::set_fault(None);
        assert_eq!(
            *operations.borrow(),
            if fail_removal {
                vec!["remove"]
            } else {
                vec!["remove", "rename"]
            }
        );
        assert!(
            matches!(error, RestoreError::Io(_)),
            "rollback failure must not become target_in_use: {error:?}"
        );
        assert_eq!(journal.0["m"], RestoreState::Installed);
        assert_eq!(fs::read(undo.join("nested/original")).unwrap(), original);
        assert!(!run.temp_root("m").unwrap().exists());
        assert_eq!(live.exists(), fail_removal);
        assert!(!live.join("new").exists());
        let recovered = run.recover(&plan, &mut journal).unwrap();
        assert_eq!(recovered.rolled_back, ["m"]);
        assert_eq!(journal.0["m"], RestoreState::RolledBack);
        assert_eq!(fs::read(live.join("nested/original")).unwrap(), original);
        assert!(!undo.exists());
        fs::remove_dir_all(work).unwrap();
    }
}

#[test]
fn windows_flush_sites_require_writable_handles() {
    // All core client sync sites go through one writer/barrier boundary. The
    // Unix directory handle is deliberately isolated in that platform helper.
    for (name, source) in [
        ("restore", include_str!("restore.rs")),
        ("staging", include_str!("staging.rs")),
        ("capture_db", include_str!("capture_db.rs")),
    ] {
        assert!(
            !source.contains(".sync_all()?"),
            "{name} bypasses the writable-handle helper"
        );
        assert!(
            !source.contains(".sync_all().map_err"),
            "{name} bypasses the writable-handle helper"
        );
    }
    let staging = include_str!("staging.rs");
    let opener = staging
        .split("fn open_staged_object_for_sync")
        .nth(1)
        .unwrap()
        .split("fn fresh_nonce")
        .next()
        .unwrap();
    assert!(opener.contains(".write(true).open(path)"));
    let helper = include_str!("durability.rs");
    assert!(helper.contains("cortexkit_lease::sync_dir(directory)"));
}

/// Start a Windows program with the variables it needs to run at all, and
/// nothing else. An empty environment leaves the Windows host without a system
/// root or a search path, so `powershell.exe` cannot load its own library and
/// `icacls.exe` cannot be found. None of these variables is a secret; the
/// path under test is passed as an argument instead.
#[cfg(windows)]
fn keep_windows_runtime_environment(command: &mut std::process::Command) {
    command.env_clear();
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
            // The value is one of the variables listed above, read from this
            // process; the path under test is passed as an argument instead.
            command.env(&*name, value);
        }
    }
}

// These tests exercise NTFS sharing and security descriptors, which do not
// exist on Unix. The corresponding rollback and volume decisions also run above.
#[cfg(windows)]
mod windows {
    use super::*;
    use cortexkit_lease::test_support::{assert_broad_inherited, grant_everyone, read_acl};
    use std::{
        os::windows::{ffi::OsStrExt, fs::OpenOptionsExt},
        ptr::{null, null_mut},
    };
    use windows_sys::Win32::{
        Foundation::{LocalFree, LUID},
        Security::{Authorization::*, DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION},
        Storage::FileSystem::FILE_READ_DATA,
    };

    struct ChildHolder(std::process::Child);
    impl ChildHolder {
        fn open(path: &Path) -> Self {
            use std::io::BufRead;
            let mut command = std::process::Command::new("powershell.exe");
            command.env_clear();
            command
                .args(["-NoLogo", "-NoProfile", "-NonInteractive", "-Command", "$f=[System.IO.File]::Open($env:ENGRAM_HELD_PATH,'Open','Read','ReadWrite'); [Console]::WriteLine('ready'); [Console]::ReadLine() | Out-Null; $f.Dispose()"]);
            keep_windows_runtime_environment(&mut command);
            command.env("ENGRAM_HELD_PATH", path);
            let mut child = command
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            let mut ready = String::new();
            std::io::BufReader::new(child.stdout.take().unwrap())
                .read_line(&mut ready)
                .unwrap();
            assert_eq!(
                ready.trim(),
                "ready",
                "child must actually hold the conflicting handle"
            );
            Self(child)
        }
    }
    impl Drop for ChildHolder {
        fn drop(&mut self) {
            use std::io::Write;
            self.0.stdin.take().unwrap().write_all(b"\n").unwrap();
            assert!(self.0.wait().unwrap().success());
        }
    }

    fn assert_nonowner_read(path: &Path, permitted: bool) {
        let name: Vec<_> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        let sid_name: Vec<_> = "S-1-5-19".encode_utf16().chain(Some(0)).collect();
        let mut descriptor = null_mut();
        let mut sid = null_mut();
        let mut manager = null_mut();
        let mut context = null_mut();
        // SAFETY: all inputs are terminated, outputs are initialized below and
        // remain live through AuthzAccessCheck. Each allocated object is freed.
        unsafe {
            assert_eq!(
                GetNamedSecurityInfoW(
                    name.as_ptr(),
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION | OWNER_SECURITY_INFORMATION,
                    null_mut(),
                    null_mut(),
                    null_mut(),
                    null_mut(),
                    &mut descriptor
                ),
                0
            );
            assert_ne!(ConvertStringSidToSidW(sid_name.as_ptr(), &mut sid), 0);
            let current = cortexkit_lease::test_support::current_user_sid();
            assert_eq!(
                windows_sys::Win32::Security::EqualSid(sid, current.as_ptr().cast_mut().cast()),
                0,
                "the access-check SID must not be the test account"
            );
            assert_ne!(
                AuthzInitializeResourceManager(
                    AUTHZ_RM_FLAG_NO_AUDIT,
                    None,
                    None,
                    None,
                    null(),
                    &mut manager
                ),
                0
            );
            assert_ne!(
                AuthzInitializeContextFromSid(
                    AUTHZ_SKIP_TOKEN_GROUPS,
                    sid,
                    manager,
                    null(),
                    LUID::default(),
                    null(),
                    &mut context
                ),
                0
            );
            let request = AUTHZ_ACCESS_REQUEST {
                DesiredAccess: FILE_READ_DATA,
                ..Default::default()
            };
            let mut granted = 0;
            let mut error = 0;
            let mut reply = AUTHZ_ACCESS_REPLY {
                ResultListLength: 1,
                GrantedAccessMask: &mut granted,
                Error: &mut error,
                ..Default::default()
            };
            assert_ne!(
                AuthzAccessCheck(
                    0,
                    context,
                    &request,
                    null_mut(),
                    descriptor,
                    null(),
                    0,
                    &mut reply,
                    null_mut()
                ),
                0
            );
            AuthzFreeContext(context);
            AuthzFreeResourceManager(manager);
            LocalFree(sid);
            LocalFree(descriptor);
            assert_eq!(
                granted & FILE_READ_DATA,
                if permitted { FILE_READ_DATA } else { 0 },
                "nonowner read access for {}",
                path.display()
            );
            assert_eq!(error, if permitted { 0 } else { 5 });
        }
    }

    fn deny_delete(path: &Path, inherited: bool) {
        use windows_sys::Win32::Storage::FileSystem::{DELETE, FILE_DELETE_CHILD};
        deny_access(
            path,
            inherited,
            if inherited {
                DELETE | FILE_DELETE_CHILD
            } else {
                DELETE
            },
        );
        if !inherited {
            // NTFS can also authorize deletion through the parent directory.
            // Deny that alternate grant so the entry's DELETE denial is effective.
            deny_access(path.parent().unwrap(), false, FILE_DELETE_CHILD);
        }
    }

    fn deny_access(path: &Path, inherited: bool, mask: u32) {
        use windows_sys::Win32::Security::{ACL, CONTAINER_INHERIT_ACE, OBJECT_INHERIT_ACE};
        let name: Vec<_> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        let mut sid = cortexkit_lease::test_support::current_user_sid();
        let entry = EXPLICIT_ACCESS_W {
            grfAccessPermissions: mask,
            grfAccessMode: DENY_ACCESS,
            grfInheritance: if inherited {
                CONTAINER_INHERIT_ACE | OBJECT_INHERIT_ACE
            } else {
                0
            },
            Trustee: TRUSTEE_W {
                TrusteeForm: TRUSTEE_IS_SID,
                TrusteeType: TRUSTEE_IS_USER,
                ptstrName: sid.as_mut_ptr().cast(),
                ..Default::default()
            },
        };
        let mut original: *mut ACL = null_mut();
        let mut descriptor = null_mut();
        let mut replacement = null_mut();
        // SAFETY: The terminated path and SID outlive the calls. The old ACL
        // belongs to descriptor; SetEntriesInAcl allocates a separate copy, and
        // SetNamedSecurityInfo copies it before both allocations are freed.
        unsafe {
            assert_eq!(
                GetNamedSecurityInfoW(
                    name.as_ptr(),
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION,
                    null_mut(),
                    null_mut(),
                    &mut original,
                    null_mut(),
                    &mut descriptor
                ),
                0
            );
            assert_eq!(SetEntriesInAclW(1, &entry, original, &mut replacement), 0);
            assert_eq!(
                SetNamedSecurityInfoW(
                    name.as_ptr(),
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION,
                    null_mut(),
                    null_mut(),
                    replacement,
                    null()
                ),
                0
            );
            LocalFree(replacement.cast());
            LocalFree(descriptor);
        }
    }

    #[test]
    fn prepared_payload_denies_nonowner_in_both_scratch_layouts() {
        for target_local in [false, true] {
            let base = tempdir("private-native");
            grant_everyone(&base);
            // Prove the access checker can grant this exact SID before testing
            // its denial on reconstructed descendants of the broad parent.
            let mut command = std::process::Command::new("icacls.exe");
            command.env_clear();
            command.arg(&base);
            keep_windows_runtime_environment(&mut command);
            let grant = command
                .args(["/grant", "*S-1-5-19:(OI)(CI)R"])
                .output()
                .unwrap();
            assert!(
                grant.status.success(),
                "{}",
                String::from_utf8_lossy(&grant.stderr)
            );
            assert_nonowner_read(&base, true);
            let (item, object) = item_for("a/b/file", b"plaintext", [32; 16]);
            let source = MemSource(std::collections::HashMap::from([object]));
            let scratch = base.join("target-scratch");
            let run = RestoreRun {
                work_dir: base.join("store/restore/run"),
                targets: BTreeMap::from([("m".into(), base.join("live"))]),
                scratch_dirs: if target_local {
                    BTreeMap::from([("m".into(), scratch)])
                } else {
                    BTreeMap::new()
                },
                source: &source,
                retain_backup_dir: None,
                unconsented_backup_dir: None,
            };
            let mut journal = MemJournal(BTreeMap::new());
            run.prepare(&[entry("m", vec![item])], &mut journal)
                .unwrap();
            let root = run.temp_root("m").unwrap();
            for path in [
                &root,
                &root.join("a"),
                &root.join("a/b"),
                &root.join("a/b/file"),
            ] {
                let acl = read_acl(path);
                assert!(acl
                    .aces
                    .iter()
                    .all(|ace| ace.sid == cortexkit_lease::test_support::current_user_sid()));
                assert_nonowner_read(path, false);
            }
            assert_eq!(fs::read(root.join("a/b/file")).unwrap(), b"plaintext");
            fs::write(root.join("a/b/file"), b"owner can write").unwrap();
            fs::remove_dir_all(base).unwrap();
        }
    }

    #[test]
    fn reconstructed_payload_inherits_but_original_dacl_survives_retention_and_rollback() {
        let base = tempdir("acl-transitions");
        grant_everyone(&base);
        let live = base.join("live");
        fs::create_dir_all(&live).unwrap();
        fs::write(live.join("original"), b"original").unwrap();
        let original_root_acl = read_acl(&live);
        let original_acl = read_acl(&live.join("original"));
        let (item, object) = item_for("a/b/file", b"new", [33; 16]);
        let source = MemSource(std::collections::HashMap::from([object]));
        let run = RestoreRun {
            work_dir: base.join("scratch"),
            targets: BTreeMap::from([("m".into(), live.clone())]),
            scratch_dirs: BTreeMap::new(),
            source: &source,
            retain_backup_dir: Some(base.join("backups")),
            unconsented_backup_dir: None,
        };
        let entries = [entry("m", vec![item])];
        let mut journal = MemJournal(BTreeMap::new());
        run.prepare(&entries, &mut journal).unwrap();
        let plan = run.plan_entry("m").unwrap();
        run.install_entry("m", &plan, &mut journal, &|_| {
            assert_broad_inherited(&live.join("a/b/file"));
            assert_eq!(read_acl(&run.undo_root("m").unwrap()), original_root_acl);
            assert_eq!(
                read_acl(&run.undo_root("m").unwrap().join("original")),
                original_acl
            );
            Err("rollback".into())
        })
        .unwrap_err();
        assert_eq!(read_acl(&live.join("original")), original_acl);
        assert_eq!(read_acl(&live), original_root_acl);
        run.prepare(&entries, &mut journal).unwrap();
        let plan = run.plan_entry("m").unwrap();
        run.install_entry("m", &plan, &mut journal, &|_| Ok(()))
            .unwrap();
        assert_broad_inherited(&live.join("a/b/file"));
        assert_eq!(read_acl(&base.join("backups/m/original")), original_acl);
        assert_eq!(read_acl(&base.join("backups/m")), original_root_acl);
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn exclusive_descendant_handle_refuses_and_retry_reuses_prepared() {
        let base = tempdir("probe-native");
        let live = base.join("live");
        fs::create_dir_all(live.join("a/b")).unwrap();
        let held = live.join("a/b/original");
        fs::write(&held, b"original").unwrap();
        let (item, object) = item_for("new", b"new", [34; 16]);
        let source = MemSource(std::collections::HashMap::from([object]));
        let run = RestoreRun {
            work_dir: base.join("scratch"),
            targets: BTreeMap::from([("m".into(), live.clone())]),
            scratch_dirs: BTreeMap::new(),
            source: &source,
            retain_backup_dir: None,
            unconsented_backup_dir: None,
        };
        let entries = [entry("m", vec![item])];
        let mut journal = MemJournal(BTreeMap::new());
        run.prepare(&entries, &mut journal).unwrap();
        let plan = run.plan_entry("m").unwrap();
        let handle = ChildHolder::open(&held);
        let refusal = run
            .install_entry("m", &plan, &mut journal, &|_| Ok(()))
            .unwrap_err();
        assert!(matches!(refusal, RestoreError::TargetInUse { path, .. } if path == live));
        assert_eq!(journal.0["m"], RestoreState::Prepared);
        assert_eq!(fs::read(&held).unwrap(), b"original");
        assert!(!run.undo_root("m").unwrap().exists());
        assert_eq!(
            fs::read(run.temp_root("m").unwrap().join("new")).unwrap(),
            b"new"
        );
        drop(handle);
        let plan = run.plan_entry("m").unwrap();
        run.install_entry("m", &plan, &mut journal, &|_| Ok(()))
            .unwrap();
        assert_eq!(fs::read(live.join("new")).unwrap(), b"new");
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn handle_opened_after_probe_rolls_back_before_target_in_use() {
        let base = tempdir("swap-handle-native");
        let live = base.join("live");
        fs::create_dir_all(live.join("a/b")).unwrap();
        let held = live.join("a/b/original");
        fs::write(&held, b"original").unwrap();
        let (item, object) = item_for("new", b"new", [35; 16]);
        let source = MemSource(std::collections::HashMap::from([object]));
        let run = RestoreRun {
            work_dir: base.join("scratch"),
            targets: BTreeMap::from([("m".into(), live.clone())]),
            scratch_dirs: BTreeMap::new(),
            source: &source,
            retain_backup_dir: None,
            unconsented_backup_dir: None,
        };
        let mut journal = MemJournal(BTreeMap::new());
        run.prepare(&[entry("m", vec![item])], &mut journal)
            .unwrap();
        let plan = run.plan_entry("m").unwrap();
        let handle = std::cell::RefCell::new(None);
        let error = run
            .install_entry_with_handoff(
                "m",
                &plan,
                &mut journal,
                || {
                    *handle.borrow_mut() = Some(
                        fs::OpenOptions::new()
                            .read(true)
                            .share_mode(3)
                            .open(&held)
                            .unwrap(),
                    );
                },
                &|_| Ok(()),
            )
            .unwrap_err();
        assert!(matches!(error, RestoreError::TargetInUse { path, .. } if path == live));
        assert_eq!(journal.0["m"], RestoreState::RolledBack);
        assert_eq!(fs::read(&held).unwrap(), b"original");
        assert!(!run.undo_root("m").unwrap().exists());
        assert!(run.temp_root("m").unwrap().exists());
        drop(handle);
        run.install_entry("m", &plan, &mut journal, &|_| Ok(()))
            .unwrap();
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn probe_requires_no_sharing_even_for_a_delete_sharing_reader() {
        let base = tempdir("probe-share-delete");
        let held = base.join("held");
        fs::write(&held, b"original").unwrap();
        let handle = fs::OpenOptions::new()
            .read(true)
            .share_mode(7)
            .open(&held)
            .unwrap();
        let (path, error) = crate::restore_windows::probe(&base).unwrap_err();
        assert_eq!(path, held);
        assert_eq!(error.raw_os_error(), Some(32));
        drop(handle);
        crate::restore_windows::probe(&base).unwrap();
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn junction_probe_never_opens_an_external_descendant() {
        let base = tempdir("probe-junction");
        let live = base.join("live");
        let outside = base.join("outside");
        fs::create_dir_all(&live).unwrap();
        fs::create_dir_all(&outside).unwrap();
        let held = outside.join("held");
        fs::write(&held, b"untouched").unwrap();
        let handle = fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&held)
            .unwrap();
        let mut command = std::process::Command::new("cmd.exe");
        command.env_clear();
        command
            .args(["/D", "/C", "mklink", "/J"])
            .arg(live.join("junction"))
            .arg(&outside);
        keep_windows_runtime_environment(&mut command);
        let output = command.output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let directory_handle = fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .custom_flags(windows_sys::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS)
            .open(&outside)
            .unwrap();
        crate::restore_windows::probe(&live).unwrap();
        let (item, object) = item_for("new", b"new", [36; 16]);
        let source = MemSource(std::collections::HashMap::from([object]));
        let run = RestoreRun {
            work_dir: base.join("scratch"),
            targets: BTreeMap::from([("m".into(), live.clone())]),
            scratch_dirs: BTreeMap::new(),
            source: &source,
            retain_backup_dir: None,
            unconsented_backup_dir: None,
        };
        let mut journal = MemJournal(BTreeMap::new());
        run.prepare(&[entry("m", vec![item])], &mut journal)
            .unwrap();
        let plan = run.plan_entry("m").unwrap();
        run.install_entry("m", &plan, &mut journal, &|_| Ok(()))
            .unwrap();
        drop(handle);
        drop(directory_handle);
        assert_eq!(fs::read(&held).unwrap(), b"untouched");
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn deny_delete_is_permission_failure_not_target_in_use() {
        let base = tempdir("probe-deny-delete");
        let live = base.join("live");
        fs::create_dir_all(live.join("a/b")).unwrap();
        let denied = live.join("a/b/original");
        fs::write(&denied, b"original").unwrap();
        let (item, object) = item_for("new", b"new", [37; 16]);
        let source = MemSource(std::collections::HashMap::from([object]));
        let run = RestoreRun {
            work_dir: base.join("scratch"),
            targets: BTreeMap::from([("m".into(), live.clone())]),
            scratch_dirs: BTreeMap::new(),
            source: &source,
            retain_backup_dir: None,
            unconsented_backup_dir: None,
        };
        let mut journal = MemJournal(BTreeMap::new());
        run.prepare(&[entry("m", vec![item])], &mut journal)
            .unwrap();
        let plan = run.plan_entry("m").unwrap();
        let whoami =
            PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join("System32/whoami.exe");
        let mut command = std::process::Command::new(whoami);
        command.env_clear();
        keep_windows_runtime_environment(&mut command);
        let user = command.output().unwrap();
        assert!(user.status.success());
        let user = String::from_utf8(user.stdout).unwrap();
        deny_delete(&denied, false);
        assert_eq!(fs::read(&denied).unwrap(), b"original");
        let (denied_path, denied_error) = crate::restore_windows::probe(&live).unwrap_err();
        assert_eq!(denied_path, denied);
        assert_eq!(denied_error.raw_os_error(), Some(5));
        let mut command = std::process::Command::new("icacls.exe");
        command.env_clear();
        command.arg(&denied);
        keep_windows_runtime_environment(&mut command);
        let acl_before = command.output().unwrap();
        assert!(acl_before.status.success());
        let error = run
            .install_entry("m", &plan, &mut journal, &|_| Ok(()))
            .unwrap_err();
        let mut command = std::process::Command::new("icacls.exe");
        command.env_clear();
        command.arg(&denied);
        keep_windows_runtime_environment(&mut command);
        let acl_after = command.output().unwrap();
        assert!(acl_after.status.success());
        assert_eq!(acl_after.stdout, acl_before.stdout);
        let mut command = std::process::Command::new("icacls.exe");
        command.env_clear();
        command.arg(&denied);
        keep_windows_runtime_environment(&mut command);
        let cleanup = command.args(["/remove:d", user.trim()]).output().unwrap();
        assert!(
            cleanup.status.success(),
            "{}",
            String::from_utf8_lossy(&cleanup.stderr)
        );
        assert!(
            matches!(error, RestoreError::TargetRead { path, source } if path == denied && source.raw_os_error() == Some(5))
        );
        assert_eq!(journal.0["m"], RestoreState::Prepared);
        assert_eq!(fs::read(&denied).unwrap(), b"original");
        assert!(!run.undo_root("m").unwrap().exists());
        assert!(run.temp_root("m").unwrap().exists());
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn deny_parent_inherited_delete_is_permission_failure_before_installing() {
        let base = tempdir("probe-deny-parent");
        let parent = base.join("destination-parent");
        let live = parent.join("live");
        fs::create_dir_all(live.join("a/b")).unwrap();
        fs::write(live.join("a/b/original"), b"original").unwrap();
        let (item, object) = item_for("new", b"new", [38; 16]);
        let source = MemSource(std::collections::HashMap::from([object]));
        let run = RestoreRun {
            work_dir: base.join("scratch"),
            targets: BTreeMap::from([("m".into(), live.clone())]),
            scratch_dirs: BTreeMap::new(),
            source: &source,
            retain_backup_dir: None,
            unconsented_backup_dir: None,
        };
        let mut journal = MemJournal(BTreeMap::new());
        run.prepare(&[entry("m", vec![item])], &mut journal)
            .unwrap();
        let plan = run.plan_entry("m").unwrap();
        let whoami =
            PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join("System32/whoami.exe");
        let mut command = std::process::Command::new(whoami);
        command.env_clear();
        keep_windows_runtime_environment(&mut command);
        let user = command.output().unwrap();
        assert!(user.status.success());
        let user = String::from_utf8(user.stdout).unwrap();
        deny_delete(&parent, true);
        assert_eq!(fs::read(live.join("a/b/original")).unwrap(), b"original");
        let error = run
            .install_entry("m", &plan, &mut journal, &|_| Ok(()))
            .unwrap_err();
        let mut command = std::process::Command::new("icacls.exe");
        command.env_clear();
        command.arg(&parent);
        keep_windows_runtime_environment(&mut command);
        let cleanup = command.args(["/remove:d", user.trim()]).output().unwrap();
        assert!(
            cleanup.status.success(),
            "{}",
            String::from_utf8_lossy(&cleanup.stderr)
        );
        assert!(
            matches!(error, RestoreError::TargetRead { path, source } if path == live && source.raw_os_error() == Some(5))
        );
        assert_eq!(journal.0["m"], RestoreState::Prepared);
        assert_eq!(fs::read(live.join("a/b/original")).unwrap(), b"original");
        assert!(!run.undo_root("m").unwrap().exists());
        assert!(run.temp_root("m").unwrap().exists());
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn later_entry_refusal_keeps_private_temps_for_retry() {
        let base = tempdir("probe-multiple-entries");
        let mut objects = std::collections::HashMap::new();
        let mut entries = Vec::new();
        let mut targets = BTreeMap::new();
        for (index, id) in ["first", "second", "third"].into_iter().enumerate() {
            let live = base.join(id);
            fs::create_dir_all(live.join("a/b")).unwrap();
            fs::write(live.join("a/b/original"), id).unwrap();
            let (item, (oid, bytes)) = item_for("new", id.as_bytes(), [40 + index as u8; 16]);
            objects.insert(oid, bytes);
            entries.push(entry(id, vec![item]));
            targets.insert(id.into(), live);
        }
        let source = MemSource(objects);
        let run = RestoreRun {
            work_dir: base.join("scratch"),
            targets,
            scratch_dirs: BTreeMap::new(),
            source: &source,
            retain_backup_dir: None,
            unconsented_backup_dir: None,
        };
        let mut journal = MemJournal(BTreeMap::new());
        run.prepare(&entries, &mut journal).unwrap();
        let plans: BTreeMap<_, _> = ["first", "second", "third"]
            .into_iter()
            .map(|id| (id, run.plan_entry(id).unwrap()))
            .collect();
        run.install_entry("first", &plans["first"], &mut journal, &|_| Ok(()))
            .unwrap();
        let handle = ChildHolder::open(&base.join("second/a/b/original"));
        let error = run
            .install_entry("second", &plans["second"], &mut journal, &|_| Ok(()))
            .unwrap_err();
        assert!(
            matches!(error, RestoreError::TargetInUse { path, .. } if path == base.join("second"))
        );
        assert_eq!(journal.0["first"], RestoreState::Committed);
        for id in ["second", "third"] {
            assert_eq!(journal.0[id], RestoreState::Prepared);
            assert_eq!(
                fs::read(base.join(id).join("a/b/original")).unwrap(),
                id.as_bytes()
            );
            assert!(run.temp_root(id).unwrap().exists());
        }
        assert_eq!(fs::read(base.join("first/new")).unwrap(), b"first");
        drop(handle);
        for id in ["second", "third"] {
            run.install_entry(id, &run.plan_entry(id).unwrap(), &mut journal, &|_| Ok(()))
                .unwrap();
            assert_eq!(fs::read(base.join(id).join("new")).unwrap(), id.as_bytes());
        }
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn private_verification_accepts_only_owner_only_objects() {
        let base = tempdir("private-verification");
        let private = base.join("private");
        crate::private_fs::create_dir_all(&private).unwrap();
        crate::private_fs::verify_private(&private).unwrap();
        grant_everyone(&private);
        assert!(crate::private_fs::verify_private(&private).is_err());
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn private_verification_refuses_unprotected_user_only_dacl() {
        let base = tempdir("private-unprotected-verification");
        let parent = base.join("private-parent");
        crate::private_fs::create_dir_all(&parent).unwrap();
        let child = parent.join("child");
        crate::private_fs::create_dir_all(&child).unwrap();
        crate::private_fs::verify_private(&child).unwrap();
        crate::private_fs::reset_to_inherited(&child, false).unwrap();
        let acl = read_acl(&child);
        assert!(!acl.protected);
        assert!(!acl.aces.is_empty());
        assert!(acl
            .aces
            .iter()
            .all(|ace| ace.sid == cortexkit_lease::test_support::current_user_sid()));
        assert!(
            crate::private_fs::verify_private(&child).is_err(),
            "an unprotected DACL is not an owner-only container guarantee"
        );
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn subst_volume_identity_is_missing_and_backup_placement_falls_back() {
        let base = tempdir("subst-volume");
        let identity = crate::restore_windows::volume_name(&base)
            .unwrap()
            .expect("native NTFS volume GUID");
        fs::create_dir_all(base.join("same-volume")).unwrap();
        assert_eq!(
            crate::restore_windows::volume_name(&base.join("same-volume")).unwrap(),
            Some(identity)
        );
        let mut drive = None;
        for letter in ["Z:", "Y:", "X:", "W:"] {
            if Path::new(&format!("{letter}\\")).exists() {
                continue;
            }
            let mut command = std::process::Command::new("subst.exe");
            command.env_clear();
            command.args([letter]).arg(&base);
            keep_windows_runtime_environment(&mut command);
            let status = command.status().unwrap();
            if status.success() {
                drive = Some(letter);
                break;
            }
        }
        let drive = drive.expect("a free drive letter for the subst fixture");
        struct Unmap(&'static str);
        impl Drop for Unmap {
            fn drop(&mut self) {
                let mut command = std::process::Command::new("subst.exe");
                command.env_clear();
                command.args([self.0, "/D"]);
                keep_windows_runtime_environment(&mut command);
                assert!(command.status().unwrap().success());
            }
        }
        let unmap = Unmap(drive);
        let alias = PathBuf::from(format!("{drive}\\"));
        fs::create_dir_all(alias.join("prepared")).unwrap();
        fs::write(alias.join("prepared/replacement"), b"prepared").unwrap();
        fs::create_dir_all(alias.join("live")).unwrap();
        fs::write(alias.join("live/original"), b"original").unwrap();
        assert_eq!(crate::restore_windows::volume_name(&alias).unwrap(), None);
        let error =
            ensure_same_filesystem(&alias.join("prepared"), &alias.join("live")).unwrap_err();
        assert!(
            matches!(error, RestoreError::ValidationFailed(message) if message.contains("missing volume identity"))
        );
        let source = MemSource(std::collections::HashMap::new());
        let run = RestoreRun {
            work_dir: alias.join("prepared"),
            targets: BTreeMap::new(),
            scratch_dirs: BTreeMap::new(),
            source: &source,
            retain_backup_dir: Some(base.join("backups")),
            unconsented_backup_dir: None,
        };
        assert_eq!(
            run.backup_dir("m", false),
            Some(alias.join("prepared/restore-backups"))
        );
        assert_eq!(fs::read(alias.join("live/original")).unwrap(), b"original");
        assert_eq!(
            fs::read(alias.join("prepared/replacement")).unwrap(),
            b"prepared"
        );
        assert!(!alias.join("prepared/undo").exists());
        drop(unmap);
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn second_volume_refuses_before_any_live_mutation_when_offered() {
        let base = tempdir("second-volume-native");
        let own = crate::restore_windows::volume_name(&base).unwrap().unwrap();
        let second = ('A'..='Z').find_map(|letter| {
            let root = PathBuf::from(format!("{letter}:\\"));
            if !root.exists() {
                return None;
            }
            let identity = crate::restore_windows::volume_name(&root).ok().flatten()?;
            if identity == own {
                return None;
            }
            let directory = root.join(format!("engram-volume-refusal-{}", std::process::id()));
            fs::create_dir(&directory).ok()?;
            Some(directory)
        });
        if let Some(second) = second {
            let prepared = base.join("prepared");
            fs::write(&prepared, b"prepared").unwrap();
            let live = second.join("live");
            let refusal = ensure_same_filesystem(&prepared, &live);
            assert!(
                matches!(refusal, Err(RestoreError::ValidationFailed(message)) if message.contains("share a filesystem"))
            );
            assert_eq!(fs::read(&prepared).unwrap(), b"prepared");
            assert!(!live.exists());
            assert!(!base.join("undo").exists());
            fs::remove_dir(second).unwrap();
            eprintln!("second-volume assertion RAN");
        } else {
            eprintln!(
                "second-volume assertion NOT RUN: runner offers no writable second GUID volume"
            );
        }
        fs::remove_dir_all(base).unwrap();
    }
}
