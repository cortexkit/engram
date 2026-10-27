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

// The Windows tests drive a PowerShell child that holds a file open, `icacls`
// and `subst`: helper programs that a shipped binary never contains, so the
// file sits under `src/tests/`, which the shipped-source scan skips.
#[cfg(windows)]
mod windows {
    include!("tests/restore_install_windows.rs");
}
