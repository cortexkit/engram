use super::{tests::*, *};

#[test]
fn file_install_refuses_a_save_at_the_vacated_live_name() {
    for had_original in [true, false] {
        let base = tempdir("file-install-owner-save");
        let live = base.join("tool.sh");
        let id = "repo/2f7265706f/file/746f6f6c2e7368";
        if had_original {
            fs::write(&live, b"original").unwrap();
        }
        let (item, object) = item_for("tool.sh", b"backup bytes", [37; 16]);
        let source = MemSource(std::collections::HashMap::from([object]));
        let run = RestoreRun {
            targets: BTreeMap::from([(id.into(), live.clone())]),
            scratch_dirs: BTreeMap::new(),
            work_dir: base.join("scratch"),
            source: &source,
            retain_backup_dir: Some(base.join("copies")),
            unconsented_backup_dir: None,
        };
        let mut journal = MemJournal::default();
        run.prepare(&[entry(id, vec![item])], &mut journal).unwrap();
        let plan = run.plan_entry(id).unwrap();
        let temp = run.temp_root(id).unwrap();
        let undo = run.undo_root(id).unwrap();
        let hook_live = live.clone();
        let hook_temp = temp.clone();
        crate::restore_fs::set_fault(Some(Box::new(move |operation, from, to| {
            if operation == "rename" && from == hook_temp && to == Some(hook_live.as_path()) {
                assert!(!hook_live.exists());
                fs::write(&hook_live, b"owner's intervening save")?;
            }
            Ok(())
        })));
        let result = run.install_entry(id, &plan, &mut journal, &|_| Ok(()));
        crate::restore_fs::set_fault(None);

        assert_eq!(fs::read(&live).unwrap(), b"owner's intervening save");
        assert!(
            matches!(result, Err(RestoreError::AmbiguousRollback { .. })),
            "{result:?}"
        );
        assert_eq!(journal.0[id], RestoreState::Installing);
        assert_eq!(fs::read(temp).unwrap(), b"backup bytes");
        if had_original {
            assert_eq!(fs::read(undo).unwrap(), b"original");
        }
        assert_eq!(
            run.recover(&plan, &mut journal).unwrap().ambiguous_entries,
            [id]
        );
        assert_eq!(fs::read(live).unwrap(), b"owner's intervening save");
        fs::remove_dir_all(base).unwrap();
    }
}

#[test]
fn putting_the_original_back_does_not_replace_a_new_save() {
    // The original goes back after a refused check, on the second try after a
    // failed one, or at the next start.
    for (failed_tries, stopped_halfway) in [(0, false), (1, false), (0, true)] {
        let base = tempdir("file-rollback-owner-save");
        let live = base.join("tool.sh");
        let id = "repo/2f7265706f/file/746f6f6c2e7368";
        fs::write(&live, b"original").unwrap();
        let (item, object) = item_for("tool.sh", b"backup bytes", [38; 16]);
        let source = MemSource(std::collections::HashMap::from([object]));
        let run = RestoreRun {
            targets: BTreeMap::from([(id.into(), live.clone())]),
            scratch_dirs: BTreeMap::new(),
            work_dir: base.join("scratch"),
            source: &source,
            retain_backup_dir: Some(base.join("copies")),
            unconsented_backup_dir: None,
        };
        let mut journal = MemJournal::default();
        run.prepare(&[entry(id, vec![item])], &mut journal).unwrap();
        let plan = run.plan_entry(id).unwrap();
        let undo = run.undo_root(id).unwrap();
        if stopped_halfway {
            journal.record(id, RestoreState::Installing).unwrap();
            fs::create_dir_all(undo.parent().unwrap()).unwrap();
            fs::rename(&live, &undo).unwrap();
        }
        let (hook_live, hook_undo) = (live.clone(), undo.clone());
        let mut tries = 0;
        crate::restore_fs::set_fault(Some(Box::new(move |operation, from, to| {
            if operation == "rename" && from == hook_undo && to == Some(hook_live.as_path()) {
                tries += 1;
                if tries <= failed_tries {
                    return Err(std::io::Error::from_raw_os_error(5));
                }
                assert!(!hook_live.exists());
                fs::write(&hook_live, b"owner's intervening save")?;
            }
            Ok(())
        })));
        if stopped_halfway {
            let _ = run.recover(&plan, &mut journal);
        } else {
            run.install_entry(id, &plan, &mut journal, &|_| Err("does not open".into()))
                .unwrap_err();
        }
        crate::restore_fs::set_fault(None);

        assert_eq!(fs::read(&live).unwrap(), b"owner's intervening save");
        assert_eq!(fs::read(&undo).unwrap(), b"original");
        fs::remove_dir_all(base).unwrap();
    }
}

#[cfg(unix)]
#[test]
fn a_link_to_an_empty_folder_is_not_an_empty_folder() {
    let base = tempdir("empty-folder-link");
    let (empty, full, link) = (base.join("empty"), base.join("full"), base.join("link"));
    fs::create_dir(&empty).unwrap();
    fs::create_dir_all(full.join("child")).unwrap();
    std::os::unix::fs::symlink(&empty, &link).unwrap();
    assert!(rollback::is_real_empty_dir(&empty));
    assert!(!rollback::is_real_empty_dir(&full));
    assert!(!rollback::is_real_empty_dir(&link));
    fs::remove_dir_all(base).unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn retention_rename_exdev_falls_back_during_install() {
    retention_rename_exdev(false);
}

#[cfg(target_os = "linux")]
#[test]
fn retention_rename_exdev_falls_back_during_recovery() {
    retention_rename_exdev(true);
}

#[cfg(target_os = "linux")]
fn retention_rename_exdev(recovering: bool) {
    let work = tempdir("retention-exdev");
    let live = work.join("live");
    let configured = work.join("configured");
    let scratch = work.join("scratch");
    fs::create_dir(&live).unwrap();
    fs::write(live.join("original"), b"original").unwrap();
    let (item, object) = item_for("new", b"replacement", [38; 16]);
    let source = MemSource(std::collections::HashMap::from([object]));
    let run = RestoreRun {
        work_dir: scratch.clone(),
        targets: BTreeMap::from([("m".into(), live.clone())]),
        scratch_dirs: BTreeMap::new(),
        source: &source,
        retain_backup_dir: Some(configured.clone()),
        unconsented_backup_dir: None,
    };
    let mut journal = MemJournal::default();
    run.prepare(&[entry("m", vec![item])], &mut journal)
        .unwrap();
    let plan = run.plan_entry("m").unwrap();
    let undo = run.undo_root("m").unwrap();
    let fault = |error| {
        let undo = undo.clone();
        let kept = configured.join("m");
        crate::restore_fs::set_fault(Some(Box::new(move |operation, from, to| {
            if operation == "rename" && from == undo && to == Some(kept.as_path()) {
                return Err(std::io::Error::from_raw_os_error(error));
            }
            Ok(())
        })));
    };
    if recovering {
        // Leave the committed undo in place for boot to finish, without
        // sending the first install through the cross-device fallback.
        fault(libc::EACCES);
        let outcome = run.install_entry("m", &plan, &mut journal, &|_| Ok(()));
        crate::restore_fs::set_fault(None);
        assert!(outcome.unwrap().cleanup_error.is_some());
        assert_eq!(fs::read(undo.join("original")).unwrap(), b"original");
        fault(libc::EXDEV);
        let outcome = run.recover(&plan, &mut journal);
        crate::restore_fs::set_fault(None);
        assert!(outcome.unwrap().cleanup_pending.is_empty());
    } else {
        fault(libc::EXDEV);
        let outcome = run.install_entry("m", &plan, &mut journal, &|_| Ok(()));
        crate::restore_fs::set_fault(None);
        let outcome = outcome.unwrap();
        assert!(outcome.cleanup_error.is_none());
        // The reported location is where the copy went, not the configured
        // directory the rename could not reach.
        assert_eq!(
            outcome.pre_restore_copy,
            Some(scratch.join("restore-backups"))
        );
    }
    assert_eq!(journal.0["m"], RestoreState::Committed);
    assert_eq!(fs::read(live.join("new")).unwrap(), b"replacement");
    assert_eq!(
        fs::read(scratch.join("restore-backups/m/original")).unwrap(),
        b"original"
    );
    assert!(!undo.exists());
    assert!(
        !configured.exists(),
        "no empty configured directory is left to name a copy kept elsewhere"
    );
    fs::remove_dir_all(work).unwrap();
}

#[test]
fn failed_initial_rename_rolls_back_only_with_matching_live_preimage() {
    for changed_preimage in [false, true] {
        let work = tempdir("initial-rename-fault");
        let live = work.join("live");
        fs::create_dir_all(&live).unwrap();
        fs::write(live.join("original"), b"original").unwrap();
        let (item, object) = item_for("new", b"replacement", [36; 16]);
        let source = MemSource(std::collections::HashMap::from([object]));
        let run = RestoreRun {
            work_dir: work.clone(),
            targets: BTreeMap::from([("m".into(), live.clone())]),
            scratch_dirs: BTreeMap::new(),
            source: &source,
            retain_backup_dir: None,
            unconsented_backup_dir: None,
        };
        let mut journal = MemJournal::default();
        run.prepare(&[entry("m", vec![item])], &mut journal)
            .unwrap();
        let plan = run.plan_entry("m").unwrap();
        let undo = run.undo_root("m").unwrap();
        let hook_live = live.clone();
        let hook_undo = undo.clone();
        let attempted = std::rc::Rc::new(std::cell::Cell::new(false));
        let observed = attempted.clone();
        crate::restore_fs::set_fault(Some(Box::new(move |operation, path, destination| {
            if operation == "rename"
                && path == hook_live
                && destination == Some(hook_undo.as_path())
            {
                observed.set(true);
                if changed_preimage {
                    fs::write(path.join("original"), b"owner write")?;
                }
                return Err(std::io::Error::other("initial rename refused"));
            }
            Ok(())
        })));
        let result = run.install_entry("m", &plan, &mut journal, &|_| Ok(()));
        crate::restore_fs::set_fault(None);
        let error = result.unwrap_err();
        assert!(attempted.get());
        assert_eq!(
            fs::read(live.join("original")).unwrap(),
            if changed_preimage {
                b"owner write".as_slice()
            } else {
                b"original".as_slice()
            }
        );
        assert!(!live.join("new").exists());
        assert!(!undo.exists());
        // Only a proven rollback discards the decrypted prepared tree; an
        // ambiguous one keeps every tree for recovery.
        assert_eq!(run.temp_root("m").unwrap().exists(), changed_preimage);
        if changed_preimage {
            assert!(
                matches!(error, RestoreError::UndoUnavailable { entry_id, path }
                if entry_id == "m" && path == undo)
            );
            assert_eq!(journal.0["m"], RestoreState::Installing);
            // Missing undo is ambiguous at boot, not a run-wide error.
            assert_eq!(
                run.recover(&plan, &mut journal).unwrap().ambiguous_entries,
                ["m"]
            );
            assert_eq!(fs::read(live.join("original")).unwrap(), b"owner write");
        } else {
            assert!(matches!(error, RestoreError::Io(source)
                if source.to_string() == "initial rename refused"));
            assert_eq!(journal.0["m"], RestoreState::RolledBack);
            // The prepared tree is gone, so the same run cannot install it
            // again; a fresh restore prepares from the backup.
            let retry = run.install_entry("m", &plan, &mut journal, &|_| Ok(()));
            assert!(
                matches!(retry, Err(RestoreError::PreparedContentChanged { .. })),
                "{retry:?}"
            );
            assert_eq!(fs::read(live.join("original")).unwrap(), b"original");
            assert!(!live.join("new").exists());
            assert_eq!(journal.0["m"], RestoreState::RolledBack);
        }
        fs::remove_dir_all(work).unwrap();
    }
}

#[test]
fn rollback_failures_preserve_original_and_recovery_converges() {
    for changed_replacement in [false, true] {
        let work = tempdir(if changed_replacement {
            "rollback-changed-replacement"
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
        let mut journal = MemJournal::default();
        run.prepare(&entries, &mut journal).unwrap();
        let plan = run.plan_entry("m").unwrap();
        let undo = run.undo_root("m").unwrap();
        let original = fs::read(live.join("nested/original")).unwrap();
        let hook_live = live.clone();
        let hook_undo = undo.clone();
        let operations = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let error = run
            .install_entry("m", &plan, &mut journal, &|_| {
                if changed_replacement {
                    fs::write(hook_live.join("new"), b"changed").unwrap();
                }
                let hook_live = hook_live.clone();
                let hook_undo = hook_undo.clone();
                let operations = operations.clone();
                crate::restore_fs::set_fault(Some(Box::new(
                    move |operation, path, destination| {
                        if path == hook_live || path == hook_undo {
                            operations.borrow_mut().push(operation.to_owned());
                        }
                        if operation == "rename"
                            && path == hook_undo
                            && destination == Some(hook_live.as_path())
                        {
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
            if changed_replacement {
                vec![]
            } else {
                // The replacement moves away, and the original is tried twice.
                vec!["rename", "rename", "rename"]
            }
        );
        assert_eq!(journal.0["m"], RestoreState::Installed);
        assert_eq!(fs::read(undo.join("nested/original")).unwrap(), original);
        assert_eq!(run.temp_root("m").unwrap().exists(), !changed_replacement);
        assert_eq!(live.exists(), changed_replacement);
        let recovered = run.recover(&plan, &mut journal).unwrap();
        if changed_replacement {
            assert!(matches!(error, RestoreError::AmbiguousRollback { .. }));
            assert_eq!(fs::read(live.join("new")).unwrap(), b"changed");
            // Boot also leaves undo parked until the operator restores it.
            assert_eq!(recovered.ambiguous_entries, ["m"]);
            assert_eq!(journal.0["m"], RestoreState::Installed);
            assert_eq!(fs::read(undo.join("nested/original")).unwrap(), original);
            fs::rename(&live, work.join("saved-live")).unwrap();
            fs::rename(&undo, &live).unwrap();
            assert_eq!(run.recover(&plan, &mut journal).unwrap().rolled_back, ["m"]);
        } else {
            assert!(
                matches!(error, RestoreError::Io(_)),
                "rollback failure must not become target_in_use: {error:?}"
            );
            // The replacement in temp proves what happened.
            assert_eq!(recovered.rolled_back, ["m"]);
        }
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
        ("staging_barrier", include_str!("staging_barrier.rs")),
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
    let opener = include_str!("staging_barrier.rs")
        .split("fn open_staged_file_for_sync")
        .nth(1)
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
