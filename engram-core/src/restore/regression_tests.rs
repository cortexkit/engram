use super::tests::{tempdir, MemJournal, MemSource};
use super::*;

fn run<'a>(work: &Path, source: &'a MemSource) -> RestoreRun<'a> {
    RestoreRun {
        work_dir: work.to_path_buf(),
        scratch_dirs: Default::default(),
        targets: BTreeMap::from([
            ("e".into(), work.join("live")),
            ("z".into(), work.join("live-z")),
        ]),
        source,
        retain_backup_dir: None,
        unconsented_backup_dir: None,
    }
}

#[test]
fn journal_failure_before_install_leaves_live_untouched() {
    struct FailJournal;
    impl RestoreJournal for FailJournal {
        fn preparation(&self, _: &str) -> Option<PreparedEntry> {
            Some(PreparedEntry {
                nodes: BTreeMap::from([(
                    "new".into(),
                    PreparedNode {
                        digest: *blake3::hash(b"restored").as_bytes(),
                        bytes: 8,
                        symlink: false,
                    },
                )]),
                original_absent: false,
                ..Default::default()
            })
        }
        fn record_preparation(
            &mut self,
            entry_id: &str,
            state: RestoreState,
            _: PreparedEntry,
        ) -> Result<(), RestoreError> {
            self.record(entry_id, state)
        }
        fn record(&mut self, _: &str, state: RestoreState) -> Result<(), RestoreError> {
            if state == RestoreState::Installing {
                return Err(RestoreError::JournalWrite(std::io::Error::other(
                    "journal unavailable",
                )));
            }
            Ok(())
        }
        fn states(&self) -> BTreeMap<String, RestoreState> {
            BTreeMap::new()
        }
    }
    let work = tempdir("journal-failure");
    let source = MemSource(Default::default());
    let run = run(&work, &source);
    fs::create_dir_all(work.join("live")).unwrap();
    fs::write(work.join("live/old"), b"original").unwrap();
    fs::create_dir_all(work.join("tmp/e")).unwrap();
    fs::write(work.join("tmp/e/new"), b"restored").unwrap();
    let plan = run.plan_entry("e").unwrap();
    assert!(run
        .install_entry("e", &plan, &mut FailJournal, &|_| Ok(()))
        .is_err());
    assert_eq!(fs::read(work.join("live/old")).unwrap(), b"original");
    assert!(!work.join("undo/e").exists());
    fs::remove_dir_all(work).unwrap();
}

#[test]
fn selected_digest_mismatch_removes_partial_file() {
    let root = tempdir("selected-bad-digest");
    let (mut item, object) = super::tests::item_for("f", b"content", [9; 16]);
    item.digest = [99; 32];
    let source = MemSource(std::collections::HashMap::from([object]));
    assert!(materialize_selected(
        &[super::tests::entry("e", vec![item])],
        None,
        &source,
        &root
    )
    .is_err());
    assert!(!root.join("f").exists());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn verification_refuses_conflicting_references_for_one_object_id() {
    let (first, object) = super::tests::item_for("a", b"content", [9; 16]);
    let mut second = first.clone();
    second.path = "b".into();
    let DataRef::Whole { obj } = &mut second.data[0] else {
        unreachable!()
    };
    obj.digest = [99; 32];
    let entry = super::tests::entry("e", vec![first, second]);
    let source = MemSource(std::collections::HashMap::from([object]));
    let plan = plan_entry_verification(&entry, &source);
    assert_eq!(plan.failures.len(), 1);
}

#[test]
fn prefix_conflicting_items_are_rejected() {
    assert!(validate_restore_item_paths("e", ["a/b", "a"]).is_err());
}

#[test]
fn rejects_aliases_in_implicit_parent_directories() {
    for (first, second) in [("Docs", "docs"), ("caf\u{e9}", "cafe\u{301}")] {
        let a = format!("{first}/a");
        let b = format!("{second}/b");
        assert!(
            matches!(
                validate_restore_item_paths("m/tree", [a.as_str(), b.as_str()]),
                Err(RestoreError::ItemPathCollision { entry_id, first: left, second: right })
                    if entry_id == "m/tree" && left == first && right == second
            ),
            "distinct files under aliased parents must be refused: {a}, {b}"
        );
    }
    // Sharing a directory's exact original spelling is not an alias.
    assert!(validate_restore_item_paths("m/tree", ["Docs/a", "Docs/b"]).is_ok());
}

#[test]
fn a_refused_path_does_not_stand_in_the_way_of_later_ones() {
    let mut paths = planning::RestorableItemPaths::new("m/tree");
    paths.add("Docs/a").unwrap();
    assert!(paths.add("docs/new/b").is_err());
    paths.add("Docs/New/c").unwrap();
}

#[cfg(unix)]
#[test]
fn prepared_reclaim_refuses_symlinked_tmp() {
    let work = tempdir("reclaim-link");
    let outside = tempdir("reclaim-outside");
    fs::create_dir(outside.join("e")).unwrap();
    fs::write(outside.join("e/only-copy"), b"secret").unwrap();
    std::os::unix::fs::symlink(&outside, work.join("tmp")).unwrap();
    assert!(reclaim_prepared_temp_root(&work, "e").is_err());
    assert_eq!(fs::read(outside.join("e/only-copy")).unwrap(), b"secret");
    fs::remove_dir_all(work).unwrap();
    fs::remove_dir_all(outside).unwrap();
}

#[cfg(unix)]
#[test]
fn rollback_recovery_refuses_symlinked_undo_parent() {
    let work = tempdir("recover-undo-link");
    let outside = tempdir("recover-undo-victim");
    let source = MemSource(Default::default());
    let run = run(&work, &source);
    fs::create_dir_all(outside.join("e")).unwrap();
    fs::write(outside.join("e/only-copy"), b"external").unwrap();
    std::os::unix::fs::symlink(&outside, work.join("undo")).unwrap();
    let mut journal = MemJournal::from(BTreeMap::from([("e".into(), RestoreState::Installed)]));
    assert!(matches!(
        run.recover(&[], &mut journal),
        Err(RestoreError::SymlinkInPath { .. })
    ));
    assert_eq!(fs::read(outside.join("e/only-copy")).unwrap(), b"external");
    assert!(!work.join("live").exists());
    fs::remove_dir_all(work).unwrap();
    fs::remove_dir_all(outside).unwrap();
}

#[test]
fn committed_recovery_clears_marker_after_undo_retirement_crash() {
    let work = tempdir("retired-absence");
    let source = MemSource(Default::default());
    let run = run(&work, &source);
    fs::create_dir_all(work.join("absence")).unwrap();
    fs::write(work.join("absence/e"), b"1").unwrap();
    // Crash after removing undo but before clearing the separately durable marker.
    let mut journal = MemJournal::from(BTreeMap::from([("e".into(), RestoreState::Committed)]));
    run.recover(&[], &mut journal).unwrap();
    assert!(!work.join("absence/e").exists());
    fs::remove_dir_all(work).unwrap();
}

/// An earlier version restored a file such as `[id].tsx` out of a folder as a folder
/// of that name if nothing was at the target. If it stopped in the middle, its
/// journal ends like that of any other folder.
#[test]
fn a_file_that_an_earlier_version_began_to_restore_as_a_folder_is_recovered_as_one() {
    use super::tests::{entry, item_for};
    const NAME: &str = "[id].tsx";
    let id = &crate::repo_backup::selected_file_id("00", NAME).replacen("selected-", "restore-", 1);
    for committed in [false, true] {
        let work = tempdir("earlier-file-as-folder");
        let live = work.join(NAME);
        let (item, (oid, bytes)) = item_for(NAME, b"backup bytes", [7; 16]);
        let source = MemSource(std::collections::HashMap::from([(oid, bytes)]));
        let run = RestoreRun {
            targets: BTreeMap::from([(id.clone(), live.clone())]),
            ..run(&work, &source)
        };
        let mut journal = MemJournal::default();
        run.prepare(&[entry(id, vec![item])], &mut journal).unwrap();
        assert!(run.temp_root(id).unwrap().is_dir());
        let plan = run.plan_entry(id).unwrap();
        let stopped = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            run.install_entry(id, &plan, &mut journal, &|_| panic!("the program stops"))
        }));
        assert!(stopped.is_err());
        assert_eq!(fs::read(live.join(NAME)).unwrap(), b"backup bytes");
        if committed {
            journal.record(id, RestoreState::Committed).unwrap();
        }

        let outcome = run.recover_at_startup(&plan, &mut journal).unwrap();
        assert!(outcome.ambiguous_entries.is_empty(), "{committed}");
        assert_eq!(outcome.rolled_back.len(), usize::from(!committed));
        assert_eq!(live.is_dir(), committed);
        assert!(!run.undo_root(id).unwrap().exists());
        fs::remove_dir_all(work).unwrap();
    }
}

#[cfg(feature = "capture-db")]
#[test]
fn page_map_fetch_preserves_key_unavailable() {
    struct MissingKey;
    impl ChunkSource for MissingKey {
        fn fetch(&self, _: &ObjRef, _: ObjectType) -> Result<Vec<u8>, RestoreError> {
            Err(RestoreError::KeyUnavailable(7))
        }
    }
    let (item, _) = super::tests::item_for("db", b"x", [1; 16]);
    let (tip, _, _, _) = data_ref_parts(&item.data[0]);
    assert!(matches!(
        fetch_page_map(&MissingKey, tip),
        Err(RestoreError::KeyUnavailable(7))
    ));
}

#[test]
fn recovery_discards_torn_marker_before_undo_publication() {
    let work = tempdir("torn-marker");
    let source = MemSource(Default::default());
    let run = run(&work, &source);
    fs::create_dir_all(work.join("absence")).unwrap();
    fs::write(work.join("absence/e"), b"").unwrap();
    // Crash after create/truncate of the marker, before writing its byte
    // or publishing undo. Nothing has replaced the original live path.
    let mut journal = MemJournal::from(BTreeMap::from([("e".into(), RestoreState::Installing)]));
    journal.certify_absent("e");
    run.recover(&[], &mut journal).unwrap();
    assert!(!work.join("absence/e").exists());
    fs::remove_dir_all(work).unwrap();
}

#[test]
fn crash_after_absence_marker_create_exposes_no_torn_marker_and_can_retry() {
    let work = tempdir("marker-create-crash");
    let source = MemSource(Default::default());
    let run = run(&work, &source);
    fs::create_dir_all(work.join("undo")).unwrap();
    fs::create_dir_all(work.join("tmp/e")).unwrap();
    fs::write(work.join("tmp/e/new"), b"restored").unwrap();
    let mut journal = MemJournal::from(BTreeMap::from([("e".into(), RestoreState::Installing)]));
    journal
        .record_preparation(
            "e",
            RestoreState::Installing,
            PreparedEntry {
                nodes: BTreeMap::from([(
                    "new".into(),
                    PreparedNode {
                        digest: *blake3::hash(b"restored").as_bytes(),
                        bytes: 8,
                        symlink: false,
                    },
                )]),
                original_absent: true,
                ..Default::default()
            },
        )
        .unwrap();
    let error = run.publish_absent_undo("e", |staged| {
        // Process loss after create/truncate, before the marker byte is written.
        assert_eq!(fs::metadata(staged.join("marker")).unwrap().len(), 0);
        assert!(!work.join("absence/e").exists());
        Err(std::io::Error::other("crash after marker create"))
    });
    assert!(error.is_err());
    assert!(!work.join("undo/e").exists());
    run.recover(&[], &mut journal).unwrap();
    let plan = run.plan_entry("e").unwrap();
    run.install_entry("e", &plan, &mut journal, &|_| Ok(()))
        .unwrap();
    assert_eq!(fs::read(work.join("live/new")).unwrap(), b"restored");
    assert!(!work.join("absence/e").exists());
    fs::remove_dir_all(work).unwrap();
}

#[test]
fn recovery_attempts_later_entries_after_io_failure() {
    let work = tempdir("recover-all");
    let source = MemSource(Default::default());
    let run = run(&work, &source);
    let mut plan = Vec::new();
    for id in ["e", "z"] {
        let live = &run.targets[id];
        fs::create_dir_all(live).unwrap();
        fs::write(live.join("original"), b"old").unwrap();
        fs::create_dir_all(run.temp_root(id).unwrap()).unwrap();
        plan.extend(run.plan_entry(id).unwrap());
        let undo = run.undo_root(id).unwrap();
        fs::create_dir_all(undo.parent().unwrap()).unwrap();
        fs::rename(live, undo).unwrap();
    }
    let mut journal = MemJournal::from(BTreeMap::from([
        ("e".into(), RestoreState::Installing),
        ("z".into(), RestoreState::Installing),
    ]));
    let blocked_undo = run.undo_root("e").unwrap();
    let blocked = blocked_undo.clone();
    crate::restore_fs::set_fault(Some(Box::new(move |operation, path, _| {
        if operation == "rename" && path == blocked {
            return Err(std::io::Error::other("undo rename failed"));
        }
        Ok(())
    })));
    let result = run.recover(&plan, &mut journal);
    crate::restore_fs::set_fault(None);
    assert!(
        matches!(result, Err(RestoreError::Io(error)) if error.to_string() == "undo rename failed")
    );
    assert_eq!(fs::read(blocked_undo.join("original")).unwrap(), b"old");
    assert_eq!(fs::read(work.join("live-z/original")).unwrap(), b"old");
    fs::remove_dir_all(work).unwrap();
}

#[cfg(unix)]
#[test]
fn plans_include_sockets_and_empty_directory_modes() {
    use std::os::unix::fs::PermissionsExt;
    // A short absolute root keeps the socket path under the platform's
    // socket-name limit. On macOS `/tmp` is a symlink to `/private/tmp`,
    // so name the real directory there; Linux has no `/private`.
    let tmp_root = if cfg!(target_os = "macos") {
        "/private/tmp"
    } else {
        "/tmp"
    };
    let work = PathBuf::from(format!("{tmp_root}/eg-s-{}", std::process::id()));
    fs::create_dir_all(&work).unwrap();
    let source = MemSource(Default::default());
    let run = run(&work, &source);
    fs::create_dir_all(work.join("live/empty")).unwrap();
    fs::set_permissions(work.join("live/empty"), fs::Permissions::from_mode(0o750)).unwrap();
    let _socket = std::os::unix::net::UnixListener::bind(work.join("live/socket")).unwrap();
    let plan = run.plan_entry("e").unwrap();
    assert!(plan
        .iter()
        .any(|c| c.path == "socket" && c.action == PlannedAction::Delete));
    assert!(plan
        .iter()
        .any(|c| c.path == "empty" && c.action == PlannedAction::Delete));
    fs::remove_dir_all(work).unwrap();
}

/// Install gives an existing directory its parked original's mode, so a mode
/// difference between the live and prepared directory changes nothing and
/// must not be planned (or consented) as a replacement.
#[cfg(unix)]
#[test]
fn directory_mode_differences_are_unchanged_plan_nodes() {
    use std::os::unix::fs::PermissionsExt;
    let work = tempdir("directory-mode");
    let source = MemSource(Default::default());
    let run = run(&work, &source);
    fs::create_dir_all(work.join("live/empty")).unwrap();
    fs::create_dir_all(work.join("tmp/e/empty")).unwrap();
    fs::set_permissions(work.join("live/empty"), fs::Permissions::from_mode(0o750)).unwrap();
    fs::set_permissions(work.join("tmp/e/empty"), fs::Permissions::from_mode(0o700)).unwrap();
    let plan = run.plan_entry("e").unwrap();
    assert!(plan
        .iter()
        .any(|c| c.path == "empty" && c.action == PlannedAction::Unchanged));
    fs::remove_dir_all(work).unwrap();
}

#[cfg(unix)]
#[test]
fn non_utf8_live_names_are_refused_without_lossy_collisions() {
    use std::os::unix::ffi::OsStringExt;
    let work = tempdir("native-name");
    let source = MemSource(Default::default());
    let run = run(&work, &source);
    fs::create_dir_all(work.join("live")).unwrap();
    let invalid = work
        .join("live")
        .join(std::ffi::OsString::from_vec(vec![0xff]));
    assert!(matches!(
        fingerprint_key(&work.join("live"), &invalid),
        Err(RestoreError::HostilePath(_))
    ));
    match fs::write(&invalid, b"original") {
        Ok(()) => {
            assert!(matches!(
                run.plan_entry("e"),
                Err(RestoreError::HostilePath(_))
            ));
            assert_eq!(fs::read(invalid).unwrap(), b"original");
        }
        // The Apple File System rejects invalid UTF-8 filenames. The native-path
        // conversion above still exercises the refusal needed on other Unix filesystems.
        Err(error) => assert_eq!(error.raw_os_error(), Some(92), "{error}"),
    }
    fs::remove_dir_all(work).unwrap();
}

#[test]
fn committed_recovery_never_replaces_an_existing_kept_backup() {
    let work = tempdir("existing-kept");
    let source = MemSource(Default::default());
    let mut run = run(&work, &source);
    run.retain_backup_dir = Some(work.join("kept"));
    fs::create_dir_all(work.join("kept/e")).unwrap();
    fs::write(work.join("kept/e/first"), b"first original").unwrap();
    fs::create_dir_all(work.join("undo/e")).unwrap();
    fs::write(work.join("undo/e/second"), b"second original").unwrap();
    let mut journal = MemJournal::from(BTreeMap::from([("e".into(), RestoreState::Committed)]));
    let outcome = run.recover(&[], &mut journal).unwrap();
    assert_eq!(
        outcome.retained_unconsented_data[0].path,
        work.join("undo/e")
    );
    assert_eq!(
        fs::read(work.join("kept/e/first")).unwrap(),
        b"first original"
    );
    assert_eq!(
        fs::read(work.join("undo/e/second")).unwrap(),
        b"second original"
    );
    fs::remove_dir_all(work).unwrap();
}

#[cfg(unix)]
#[test]
fn backup_placement_stat_failure_keeps_work_local_even_without_override() {
    let work = tempdir("backup-stat");
    let source = MemSource(Default::default());
    let mut run = run(&work.join("unreadable-or-removed"), &source);
    run.retain_backup_dir = Some(work.join("configured"));
    assert_eq!(
        run.backup_dir("e", false),
        Some(run.work_dir.join("restore-backups"))
    );
    fs::remove_dir_all(work).unwrap();
}
