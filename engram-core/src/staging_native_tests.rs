use super::*;

fn tempdir() -> PathBuf {
    let root = std::env::temp_dir().join(format!(
        "engram-native-capture-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&root).unwrap();
    root
}

fn assert_filetree_open_skips_swapped_file(label: &str, swap: impl FnMut(&Path) + 'static) {
    let (journal, staging, tree) = two_pass_tests::capture(
        label,
        &[
            ("swap", b"old content".to_vec()),
            ("keep", b"kept bytes".to_vec()),
        ],
        swap,
    );
    let paths = journal.entries["m/tree"]
        .iter()
        .map(|item| item.path.as_str())
        .collect::<Vec<_>>();
    assert_eq!(paths, ["keep"], "the replaced source must not be captured");
    assert_eq!(
        staging.read_item(&journal.entries["m/tree"][0]).unwrap(),
        b"kept bytes"
    );
    assert!(journal.skip_reports["m/tree"]
        .iter()
        .any(
            |(cause, reason)| *cause == CaptureSkipCause::FiletreeOpenRefused
                && reason.contains("swap")
        ));
    crate::restore_fs::remove(tree.parent().unwrap()).unwrap();
}

#[test]
fn filetree_open_skips_swapped_file_link() {
    assert_filetree_open_skips_swapped_file("link-at-open", |tree| {
        let outside = tree.parent().unwrap().join("outside");
        fs::write(&outside, b"not part of the tree").unwrap();
        let path = tree.join("swap");
        fs::remove_file(&path).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(outside, path).unwrap();
        #[cfg(windows)]
        std::os::windows::fs::symlink_file(outside, path).unwrap();
    });
}

#[test]
fn filetree_open_skips_swapped_directory_link() {
    let base = tempdir();
    let tree = base.join("tree");
    let queued = tree.join("queued");
    let outside = base.join("outside");
    fs::create_dir_all(&queued).unwrap();
    fs::create_dir(&outside).unwrap();
    fs::write(tree.join("keep"), b"kept bytes").unwrap();
    fs::write(outside.join("omit"), b"outside bytes").unwrap();
    let walked = walk_files_with_handoff(&tree, true, |path| {
        if path == queued {
            fs::remove_dir(path).unwrap();
            #[cfg(unix)]
            std::os::unix::fs::symlink(&outside, path).unwrap();
            #[cfg(windows)]
            std::os::windows::fs::symlink_dir(&outside, path).unwrap();
        }
    })
    .unwrap();
    assert_eq!(walked.regular, [tree.join("keep")]);
    assert_eq!(walked.refused, [queued]);
    crate::restore_fs::remove(&base).unwrap();
}

#[cfg(unix)]
#[test]
fn filetree_open_skips_swapped_fifo_without_a_writer() {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    assert_filetree_open_skips_swapped_file("fifo-at-open", |tree| {
        let path = tree.join("swap");
        fs::remove_file(&path).unwrap();
        let name = CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: name is a valid NUL-terminated pointer to a private fixture path.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
    });
}

#[test]
fn empty_filetree_path_is_refused_for_a_module_entry() {
    let base = tempdir();
    let mut plan = crate::catalog::plan(r#"{"schema_version":1,"module_id":"m","entries":[{"entry_id":"m/tree","class":"portable","mechanism":"filetree","path":"tree"}]}"#).unwrap();
    plan.include[0].rel_path.clear();
    assert!(matches!(
        CaptureRoots::data(&base).filetree_pack_reserves(&plan),
        Err(StageError::InvalidItemPath(path)) if path.as_os_str().is_empty()
    ));
    fs::remove_dir_all(base).unwrap();
}

#[test]
fn three_level_capture_reservation_and_manifest_use_protocol_components() {
    let base = tempdir();
    let source = base.join("source");
    fs::create_dir_all(source.join("tree/one/two/three")).unwrap();
    let files = [
        ("one/first", b"first".as_slice()),
        ("one/two/middle", b"middle".as_slice()),
        ("one/two/three/deep", b"deep".as_slice()),
    ];
    for (path, bytes) in files {
        fs::write(source.join("tree").join(path), bytes).unwrap();
    }
    let plan = crate::catalog::plan(r#"{"schema_version":1,"module_id":"m","entries":[{"entry_id":"m/tree","class":"portable","mechanism":"filetree","path":"tree"}]}"#).unwrap();
    let roots = CaptureRoots::data(&source);
    let reserve = roots.filetree_pack_reserves(&plan).unwrap();
    assert_eq!(
        reserve["m/tree"].estimate, 1,
        "all nested files must contribute to one pack"
    );
    assert_eq!(reserve["m/tree"].weight, 1);
    let staging = Staging {
        bmk: &[7; 32],
        chunker_bmk_epoch0: &[7; 32],
        account_id: [1; 16],
        keyset_id: [2; 16],
        key_epoch: 0,
        dir: base.join("stage"),
    };
    let mut next = 0u128;
    let journal = staging
        .capture_filetrees_uncommitted(
            &plan,
            roots,
            &mut || {
                next += 1;
                next.to_le_bytes()
            },
            None,
        )
        .unwrap();
    assert!(journal.skip_reports.is_empty());
    let items = &journal.entries["m/tree"];
    assert_eq!(items.len(), 3, "capture must include every nested file");
    for (path, bytes) in files {
        let item = items.iter().find(|item| item.path == path).unwrap();
        assert_eq!(item.digest, *blake3::hash(bytes).as_bytes());
        assert_eq!(staging.read_item(item).unwrap(), bytes);
    }
    struct NoFetch;
    impl crate::restore::ChunkSource for NoFetch {
        fn fetch(
            &self,
            _: &crate::commit::ObjRef,
            _: ObjectType,
        ) -> Result<Vec<u8>, crate::restore::RestoreError> {
            panic!("planning must not fetch payload");
        }
    }
    // Build the prepared work-directory layout directly, so this test checks path
    // planning without running restore's file and directory syncing, which still
    // fails on Windows.
    let work = base.join("work");
    let tmp = work
        .join("tmp")
        .join(crate::restore::restore_entry_key("m/tree").unwrap());
    for item in items {
        let path = tmp.join(&item.path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, staging.read_item(item).unwrap()).unwrap();
    }
    let run = crate::restore::RestoreRun {
        work_dir: work,
        scratch_dirs: BTreeMap::new(),
        targets: BTreeMap::from([("m/tree".into(), base.join("live"))]),
        source: &NoFetch,
        retain_backup_dir: None,
        unconsented_backup_dir: None,
    };
    let restore_plan = run.plan_entry("m/tree").unwrap();
    for (path, _) in files {
        assert!(
            restore_plan.iter().any(|change| change.path == path),
            "missing protocol plan key {path}"
        );
    }
    assert!(restore_plan
        .iter()
        .all(|change| !change.path.contains('\\')));
    crate::restore_fs::remove(&base).unwrap();
}

// NTFS verbatim names, reparse points and read-only attributes have no Unix equivalent.
#[cfg(windows)]
mod windows {
    use super::*;

    #[test]
    fn capture_skips_verbatim_unsafe_names_without_reading_normalized_alias() {
        let base = tempdir();
        let source = base.join("source");
        fs::create_dir_all(source.join("tree")).unwrap();
        let verbatim = fs::canonicalize(source.join("tree")).unwrap().join("a.");
        fs::write(&verbatim, b"unsafe").unwrap();
        let plan = crate::catalog::plan(r#"{"schema_version":1,"module_id":"m","entries":[{"entry_id":"m/tree","class":"portable","mechanism":"filetree","path":"tree"}]}"#).unwrap();
        let roots = CaptureRoots::data(&source);
        assert_eq!(
            roots.filetree_pack_reserves(&plan).unwrap()["m/tree"].estimate,
            0,
            "unsafe-only tree must reserve no objects"
        );
        fs::write(source.join("tree/a"), b"safe").unwrap();
        let reserve = roots.filetree_pack_reserves(&plan).unwrap();
        assert_eq!(reserve["m/tree"].estimate, 1);
        let staging = Staging {
            bmk: &[7; 32],
            chunker_bmk_epoch0: &[7; 32],
            account_id: [1; 16],
            keyset_id: [2; 16],
            key_epoch: 0,
            dir: base.join("stage"),
        };
        let mut next = 0u128;
        let journal = staging
            .capture_filetrees_uncommitted(
                &plan,
                roots,
                &mut || {
                    next += 1;
                    next.to_le_bytes()
                },
                None,
            )
            .unwrap();
        assert_eq!(
            journal.entries["m/tree"].len(),
            1,
            "unsafe entry must not be captured through normalized alias"
        );
        assert_eq!(
            staging.read_item(&journal.entries["m/tree"][0]).unwrap(),
            b"safe"
        );
        assert_eq!(
            journal.skip_reports["m/tree"][0].0,
            CaptureSkipCause::UnrepresentableItemPath
        );
        assert!(journal.skip_reports["m/tree"][0].1.contains("a."));
        fs::remove_file(verbatim).unwrap();
        crate::restore_fs::remove(&base).unwrap();
    }

    /// Many programs on Windows let nobody else read a file while they have it
    /// open for writing. It must never be missing from a backup without a word.
    /// (A program that only reads its file doesn't stop a backup, whatever it
    /// asks for.)
    #[test]
    fn a_file_that_another_program_holds_open_is_reported_and_not_left_out_silently() {
        use std::os::windows::fs::OpenOptionsExt;

        #[derive(Default)]
        struct SetAside(Vec<String>);
        impl SourceFaults for SetAside {
            fn set_aside(
                &mut self,
                fault: SourceFault,
            ) -> Result<Option<Vec<StagedItem>>, StageError> {
                self.0.push(fault.error.source_fault_text());
                Ok(None)
            }
        }

        let base = tempdir();
        for folder in ["tree", "config/cortexkit"] {
            fs::create_dir_all(base.join(folder)).unwrap();
            fs::write(base.join(folder).join("free"), b"free").unwrap();
            fs::write(base.join(folder).join("held"), b"held").unwrap();
        }
        let hold = |path: &str| {
            fs::OpenOptions::new()
                .read(true)
                .write(true)
                .share_mode(0)
                .open(base.join(path))
                .unwrap()
        };
        let staging = Staging {
            bmk: &[7; 32],
            chunker_bmk_epoch0: &[7; 32],
            account_id: [1; 16],
            keyset_id: [2; 16],
            key_epoch: 0,
            dir: base.join("stage"),
        };
        let mut next = 0u128;
        let mut capture = |plan: &str| {
            let mut faults = SetAside::default();
            let journal = staging
                .capture_pass_with_faults(
                    &crate::catalog::plan(plan).unwrap(),
                    CaptureRoots::new(&base, Some(&base.join("config"))),
                    &mut || {
                        next += 1;
                        next.to_le_bytes()
                    },
                    None,
                    CaptureHoldContext {
                        hold: &mut NoCaptureHold,
                        capture_id: "",
                    },
                    &mut NoPublishedHead,
                    CapturePass::All,
                    &mut faults,
                )
                .unwrap();
            (journal, faults.0)
        };

        // A module's folder is one piece: without the file, the whole entry is
        // at fault, and the caller keeps its earlier copy.
        let module = r#"{"schema_version":1,"module_id":"m","entries":[{"entry_id":"m/tree","class":"portable","mechanism":"filetree","path":"tree"}]}"#;
        let held = hold("tree/held");
        let (journal, faults) = capture(module);
        assert!(!journal.entries.contains_key("m/tree"));
        assert!(
            faults.len() == 1 && faults[0].contains("held"),
            "{faults:?}"
        );
        drop(held);
        let (journal, faults) = capture(module);
        assert_eq!((journal.entries["m/tree"].len(), faults.len()), (2, 0));

        // In a folder that a person fills, the rest is backed up, and the
        // caller fills in the earlier copy of the file.
        let settings = r#"{"schema_version":1,"module_id":"engram","entries":[{"entry_id":"engram/settings","class":"portable","mechanism":"filetree","root":"config-home","path":"cortexkit"}]}"#;
        let held = hold("config/cortexkit/held");
        let (journal, faults) = capture(settings);
        assert!(faults.is_empty(), "{faults:?}");
        assert_eq!(journal.entries["engram/settings"].len(), 1);
        assert_eq!(journal.unreadable_items["engram/settings"], ["held"]);
        assert!(journal.skip_reports["engram/settings"]
            .iter()
            .any(|(cause, reason)| *cause == CaptureSkipCause::FileUnreadable
                && reason.contains("held")));
        drop(held);
        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn windows_capture_mode_records_only_readonly_and_directory_state() {
        let base = tempdir();
        let file = base.join("file");
        fs::write(&file, b"data").unwrap();
        let plan = crate::catalog::plan(r#"{"schema_version":1,"module_id":"m","entries":[{"entry_id":"m/file","class":"portable","mechanism":"filetree","path":"file"}]}"#).unwrap();
        let staging = Staging {
            bmk: &[7; 32],
            chunker_bmk_epoch0: &[7; 32],
            account_id: [1; 16],
            keyset_id: [2; 16],
            key_epoch: 0,
            dir: base.join("stage"),
        };
        let mut next = 0u128;
        let mut capture = || {
            staging
                .capture_filetrees_uncommitted(
                    &plan,
                    CaptureRoots::data(&base),
                    &mut || {
                        next += 1;
                        next.to_le_bytes()
                    },
                    None,
                )
                .unwrap()
        };
        assert_eq!(capture().entries["m/file"][0].mode, 0o644);
        assert_eq!(captured_mode(&fs::metadata(&file).unwrap()), 0o644);
        let mut permissions = fs::metadata(&file).unwrap().permissions();
        permissions.set_readonly(true);
        fs::set_permissions(&file, permissions).unwrap();
        assert_eq!(capture().entries["m/file"][0].mode, 0o444);
        assert_eq!(captured_mode(&fs::metadata(&file).unwrap()), 0o444);
        assert_eq!(captured_mode(&fs::metadata(&base).unwrap()), 0o755);
        crate::restore_fs::remove(&base).unwrap();
    }

    #[test]
    fn capture_walk_never_follows_file_directory_symlinks_or_junctions() {
        let base = tempdir();
        let tree = base.join("one").join("two").join("three");
        let outside = base.join("outside");
        fs::create_dir_all(&tree).unwrap();
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("secret"), b"outside").unwrap();
        fs::write(tree.join("keep"), b"inside").unwrap();
        std::os::windows::fs::symlink_file(outside.join("secret"), tree.join("file-link")).unwrap();
        std::os::windows::fs::symlink_dir(&outside, tree.join("dir-link")).unwrap();
        let output = std::process::Command::new("cmd")
            .env_clear()
            .args(["/C", "mklink", "/J"])
            .arg(tree.join("junction"))
            .arg(&outside)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "junction fixture must be created: {} {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert_eq!(
            walk_files(&base.join("one")).unwrap().regular,
            vec![tree.join("keep")]
        );
        crate::restore_fs::remove(&base.join("one")).unwrap();
        assert_eq!(fs::read(outside.join("secret")).unwrap(), b"outside");
        crate::restore_fs::remove(&base).unwrap();
    }
}
