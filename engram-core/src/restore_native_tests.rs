use super::tests::{entry, item_for, tempdir, MemSource};
use super::*;
use std::collections::HashMap;

#[test]
fn partial_file_cleanup_never_removes_a_replacement_directory() {
    let base = tempdir("partial-file-cleanup");
    let path = base.join("replacement-directory");
    fs::create_dir(&path).unwrap();
    fs::write(path.join("keep"), b"unrelated directory content").unwrap();
    drop(IncompleteFile {
        path: &path,
        complete: false,
    });
    assert_eq!(
        fs::read(path.join("keep")).unwrap(),
        b"unrelated directory content"
    );
    crate::restore_fs::remove(&base).unwrap();
}

#[test]
fn nested_stream_name_obeys_host_policy_but_drive_spelling_never_does() {
    assert!(!validate_restore_path("a:stream"));
    assert!(validate_restore_path("dir/a:stream"));
    let base = tempdir("stream-policy");
    let (item, (oid, bytes)) = item_for("dir/a:stream", b"stream", [1; 16]);
    let (device, device_bytes) = item_for("dir/CON", b"ordinary Unix name", [3; 16]);
    let source = MemSource(HashMap::from([(oid, bytes), device_bytes]));
    let result = materialize_selected(
        &[entry("safe", vec![item, device])],
        None,
        &source,
        &base.join("out"),
    );
    #[cfg(windows)]
    {
        assert!(matches!(result, Err(RestoreError::HostilePath(_))));
        assert!(!base.join("out").exists());
    }
    #[cfg(unix)]
    {
        result.unwrap();
        assert_eq!(fs::read(base.join("out/dir/a:stream")).unwrap(), b"stream");
        assert_eq!(
            fs::read(base.join("out/dir/CON")).unwrap(),
            b"ordinary Unix name"
        );
    }
    let nul = entry("safe", vec![item_for("dir/a\0b", b"nul", [2; 16]).0]);
    assert!(matches!(
        materialize_selected(&[nul], None, &source, &base.join("nul")),
        Err(RestoreError::HostilePath(_))
    ));
    crate::restore_fs::remove(&base).unwrap();
}

#[test]
fn ordinary_and_repo_restore_plans_use_nested_protocol_keys() {
    for id in ["m/tree", "repo/2f7265706f/tree/74726565"] {
        let base = tempdir("native-plan");
        let live = base.join("live");
        fs::create_dir_all(live.join("one/two/three")).unwrap();
        fs::write(live.join("one/two/three/file"), b"old").unwrap();
        let source = MemSource(HashMap::new());
        let run = RestoreRun {
            targets: BTreeMap::from([(id.into(), live)]),
            scratch_dirs: BTreeMap::new(),
            work_dir: base.join("work"),
            source: &source,
            retain_backup_dir: None,
            unconsented_backup_dir: None,
        };
        let tmp = run.temp_root(id).unwrap();
        fs::create_dir_all(tmp.join("one/two/three")).unwrap();
        fs::write(tmp.join("one/two/three/file"), b"new").unwrap();
        let plan = run.plan_entry(id).unwrap();
        assert!(plan
            .iter()
            .any(|change| change.path == "one/two/three/file"));
        assert!(plan.iter().all(|change| !change.path.contains('\\')));
        assert!(preimage_mismatches(id, &run.targets[id], &plan)
            .unwrap()
            .is_empty());
        crate::restore_fs::remove(&base).unwrap();
    }
}

// These names and attributes are Windows filesystem behavior, not Unix rules.
#[cfg(windows)]
mod windows {
    use super::super::tests::MemJournal;
    use super::*;

    #[test]
    fn windows_restore_protects_each_flat_parent_once() {
        use std::{cell::RefCell, rc::Rc};

        let base = tempdir("flat-protection-count");
        let (items, blobs): (Vec<_>, HashMap<_, _>) = (1..=16)
            .map(|index| item_for(&format!("flat/file-{index}"), b"content", [index; 16]))
            .unzip();
        let entries = [entry("m", items)];
        let source = MemSource(blobs);
        let run = RestoreRun {
            targets: BTreeMap::from([("m".into(), base.join("live"))]),
            scratch_dirs: BTreeMap::new(),
            work_dir: base.join("scratch"),
            source: &source,
            retain_backup_dir: None,
            unconsented_backup_dir: None,
        };
        for (root, install) in [
            (base.join("handoff"), false),
            (run.temp_root("m").unwrap(), true),
        ] {
            let calls = Rc::new(RefCell::new(Vec::new()));
            let observed = calls.clone();
            crate::private_fs::set_directory_protection_observer(Some(Box::new(move |path| {
                observed.borrow_mut().push(path.to_path_buf());
            })));
            let result = if install {
                run.prepare(&entries, &mut MemJournal::default())
            } else {
                materialize_selected(&entries, None, &source, &root)
            };
            crate::private_fs::set_directory_protection_observer(None);
            result.unwrap();
            assert_eq!(*calls.borrow(), [root.clone(), root.join("flat")]);
            assert_eq!(fs::read_dir(root.join("flat")).unwrap().count(), 16);
        }
        crate::restore_fs::remove(&base).unwrap();
    }

    #[test]
    fn windows_restore_refuses_a_replaced_preparation_parent() {
        use cortexkit_lease::test_support::read_acl;

        let base = tempdir("replaced-preparation-parent");
        let root = base.join("handoff");
        let mut directories = PreparedDirectories::new(&root);
        directories.protect_root().unwrap();
        directories.item_destination("flat/first").unwrap();
        let parent = root.join("flat");
        fs::rename(&parent, base.join("moved-original")).unwrap();
        fs::create_dir(&parent).unwrap();
        let before = read_acl(&parent);

        assert!(matches!(directories.item_destination("flat/second"),
            Err(RestoreError::Io(error)) if error.to_string().contains("changed during restore preparation")));
        assert_eq!(read_acl(&parent), before);
        assert!(!parent.join("second").exists());
        crate::restore_fs::remove(&base).unwrap();
    }

    #[test]
    fn unsafe_names_are_aggregated_before_any_restore_write() {
        let base = tempdir("name-preflight");
        let entries = vec![
            entry(
                "entryA",
                vec![
                    item_for("dir/a:stream", b"a", [1; 16]).0,
                    item_for("nul.txt", b"b", [2; 16]).0,
                ],
            ),
            entry("entryB", vec![item_for("x.", b"c", [3; 16]).0]),
            entry("entryC", vec![item_for("clean", b"d", [4; 16]).0]),
        ];
        let source = MemSource(HashMap::new());
        let run = RestoreRun {
            targets: BTreeMap::new(),
            scratch_dirs: BTreeMap::new(),
            work_dir: base.join("work"),
            source: &source,
            retain_backup_dir: Some(base.join("backups")),
            unconsented_backup_dir: Some(base.join("unconsented")),
        };
        let mut journal = MemJournal::default();
        let error = run.prepare(&entries, &mut journal).unwrap_err();
        let RestoreError::HostilePath(message) = error else {
            panic!("expected HostilePath, got {error:?}")
        };
        for offense in ["entryA: dir/a:stream", "entryA: nul.txt", "entryB: x."] {
            assert!(
                message.contains(offense),
                "missing qualified offense {offense}: {message}"
            );
        }
        assert!(journal.0.is_empty());
        assert_eq!(fs::read_dir(&base).unwrap().count(), 0);
        // Validating only the clean entry succeeds without relaxing name policy.
        validate_run_item_paths(&entries[2..]).unwrap();
        crate::restore_fs::remove(&base).unwrap();
    }

    #[test]
    fn unsafe_derived_entry_key_is_refused_before_roots_exist() {
        let base = tempdir("key-preflight");
        let source = MemSource(HashMap::new());
        let run = RestoreRun {
            targets: BTreeMap::new(),
            scratch_dirs: BTreeMap::new(),
            work_dir: base.join("work"),
            source: &source,
            retain_backup_dir: Some(base.join("backup")),
            unconsented_backup_dir: Some(base.join("safety")),
        };
        for id in ["CON", "nul.txt", "com¹.log", "x.", "x "] {
            let mut journal = MemJournal::default();
            assert!(
                matches!(
                    run.prepare(&[entry(id, vec![])], &mut journal),
                    Err(RestoreError::InvalidEntryId(_))
                ),
                "unsafe entry key {id}"
            );
            assert!(journal.0.is_empty());
            assert_eq!(fs::read_dir(&base).unwrap().count(), 0);
        }
        crate::restore_fs::remove(&base).unwrap();
    }

    #[test]
    fn readonly_modes_moves_refusals_and_cleanup_preserve_state() {
        let base = tempdir("readonly-operations");
        let original = base.join("original");
        fs::write(&original, b"original").unwrap();
        set_item_mode(&original, 0o444).unwrap();
        assert!(
            fs::metadata(&original).unwrap().permissions().readonly(),
            "manifest owner-write bit must set read-only"
        );
        let parked = base.join("parked");
        crate::restore_fs::rename(&original, &parked).unwrap();
        assert!(fs::metadata(&parked).unwrap().permissions().readonly());
        assert!(crate::restore_fs::rename(&parked, base.join("missing/target")).is_err());
        assert!(
            fs::metadata(&parked).unwrap().permissions().readonly(),
            "failed rename must restore the original attribute"
        );
        crate::restore_fs::rename(&parked, &original).unwrap();
        assert_eq!(fs::read(&original).unwrap(), b"original");
        assert!(fs::metadata(&original).unwrap().permissions().readonly());
        set_item_mode(&original, 0o644).unwrap();
        assert!(!fs::metadata(&original).unwrap().permissions().readonly());
        set_item_mode(&original, 0o444).unwrap();
        // Failed cleanup must not make a surviving file writable.
        use std::os::windows::fs::OpenOptionsExt;
        let held = fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&original)
            .unwrap();
        assert!(crate::restore_fs::remove_file(&original).is_err());
        drop(held);
        assert!(fs::metadata(&original).unwrap().permissions().readonly());
        let observed = std::rc::Rc::new(std::cell::Cell::new(false));
        let observed_in_callback = observed.clone();
        crate::restore_fs::set_remove_observer(Some(Box::new(move |path| {
            if path.ends_with("original") {
                assert!(
                    !fs::symlink_metadata(path).unwrap().permissions().readonly(),
                    "cleanup must clear read-only before deletion"
                );
                observed_in_callback.set(true);
            }
        })));
        crate::restore_fs::remove(&base).unwrap();
        crate::restore_fs::set_remove_observer(None);
        assert!(
            observed.get(),
            "cleanup must inspect the surviving original"
        );
        assert!(!base.exists());
    }
}
