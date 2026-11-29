use super::{tests::*, *};

fn check_prepared_tree(mutate: impl FnOnce(&Path), expected: bool) {
    let work = tempdir("prepared-shape");
    let id = "m/tree";
    let (first, first_object) = item_for("nested/first", b"first", [1; 16]);
    let (second, second_object) = item_for("nested/deeper/second", b"second", [2; 16]);
    let mut items = vec![first, second];
    for (path, target) in [("link", "does-not-exist"), ("placeholder", "../outside")] {
        items.push(crate::commit::Item {
            path: path.into(),
            kind: crate::commit::ItemKind::Symlink,
            mode: 0o777,
            raw_len: 0,
            digest: [0; 32],
            data: vec![],
            symlink_target: target.into(),
        });
    }
    let source = MemSource(std::collections::HashMap::from([
        first_object,
        second_object,
    ]));
    let run = RestoreRun {
        work_dir: work.clone(),
        targets: BTreeMap::new(),
        scratch_dirs: BTreeMap::new(),
        source: &source,
        retain_backup_dir: None,
        unconsented_backup_dir: None,
    };
    let mut journal = MemJournal::default();
    run.prepare(&[entry(id, items)], &mut journal).unwrap();
    let root = run.temp_root(id).unwrap();
    mutate(&root);
    let result = run.verify_prepared_entry(id, &journal.preparation(id).unwrap());
    crate::restore_fs::remove(&work).unwrap();
    if expected {
        result.unwrap();
    } else {
        assert!(
            matches!(result, Err(RestoreError::PreparedContentChanged { .. })),
            "{result:?}"
        );
    }
}

#[test]
fn valid_nested_tree_is_prepared() {
    check_prepared_tree(|_| {}, true);
}

#[test]
fn extra_empty_directory_is_not_prepared() {
    check_prepared_tree(
        |root| fs::create_dir(root.join("nested/extra")).unwrap(),
        false,
    );
}

#[test]
fn extra_file_is_not_prepared() {
    check_prepared_tree(
        |root| fs::write(root.join("extra"), b"extra").unwrap(),
        false,
    );
}

#[test]
fn one_missing_file_is_not_prepared() {
    check_prepared_tree(
        |root| fs::remove_file(root.join("nested/first")).unwrap(),
        false,
    );
}

#[test]
fn missing_subtree_is_not_prepared() {
    check_prepared_tree(
        |root| fs::remove_dir_all(root.join("nested/deeper")).unwrap(),
        false,
    );
}

#[test]
#[cfg(unix)]
fn regular_file_with_link_target_bytes_is_not_prepared() {
    check_prepared_tree(
        |root| {
            let link = root.join("link");
            let target = fs::read_link(&link).unwrap();
            fs::remove_file(&link).unwrap();
            fs::write(link, target.as_os_str().as_encoded_bytes()).unwrap();
        },
        false,
    );
}

#[test]
#[cfg(unix)]
fn link_with_placeholder_target_bytes_is_not_prepared() {
    check_prepared_tree(
        |root| {
            let placeholder = root.join("placeholder");
            assert_eq!(fs::read(&placeholder).unwrap(), b"../outside");
            fs::remove_file(&placeholder).unwrap();
            std::os::unix::fs::symlink("../outside", &placeholder).unwrap();
        },
        false,
    );
}

#[test]
fn file_root_compares_its_single_file() {
    let work = tempdir("prepared-file-root");
    let id = "repo/2f7265706f/file/746f6f6c2e7368";
    let (item, object) = item_for("tool.sh", b"original", [1; 16]);
    let source = MemSource(std::collections::HashMap::from([object]));
    let run = RestoreRun {
        work_dir: work.clone(),
        targets: BTreeMap::new(),
        scratch_dirs: BTreeMap::new(),
        source: &source,
        retain_backup_dir: None,
        unconsented_backup_dir: None,
    };
    let mut journal = MemJournal::default();
    run.prepare(&[entry(id, vec![item])], &mut journal).unwrap();
    let preparation = journal.preparation(id).unwrap();
    run.verify_prepared_entry(id, &preparation).unwrap();
    fs::write(run.temp_root(id).unwrap(), b"modified").unwrap();
    assert!(matches!(
        run.verify_prepared_entry(id, &preparation),
        Err(RestoreError::PreparedContentChanged { .. })
    ));
    crate::restore_fs::remove(&work).unwrap();
}
