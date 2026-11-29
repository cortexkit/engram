#[cfg(unix)]
#[test]
fn restore_small_committed_directories_use_parked_modes_or_umask_default() {
    use super::tests::{entry, item_for, tempdir, MemJournal, MemSource};
    use super::*;
    use std::{collections::HashMap, os::unix::fs::PermissionsExt};

    let base = tempdir("directory-modes");
    let live = base.join("live");
    fs::create_dir_all(live.join("existing")).unwrap();
    fs::write(live.join("existing/f"), b"old").unwrap();
    fs::set_permissions(&live, fs::Permissions::from_mode(0o751)).unwrap();
    fs::set_permissions(live.join("existing"), fs::Permissions::from_mode(0o750)).unwrap();
    let (first, (first_id, first_bytes)) = item_for("existing/f", b"new", [1; 16]);
    let (second, (second_id, second_bytes)) = item_for("new/deep/f", b"also new", [2; 16]);
    let source = MemSource(HashMap::from([
        (first_id, first_bytes),
        (second_id, second_bytes),
    ]));
    let run = RestoreRun {
        scratch_dirs: Default::default(),
        targets: BTreeMap::from([("entry".into(), live.clone())]),
        work_dir: base.join("work"),
        source: &source,
        retain_backup_dir: None,
        unconsented_backup_dir: None,
    };
    let mut journal = MemJournal::default();
    run.prepare(&[entry("entry", vec![first, second])], &mut journal)
        .unwrap();
    let plan = run.plan_entry("entry").unwrap();
    run.install_entry("entry", &plan, &mut journal, &|_| Ok(()))
        .unwrap();
    let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o7777;
    assert_eq!(mode(&live), 0o751);
    assert_eq!(mode(&live.join("existing")), 0o750);
    assert_eq!(mode(&live.join("new")), 0o755);
    assert_eq!(mode(&live.join("new/deep")), 0o755);
    assert_eq!(mode(&live.join("existing/f")), 0o644);
    assert_eq!(journal.states()["entry"], RestoreState::Committed);
    fs::remove_dir_all(base).unwrap();
}
