/// Folders that existed keep their own permissions. New ones are private in a
/// module's data, where secrets and chats are, and ordinary in a project.
#[cfg(unix)]
#[test]
fn restored_directories_keep_their_modes_and_new_ones_are_private_for_modules() {
    use super::tests::{entry, item_for, tempdir, MemJournal, MemSource};
    use super::*;
    use std::{collections::HashMap, os::unix::fs::PermissionsExt};

    let base = tempdir("directory-modes");
    let project = "repo/2f7265706f/tree/74726565";
    let lives = [("module/store", 0o700), (project, 0o755)].map(|(id, created)| {
        let live = base.join(id.split('/').next().unwrap());
        fs::create_dir_all(live.join("existing")).unwrap();
        fs::write(live.join("existing/f"), b"old").unwrap();
        fs::set_permissions(&live, fs::Permissions::from_mode(0o751)).unwrap();
        fs::set_permissions(live.join("existing"), fs::Permissions::from_mode(0o750)).unwrap();
        (id, live, created)
    });
    let absent = base.join("absent");
    let (first, (first_id, first_bytes)) = item_for("existing/f", b"new", [1; 16]);
    let (second, (second_id, second_bytes)) = item_for("new/deep/f", b"also new", [2; 16]);
    let source = MemSource(HashMap::from([
        (first_id, first_bytes),
        (second_id, second_bytes),
    ]));
    let items = || vec![first.clone(), second.clone()];
    let mut targets: BTreeMap<_, _> = lives
        .iter()
        .map(|(id, live, _)| (id.to_string(), live.clone()))
        .collect();
    targets.insert("module/absent".into(), absent.clone());
    let entries: Vec<_> = targets.keys().map(|id| entry(id, items())).collect();
    let run = RestoreRun {
        scratch_dirs: Default::default(),
        targets,
        work_dir: base.join("work"),
        source: &source,
        retain_backup_dir: None,
        unconsented_backup_dir: None,
    };
    let mut journal = MemJournal::default();
    run.prepare(&entries, &mut journal).unwrap();
    for id in run.targets.keys() {
        let plan = run.plan_entry(id).unwrap();
        run.install_entry(id, &plan, &mut journal, &|_| Ok(()))
            .unwrap();
        assert_eq!(journal.states()[id], RestoreState::Committed);
    }
    let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o7777;
    for (id, live, created) in &lives {
        assert_eq!(mode(live), 0o751, "{id}");
        assert_eq!(mode(&live.join("existing")), 0o750, "{id}");
        assert_eq!(mode(&live.join("new")), *created, "{id}");
        assert_eq!(mode(&live.join("new/deep")), *created, "{id}");
        assert_eq!(mode(&live.join("existing/f")), 0o644, "{id}");
    }
    for folder in ["", "existing", "new", "new/deep"] {
        assert_eq!(mode(&absent.join(folder)), 0o700, "{folder}");
    }
    fs::remove_dir_all(base).unwrap();
}

/// Install keeps a directory's parked mode, so planning must not report an
/// existing live directory as replaced just because its mode differs from
/// the private prepared tree. A file in a directory's place is still
/// replaced, and a live-only child is still deleted.
#[cfg(unix)]
#[test]
fn existing_live_directories_plan_as_unchanged_in_preview_and_real_plans() {
    use super::tests::{entry, item_for, tempdir, MemJournal, MemSource};
    use super::*;
    use std::{collections::HashMap, os::unix::fs::PermissionsExt};

    let base = tempdir("directory-plan");
    let live = base.join("live");
    fs::create_dir_all(live.join("sub")).unwrap();
    fs::set_permissions(live.join("sub"), fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(live.join("sub/a"), b"same").unwrap();
    fs::write(live.join("sub/extra"), b"live only").unwrap();
    fs::write(live.join("other"), b"a file where a directory goes").unwrap();
    let (same, (same_id, same_bytes)) = item_for("sub/a", b"same", [1; 16]);
    let (under, (under_id, under_bytes)) = item_for("other/x", b"x", [2; 16]);
    let source = MemSource(HashMap::from([
        (same_id, same_bytes),
        (under_id, under_bytes),
    ]));
    let entries = [entry("entry", vec![same, under])];
    let targets = BTreeMap::from([("entry".to_string(), live.clone())]);
    let run = RestoreRun {
        scratch_dirs: Default::default(),
        targets: targets.clone(),
        work_dir: base.join("work"),
        source: &source,
        retain_backup_dir: None,
        unconsented_backup_dir: None,
    };
    let actions = |plan: &[PlannedChange]| {
        plan.iter()
            .map(|change| (change.path.clone(), change.action))
            .collect::<BTreeMap<_, _>>()
    };
    let expected = BTreeMap::from([
        ("other".to_string(), PlannedAction::Replace),
        ("other/x".to_string(), PlannedAction::Add),
        ("sub".to_string(), PlannedAction::Unchanged),
        ("sub/a".to_string(), PlannedAction::Unchanged),
        ("sub/extra".to_string(), PlannedAction::Delete),
    ]);
    let preview = plan_restore_preview(&entries, &targets).unwrap();
    assert_eq!(actions(&preview.plan), expected, "preview");
    let mut journal = MemJournal::default();
    run.prepare(&entries, &mut journal).unwrap();
    let plan = run
        .plan_prepared_entry("entry", &journal.preparation("entry").unwrap())
        .unwrap();
    assert_eq!(actions(&plan), expected, "plan from the preparation");
    assert_eq!(
        actions(&run.plan_entry("entry").unwrap()),
        expected,
        "scan plan"
    );

    run.install_entry("entry", &plan, &mut journal, &|_| Ok(()))
        .unwrap();
    let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o7777;
    assert_eq!(
        mode(&live.join("sub")),
        0o755,
        "the directory itself is unchanged"
    );
    assert_eq!(fs::read(live.join("other/x")).unwrap(), b"x");
    assert!(!live.join("sub/extra").exists());
    assert_eq!(journal.states()["entry"], RestoreState::Committed);
    fs::remove_dir_all(base).unwrap();
}
