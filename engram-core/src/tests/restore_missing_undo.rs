#[test]
fn recovery_missing_undo_preserves_retryable_state() {
    for state in [
        RestoreState::Installing,
        RestoreState::Installed,
        RestoreState::ValidatedOffline,
    ] {
        let (work, live, source, entries) = run_setup("missing-undo");
        fs::create_dir_all(&live).unwrap();
        fs::write(live.join("a.toml"), b"original").unwrap();
        let run = RestoreRun {
            scratch_dirs: Default::default(),
            targets: BTreeMap::from([("configs/tree".into(), live.clone())]),
            work_dir: work.clone(),
            source: &source,
            retain_backup_dir: None,
            unconsented_backup_dir: None,
        };
        let mut journal = MemJournal::default();
        run.prepare(&entries, &mut journal).unwrap();
        let plan = run.plan_entry("configs/tree").unwrap();
        let undo = run.undo_root("configs/tree").unwrap();
        fs::create_dir_all(undo.parent().unwrap()).unwrap();
        fs::rename(&live, &undo).unwrap();
        fs::rename(run.temp_root("configs/tree").unwrap(), &live).unwrap();
        journal.record("configs/tree", state).unwrap();
        let hidden = work.join("unreachable-original");
        fs::rename(&undo, &hidden).unwrap();
        let error = run.recover(&plan, &mut journal).unwrap_err();
        assert!(
            matches!(error, RestoreError::UndoUnavailable { entry_id, path }
            if entry_id == "configs/tree" && path == undo)
        );
        assert_eq!(journal.0["configs/tree"], state);
        assert_eq!(fs::read(live.join("a.toml")).unwrap(), b"alpha = 2\n");
        fs::rename(&hidden, &undo).unwrap();
        if state == RestoreState::Installing {
            assert_eq!(
                run.recover(&plan, &mut journal).unwrap().ambiguous_entries,
                vec!["configs/tree"]
            );
        } else {
            run.recover(&plan, &mut journal).unwrap();
            assert_eq!(fs::read(live.join("a.toml")).unwrap(), b"original");
        }
        fs::remove_dir_all(&work).unwrap();
        fs::remove_dir_all(live.parent().unwrap()).unwrap();
    }
}
