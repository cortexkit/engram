use super::*;
use std::io::ErrorKind;

use super::rollback::verify_prepared_tree;

#[path = "restore/recovery_staging.rs"]
mod recovery_staging;

#[derive(Clone, Copy)]
enum Undo {
    Absent,
    ParkedTree,
    ParkedAbsence,
}

enum Action {
    RecordRollback,
    DiscardTemp,
    RestoreUndo,
    RollBackSwap,
}

impl RestoreRun<'_> {
    /// Reconcile interrupted restores, preserving verified pre-swap staging for retry.
    pub fn recover(
        &self,
        plan: &[PlannedChange],
        journal: &mut dyn RestoreJournal,
    ) -> Result<RecoveryOutcome, RestoreError> {
        self.recover_impl(plan, journal, false)
    }

    /// Reconcile abandoned runs at boot, where no in-process retry owns their staging.
    pub fn recover_at_startup(
        &self,
        plan: &[PlannedChange],
        journal: &mut dyn RestoreJournal,
    ) -> Result<RecoveryOutcome, RestoreError> {
        self.recover_impl(plan, journal, true)
    }

    fn recover_impl(
        &self,
        plan: &[PlannedChange],
        journal: &mut dyn RestoreJournal,
        abandon_temp: bool,
    ) -> Result<RecoveryOutcome, RestoreError> {
        use RestoreState::*;
        let states = journal.try_states()?;
        validate_restore_entry_ids(states.keys().map(String::as_str))?;
        let mut outcome = RecoveryOutcome::default();
        let mut first_error = None;
        for (entry_id, mut state) in states {
            let result = (|| -> Result<(), RestoreError> {
                let mut just_rolled_back = false;
                match state {
                    Installing | Installed | ValidatedOffline => {
                        if self.recover_entry(&entry_id, state, plan, journal)? {
                            state = RolledBack;
                            just_rolled_back = true;
                            outcome.rolled_back.push(entry_id.clone());
                        } else {
                            outcome.ambiguous_entries.push(entry_id.clone());
                        }
                    }
                    Committed => {
                        if let Some(retained) = self.finish_commit(&entry_id, Some(plan), None)? {
                            outcome.retained_unconsented_data.push(retained);
                        }
                    }
                    Prepared | RolledBack => {}
                }
                let retained = self.reconcile_recovery_staging(
                    &entry_id,
                    state,
                    plan,
                    journal.preparation(&entry_id).as_ref(),
                    just_rolled_back,
                    abandon_temp,
                )?;
                if !retained.is_empty() {
                    outcome.retained_staging.insert(entry_id, retained);
                }
                Ok(())
            })();
            if first_error.is_none() {
                first_error = result.err();
            }
        }
        first_error.map_or(Ok(outcome), Err)
    }

    pub(super) fn recover_entry(
        &self,
        entry_id: &str,
        state: RestoreState,
        plan: &[PlannedChange],
        journal: &mut dyn RestoreJournal,
    ) -> Result<bool, RestoreError> {
        let live = self
            .targets
            .get(entry_id)
            .ok_or_else(|| RestoreError::ValidationFailed(format!("{entry_id}: no target")))?;
        let temp = self.temp_root(entry_id)?;
        let undo = self.undo_root(entry_id)?;
        let marker = self.absence_marker(entry_id)?;
        let scratch = self.scratch_dir(entry_id);
        for (base, path) in [
            (live.as_path(), live.as_path()),
            (scratch, &temp),
            (scratch, &undo),
            (scratch, &marker),
        ] {
            refuse_symlinks_beneath(base, path)?;
        }

        let prep = journal.preparation(entry_id);
        let original_absent = prep.as_ref().is_some_and(|prep| prep.original_absent);
        let Some(undo_state) =
            self.recovery_undo(entry_id, &undo, &marker, plan, original_absent)?
        else {
            return Ok(false);
        };
        let temp_present = metadata(&temp)?.is_some();
        let live_absent = metadata(live)?.is_none();
        let preimage = || plan_preimage_matches(entry_id, live, Some(plan), original_absent);
        let prepared = |path: &Path| {
            prep.as_ref()
                .is_some_and(|prep| verify_prepared_tree(entry_id, path, prep).is_ok())
        };

        use Action::*;
        use RestoreState::*;
        let action = match (state, undo_state, temp_present) {
            (Installing, Undo::Absent, _) if preimage() => RecordRollback,
            (Installing, Undo::ParkedTree | Undo::ParkedAbsence, true) if live_absent => {
                RestoreUndo
            }
            (Installing, Undo::ParkedTree | Undo::ParkedAbsence, false)
                if !live_absent && prepared(live) =>
            {
                RollBackSwap
            }
            (Installed | ValidatedOffline, Undo::Absent, false) if preimage() => RecordRollback,
            (Installed | ValidatedOffline, Undo::Absent, true) if preimage() && prepared(&temp) => {
                DiscardTemp
            }
            (Installed | ValidatedOffline, Undo::ParkedTree | Undo::ParkedAbsence, _)
                if !live_absent && prepared(live) =>
            {
                RollBackSwap
            }
            (Installed | ValidatedOffline, Undo::ParkedTree | Undo::ParkedAbsence, true)
                if live_absent && prepared(&temp) =>
            {
                RestoreUndo
            }
            _ => return Ok(false),
        };

        match action {
            RecordRollback => {}
            DiscardTemp => {
                if temp_present {
                    discard_temp(scratch, entry_id, &temp)?;
                }
            }
            RestoreUndo => self.restore_parked_preimage(
                entry_id,
                live,
                &undo,
                matches!(undo_state, Undo::ParkedAbsence),
            )?,
            RollBackSwap => {
                // Preserve a pre-existing temp separately. The next boot can
                // recognize the installed tree once it has moved back to temp.
                if temp_present {
                    discard_temp(scratch, entry_id, &temp)?;
                }
                let mut changed = ChangedDirectories::default();
                changed.create_dir_all(temp.parent().expect("temp root has a parent"))?;
                changed.flush()?;
                move_for_rollback(live, &temp, "move prepared live to temp")?;
                self.restore_parked_preimage(
                    entry_id,
                    live,
                    &undo,
                    matches!(undo_state, Undo::ParkedAbsence),
                )?;
            }
        }
        // A crash after removing an empty undo root can leave only the
        // absence marker. Never use that marker to repopulate live.
        if matches!(undo_state, Undo::Absent) {
            self.clear_absence_marker(entry_id)?;
        }
        journal.record(entry_id, RolledBack)?;
        Ok(true)
    }

    fn recovery_undo(
        &self,
        entry_id: &str,
        undo: &Path,
        marker: &Path,
        plan: &[PlannedChange],
        original_absent: bool,
    ) -> Result<Option<Undo>, RestoreError> {
        let marker_meta = metadata(marker)?;
        if marker_meta.as_ref().is_some_and(|meta| !meta.is_file()) {
            return Ok(None);
        }
        let Some(undo_meta) = metadata(undo)? else {
            return Ok(Some(Undo::Absent));
        };
        if target_is_link(undo, &undo_meta)? {
            return Ok(None);
        }
        if marker_meta.is_some() {
            let complete = match self.original_was_absent(entry_id) {
                Ok(complete) => complete,
                Err(RestoreError::ValidationFailed(_)) => return Ok(None),
                Err(error) => return Err(error),
            };
            let original_recorded = plan
                .iter()
                .any(|change| change.entry_id == entry_id && change.target_fingerprint.is_some());
            return Ok((complete
                && !original_recorded
                && undo_meta.is_dir()
                && fs::read_dir(undo)?.next().transpose()?.is_none())
            .then_some(Undo::ParkedAbsence));
        }
        // A leaf-only plan cannot distinguish an empty original directory
        // from absence. Do not move an unproved original back into live.
        Ok(
            plan_preimage_matches(entry_id, undo, Some(plan), original_absent)
                .then_some(Undo::ParkedTree),
        )
    }

    pub(super) fn restore_parked_preimage(
        &self,
        entry_id: &str,
        live: &Path,
        undo: &Path,
        original_absent: bool,
    ) -> Result<(), RestoreError> {
        require_absent(live)?;
        if original_absent {
            // A nonempty undo root is never removed. Make its removal durable
            // before clearing the marker so a restart cannot restore a directory.
            fs::remove_dir(undo)?;
            #[cfg(test)]
            after_mutation("remove empty undo");
            sync_directory(undo.parent().expect("undo root has a parent"))?;
            self.clear_absence_marker(entry_id)?;
        } else {
            move_for_rollback(undo, live, "move undo to live")?;
        }
        Ok(())
    }
}

fn metadata(path: &Path) -> Result<Option<fs::Metadata>, RestoreError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => Ok(Some(metadata)),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(source) => Err(RestoreError::TargetRead {
            path: path.into(),
            source,
        }),
    }
}

pub(super) fn require_absent(path: &Path) -> Result<(), RestoreError> {
    if metadata(path)?.is_some() {
        return Err(RestoreError::TargetRead {
            path: path.into(),
            source: std::io::Error::new(
                ErrorKind::AlreadyExists,
                "rollback destination is occupied",
            ),
        });
    }
    Ok(())
}

pub(super) fn move_for_rollback(from: &Path, to: &Path, _step: &str) -> Result<(), RestoreError> {
    require_absent(to)?;
    crate::restore_fs::rename(from, to)?;
    #[cfg(test)]
    after_mutation(_step);
    sync_rename_parents(from, to)?;
    Ok(())
}

fn discard_temp(scratch: &Path, entry_id: &str, temp: &Path) -> Result<(), RestoreError> {
    // Target-local scratch is on the same filesystem as temp. Reserve a
    // separate slot for each discard; restarting must never overwrite bytes
    // from an earlier attempt or from another entry in the same run.
    let root = entry_child_root(&scratch.join("discarded"), entry_id)?;
    refuse_symlinks_beneath(scratch, &root)?;
    let mut changed = ChangedDirectories::default();
    changed.create_dir_all(&root)?;
    for slot in 0u64.. {
        let dir = root.join(slot.to_string());
        match crate::private_fs::create_dir(&dir) {
            Ok(()) => {
                changed.parent(&dir);
                changed.flush()?;
                return move_for_rollback(temp, &dir.join("temp"), "discard temp");
            }
            Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error.into()),
        }
    }
    unreachable!()
}

#[cfg(test)]
std::thread_local! {
    static CRASH_AFTER: std::cell::Cell<Option<&'static str>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
pub(super) fn after_mutation(step: &str) {
    CRASH_AFTER.with(|point| {
        if point.get() == Some(step) {
            point.set(None);
            panic!("interrupted after {step}");
        }
    });
}

#[cfg(test)]
mod tests {
    use super::super::{tests::*, *};
    use super::{after_mutation, CRASH_AFTER};

    const ENTRY: &str = "configs/tree";
    const ORIGINAL: &[u8] = b"original";
    const PREPARED: &[u8] = b"alpha = 2\n";

    #[derive(Clone, Copy, Debug)]
    enum Row {
        BeforePark,
        BetweenSwapRenames,
        InstallingAfterSwap,
        InstalledPreparedLive,
        BetweenRollbackRenames,
        AfterRestore,
        ManualExit,
    }

    impl Row {
        fn states(self) -> &'static [RestoreState] {
            use RestoreState::*;
            match self {
                Self::BeforePark | Self::BetweenSwapRenames | Self::InstallingAfterSwap => {
                    &[Installing]
                }
                _ => &[Installed, ValidatedOffline],
            }
        }
    }

    fn with_entry(
        original_absent: bool,
        test: impl FnOnce(&RestoreRun<'_>, &mut MemJournal, &[PlannedChange]),
    ) {
        let (work, live, source, entries) = run_setup("recovery-table");
        if !original_absent {
            fs::create_dir(&live).unwrap();
            fs::write(live.join("a.toml"), ORIGINAL).unwrap();
        }
        let run = RestoreRun {
            scratch_dirs: Default::default(),
            targets: BTreeMap::from([(ENTRY.into(), live.clone())]),
            work_dir: work.clone(),
            source: &source,
            retain_backup_dir: None,
            unconsented_backup_dir: None,
        };
        let mut journal = MemJournal::default();
        run.prepare(&entries, &mut journal).unwrap();
        let plan = run.plan_entry(ENTRY).unwrap();
        if original_absent {
            journal.certify_absent(ENTRY);
        }
        test(&run, &mut journal, &plan);
        fs::remove_dir_all(work).unwrap();
        fs::remove_dir_all(live.parent().unwrap()).unwrap();
    }

    fn park_original(run: &RestoreRun<'_>, original_absent: bool) {
        let undo = run.undo_root(ENTRY).unwrap();
        fs::create_dir_all(undo.parent().unwrap()).unwrap();
        if original_absent {
            run.publish_absent_undo(ENTRY, |_| Ok(())).unwrap();
        } else {
            fs::rename(&run.targets[ENTRY], undo).unwrap();
        }
    }

    fn set_row(run: &RestoreRun<'_>, row: Row, original_absent: bool, occupied_temp: bool) {
        let live = &run.targets[ENTRY];
        let temp = run.temp_root(ENTRY).unwrap();
        match row {
            Row::BeforePark | Row::AfterRestore => {}
            Row::ManualExit => fs::remove_dir_all(&temp).unwrap(),
            Row::BetweenSwapRenames | Row::BetweenRollbackRenames => {
                park_original(run, original_absent);
            }
            Row::InstallingAfterSwap | Row::InstalledPreparedLive => {
                park_original(run, original_absent);
                fs::rename(&temp, live).unwrap();
                if occupied_temp {
                    fs::create_dir(&temp).unwrap();
                    fs::write(temp.join("other"), b"keep this other tree").unwrap();
                }
            }
        }
    }

    fn assert_original(run: &RestoreRun<'_>, original_absent: bool) {
        let live = &run.targets[ENTRY];
        if original_absent {
            assert!(
                matches!(fs::symlink_metadata(live), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
            );
        } else {
            assert_eq!(fs::read(live.join("a.toml")).unwrap(), ORIGINAL);
        }
        assert!(!run.undo_root(ENTRY).unwrap().exists());
        assert!(!run.absence_marker(ENTRY).unwrap().exists());
    }

    fn check_row(row: Row, occupied_temp: bool) {
        for original_absent in [false, true] {
            for &state in row.states() {
                with_entry(original_absent, |run, journal, plan| {
                    set_row(run, row, original_absent, occupied_temp);
                    journal.record(ENTRY, state).unwrap();
                    let outcome = run.recover(plan, journal).unwrap();
                    assert_eq!(
                        outcome.rolled_back,
                        [ENTRY],
                        "{row:?}, {state:?}, absence={original_absent}"
                    );
                    assert!(outcome.ambiguous_entries.is_empty());
                    assert_eq!(journal.0[ENTRY], RestoreState::RolledBack);
                    assert_original(run, original_absent);
                    let temp = run.temp_root(ENTRY).unwrap();
                    match row {
                        Row::AfterRestore | Row::ManualExit => assert!(!temp.exists()),
                        _ => assert_eq!(fs::read(temp.join("a.toml")).unwrap(), PREPARED),
                    }
                });
            }
        }
    }

    #[test]
    fn boot_table_automatic_rows() {
        for row in [
            Row::BeforePark,
            Row::BetweenSwapRenames,
            Row::InstallingAfterSwap,
            Row::InstalledPreparedLive,
            Row::BetweenRollbackRenames,
            Row::AfterRestore,
            Row::ManualExit,
        ] {
            check_row(row, false);
        }
        check_row(Row::InstalledPreparedLive, true);
    }

    struct InterruptedJournal<'a> {
        inner: &'a mut MemJournal,
        fail: Option<RestoreState>,
    }

    impl RestoreJournal for InterruptedJournal<'_> {
        fn states(&self) -> BTreeMap<String, RestoreState> {
            self.inner.states()
        }

        fn preparation(&self, entry_id: &str) -> Option<PreparedEntry> {
            self.inner.preparation(entry_id)
        }

        fn record_preparation(
            &mut self,
            entry_id: &str,
            state: RestoreState,
            prep: PreparedEntry,
        ) -> Result<(), RestoreError> {
            self.inner.record_preparation(entry_id, state, prep)
        }

        fn record(&mut self, entry_id: &str, state: RestoreState) -> Result<(), RestoreError> {
            if state == RestoreState::RolledBack {
                after_mutation("before RolledBack");
            }
            if self.fail == Some(state) {
                return Err(std::io::Error::other("interrupted journal write").into());
            }
            self.inner.record(entry_id, state)
        }
    }

    fn interrupt(step: &'static str, action: impl FnOnce()) {
        CRASH_AFTER.set(Some(step));
        let crash = std::panic::catch_unwind(std::panic::AssertUnwindSafe(action));
        let unreached = CRASH_AFTER.replace(None);
        assert!(
            unreached.is_none() && crash.is_err(),
            "did not interrupt at {step}"
        );
    }

    fn undo_steps(original_absent: bool) -> &'static [&'static str] {
        if original_absent {
            &[
                "remove empty undo",
                "remove absence marker",
                "remove marker parent",
            ]
        } else {
            &["move undo to live"]
        }
    }

    fn assert_prepared_retained(run: &RestoreRun<'_>) {
        let discarded = run.scratch_dir(ENTRY).join("discarded/configs_tree");
        let copies = fs::read_dir(discarded)
            .into_iter()
            .flatten()
            .map(|slot| slot.unwrap().path().join("temp/a.toml"));
        assert!(
            std::iter::once(run.temp_root(ENTRY).unwrap().join("a.toml"))
                .chain(std::iter::once(run.targets[ENTRY].join("a.toml")))
                .chain(copies)
                .any(|path| fs::read(path).is_ok_and(|bytes| bytes == PREPARED))
        );
    }

    #[test]
    fn boot_rollback_resumes_after_each_mutation_and_before_record() {
        for row in [
            Row::BeforePark,
            Row::BetweenSwapRenames,
            Row::InstallingAfterSwap,
            Row::InstalledPreparedLive,
            Row::BetweenRollbackRenames,
            Row::AfterRestore,
            Row::ManualExit,
        ] {
            for original_absent in [false, true] {
                let mut steps = Vec::new();
                if matches!(row, Row::InstalledPreparedLive | Row::AfterRestore) {
                    steps.push("discard temp");
                }
                if matches!(row, Row::InstallingAfterSwap | Row::InstalledPreparedLive) {
                    steps.push("move prepared live to temp");
                }
                if matches!(
                    row,
                    Row::BetweenSwapRenames
                        | Row::InstallingAfterSwap
                        | Row::InstalledPreparedLive
                        | Row::BetweenRollbackRenames
                ) {
                    steps.extend_from_slice(undo_steps(original_absent));
                }
                if original_absent && matches!(row, Row::AfterRestore) {
                    steps.extend(["remove absence marker", "remove marker parent"]);
                }
                steps.push("before RolledBack");
                for &state in row.states() {
                    for &step in &steps {
                        with_entry(original_absent, |run, journal, plan| {
                            set_row(
                                run,
                                row,
                                original_absent,
                                matches!(row, Row::InstalledPreparedLive),
                            );
                            if original_absent && matches!(row, Row::AfterRestore) {
                                park_original(run, true);
                                fs::remove_dir(run.undo_root(ENTRY).unwrap()).unwrap();
                            }
                            journal.record(ENTRY, state).unwrap();
                            interrupt(step, || {
                                run.recover(
                                    plan,
                                    &mut InterruptedJournal {
                                        inner: journal,
                                        fail: None,
                                    },
                                )
                                .unwrap();
                            });
                            assert_eq!(journal.0[ENTRY], state);
                            if step == "remove empty undo" {
                                assert!(!run.undo_root(ENTRY).unwrap().exists());
                                assert_eq!(
                                    fs::read(run.absence_marker(ENTRY).unwrap()).unwrap(),
                                    b"1"
                                );
                            }
                            if !matches!(row, Row::ManualExit) {
                                assert_prepared_retained(run);
                            }
                            let discard_on_restart = state != RestoreState::Installing
                                && !run.undo_root(ENTRY).unwrap().exists();
                            assert_eq!(run.recover(plan, journal).unwrap().rolled_back, [ENTRY]);
                            assert_original(run, original_absent);
                            let temp = run.temp_root(ENTRY).unwrap();
                            if discard_on_restart || matches!(row, Row::ManualExit) {
                                assert!(!temp.exists());
                            } else {
                                assert_eq!(fs::read(temp.join("a.toml")).unwrap(), PREPARED);
                            }
                            if matches!(row, Row::InstalledPreparedLive) {
                                assert!(!run
                                    .scratch_dir(ENTRY)
                                    .join("discarded/configs_tree/1")
                                    .exists());
                                let displaced = run
                                    .scratch_dir(ENTRY)
                                    .join("discarded/configs_tree/0/temp/other");
                                assert_eq!(fs::read(displaced).unwrap(), b"keep this other tree");
                            } else {
                                assert!(!run.scratch_dir(ENTRY).join("discarded").exists());
                            }
                        });
                    }
                }
            }
        }
    }

    #[test]
    fn in_run_journal_failure_rollback_resumes_at_boot_after_each_mutation() {
        for original_absent in [false, true] {
            let steps = ["move prepared live to temp"]
                .into_iter()
                .chain(undo_steps(original_absent).iter().copied())
                .chain(["before RolledBack"]);
            for step in steps {
                for failure in [
                    RestoreState::Installed,
                    RestoreState::ValidatedOffline,
                    RestoreState::Committed,
                ] {
                    with_entry(original_absent, |run, journal, plan| {
                        interrupt(step, || {
                            run.install_entry(
                                ENTRY,
                                plan,
                                &mut InterruptedJournal {
                                    inner: journal,
                                    fail: Some(failure),
                                },
                                &|_| Ok(()),
                            )
                            .unwrap();
                        });
                        assert_ne!(journal.0[ENTRY], RestoreState::RolledBack);
                        let installing = journal.0[ENTRY] == RestoreState::Installing;
                        if step == "remove empty undo" {
                            assert!(!run.undo_root(ENTRY).unwrap().exists());
                            assert_eq!(fs::read(run.absence_marker(ENTRY).unwrap()).unwrap(), b"1");
                        }
                        assert_prepared_retained(run);
                        assert_eq!(run.recover(plan, journal).unwrap().rolled_back, [ENTRY]);
                        assert_original(run, original_absent);
                        assert!(!run.scratch_dir(ENTRY).join("discarded").exists());
                        // Installing with undo already restored looks like a
                        // pre-swap crash, so core keeps the prepared temp.
                        assert_eq!(
                            run.temp_root(ENTRY).unwrap().exists(),
                            installing || step == "move prepared live to temp"
                        );
                    });
                }
            }
        }
    }

    #[test]
    fn boot_resumes_retiring_staging_after_partial_delete() {
        with_entry(false, |run, journal, plan| {
            journal.record(ENTRY, RestoreState::Installed).unwrap();
            let retiring = run
                .scratch_dir(ENTRY)
                .join("discarded/configs_tree/0/retiring");
            let interrupted = retiring.clone();
            crate::restore_fs::set_fault(Some(Box::new(move |operation, path, _| {
                if operation == "remove" && path == interrupted {
                    fs::remove_file(path.join("a.toml"))?;
                    return Err(std::io::Error::other("interrupted staging deletion"));
                }
                Ok(())
            })));
            let result = run.recover_at_startup(plan, journal);
            crate::restore_fs::set_fault(None);

            assert!(
                matches!(result, Err(RestoreError::Io(error)) if error.to_string() == "interrupted staging deletion")
            );
            assert_eq!(journal.0[ENTRY], RestoreState::RolledBack);
            assert_original(run, false);
            assert!(retiring.is_dir() && !retiring.join("a.toml").exists());

            let outcome = run.recover_at_startup(plan, journal).unwrap();
            assert!(outcome.retained_staging.is_empty());
            assert!(!run.scratch_dir(ENTRY).join("discarded").exists());
            assert!(!run.temp_root(ENTRY).unwrap().exists());
            assert_original(run, false);
        });
    }

    #[test]
    fn boot_table_changed_live_with_parked_absence_preserves_all_trees() {
        with_entry(true, |run, journal, plan| {
            set_row(run, Row::InstalledPreparedLive, true, true);
            let live = &run.targets[ENTRY];
            let undo = run.undo_root(ENTRY).unwrap();
            let temp = run.temp_root(ENTRY).unwrap();
            fs::write(live.join("a.toml"), b"owner write").unwrap();
            journal.record(ENTRY, RestoreState::Installed).unwrap();
            let outcome = run.recover(plan, journal).unwrap();
            assert_eq!(fs::read(live.join("a.toml")).unwrap(), b"owner write");
            assert_eq!(fs::read_dir(&undo).unwrap().count(), 0);
            assert_eq!(fs::read(run.absence_marker(ENTRY).unwrap()).unwrap(), b"1");
            assert_eq!(
                fs::read(temp.join("other")).unwrap(),
                b"keep this other tree"
            );
            assert_eq!(outcome.ambiguous_entries, [ENTRY]);
            assert!(outcome.rolled_back.is_empty());
            assert_eq!(journal.0[ENTRY], RestoreState::Installed);
        });
    }

    #[test]
    fn boot_table_empty_original_without_fingerprints_is_ambiguous() {
        with_entry(false, |run, journal, _| {
            fs::remove_file(run.targets[ENTRY].join("a.toml")).unwrap();
            let plan = run.plan_entry(ENTRY).unwrap();
            set_row(run, Row::InstalledPreparedLive, false, false);
            journal.record(ENTRY, RestoreState::Installed).unwrap();
            let outcome = run.recover(&plan, journal).unwrap();
            assert_eq!(outcome.ambiguous_entries, [ENTRY]);
            assert_eq!(
                fs::read(run.targets[ENTRY].join("a.toml")).unwrap(),
                PREPARED
            );
            assert_eq!(
                fs::read_dir(run.undo_root(ENTRY).unwrap()).unwrap().count(),
                0
            );
        });
    }

    #[test]
    fn combinations_outside_the_boot_table_preserve_live_undo_and_temp() {
        const CHANGED: &[u8] = b"unrecognized tree";
        for original_absent in [false, true] {
            let preimage = (!original_absent).then_some(ORIGINAL);
            for state in [
                RestoreState::Installing,
                RestoreState::Installed,
                RestoreState::ValidatedOffline,
            ] {
                // Undo: absent, parked, or present with unrecognized content.
                for undo in 0..3 {
                    for temp in [None, Some(PREPARED), Some(CHANGED)] {
                        for live in [None, Some(PREPARED), Some(ORIGINAL), Some(CHANGED)] {
                            let automatic = if state == RestoreState::Installing {
                                if undo == 0 {
                                    live == preimage
                                } else {
                                    undo == 1
                                        && ((temp.is_some() && live.is_none())
                                            || (temp.is_none() && live == Some(PREPARED)))
                                }
                            } else if undo == 0 {
                                live == preimage && (temp.is_none() || temp == Some(PREPARED))
                            } else {
                                undo == 1
                                    && (live == Some(PREPARED)
                                        || (live.is_none() && temp == Some(PREPARED)))
                            };
                            if automatic {
                                continue;
                            }
                            with_entry(original_absent, |run, journal, plan| {
                                let live_path = &run.targets[ENTRY];
                                let temp_path = run.temp_root(ENTRY).unwrap();
                                let undo_path = run.undo_root(ENTRY).unwrap();
                                if undo != 0 {
                                    park_original(run, original_absent);
                                    if undo == 2 {
                                        fs::write(undo_path.join("a.toml"), CHANGED).unwrap();
                                    }
                                }
                                for (path, contents) in [(live_path, live), (&temp_path, temp)] {
                                    if path.exists() {
                                        fs::remove_dir_all(path).unwrap();
                                    }
                                    if let Some(bytes) = contents {
                                        fs::create_dir(path).unwrap();
                                        fs::write(path.join("a.toml"), bytes).unwrap();
                                    }
                                }
                                fn snapshot(
                                    path: &Path,
                                ) -> Option<Vec<(std::ffi::OsString, Vec<u8>)>>
                                {
                                    path.exists().then(|| {
                                        fs::read_dir(path)
                                            .unwrap()
                                            .map(|entry| {
                                                let entry = entry.unwrap();
                                                (entry.file_name(), fs::read(entry.path()).unwrap())
                                            })
                                            .collect()
                                    })
                                }
                                let roots = [live_path.as_path(), &undo_path, &temp_path];
                                let before = roots.map(snapshot);
                                let marker = run.absence_marker(ENTRY).unwrap();
                                let marker_before = fs::read(&marker).ok();
                                journal.record(ENTRY, state).unwrap();
                                let outcome = run.recover(plan, journal).unwrap();
                                assert_eq!(outcome.ambiguous_entries, [ENTRY], "{state:?}, absence={original_absent}, undo={undo}, temp={temp:?}, live={live:?}");
                                assert_eq!(roots.map(snapshot), before);
                                assert_eq!(fs::read(marker).ok(), marker_before);
                                assert_eq!(journal.0[ENTRY], state);
                                assert!(!run.scratch_dir(ENTRY).join("discarded").exists());
                            });
                        }
                    }
                }
            }
        }
    }
}
