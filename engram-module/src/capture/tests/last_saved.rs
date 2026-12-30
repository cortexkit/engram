//! What a person learns about a project folder that didn't fit into the backup:
//! one sentence, and when an uploaded backup last read the folder.

use crate::test_support::*;
use crate::*;
use engram_core::control::{self, LifecycleAct, RecordBody};
use engram_store::{EarlierCopy, GenerationCaptureSkip, GenerationCaptureSkipCause as Cause};

/// The object limits of a backup in these tests. A small folder fits next to the
/// module under `ROOM`. Once it has grown, only its earlier copy does, and
/// nothing of it under `NO_ROOM`.
const ROOM: u64 = 5;
const NO_ROOM: u64 = 4;

struct Fixture {
    data_home: PathBuf,
    root: PathBuf,
    state: EngramState,
}

impl Fixture {
    /// A computer with one module and a project that lists `folders`.
    fn new(folders: &[&str]) -> Self {
        let (data_home, state) = fleet_backup_test_fixture();
        write_fleet_module(&data_home, "critical", "critical/state", 0x42);
        let root = repos::tests::unlinked_dir(&data_home).join("shop");
        repos::tests::init_repo(&root, &(folders.join("\n") + "\n"));
        for folder in folders {
            std::fs::create_dir_all(root.join(folder)).unwrap();
            std::fs::write(root.join(folder).join("note"), folder).unwrap();
        }
        register_test_roots(&state, vec![root.clone()]);
        Self {
            data_home,
            root,
            state,
        }
    }

    fn store(&self) -> &engram_store::EngramStore {
        self.state.store.as_ref().unwrap()
    }

    fn id(&self, folder: &str) -> String {
        repos::entry_id(&self.root, folder)
    }

    /// Make a full backup and count it as uploaded.
    fn back_up(&self, limit: Option<u64>) -> u64 {
        let mut params = json!({"captureOnly": true});
        if let Some(limit) = limit {
            params["testGenerationClosureLimit"] = json!(limit);
        }
        let run = self.state.backup_run_management(&params).unwrap();
        let generation = run["generation"].as_u64().unwrap();
        self.store()
            .complete_publication(generation, 0, 0, 1, [0; 16])
            .unwrap();
        generation
    }

    fn grow(&self, folder: &str) {
        for i in 0..40 {
            let file = self.root.join(folder).join(format!("grown-{i}"));
            std::fs::write(file, vec![i as u8; 500_000]).unwrap();
        }
    }

    /// When backup `generation` says that it read the folder.
    fn read_at(&self, generation: u64, folder: &str) -> Option<u64> {
        let read_at = read_times(&self.state, Some(generation))[&self.id(folder)] / 1_000;
        assert!(read_at > 0);
        Some(read_at)
    }

    /// The problem that the overview shows: its sentence, and `lastSavedAt`.
    fn problem(&self) -> (String, Option<u64>) {
        self.state.refresh_health_cache();
        // A computer without the vault's recovery key always hears about that.
        self.state
            .health_cache
            .write()
            .unwrap()
            .missing_recovery_key = false;
        let account = self.state.enrollment().unwrap().account_id;
        let problem = self
            .state
            .backup_health_problem_at(account, true, test_now_unix_ms(), None)
            .expect("the backup lacks something");
        assert_eq!(problem["code"], "backup_health_degraded");
        (
            problem["sentence"].as_str().unwrap().to_owned(),
            problem.get("lastSavedAt").map(|at| at.as_u64().unwrap()),
        )
    }

    fn last_saved_at(&self) -> Option<u64> {
        self.problem().1
    }

    fn sql(&self) -> rusqlite::Connection {
        rusqlite::Connection::open(self.data_home.join("engram/store.db")).unwrap()
    }

    fn edit_skips(&self, generation: u64, edit: impl FnOnce(&mut Vec<GenerationCaptureSkip>)) {
        let row = self.store().generation(Some(generation)).unwrap().unwrap();
        let mut skips = row.capture_skips.unwrap();
        edit(&mut skips);
        let changed = self
            .sql()
            .execute(
                "UPDATE generations SET capture_skips_json=?2 WHERE device_seq=?1",
                rusqlite::params![generation as i64, serde_json::to_vec(&skips).unwrap()],
            )
            .unwrap();
        assert_eq!(changed, 1);
    }

    /// Without what this backup noted about earlier ones, as older builds left it.
    fn forget_note(&self, generation: u64) {
        self.edit_skips(generation, |skips| {
            for skip in skips {
                if let Some(limit) = &mut skip.repo_limit {
                    limit.earlier_copy = None;
                }
            }
        });
    }

    fn finish(self) {
        drop(self.state);
        wait_for_store_closed(&self.data_home.join("engram"));
        std::fs::remove_dir_all(self.data_home).unwrap();
    }
}

#[test]
fn a_folder_that_only_earlier_backups_have_keeps_the_time_it_was_read() {
    let _kdf_slot = kdf();
    let f = Fixture::new(&["docs"]);
    let first = f.back_up(None);
    let read_at = f.read_at(first, "docs");
    f.grow("docs");

    let second = f.back_up(Some(NO_ROOM));
    let newest = f.store().generation(Some(second)).unwrap().unwrap();
    assert!(!newest
        .generation_closure_entries
        .unwrap()
        .contains_key(&f.id("docs")));
    assert_eq!(
        f.problem(),
        (
            "The folder docs in shop wasn't in the last backup, because there is more data here \
             than one backup can hold. Everything else was saved."
                .to_owned(),
            read_at
        )
    );
    // Each later backup hands the time on. Without these notes, it would have to
    // be searched for in the row of the first backup, which now says another one.
    for _ in 0..2 {
        f.back_up(Some(NO_ROOM));
    }
    f.sql()
        .execute("UPDATE generations SET created_at=1 WHERE device_seq=1", [])
        .unwrap();
    assert_eq!(f.last_saved_at(), read_at);
    // `backup.status` and the health metrics don't show the note.
    let status = f.state.status(&json!({}));
    let skip = &status["repoBackup"]["skips"][0];
    assert_eq!(skip["cause"], "repo_over_backup_limit");
    assert!(skip.get("earlierCopy").is_none(), "{skip}");
    f.finish();
}

#[test]
fn an_earlier_copy_that_the_last_backup_took_over_keeps_its_time() {
    let _kdf_slot = kdf();
    let f = Fixture::new(&["docs"]);
    let first = f.back_up(None);
    let read_at = f.read_at(first, "docs");
    f.grow("docs");
    for _ in 0..2 {
        let next = f.back_up(Some(ROOM));
        assert_eq!(f.read_at(next, "docs"), read_at, "it was taken over");
        assert_eq!(f.last_saved_at(), read_at);
    }
    // The time is still the one at which it was read, not that of the last
    // backup that has it.
    f.back_up(Some(NO_ROOM));
    assert_eq!(f.last_saved_at(), read_at);
    f.finish();
}

/// Only a full backup clears the warning, but a backup of the project alone can
/// have saved the folder in the meantime.
#[test]
fn a_later_backup_of_the_project_alone_counts() {
    let _kdf_slot = kdf();
    let f = Fixture::new(&["docs"]);
    f.back_up(Some(NO_ROOM));
    assert_eq!(f.last_saved_at(), None);
    let project = f.back_up(None);
    f.sql()
        .execute(
            "UPDATE generations SET full_backup=0 WHERE device_seq=?1",
            [project as i64],
        )
        .unwrap();
    assert_eq!(f.last_saved_at(), f.read_at(project, "docs"));
    f.finish();
}

#[test]
fn a_folder_that_no_backup_has_gets_no_time() {
    let _kdf_slot = kdf();
    let f = Fixture::new(&["docs"]);
    for _ in 0..2 {
        f.back_up(Some(NO_ROOM));
        let (sentence, last_saved_at) = f.problem();
        assert!(
            sentence.starts_with("The folder docs in shop wasn't in"),
            "{sentence}"
        );
        assert_eq!(last_saved_at, None);
    }
    f.finish();
}

/// A backup that still waits for its upload can't be restored on another computer
/// and may never be uploaded.
#[test]
fn a_backup_that_was_never_uploaded_does_not_count() {
    let _kdf_slot = kdf();
    let f = Fixture::new(&["docs"]);
    f.state
        .backup_run_management(&json!({"captureOnly": true}))
        .unwrap();
    f.grow("docs");
    f.state
        .backup_run_management(&json!({
            "captureOnly": true, "testGenerationClosureLimit": NO_ROOM,
        }))
        .unwrap();
    let (sentence, last_saved_at) = f.problem();
    assert_eq!(last_saved_at, None);
    assert!(
        !sentence.contains("Everything else"),
        "nothing is uploaded yet: {sentence}"
    );
    f.finish();
}

#[test]
fn a_folder_whose_only_backup_was_removed_gets_no_time() {
    let _kdf_slot = kdf();
    let f = Fixture::new(&["docs"]);
    let first = f.back_up(None);
    f.grow("docs");
    f.back_up(Some(NO_ROOM));
    assert_eq!(f.last_saved_at(), f.read_at(first, "docs"));
    let ks = f.state.enrollment().unwrap();
    let manifest = f.store().generation(Some(first)).unwrap().unwrap();
    f.store()
        .with_backup_app_write(ks.account_id, |write| {
            write.mark_restore_point_deleted(
                ks.device_pseudonym,
                first,
                manifest.manifest_object_id,
            )
        })
        .unwrap();
    assert_eq!(f.last_saved_at(), None);
    f.back_up(Some(NO_ROOM));
    assert_eq!(f.last_saved_at(), None);
    f.finish();
}

/// After that the cloud no longer keeps the copy for good, and only the cloud
/// knows when it goes.
#[test]
fn a_copy_that_a_person_let_go_gets_no_time() {
    let _kdf_slot = kdf();
    let f = Fixture::new(&["docs"]);
    let first = f.back_up(None);
    let read_at = f.read_at(first, "docs");
    f.grow("docs");
    let second = f.back_up(Some(NO_ROOM));
    let ks = f.state.enrollment().unwrap();
    let key = engram_core::account::derive_entry_pseudonym_key(&ks.bmk_for_epoch(0).unwrap());
    let signer = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed);
    let act = |body| control::sign_record([0; 32], 1, &signer, RecordBody::Lifecycle(body));
    let release = |device, rank| {
        act(LifecycleAct::ReleaseEntryFloors {
            floors: vec![control::EntryFloor {
                device,
                entry: engram_core::account::entry_pseudonym(&key, &f.id("docs")),
                rank,
            }],
        })
    };
    let own = ks.device_pseudonym;
    for other in [
        vec![release([0x77; 16], first)],
        vec![release(own, first + 7)],
        // This backup has a number that was given again after all were deleted.
        vec![release(own, first), act(LifecycleAct::BackupWipe)],
    ] {
        last_copy::forget_released_in_history(f.store(), &ks, &other);
        assert_eq!(f.last_saved_at(), read_at);
    }
    last_copy::forget_released_in_history(f.store(), &ks, &[release(own, first)]);
    assert_eq!(f.last_saved_at(), None);
    let row = f.store().generation(Some(second)).unwrap().unwrap();
    let skips = row.capture_skips.unwrap();
    let over_limit = skips.iter().find_map(|skip| skip.repo_limit.as_ref());
    assert_eq!(
        over_limit.unwrap().earlier_copy,
        Some(EarlierCopy::NoneKnown)
    );
    f.back_up(Some(NO_ROOM));
    assert_eq!(f.last_saved_at(), None, "the next backup knows it, too");
    f.finish();
}

#[test]
fn of_two_left_out_folders_the_time_is_that_of_the_named_one() {
    let _kdf_slot = kdf();
    let f = Fixture::new(&["designs", "docs"]);
    let first = f.back_up(None);
    let read_at = f.read_at(first, "designs");
    for folder in ["designs", "docs"] {
        f.grow(folder);
    }
    let second = f.back_up(Some(NO_ROOM - 1));
    let expected = "The folder designs in shop wasn't in the last backup, because there is more \
                    data here than one backup can hold, and 1 more.";
    assert_eq!(f.problem(), (expected.to_owned(), read_at));
    // The other folder of the project is missing for another reason, and both
    // are named.
    f.edit_skips(second, |skips| {
        let docs = f.id("docs");
        let skip = skips.iter_mut().find(|skip| skip.entry_id == docs).unwrap();
        skip.cause = Cause::WorkspaceUnreadable;
    });
    let snapshot = |state: &EngramState| state.health_cache.read().unwrap().clone();
    let (sentence, last_saved_at) = f.problem();
    assert_eq!(sentence, expected);
    assert_eq!(last_saved_at, read_at);
    assert!(!snapshot(&f.state).over_limit.rest_was_saved);
    f.finish();
}

/// Backups of older builds have no note. The row of a full backup that took
/// nothing over still tells when it read a folder.
#[test]
fn backups_of_older_builds_are_searched() {
    let _kdf_slot = kdf();
    let f = Fixture::new(&["docs"]);
    let first = f.back_up(None);
    f.grow("docs");
    let carried = f.back_up(Some(ROOM));
    let omitted = [f.back_up(Some(NO_ROOM)), f.back_up(Some(NO_ROOM))];
    let captured_at = f.store().generation(Some(first)).unwrap().unwrap();
    let captured_at = Some(captured_at.created_at * 1_000);
    for generation in [carried, omitted[0], omitted[1]] {
        f.forget_note(generation);
    }
    assert_eq!(f.last_saved_at(), captured_at);
    // The next backup writes down what the search found.
    f.back_up(Some(NO_ROOM));
    f.sql()
        .execute("UPDATE generations SET created_at=1 WHERE device_seq=1", [])
        .unwrap();
    assert_eq!(f.last_saved_at(), captured_at);

    // A backup of a single project doesn't tell which folders it took over.
    let last = f.back_up(Some(NO_ROOM));
    for generation in omitted.into_iter().chain([last - 1, last]) {
        f.forget_note(generation);
    }
    f.sql()
        .execute(
            "UPDATE generations SET full_backup=0 WHERE device_seq=?1",
            [first as i64],
        )
        .unwrap();
    assert_eq!(f.last_saved_at(), None);
    f.finish();
}

#[test]
fn everything_else_was_saved_only_if_nothing_else_is_missing() {
    let _kdf_slot = kdf();
    let f = Fixture::new(&["docs"]);
    let generation = f.back_up(Some(NO_ROOM));
    let sentence = "The folder docs in shop wasn't in the last backup, because there is more \
                    data here than one backup can hold";
    assert_eq!(
        f.problem().0,
        format!("{sentence}. Everything else was saved.")
    );
    let add = |cause, reason: &str| {
        f.edit_skips(generation, |skips| {
            skips.push(GenerationCaptureSkip {
                entry_id: "critical/more".into(),
                cause,
                reason: reason.into(),
                repo_limit: None,
            })
        })
    };
    // Nobody misses a socket or a folder that isn't there.
    add(Cause::NonRegularFilesystemEntry, "a socket");
    add(Cause::ExcludedPathAbsent, "not there");
    assert_eq!(
        f.problem().0,
        format!("{sentence}. Everything else was saved.")
    );
    // This one doesn't degrade health, but it is something else that was skipped.
    add(Cause::FilesOverBackupLimit, "did not fit");
    let shown = f.problem().0;
    assert!(!shown.contains("Everything else"), "{shown}");
    assert!(shown.contains(sentence), "{shown}");
    f.finish();
}
