use crate::publication::newest_backup::{outlived, remember, FILE};
use crate::test_support::*;
use crate::*;
use engram_store::GenerationRow;
use engram_worker_harness::WorkerHarness;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

const DATABASE: [&str; 3] = ["store.db", "store.db-wal", "store.db-shm"];

fn serial() -> (impl Drop, std::sync::MutexGuard<'static, ()>) {
    (
        kdf(),
        SESSION_FIX_TESTS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    )
}

type Database = BTreeMap<&'static str, Vec<u8>>;

/// A computer with cloud backup and two modules.
struct Computer {
    worker: WorkerHarness,
    home: PathBuf,
    /// None while Engram isn't running.
    running: Option<EngramState>,
    params: Value,
}

impl Computer {
    fn new(marker: u8) -> Option<Self> {
        let (worker, home, state, params) = fleet_worker_fixture([marker; 16])?;
        write_fleet_module(&home, "alpha", "alpha/tree", 0x11);
        write_fleet_module(&home, "notes", "notes/tree", 0x22);
        Some(Self {
            worker,
            home,
            running: Some(state),
            params,
        })
    }

    fn state(&self) -> &EngramState {
        self.running.as_ref().unwrap()
    }

    fn store(&self) -> &engram_store::EngramStore {
        self.state().store.as_ref().unwrap()
    }

    fn data_dir(&self) -> PathBuf {
        self.home.join("engram")
    }

    fn stop(&mut self) {
        self.running = None;
    }

    fn start(&mut self) {
        let (_, state) = ceremony_test_state_at(self.data_dir());
        state.settings.test_cloud_url(&self.worker.base_url());
        boot_recovery(&state).unwrap();
        self.running = Some(state);
    }

    fn database(&self) -> Database {
        assert!(self.running.is_none());
        DATABASE
            .into_iter()
            .filter_map(|name| Some((name, std::fs::read(self.data_dir().join(name)).ok()?)))
            .collect()
    }

    fn replace_database(&self, database: &Database) {
        assert!(self.running.is_none());
        for name in DATABASE {
            let _ = std::fs::remove_file(self.data_dir().join(name));
        }
        for (name, bytes) in database {
            std::fs::write(self.data_dir().join(name), bytes).unwrap();
        }
    }

    /// An older program starts on the database that was put back. It ignores the
    /// file `newest-backup.json`, and deletes every staging folder that its database
    /// doesn't know.
    fn run_an_older_program(&self) -> EngramState {
        assert!(self.running.is_none());
        let (_, state) = ceremony_test_state_at(self.data_dir());
        state.settings.test_cloud_url(&self.worker.base_url());
        state.reclaim_unindexed_staging();
        state
    }

    fn write_alpha(&self, text: &str) {
        std::fs::write(self.home.join("alpha/tree/later.txt"), text).unwrap();
    }

    fn back_up(&self) -> GenerationRow {
        let run = self.state().backup_run_management(&self.params).unwrap();
        assert_eq!(run["published"], true, "{run}");
        self.row(run["generation"].as_u64().unwrap())
    }

    fn row(&self, generation: u64) -> GenerationRow {
        self.store().generation(Some(generation)).unwrap().unwrap()
    }

    fn with(&self, extra: Value) -> Value {
        let mut params = self.params.clone();
        for (name, value) in extra.as_object().unwrap() {
            params[name] = value.clone();
        }
        params
    }
}

impl Drop for Computer {
    fn drop(&mut self) {
        self.running = None;
        let _ = std::fs::remove_dir_all(&self.home);
    }
}

/// An update that is undone puts an earlier copy of the database back, and a
/// damaged database is replaced by an empty one.
#[test]
fn a_replaced_database_goes_on_from_the_newest_uploaded_backup() {
    let _guards = serial();
    let Some(mut computer) = Computer::new(0xd6) else {
        return;
    };
    computer.back_up();
    computer.stop();
    let earlier = computer.database();
    computer.start();
    computer.write_alpha("second");
    let mut newest = computer.back_up();
    assert_eq!(newest.device_seq, 2);
    let device = computer.state().enrollment().unwrap().device_pseudonym;

    // From now on, only an earlier copy can stand for this module.
    write_fleet_descriptor(&computer.home, "notes", "{");
    for database in [earlier, Database::new()] {
        computer.stop();
        computer.replace_database(&database);
        computer.start();
        assert_eq!(
            computer.store().newest_published_generation().unwrap(),
            Some(newest.clone()),
            "with everything that this computer knew about it"
        );
        assert!(staging_dir_of(computer.state(), &newest).is_dir());

        computer.write_alpha(&format!("after {}", newest.device_seq));
        let next = computer.back_up();
        assert_eq!(next.device_seq, newest.device_seq + 1);
        let skips = next.capture_skips.as_ref().unwrap();
        let carried = skips.iter().find(|skip| skip.entry_id == "notes").unwrap();
        assert!(
            carried
                .reason
                .contains(&format!("unchanged from generation {}", newest.device_seq)),
            "{carried:?}"
        );
        let target = computer.home.join(format!("restored-{}", next.device_seq));
        let restore = json!({
            "generation": next.device_seq, "paths": ["notes/tree"], "targetRoot": target,
        });
        computer
            .state()
            .restore_run(&computer.with(restore))
            .unwrap();
        assert_eq!(
            std::fs::read(target.join("notes_tree/data.bin")).unwrap(),
            vec![0x22; 96_000]
        );
        computer.state().refresh_health_cache();
        assert_eq!(computer.state().fell_out(), None);
        newest = next;
    }

    assert_eq!(
        computer.state().enrollment().unwrap().device_pseudonym,
        device
    );
    let list = computer.state().backup_list(&computer.params).unwrap();
    let listed: BTreeSet<_> = list["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| {
            (
                item["thisComputer"].as_bool().unwrap(),
                item["generation"].as_u64().unwrap(),
            )
        })
        .collect();
    let own = (1..=4)
        .map(|number| (true, number))
        .collect::<BTreeSet<_>>();
    assert_eq!(listed, own);
}

/// Then the staging folder of the newest backup is gone for good, and with it the
/// list of what a later backup can take over from it.
#[test]
fn a_backup_takes_over_from_an_uploaded_one_whose_folder_an_older_program_deleted() {
    let _guards = serial();
    let Some(mut computer) = Computer::new(0xd9) else {
        return;
    };
    for name in ["one.txt", "two.txt"] {
        std::fs::write(computer.home.join("notes/tree").join(name), name).unwrap();
    }
    let database = write_fleet_sparse_page_db_module(&computer.home, "spending", 60, 60);
    computer.back_up();
    computer.stop();
    let earlier = computer.database();
    computer.start();
    database
        .execute("UPDATE t SET v = zeroblob(3000) WHERE id = 7", [])
        .unwrap();
    computer.write_alpha("second");
    let newest = computer.back_up();
    let run = json!({"generation": newest.device_seq});
    let recorded = run_journal(computer.state(), &run);
    let read_at = read_times(computer.state(), Some(newest.device_seq));
    let folder = staging_dir_of(computer.state(), &newest);

    computer.stop();
    computer.replace_database(&earlier);
    drop(computer.run_an_older_program());
    assert!(!folder.exists());
    std::fs::remove_dir_all(computer.data_dir().join(PAGE_MAP_CACHE_DIR)).unwrap();
    computer.start();
    let catalog = computer.home.join("spending/engram-catalog.json");
    let valid_catalog = std::fs::read(&catalog).unwrap();
    // From now on, only an earlier copy can stand for these modules.
    for module in ["notes", "spending"] {
        write_fleet_descriptor(&computer.home, module, "{");
    }
    computer.write_alpha("third");
    let next = computer.back_up();

    assert_eq!(next.device_seq, newest.device_seq + 1);
    let sorted = |mut items: Vec<engram_core::staging::StagedItem>| {
        for item in &mut items {
            item.closure_only.sort_by_key(|object| object.object_id);
        }
        items
    };
    let run = json!({"generation": next.device_seq});
    let taken_over = run_journal(computer.state(), &run);
    let times = read_times(computer.state(), Some(next.device_seq));
    let objects =
        |row: &GenerationRow, entry: &str| row.generation_closure_entries.as_ref().unwrap()[entry];
    for entry in ["notes/tree", "spending/store"] {
        assert_eq!(
            sorted(taken_over.entries[entry].clone()),
            sorted(carried_items(&recorded.entries[entry], newest.key_epoch)),
            "{entry} as the journal had it"
        );
        assert_eq!(times[entry], read_at[entry], "{entry}");
        assert_eq!(objects(&next, entry), objects(&newest, entry), "{entry}");
    }
    assert!(
        taken_over.entries["notes/tree"]
            .iter()
            .any(|item| item.chunks.iter().any(|object| object.slice.is_some())),
        "small files lie in a pack"
    );

    // The catalog says how the restored database is called.
    drop(database);
    std::fs::write(&catalog, valid_catalog).unwrap();
    let target = computer.home.join("restored");
    let restore = json!({
        "generation": next.device_seq,
        "paths": ["notes/tree", "spending/store"],
        "targetRoot": target,
    });
    computer
        .state()
        .restore_run(&computer.with(restore))
        .unwrap();
    assert_eq!(
        std::fs::read(target.join("notes_tree/two.txt")).unwrap(),
        b"two.txt"
    );
    let changed: i64 = rusqlite::Connection::open(target.join("spending_store/store.db"))
        .unwrap()
        .query_row(
            "SELECT count(*) FROM t WHERE v = zeroblob(3000)",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(changed, 1);
}

/// Otherwise the backup page would offer this computer a new entry in the account
/// until the next nightly backup, and a person who accepts loses the backups that wait
/// for their upload, for nothing.
#[test]
fn what_an_older_program_took_for_another_computer_is_forgotten_with_the_note() {
    use crate::enrollment::replace::FellOut;
    let _guards = serial();
    let Some(mut computer) = Computer::new(0xda) else {
        return;
    };
    computer.back_up();
    computer.stop();
    let earlier = computer.database();
    computer.start();
    computer.write_alpha("second");
    let newest = computer.back_up();

    computer.stop();
    computer.replace_database(&earlier);
    let older = computer.run_an_older_program();
    let (code, _) = older.backup_run_management(&computer.params).unwrap_err();
    assert!(code.ends_with(engram_store::COPIED_COMPUTER_CODE), "{code}");
    // An upload of a waiting backup is refused for the same reason.
    older
        .store
        .as_ref()
        .unwrap()
        .put_last_publish_failure(&engram_store::LastPublishFailureRow {
            generation_seq: 2,
            code: "publish_cloud_equivocation_detected".into(),
            at: 1_790_000_000,
            used_bytes: None,
            quota_bytes: None,
        })
        .unwrap();
    assert_eq!(older.fell_out(), Some(FellOut::Copied));
    drop(older);

    computer.start();
    computer.state().refresh_health_cache();
    assert_eq!(
        computer.store().newest_published_generation().unwrap(),
        Some(newest)
    );
    assert_eq!(computer.state().fell_out(), None);
}

/// The copy of a disk has the note, too. It names nothing that the other
/// computer uploads afterwards.
#[test]
fn a_backup_from_a_copy_of_this_disk_still_stops_this_computer() {
    let _guards = serial();
    let Some(mut computer) = Computer::new(0xd7) else {
        return;
    };
    let own = computer.back_up();
    let vault = computer.state().keystore.as_ref().unwrap().test_vault();
    computer.stop();
    let other_home = ceremony_test_dir();
    let other_data = other_home.join("engram");
    engram_core::private_fs::create_dir(&other_data).unwrap();
    let original_data = computer.data_dir();
    for name in ["keystore.json", FILE] {
        copy_private_fixture_file(&original_data.join(name), &other_data.join(name));
    }
    snapshot_sqlite_db(
        &original_data.join("store.db"),
        &other_data.join("store.db"),
    );
    let (_, mut other) = ceremony_test_state_at(other_data.clone());
    other.keystore = Some(keystore::KeystoreFile::with_vault(
        &other_data,
        Arc::new(vault),
    ));
    other.settings.test_cloud_url(&computer.worker.base_url());
    write_fleet_module(&other_home, "alpha", "alpha/tree", 0x33);
    let run = other.backup_run_management(&computer.params).unwrap();
    assert_eq!(run["published"], true, "{run}");
    assert_eq!(run["generation"], own.device_seq + 1);

    computer.start();
    computer.write_alpha("later");
    let (code, detail) = computer
        .state()
        .backup_run_management(&computer.params)
        .unwrap_err();
    assert!(
        code.ends_with("cloud_equivocation_detected"),
        "{code}: {detail}"
    );
    assert_eq!(
        computer.store().newest_published_generation().unwrap(),
        Some(own)
    );
    close_state_and_remove_dir(other, &other_home);
}

/// The note is written before the database says the same. After a crash in
/// between, the backup itself still waits here with its files.
#[test]
fn an_upload_that_the_database_did_not_record_is_finished_and_not_replaced() {
    let _guards = serial();
    let Some(mut computer) = Computer::new(0xd8) else {
        return;
    };
    computer.back_up();
    computer.write_alpha("second");
    computer
        .state()
        .backup_run_management(&computer.with(json!({"captureOnly": true})))
        .unwrap();
    let waiting = computer.row(2);
    computer.stop();
    let before_the_upload = computer.database();
    computer.start();
    let uploaded = computer.state().backup_publish(&computer.params).unwrap();
    assert_eq!(uploaded["published"], true, "{uploaded}");
    computer.stop();
    computer.replace_database(&before_the_upload);
    computer.start();

    assert_eq!(computer.row(2), waiting);
    assert!(staging_dir_of(computer.state(), &waiting).is_dir());
    let finished = computer.state().backup_publish(&computer.params).unwrap();
    assert_eq!(finished["generation"], 2);
    assert!(computer.row(2).published);
    computer.write_alpha("third");
    assert_eq!(computer.back_up().device_seq, 3);
}

/// An enrolled computer whose database knows one uploaded backup, and the row of
/// a later one.
fn with_a_later_backup() -> (PathBuf, EngramState, GenerationRow) {
    let (path, state) = publish_staleness_fixture(Some(1), 0);
    let store = state.store.as_ref().unwrap();
    let mut later = store.newest_published_generation().unwrap().unwrap();
    later.device_seq = 3;
    later.pub_id = [3; 16];
    later.commit_hash = [3; 32];
    later.manifest_object_id = [3; 16];
    remember(
        store,
        state.keystore.as_ref().unwrap(),
        &state.enrollment().unwrap(),
        &later,
        Some((40, 2)),
    );
    (path, state, later)
}

fn newest(state: &EngramState) -> u64 {
    let store = state.store.as_ref().unwrap();
    let row = store.newest_published_generation().unwrap();
    row.map_or(0, |row| row.device_seq)
}

#[test]
fn only_a_readable_note_of_this_very_enrollment_counts() {
    let _kdf = kdf();
    let (path, state, later) = with_a_later_backup();
    let note = path.join(FILE);
    let body: Value = serde_json::from_slice(&std::fs::read(&note).unwrap()).unwrap();
    let start_with = |body: &[u8]| {
        std::fs::write(&note, body).unwrap();
        state.adopt_newest_backup();
        newest(&state)
    };
    for member in ["account_id", "device_pseudonym"] {
        let mut foreign = body.clone();
        foreign[member] = json!(vec![0u8; 16]);
        assert_eq!(start_with(foreign.to_string().as_bytes()), 1, "{member}");
    }
    assert_eq!(start_with(b"{"), 1);

    let mut newer = body;
    newer["later"] = json!({"any": 1});
    newer["backup"]["later"] = json!(1);
    assert_eq!(start_with(newer.to_string().as_bytes()), 3);
    let added = state
        .store
        .as_ref()
        .unwrap()
        .generation(Some(3))
        .unwrap()
        .unwrap();
    assert_eq!(
        added,
        GenerationRow {
            uploaded_bytes: Some(40),
            uploaded_objects: Some(2),
            ..later
        }
    );
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

/// A program from before the note clears the list after a wipe and doesn't know that
/// it has to delete the note, too.
#[test]
fn a_backup_that_an_older_program_saw_wiped_does_not_come_back() {
    let _kdf = kdf();
    for lack_of_credit in [false, true] {
        let (path, state, later) = with_a_later_backup();
        let store = state.store.as_ref().unwrap();
        let keystore = state.keystore.as_ref().unwrap();
        let ks = state.enrollment().unwrap();
        if lack_of_credit {
            assert!(store.adopt_credit_wipe(ks.account_id, 100).unwrap());
        } else {
            store.wipe_backup_plane().unwrap();
            keystore.settle_cloud_wipe(ks.account_id, 5).unwrap();
        }
        assert!(path.join(FILE).exists());

        state.adopt_newest_backup();
        assert_eq!(newest(&state), 0, "lack of credit: {lack_of_credit}");
        assert!(!path.join(FILE).exists());

        // A backup from after the wipe is there.
        remember(store, keystore, &ks, &later, None);
        state.adopt_newest_backup();
        assert_eq!(newest(&state), 3, "lack of credit: {lack_of_credit}");
        drop(state);
        std::fs::remove_dir_all(path).unwrap();
    }
}

/// The cloud still has the backup, so it was made after the wipe, although this
/// computer took the wipe into account only later.
#[test]
fn a_backup_from_after_a_wipe_stays_noted_if_the_wipe_is_dealt_with_later() {
    let _kdf = kdf();
    for (made_after, lack_of_credit) in [(true, false), (true, true), (false, false)] {
        let (path, state, later) = with_a_later_backup();
        let store = state.store.as_ref().unwrap();
        let keystore = state.keystore.as_ref().unwrap();
        let ks = state.enrollment().unwrap();
        let in_cloud = if made_after {
            later.manifest_object_id
        } else {
            [9; 16]
        };
        if lack_of_credit {
            outlived(store, keystore, in_cloud, None, Some(100));
            assert!(store.skip_credit_wipe(ks.account_id, 100).unwrap());
        } else {
            outlived(store, keystore, in_cloud, Some(5), None);
            keystore.settle_cloud_wipe(ks.account_id, 5).unwrap();
        }

        state.adopt_newest_backup();
        let case = format!("made after: {made_after}, lack of credit: {lack_of_credit}");
        assert_eq!(newest(&state), if made_after { 3 } else { 1 }, "{case}");
        assert_eq!(path.join(FILE).exists(), made_after, "{case}");
        drop(state);
        std::fs::remove_dir_all(path).unwrap();
    }
}

/// Numbers start again after a wipe. The backup that the earlier database lists under
/// the number of the newest one is gone.
#[test]
fn a_database_from_before_a_wipe_goes_on_from_the_backup_after_it() {
    let _kdf = kdf();
    let (path, state, mut later) = with_a_later_backup();
    let store = state.store.as_ref().unwrap();
    let keystore = state.keystore.as_ref().unwrap();
    let ks = state.enrollment().unwrap();
    later.device_seq = 1;
    keystore.settle_cloud_wipe(ks.account_id, 5).unwrap();
    remember(store, keystore, &ks, &later, None);
    state.adopt_newest_backup();
    assert!(!keystore.cloud_wipe_waiting(), "this is the right database");

    // As the earlier database had it.
    store.note_backups_after_wipe(None).unwrap();
    state.adopt_newest_backup();
    assert!(
        keystore.cloud_wipe_waiting(),
        "its conversations still have to be compared with the cloud"
    );
    let newest = store.newest_published_generation().unwrap().unwrap();
    assert_eq!((newest.device_seq, newest.pub_id), (1, later.pub_id));
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

/// Otherwise the next start would bring back a backup of the enrollment that
/// the person took off this computer.
#[test]
fn unenrolling_deletes_the_note_or_changes_nothing() {
    let _kdf = kdf();
    let (path, state, _) = with_a_later_backup();
    let note = path.join(FILE);
    let confirmed = json!({"confirmPhrase": "delete my local engram enrollment"});
    let keystore = state.keystore.as_ref().unwrap();
    keystore.mark_cloud_purged().unwrap();

    // A folder that isn't empty can't be deleted as a file on any system.
    std::fs::remove_file(&note).unwrap();
    std::fs::create_dir_all(note.join("inner")).unwrap();
    let (code, detail) = state.unenroll(&confirmed).unwrap_err();
    assert_eq!(code, "local_cleanup_failed", "{detail}");
    assert_eq!(newest(&state), 1);
    assert!(state.enrollment().is_some());

    std::fs::remove_dir_all(&note).unwrap();
    std::fs::write(&note, b"{}").unwrap();
    state.unenroll(&confirmed).unwrap();
    assert!(!note.exists());
    assert_eq!(newest(&state), 0);
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}
