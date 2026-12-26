use crate::publication::uploaded_staging::*;
use crate::test_support::*;
use crate::*;
use engram_core::envelope::{parse_header, ObjectType};
use engram_worker_harness::proxy::{ProxiedRequest, ProxyFault, RecordingProxy};
use engram_worker_harness::WorkerHarness;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

fn serial() -> (impl Drop, std::sync::MutexGuard<'static, ()>) {
    (
        crate::test_support::kdf(),
        SESSION_FIX_TESTS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    )
}

/// A computer with cloud backup that backs up one folder, holding a file that
/// is packed and one large enough to be chunked, and one page-db database.
struct Fixture {
    _worker: WorkerHarness,
    proxy: RecordingProxy,
    path: PathBuf,
    state: Arc<EngramState>,
    params: Value,
    source: PathBuf,
    database: rusqlite::Connection,
}

impl Fixture {
    fn new(marker: u8) -> Option<Self> {
        let (worker, path, state, mut params) = upload_retry_fixture([marker; 16])?;
        let source = path.join("upload-source");
        let mut large = Vec::new();
        for block in 0..40_000u32 {
            large.extend_from_slice(blake3::hash(&block.to_le_bytes()).as_bytes());
        }
        std::fs::write(source.join("tree/large.bin"), large).unwrap();
        let (database, _) = page_db_fixture(&path);
        std::fs::write(
            path.join("upload-catalog.json"),
            r#"{"schema_version":1,"module_id":"configs","entries":[
                {"entry_id":"configs/tree","class":"portable","mechanism":"filetree","path":"tree"},
                {"entry_id":"configs/db","class":"portable","mechanism":"page-db","path":"state.db","writer_interaction":"read-transaction-live"}]}"#,
        )
        .unwrap();
        drop(database);
        for file in ["state.db", "state.db-wal", "state.db-shm"] {
            let from = path.join("page-source").join(file);
            if from.exists() {
                std::fs::rename(from, source.join(file)).unwrap();
            }
        }
        let database = rusqlite::Connection::open(source.join("state.db")).unwrap();
        touch_a_few_pages(&database, 1);
        let proxy = RecordingProxy::start(worker.base_url()).unwrap();
        params["workerUrl"] = json!(proxy.url());
        Some(Self {
            _worker: worker,
            proxy,
            path,
            state: Arc::new(state),
            params,
            source,
            database,
        })
    }

    fn with(&self, extra: Value) -> Value {
        let mut params = self.params.clone();
        params
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        params
    }

    fn row(&self, seq: &Value) -> engram_store::GenerationRow {
        self.state
            .store
            .as_ref()
            .unwrap()
            .generation(seq.as_u64())
            .unwrap()
            .unwrap()
    }

    /// Stage a generation, return it with a copy of its complete directory.
    fn stage(&self) -> (engram_store::GenerationRow, Files) {
        let run = self
            .state
            .backup_run_management(&self.with(json!({"stageOnly": true})))
            .unwrap();
        let row = self.row(&run["generation"]);
        let files = files(&staging_dir_of(&self.state, &row));
        (row, files)
    }

    fn publish(&self) -> engram_store::GenerationRow {
        let reply = self.state.backup_publish(&self.params).unwrap();
        assert_eq!(reply["published"], true, "{reply}");
        self.row(&reply["generation"])
    }

    fn restore(&self, row: &engram_store::GenerationRow, name: &str) -> Result<(), String> {
        let target = self.path.join(name);
        let params = json!({"generation": row.device_seq, "targetRoot": target});
        self.state
            .restore_run(&self.with(params))
            .map_err(|(code, detail)| format!("{code}: {detail}"))?;
        let mut restored = BTreeSet::new();
        contents(&target, &mut restored);
        for file in ["tree/data.bin", "tree/large.bin", "state.db"] {
            assert!(
                restored.contains(&std::fs::read(self.source.join(file)).unwrap()),
                "{file} came back different"
            );
        }
        Ok(())
    }

    /// The same computer without its own list of backups, as after a recovery.
    fn without_records(&self) -> EngramState {
        let (_, mut state) = ceremony_test_state_at(self.path.join("no-records"));
        state.keystore.clone_from(&self.state.keystore);
        state
    }

    /// Another computer that starts from a copy of this one's disk, with the
    /// same entry in the account and the same next backup number.
    fn copied_computer(&self) -> EngramState {
        let home = self.path.join("copied-computer");
        std::fs::create_dir_all(&home).unwrap();
        for file in ["keystore.json", "store.db", "store.db-wal"] {
            let from = self.path.join(file);
            if from.exists() {
                std::fs::copy(from, home.join(file)).unwrap();
            }
        }
        for dir in std::fs::read_dir(self.path.join("staging")).unwrap() {
            let dir = dir.unwrap();
            if dir.file_type().unwrap().is_dir() {
                let to = home.join("staging").join(dir.file_name());
                std::fs::create_dir_all(&to).unwrap();
                write_files(&to, &files(&dir.path()));
            }
        }
        let vault = self.state.keystore.as_ref().unwrap().test_vault();
        let (home, mut state) = ceremony_test_state_at(home);
        state.keystore = Some(keystore::KeystoreFile::with_vault(&home, Arc::new(vault)));
        state
    }

    fn write_data(&self, bytes: &[u8]) {
        std::fs::write(self.source.join("tree/data.bin"), bytes).unwrap();
    }

    /// Every request the daemon makes fails, as it does without internet.
    fn go_offline(&self) {
        self.proxy
            .set_fault(Some(Box::new(|_| Some(ProxyFault::DropRequest))));
    }

    fn run_startup_pass(&self) {
        tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(free_disk_at_startup(Arc::clone(&self.state)));
    }

    fn close(self) {
        // Windows refuses to delete open databases: close the source
        // connection and the store state before removing the fixture folder.
        drop(self.database);
        drop(self.state);
        crate::test_support::wait_for_store_closed(&self.path);
        std::fs::remove_dir_all(&self.path).unwrap();
    }
}

type Files = BTreeMap<std::ffi::OsString, Vec<u8>>;

fn files(dir: &Path) -> Files {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap())
        .map(|entry| (entry.file_name(), std::fs::read(entry.path()).unwrap()))
        .collect()
}

fn write_files(dir: &Path, files: &Files) {
    for (name, bytes) in files {
        std::fs::write(dir.join(name), bytes).unwrap();
    }
}

fn is_data(bytes: &[u8]) -> bool {
    parse_header(bytes)
        .is_ok_and(|header| matches!(header.object_type, ObjectType::Chunk | ObjectType::Slab))
}

fn without_data(files: &Files) -> Files {
    let mut kept = files.clone();
    kept.retain(|_, bytes| !is_data(bytes));
    kept
}

fn contents(dir: &Path, into: &mut BTreeSet<Vec<u8>>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            contents(&path, into);
        } else {
            into.insert(std::fs::read(path).unwrap());
        }
    }
}

fn object_reads(requests: Vec<ProxiedRequest>) -> Vec<String> {
    requests
        .into_iter()
        .filter(|request| request.method == "GET" && request.path.starts_with("/o/"))
        .map(|request| request.path)
        .collect()
}

#[test]
fn publishing_leaves_only_what_the_next_capture_reads() {
    let _guards = serial();
    let Some(f) = Fixture::new(0xe1) else { return };
    let (staged, complete) = f.stage();
    let types = complete
        .values()
        .filter_map(|bytes| parse_header(bytes).ok())
        .map(|header| header.object_type as u8)
        .collect::<BTreeSet<_>>();
    let all = [
        ObjectType::Chunk,
        ObjectType::Slab,
        ObjectType::Manifest,
        ObjectType::PageMap,
        ObjectType::IndexPiece,
    ];
    assert_eq!(types, all.map(|kind| kind as u8).into(), "fixture coverage");

    let published = f.publish();
    assert_eq!(published.pub_id, staged.pub_id);
    let dir = staging_dir_of(&f.state, &published);
    assert_eq!(files(&dir), without_data(&complete));

    // Without the page-map cache, the capture needs the page maps as well.
    std::fs::remove_dir_all(f.path.join("page-map-cache")).unwrap();
    touch_a_few_pages(&f.database, 2);
    f.proxy.take_requests();
    let run = f
        .state
        .backup_run_management(&f.with(json!({"stageOnly": true})))
        .unwrap();
    assert_eq!(object_reads(f.proxy.take_requests()), Vec::<String>::new());
    assert_eq!(run["pageDb"][0]["capture"], "patch");
    assert_eq!(run["pageDb"][0]["headMapSource"], "staging");
    let next = files(&staging_dir_of(&f.state, &f.row(&run["generation"])));
    assert!(
        !next.values().any(|bytes| {
            parse_header(bytes).is_ok_and(|header| header.object_type == ObjectType::Chunk)
        }),
        "the unchanged file is reused, although its chunks left staging"
    );
    let second = f.publish();
    f.restore(&second, "restored").unwrap();
    f.close();
}

#[test]
fn restore_verify_and_export_of_a_published_backup_read_its_data_from_the_cloud() {
    let _guards = serial();
    let Some(f) = Fixture::new(0xe2) else { return };
    f.stage();
    let row = f.publish();
    f.restore(&row, "restored").unwrap();

    let generation = json!({"generation": row.device_seq});
    let report = f.state.backup_verify(&f.with(generation.clone())).unwrap();
    assert_eq!(report["ok"], true, "{report}");
    assert_eq!(report["source"], "local");
    assert!(report["reads"]["local"].as_u64().unwrap() > 0, "{report}");
    assert!(report["reads"]["cloud"].as_u64().unwrap() > 0, "{report}");

    let export = |name: &str| {
        let dir = f.path.join(name);
        let params = json!({"generationSeq": row.device_seq, "dir": dir});
        f.state.export_generation(&f.with(params))
    };
    assert_eq!(export("exported").unwrap()["missing"], json!([]));

    // Without the cloud each of them reports a failed read, not a damaged
    // backup. The preview needs only what stayed in staging.
    f.go_offline();
    let error = f.restore(&row, "offline").unwrap_err();
    assert!(error.starts_with("cloud_read_error"), "{error}");
    let preview = json!({
        "generation": row.device_seq, "targetRoot": f.path.join("offline"), "dryRun": true,
    });
    f.state.restore_run(&f.with(preview)).unwrap();
    let report = f.state.backup_verify(&f.with(generation)).unwrap();
    assert_eq!(report["ok"], false, "{report}");
    let scope = report["scope"].as_str().unwrap();
    assert!(
        scope.starts_with("INCONCLUSIVE: cloud_read_error"),
        "{scope}"
    );
    let (code, detail) = export("exported-offline").unwrap_err();
    assert_eq!(code, "export_incomplete", "{detail}");
    assert!(detail.contains("could not be read"), "{detail}");
    f.close();
}

/// Between the two equal files lies another one, so the reader has let go of their
/// chunks by the time it needs them again.
#[test]
fn a_restore_downloads_a_chunk_that_two_files_share_only_once() {
    let _guards = serial();
    let Some(f) = Fixture::new(0xee) else { return };
    let large = std::fs::read(f.source.join("tree/large.bin")).unwrap();
    let other: Vec<u8> = large.iter().rev().copied().collect();
    std::fs::write(f.source.join("tree/middle.bin"), other).unwrap();
    std::fs::write(f.source.join("tree/same.bin"), large).unwrap();
    let (_, staged) = f.stage();
    let is_chunk = |bytes: &[u8]| {
        parse_header(bytes).is_ok_and(|header| header.object_type == ObjectType::Chunk)
    };
    let chunks: Vec<String> = staged
        .iter()
        .filter(|(_, bytes)| is_chunk(bytes))
        .map(|(name, _)| format!("/o/{}", name.to_str().unwrap()))
        .collect();
    let row = f.publish();

    f.proxy.take_requests();
    f.restore(&row, "restored").unwrap();
    let mut read = object_reads(f.proxy.take_requests());
    read.retain(|path| chunks.contains(path));
    read.sort();
    assert_eq!(read, chunks);
}

/// The cloud can't hold a backup that it doesn't know. What this computer has of
/// it is enough together with the uploaded backup that the rest is reused from,
/// which has to be held instead.
#[test]
fn a_waiting_backup_can_be_restored_while_the_cloud_answers() {
    let _guards = serial();
    let Some(f) = Fixture::new(0xe9) else { return };
    let (first, _) = f.stage();
    f.restore(&first, "before-any-upload").unwrap();
    f.publish();

    touch_a_few_pages(&f.database, 2);
    let (waiting, _) = f.stage();
    assert!(!waiting.published);
    f.proxy.take_requests();
    f.restore(&waiting, "waiting").unwrap();
    let requests = f.proxy.take_requests();
    let asked_to_hold: Vec<_> = requests
        .iter()
        .filter_map(|request| request.json_body.as_ref())
        .filter(|body| body["operation"] == "pin_set")
        .map(|body| body["rank"].as_u64().unwrap())
        .collect();
    assert_eq!(asked_to_hold, [waiting.device_seq, first.device_seq]);
    assert!(
        !object_reads(requests).is_empty(),
        "the unchanged file comes from the uploaded backup"
    );
}

/// The cloud's list holds the backups of all computers, so finding one backup
/// must not read all of it.
#[test]
fn a_restore_looks_up_only_the_backup_it_needs() {
    let _guards = serial();
    let Some(f) = Fixture::new(0xea) else { return };
    f.stage();
    let row = f.publish();
    let state = f.without_records();
    f.proxy.take_requests();
    let target = f.path.join("restored");
    state
        .restore_run(&f.with(json!({"generation": row.device_seq, "targetRoot": target})))
        .unwrap();
    assert!(target.exists());
    let lists: Vec<_> = f
        .proxy
        .take_requests()
        .into_iter()
        .map(|request| request.path)
        .filter(|path| path.contains("/generations"))
        .collect();
    assert_eq!(lists.len(), 1, "{lists:?}");
    assert!(lists[0].contains("?after="), "{lists:?}");
}

/// Two computers with one entry in the account can give the same number to
/// different backups. The one that waits here must never come back as the one
/// that the cloud has under that number.
#[test]
fn a_waiting_backup_is_not_restored_as_another_one_with_its_number() {
    let _guards = serial();
    let Some(f) = Fixture::new(0xeb) else { return };
    f.stage();
    let first = f.publish();
    let copy = f.copied_computer();
    f.write_data(b"from the copied computer");
    let run = copy
        .backup_run_management(&f.with(json!({"stageOnly": true})))
        .unwrap();
    f.write_data(b"from the original computer");
    f.stage();
    let published = f.publish();
    assert_eq!(run["generation"], json!(published.device_seq));

    let target = f.path.join("restored");
    let request = |extra: Value| {
        let mut params = f.with(json!({"generation": published.device_seq, "targetRoot": target}));
        params
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        params
    };
    let ks = copy.enrollment().unwrap();
    for params in [
        request(json!({})),
        request(json!({"manifestId": hex16(&published.manifest_object_id)})),
    ] {
        let (code, detail) = copy.restore_run(&params).unwrap_err();
        assert_eq!(code, "restore_point_conflict", "{detail}");
        assert!(detail.contains("is deleted then"), "{detail}");
        let (code, detail) = copy.preflight_restore_job(&params, &ks).unwrap_err();
        assert_eq!(code, "restore_point_conflict", "{detail}");
    }
    assert!(!target.exists());

    // The manifest names the waiting backup for good, and that can be the only
    // copy of its files. The cloud holds the backup that it reuses data from,
    // not the one that has its number there.
    let manifest = manifest_of(&copy, published.device_seq);
    let waiting = request(json!({"manifestId": manifest, "targetRoot": f.path.join("waiting")}));
    copy.preflight_restore_job(&waiting, &ks).unwrap();
    f.proxy.take_requests();
    copy.restore_run(&waiting).unwrap();
    assert_eq!(held_numbers(&f), [first.device_seq]);
    let mut restored = BTreeSet::new();
    contents(&f.path.join("waiting"), &mut restored);
    assert!(restored.contains(b"from the copied computer".as_slice()));

    // The other computer is not concerned.
    f.restore(&published, "original").unwrap();
    // Without the cloud there is only one backup of that number to choose from.
    f.go_offline();
    copy.restore_run(&request(json!({"dryRun": true}))).unwrap();
}

/// The ID that names the backup with this number on `computer`.
fn manifest_of(computer: &EngramState, rank: u64) -> String {
    let store = computer.store.as_ref().unwrap();
    hex16(
        &store
            .generation(Some(rank))
            .unwrap()
            .unwrap()
            .manifest_object_id,
    )
}

/// The numbers of the backups that the cloud was asked to keep for a restore.
fn held_numbers(f: &Fixture) -> Vec<u64> {
    f.proxy
        .take_requests()
        .iter()
        .filter_map(|request| request.json_body.as_ref())
        .filter(|body| body["operation"] == "pin_set")
        .map(|body| body["rank"].as_u64().unwrap())
        .collect()
}

/// The list shows the cloud's backup, so an export by its number must not write
/// the one that waits here with the same number and report success.
#[test]
fn a_waiting_backup_is_not_exported_as_another_one_with_its_number() {
    let _guards = serial();
    let Some(f) = Fixture::new(0xee) else { return };
    f.stage();
    f.publish();
    let copy = f.copied_computer();
    f.write_data(b"from the copied computer");
    copy.backup_run_management(&f.with(json!({"stageOnly": true})))
        .unwrap();
    f.write_data(b"from the original computer");
    f.stage();
    let published = f.publish();

    let ks = copy.enrollment().unwrap();
    let dir = f.path.join("exported");
    let request = |manifest: Option<String>| {
        let mut params = f.with(json!({"generationSeq": published.device_seq, "dir": dir}));
        if let Some(manifest) = manifest {
            params["manifestId"] = json!(manifest);
        }
        params
    };
    let chosen = hex16(&published.manifest_object_id);
    for params in [request(None), request(Some(chosen.clone()))] {
        let (code, detail) = copy.export_generation(&params).unwrap_err();
        assert_eq!(code, "restore_point_conflict", "{detail}");
        assert!(detail.contains("nothing was exported"), "{detail}");
        let (code, detail) = copy.preflight_export_job(&params, &ks).unwrap_err();
        assert_eq!(code, "restore_point_conflict", "{detail}");
    }
    // The original computer doesn't have the waiting one under that number.
    let waiting = manifest_of(&copy, published.device_seq);
    let other = request(Some(waiting.clone()));
    let (code, detail) = f.state.export_generation(&other).unwrap_err();
    assert_eq!(code, "restore_point_changed", "{detail}");
    let (code, detail) = f.state.preflight_export_job(&other, &ks).unwrap_err();
    assert_eq!(code, "restore_point_changed", "{detail}");
    assert!(!dir.exists());

    let asked =
        crate::approval::prepare(&f.state, EXPORT_GENERATION_OP, &request(Some("ab".into())));
    assert_eq!(asked.unwrap_err().0, "invalid_request");

    copy.preflight_export_job(&request(Some(waiting.clone())), &ks)
        .unwrap();
    copy.export_generation(&request(Some(waiting.clone())))
        .unwrap();
    assert!(dir.join(&waiting).is_file(), "the waiting one was exported");
    std::fs::remove_dir_all(&dir).unwrap();
    f.state
        .export_generation(&request(Some(chosen.clone())))
        .unwrap();
    assert!(dir.join(&chosen).is_file());
}

/// A check by number must not report the backup that waits here as intact when
/// the list shows a different one from the cloud under that number.
#[test]
fn a_waiting_backup_is_not_checked_as_another_one_with_its_number() {
    let _guards = serial();
    let Some(f) = Fixture::new(0xed) else { return };
    f.stage();
    f.publish();
    let copy = f.copied_computer();
    f.write_data(b"from the copied computer");
    copy.backup_run_management(&f.with(json!({"stageOnly": true})))
        .unwrap();
    f.write_data(b"from the original computer");
    f.stage();
    let published = f.publish();

    let request = |manifest: Option<&str>| {
        let mut params = f.with(json!({"generation": published.device_seq}));
        if let Some(manifest) = manifest {
            params["manifestId"] = json!(manifest);
        }
        params
    };
    let chosen = hex16(&published.manifest_object_id);
    let waiting = manifest_of(&copy, published.device_seq);
    for params in [request(None), request(Some(&chosen))] {
        let (code, detail) = copy.backup_verify(&params).unwrap_err();
        assert_eq!(code, "restore_point_conflict", "{detail}");
        assert!(detail.contains("nothing was checked"), "{detail}");
    }
    // The original computer doesn't have the waiting one under that number.
    let (code, detail) = f.state.backup_verify(&request(Some(&waiting))).unwrap_err();
    assert_eq!(code, "restore_point_changed", "{detail}");
    let (code, _) = copy
        .backup_verify(&f.with(json!({"manifestId": waiting})))
        .unwrap_err();
    assert_eq!(code, "invalid_request", "a manifest needs its number");

    for report in [
        copy.backup_verify(&request(Some(&waiting))).unwrap(),
        f.state.backup_verify(&request(Some(&chosen))).unwrap(),
        f.state.backup_verify(&request(None)).unwrap(),
    ] {
        assert_eq!(report["failures"], json!([]), "{report}");
    }
    // Without the cloud there is only one backup of that number to choose from,
    // whether or not everything in it can be read then.
    f.go_offline();
    let offline = copy.backup_verify(&request(None));
    assert!(
        !matches!(&offline, Err((code, _)) if code == "restore_point_conflict"),
        "{offline:?}"
    );
}

/// A call without a number means the newest backup of this computer, so it isn't
/// ambiguous, whatever the cloud has under that backup's number.
#[test]
fn the_newest_backup_here_is_restored_although_the_cloud_has_another_with_its_number() {
    let _guards = serial();
    let Some(f) = Fixture::new(0xed) else { return };
    std::fs::create_dir_all(f.path.join("staging")).unwrap();
    let copy = f.copied_computer();
    f.write_data(b"from the copied computer");
    let run = copy
        .backup_run_management(&f.with(json!({"stageOnly": true})))
        .unwrap();
    f.write_data(b"from the original computer");
    f.stage();
    let published = f.publish();
    assert_eq!(run["generation"], json!(published.device_seq));

    let target = f.path.join("newest");
    let newest = f.with(json!({"targetRoot": target}));
    copy.preflight_restore_job(&newest, &copy.enrollment().unwrap())
        .unwrap();
    f.proxy.take_requests();
    copy.restore_run(&newest).unwrap();
    assert_eq!(held_numbers(&f), Vec::<u64>::new());
    let mut restored = BTreeSet::new();
    contents(&target, &mut restored);
    assert!(restored.contains(b"from the copied computer".as_slice()));
}

/// A number can go to another backup after a list was shown, for example when
/// numbers start over after a backup wipe.
#[test]
fn a_restore_refuses_a_number_that_means_another_backup_now() {
    let _guards = serial();
    let Some(f) = Fixture::new(0xec) else { return };
    f.stage();
    let row = f.publish();
    let ks = f.state.enrollment().unwrap();
    // The number is looked up in the records of this computer, or in the cloud
    // if there are none.
    let without_records = f.without_records();
    for (name, state) in [("records", &*f.state), ("cloud", &without_records)] {
        let target = f.path.join(name);
        let request = |manifest: Value| {
            f.with(json!({
                "generation": row.device_seq, "targetRoot": target, "manifestId": manifest,
            }))
        };
        let other = request(json!("ab".repeat(16)));
        let (code, detail) = state.restore_run(&other).unwrap_err();
        assert_eq!(code, "restore_point_changed", "{name}: {detail}");
        let (code, detail) = state.preflight_restore_job(&other, &ks).unwrap_err();
        assert_eq!(code, "restore_point_changed", "{name}: {detail}");
        assert!(!target.exists(), "{name}");

        let same = request(json!(hex16(&row.manifest_object_id)));
        state.preflight_restore_job(&same, &ks).unwrap();
        state.restore_run(&same).unwrap();
        assert!(target.exists(), "{name}");
    }

    let numberless = json!({
        "targetRoot": f.path.join("numberless"), "manifestId": hex16(&row.manifest_object_id),
    });
    for params in [
        f.with(numberless),
        f.with(json!({
            "generation": row.device_seq, "targetRoot": f.path.join("bad"), "manifestId": "ab",
        })),
    ] {
        assert_eq!(
            f.state.restore_run(&params).unwrap_err().0,
            "invalid_request"
        );
        let asked = crate::approval::prepare(&f.state, RESTORE_RUN_OP, &params);
        assert_eq!(asked.unwrap_err().0, "invalid_request");
    }
}

#[test]
fn a_lost_commit_reply_keeps_every_object_until_the_cloud_confirms() {
    let _guards = serial();
    let Some(f) = Fixture::new(0xe3) else { return };
    let (staged, complete) = f.stage();
    // The commit lands, then the connection stays down, so the daemon can't
    // read back whether it did.
    let mut down = false;
    f.proxy.set_fault(Some(Box::new(move |request| {
        let commit = request
            .json_body
            .as_ref()
            .is_some_and(|body| body["request"]["op"] == "v3.commit");
        if commit && !down {
            down = true;
            return Some(ProxyFault::DropResponse);
        }
        down.then_some(ProxyFault::DropRequest)
    })));
    f.proxy.take_requests();
    f.state.backup_publish(&f.params).unwrap_err();
    let faults = f
        .proxy
        .take_requests()
        .into_iter()
        .filter(|request| request.fault == Some(ProxyFault::DropResponse))
        .count();
    assert_eq!(faults, 1, "the commit reply must be the one that got lost");
    assert!(!f.row(&json!(staged.device_seq)).published);
    let dir = staging_dir_of(&f.state, &staged);
    assert_eq!(files(&dir), complete);
    f.run_startup_pass();
    assert_eq!(files(&dir), complete);

    f.proxy.set_fault(None);
    let row = f.publish();
    assert_eq!(row.device_seq, staged.device_seq);
    assert_eq!(files(&dir), without_data(&complete));
    f.restore(&row, "restored").unwrap();
    f.close();
}

#[test]
fn an_interrupted_deletion_restores_and_is_finished_at_startup() {
    let _guards = serial();
    let Some(f) = Fixture::new(0xe4) else { return };
    let (_, complete) = f.stage();
    let row = f.publish();
    let dir = staging_dir_of(&f.state, &row);
    // Put back what a crash halfway would have left.
    let mut data = complete.clone();
    data.retain(|_, bytes| is_data(bytes));
    assert!(data.len() > 1, "a deletion needs a middle");
    let half = data.into_iter().step_by(2).collect::<Files>();
    write_files(&dir, &half);

    f.restore(&row, "restored").unwrap();
    f.run_startup_pass();
    assert_eq!(files(&dir), without_data(&complete));
    f.close();
}

#[test]
fn startup_cleans_the_complete_folder_an_older_build_left() {
    let _guards = serial();
    let Some(f) = Fixture::new(0xe5) else { return };
    let (_, complete) = f.stage();
    let row = f.publish();
    let dir = staging_dir_of(&f.state, &row);
    write_files(&dir, &complete);
    // A newer capture that only this computer holds stays whole beside it.
    touch_a_few_pages(&f.database, 2);
    let (unpublished, unpublished_files) = f.stage();

    let data = complete
        .iter()
        .filter(|(_, bytes)| is_data(bytes))
        .map(|(name, _)| dir.join(name))
        .collect::<Vec<_>>();
    {
        let _restore = RunGuard::acquire(&f.state, RunKind::Restore).unwrap();
        assert!(f.state.delete_uploaded_batch(&dir, &data).is_err());
        assert_eq!(files(&dir), complete, "a running restore reads this folder");
    }
    f.run_startup_pass();
    assert_eq!(files(&dir), without_data(&complete));
    assert_eq!(
        files(&staging_dir_of(&f.state, &unpublished)),
        unpublished_files
    );
    f.close();
}

#[test]
fn a_computer_without_a_cloud_copy_keeps_every_object() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state) = ceremony_test_state();
    enroll_local_only(&state);
    let (database, params) = page_db_fixture(&path);
    let run = state.backup_run_management(&params).unwrap();
    let store = state.store.as_ref().unwrap();
    let seq = run["generation"].as_u64().unwrap();
    let dir = staging_dir_of(&state, &store.generation(Some(seq)).unwrap().unwrap());
    let complete = files(&dir);
    assert!(complete.values().any(|bytes| is_data(bytes)));
    state.delete_uploaded_staging();
    assert_eq!(files(&dir), complete);

    // Not even a row that claims a publication counts without an account.
    store.complete_publication(seq, 0, 0, 1, [1; 16]).unwrap();
    state.delete_uploaded_staging();
    assert_eq!(files(&dir), complete);

    // Nor does one of an account whose cloud copy was purged, also when the
    // files were listed before the purge.
    mark_cloud_enrollment(&state);
    let data = complete
        .iter()
        .filter(|(_, bytes)| is_data(bytes))
        .map(|(name, _)| dir.join(name))
        .collect::<Vec<_>>();
    let keystore = state.keystore.as_ref().unwrap();
    keystore.mark_cloud_purged().unwrap();
    state.delete_uploaded_staging();
    state.delete_uploaded_batch(&dir, &data).unwrap();
    assert_eq!(files(&dir), complete);
    drop(database);
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

/// A backup that still waits to upload shares data with the uploaded one, and
/// that data is only in the cloud. "The newest" is therefore the uploaded one.
#[test]
fn a_restore_of_the_newest_backup_takes_one_that_can_be_restored() {
    let _guards = serial();
    let Some(f) = Fixture::new(0xe8) else { return };
    f.stage();
    let uploaded = f.publish();
    let file = f.source.join("tree/data.bin");
    let before = std::fs::read(&file).unwrap();
    std::fs::write(&file, b"newer than the uploaded backup").unwrap();
    let (waiting, _) = f.stage();
    assert!(waiting.device_seq > uploaded.device_seq);

    let target = f.path.join("newest");
    let reply = f
        .state
        .restore_run(&f.with(json!({"targetRoot": target})))
        .unwrap();
    assert_eq!(reply["generation"], uploaded.device_seq);
    let mut restored = BTreeSet::new();
    contents(&target, &mut restored);
    assert!(restored.contains(&before));

    // Without the cloud, a waiting backup is not damaged, only incomplete here.
    f.go_offline();
    let error = f.restore(&waiting, "waiting").unwrap_err();
    assert!(error.starts_with("cloud_read_error"), "{error}");
    f.close();
}

/// The data of an uploaded backup is only in the cloud. Once the person has
/// deleted the backups there, nothing here may still promise or reuse it.
#[test]
fn after_a_purge_a_backup_here_holds_all_its_data() {
    let _guards = serial();
    let Some(f) = Fixture::new(0xe9) else { return };
    f.state.settings.test_cloud_url(&f.proxy.url());
    f.stage();
    let uploaded = f.publish();
    let purge = json!({"confirmPhrase": "delete my cloud backups permanently"});
    let purged = f.state.purge(&f.with(purge)).unwrap();
    let detail = purged["detail"].as_str().unwrap();
    assert!(
        detail.contains("the data of uploaded backups is gone from this computer, too"),
        "{detail}"
    );

    let gone = f.restore(&uploaded, "uploaded").unwrap_err();
    assert!(gone.starts_with("cloud_purged: The backups"), "{gone}");
    assert!(gone.contains("gone from this computer, too"), "{gone}");

    // Nothing asks for a copy on this computer's own disk.
    let staged = || f.state.store.as_ref().unwrap().unpublished_count().unwrap();
    let refused = f.state.backup_run_management(&f.params).unwrap_err();
    assert_eq!(refused.0, "publish_cloud_purged");
    assert_eq!(staged(), 0);
    f.state.refresh_health_cache();
    let (_, _, metrics) = f.state.health_report();
    assert_eq!(metrics["backupProblem"]["code"], "account_gone");
    let sentence = &metrics["backupProblem"]["sentence"];
    assert!(
        sentence.as_str().unwrap().contains("Turn on backup"),
        "it says what to do: {sentence}"
    );

    // An operator can still ask for one, and it is complete.
    let capture = || {
        let run = f
            .state
            .backup_run_management(&f.with(json!({"captureOnly": true})))
            .unwrap();
        f.row(&run["generation"])
    };
    let first = capture();
    f.restore(&first, "first").unwrap();
    // The next one reuses what is really in staging.
    let second = capture();
    let data = |row| {
        files(&staging_dir_of(&f.state, row))
            .into_iter()
            .filter(|(_, bytes)| is_data(bytes))
            .map(|(_, bytes)| bytes.len())
            .sum::<usize>()
    };
    assert!(
        data(&second) < data(&first),
        "{} of {} bytes were written again",
        data(&second),
        data(&first)
    );
    f.restore(&second, "second").unwrap();
    let newest = f.path.join("newest");
    let reply = f
        .state
        .restore_run(&f.with(json!({"targetRoot": newest})))
        .unwrap();
    assert_eq!(reply["generation"], second.device_seq);
    f.close();
}

/// An unreadable catalog keeps the module's earlier copy. After a purge there is
/// one only if a backup made since then holds it.
#[test]
fn after_a_purge_no_entry_is_carried_without_its_data() {
    let _guards = serial();
    let Some((worker, data_home, state, params)) = fleet_worker_fixture([0xea; 16]) else {
        return;
    };
    write_fleet_module(&data_home, "alpha", "alpha/tree", 0x11);
    write_fleet_module(&data_home, "beta", "beta/tree", 0x22);
    let run = state.backup_run_management(&params).unwrap();
    assert_eq!(run["published"], true);
    let mut purge = params.clone();
    purge["confirmPhrase"] = json!("delete my cloud backups permanently");
    state.purge(&purge).unwrap();

    let mut params = params.clone();
    params["captureOnly"] = json!(true);
    let catalog = data_home.join("alpha/engram-catalog.json");
    let good = std::fs::read(&catalog).unwrap();
    let entries = |broken: bool| {
        let catalog_text: &[u8] = if broken { b"{" } else { &good };
        std::fs::write(&catalog, catalog_text).unwrap();
        let run = state.backup_run_management(&params).unwrap();
        run_journal(&state, &run)
            .entries
            .into_keys()
            .collect::<Vec<_>>()
    };
    assert_eq!(entries(true), ["beta/tree"]);
    assert_eq!(entries(false), ["alpha/tree", "beta/tree"]);
    assert_eq!(entries(true), ["alpha/tree", "beta/tree"]);
    drop(worker);
}
