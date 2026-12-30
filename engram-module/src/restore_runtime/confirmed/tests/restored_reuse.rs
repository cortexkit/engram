use super::*;
use crate::{
    cloud::CloudTarget,
    hex16, hex32, repos,
    test_support::{
        ceremony_test_state_at, fleet_worker_fixture, kdf, pieced_root_for_row,
        register_test_roots, write_fleet_descriptor, write_fleet_module, SESSION_FIX_TESTS,
    },
    ProvisionalDirectory,
};
use engram_store::GenerationRow;
use engram_worker_harness::{
    proxy::{ProxiedRequest, ProxyFault, RecordingProxy},
    V2Credential, WorkerHarness,
};

const ENTRIES: &[&str] = &["first/tree", "first/whole", "first/pages"];
const CATALOG: &str = r#"{"schema_version":1,"module_id":"first","entries":[
    {"entry_id":"first/tree","class":"portable","mechanism":"filetree","path":"tree"},
    {"entry_id":"first/whole","class":"portable","mechanism":"whole-db","path":"whole.db","writer_interaction":"backup-api-live"},
    {"entry_id":"first/pages","class":"portable","mechanism":"page-db","path":"pages.db","writer_interaction":"read-transaction-live"}
]}"#;

fn noise(seed: u64, len: usize) -> Vec<u8> {
    let mut bytes = vec![0; len];
    blake3::Hasher::new()
        .update(&seed.to_le_bytes())
        .finalize_xof()
        .fill(&mut bytes);
    bytes
}

fn database(path: &Path) {
    let db = rusqlite::Connection::open(path).unwrap();
    db.execute_batch(
        "PRAGMA page_size=4096; CREATE TABLE t(id INTEGER PRIMARY KEY, v BLOB NOT NULL)",
    )
    .unwrap();
    let tx = db.unchecked_transaction().unwrap();
    for i in 1..=192i64 {
        tx.execute("INSERT INTO t VALUES (?1, ?2)", (i, noise(i as u64, 3750)))
            .unwrap();
    }
    tx.commit().unwrap();
}

fn changed_page(path: &Path, seed: u64) {
    let db = rusqlite::Connection::open(path).unwrap();
    db.execute("UPDATE t SET v=?1 WHERE id=2", [noise(seed, 3750)])
        .unwrap();
}

fn enable_wal(path: &Path) {
    rusqlite::Connection::open(path)
        .unwrap()
        .execute_batch("PRAGMA journal_mode=WAL")
        .unwrap();
}

fn entry_path(root: &Path, id: &str) -> PathBuf {
    root.join(engram_core::restore::restore_entry_key(id).unwrap())
}

fn only_file(dir: &Path) -> PathBuf {
    let mut entries = fs::read_dir(dir).unwrap();
    let first = entries.next().unwrap().unwrap();
    assert!(
        entries.next().is_none(),
        "more than one file in {}",
        dir.display()
    );
    let path = first.path();
    if first.file_type().unwrap().is_dir() {
        only_file(&path)
    } else {
        assert!(
            first.file_type().unwrap().is_file(),
            "not a restored file: {}",
            path.display()
        );
        path
    }
}

fn published(state: &EngramState) -> GenerationRow {
    state
        .store
        .as_ref()
        .unwrap()
        .newest_published_generation()
        .unwrap()
        .unwrap()
}

fn sync_join(a: &EngramState, b: &EngramState, worker: &WorkerHarness) {
    let request = b
        .enroll_request(&json!({"accountId": hex16(&a.enrollment().unwrap().account_id)}))
        .unwrap();
    let challenge = a
        .enroll_challenge(&json!({"requestBlob": request["requestBlob"]}))
        .unwrap();
    let approve = a.enroll_approve(&json!({"confirm":true, "challengeId":challenge["challengeId"], "workerUrl":worker.base_url()})).unwrap();
    b.enroll_complete(&json!({"challengeBlob":challenge["challengeBlob"], "approveBlob":approve["approveBlob"], "workerUrl":worker.base_url()})).unwrap();
}

struct Fixture {
    worker: WorkerHarness,
    a: EngramState,
    a_device: [u8; 16],
    a_backup: GenerationRow,
    b: Arc<EngramState>,
    b_home: PathBuf,
    project: PathBuf,
    project_id: String,
    proxy: RecordingProxy,
    runtime: tokio::runtime::Runtime,
    core: Arc<Mutex<Core>>,
    _a_home: ProvisionalDirectory,
    _b_home: tempfile::TempDir,
}

impl Fixture {
    fn new(marker: u8, remove_a: bool) -> Self {
        let (worker, a_home, a, _) =
            fleet_worker_fixture([marker; 16]).expect("a real Worker is required");
        let a_cleanup = ProvisionalDirectory::new(a_home.clone());
        let b_cleanup = tempfile::tempdir().unwrap();
        let b_home = repos::tests::unlinked_dir(b_cleanup.path());
        let (_, b) = ceremony_test_state_at(b_home.join("engram"));
        sync_join(&a, &b, &worker);
        let proxy = RecordingProxy::start(worker.base_url()).unwrap();
        b.settings.test_cloud_url(&proxy.url());

        write_fleet_descriptor(&a_home, "first", CATALOG);
        write_fleet_module(&a_home, "left-behind", "left-behind/tree", 0x4f);
        let module = a_home.join("first");
        fs::create_dir(module.join("tree")).unwrap();
        fs::write(module.join("tree/large.bin"), noise(500, 300_000)).unwrap();
        fs::write(module.join("tree/small.bin"), noise(501, 6_000)).unwrap();
        database(&module.join("whole.db"));
        database(&module.join("pages.db"));
        enable_wal(&module.join("pages.db"));
        let project = repos::tests::unlinked_dir(&b_home).join("checkout");
        repos::tests::init_repo(&project, "docs/\n");
        let project = repos::tests::unlinked_dir(&project);
        fs::create_dir_all(project.join("docs")).unwrap();
        fs::write(project.join("docs/project.bin"), noise(502, 150_000)).unwrap();
        let project_id = repos::entry_id(&project, "docs");
        register_test_roots(&a, vec![project.clone()]);
        for revision in 0..3 {
            if revision != 0 {
                changed_page(&module.join("pages.db"), 600 + revision);
            }
            let backup = a.backup_run_management(&json!({})).unwrap();
            assert_eq!(backup["published"], true, "{backup}");
            assert_eq!(
                backup["pageDb"][0]["isBase"],
                revision == 0,
                "page databases: {}; skipped: {}",
                backup["pageDb"],
                backup["skipped"]
            );
        }
        let a_backup = published(&a);
        let ks = a.enrollment().unwrap();
        let a_device = ks.device_pseudonym;
        let mut plan = plan();
        plan["backup"]["account_id"] = json!(engram_core::ulid::encode(ks.account_id));
        plan["backup"]["device"] = json!(hex16(&a_device));
        plan["backup"]["manifest_id"] = json!(hex16(&a_backup.manifest_object_id));
        plan["backup"]["commit_hash"] = json!(hex32(&a_backup.commit_hash));
        plan["modules"] =
            json!([{"module": "first", "how":"copy", "version":"1.0.0", "entries":ENTRIES}]);
        register_test_roots(&b, vec![project.clone()]);
        let core = Arc::new(Mutex::new(Core::new(plan)));
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let b = runtime.block_on(async { connect(b, Arc::clone(&core)) });
        let fixture = Self {
            worker,
            a,
            a_device,
            a_backup,
            b,
            b_home,
            project,
            project_id,
            proxy,
            runtime,
            core,
            _a_home: a_cleanup,
            _b_home: b_cleanup,
        };
        if remove_a {
            fixture.remove_a();
        }
        fixture
    }

    fn remove_a(&self) {
        let result = self.b.revoke(&json!({"confirm":true,"devicePseudonym": hex16(&self.a_device), "workerUrl":self.worker.base_url()})).unwrap();
        assert_eq!(result["rotation"], "landed", "{result}");
    }

    fn ready(&self) -> Result<Value, String> {
        self.runtime
            .block_on(invoke(&self.b, READY, json!({"restore_run":RUN})))
    }

    fn finish(&self) {
        let mut core = self.core.lock().unwrap();
        core.active = false;
        core.state = "finished";
        drop(core);
        assert_eq!(
            self.runtime
                .block_on(invoke(&self.b, FINISH, json!({"restore_run":RUN})))
                .unwrap(),
            json!({"released":true})
        );
    }

    fn restore_a(&self) {
        assert_eq!(self.ready().unwrap()["ready"], true);
        let target = self.b_home.join("restored-a");
        let paths: Vec<_> = ENTRIES
            .iter()
            .copied()
            .chain([self.project_id.as_str()])
            .collect();
        self.b
            .restore_run(
                &json!({"generation":self.a_backup.device_seq,"device":hex16(&self.a_device),
            "targetRoot":target,"paths":paths}),
            )
            .unwrap();
        write_fleet_descriptor(&self.b_home, "first", CATALOG);
        write_fleet_descriptor(
            &self.b_home,
            "left-behind",
            r#"{"schema_version":1,"module_id":"left-behind","entries":[{"entry_id":"left-behind/tree","class":"portable","mechanism":"filetree","path":"tree"}]}"#,
        );
        let module = self.b_home.join("first");
        fs::rename(entry_path(&target, "first/tree"), module.join("tree")).unwrap();
        for (entry, name) in [("first/pages", "pages.db"), ("first/whole", "whole.db")] {
            // The module installs a writable copy at its own database path.
            let bytes = fs::read(only_file(&entry_path(&target, entry))).unwrap();
            fs::write(module.join(name), bytes).unwrap();
        }
        enable_wal(&module.join("pages.db"));
        fs::remove_dir_all(self.project.join("docs")).unwrap();
        fs::rename(
            entry_path(&target, &self.project_id),
            self.project.join("docs"),
        )
        .unwrap();
        self.finish();
    }

    fn deletion_target(&self) -> CloudTarget {
        let ks = self.b.enrollment().unwrap();
        self.b
            .cloud_worker_target(
                &json!({"workerUrl":self.worker.base_url()}),
                &ks,
                self.b.keystore.as_ref(),
            )
            .unwrap()
    }

    fn deletion_act(&self, all: bool) -> (CloudTarget, [u8; 16], Vec<u8>) {
        use engram_core::control::LifecycleAct;
        let target = self.deletion_target();
        let ks = self.b.enrollment().unwrap();
        let ranks = if all {
            let store = self.a.store.as_ref().unwrap();
            (1..=self.a_backup.device_seq)
                .filter_map(|seq| store.generation(Some(seq)).unwrap())
                .map(|row| (row.device_seq, row.manifest_object_id))
                .collect()
        } else {
            vec![(self.a_backup.device_seq, self.a_backup.manifest_object_id)]
        };
        let wire = target
            .prepare_lifecycle_act(
                &ks.account_id,
                &ed25519_dalek::SigningKey::from_bytes(&ks.device_seed),
                LifecycleAct::DeleteGenerations {
                    device: self.a_device,
                    ranks,
                },
            )
            .unwrap();
        (target, ks.account_id, wire)
    }

    fn delete_a(&self, all: bool) {
        let (target, account, wire) = self.deletion_act(all);
        target.post_signed_lifecycle_act(&account, &wire).unwrap();
        for request in [
            json!({"operation":"retention_fixture","data":{"action":"scan","watermark":1000}}),
            json!({"operation":"run_alarm","task":"GenerationRemoval"}),
        ] {
            self.hook(request);
        }
    }

    fn hook(&self, request: Value) -> Value {
        let account = self.b.enrollment().unwrap().account_id;
        let reply = self
            .worker
            .client_for_account(account)
            .unwrap()
            .post_v2(account, "test-v3", &request, V2Credential::AccountJwt)
            .unwrap();
        assert_eq!(reply.status, 200, "{request}: {}", reply.text());
        reply.json().unwrap_or(Value::Null)
    }

    fn capture(&self) -> Value {
        self.b.backup_run_management(&json!({})).unwrap()
    }

    fn stage(&self) -> GenerationRow {
        self.proxy.set_fault(Some(Box::new(|r| {
            is_op(r, "v3.reserve").then_some(ProxyFault::DropRequest)
        })));
        let reply = self.b.backup_run_management(&json!({}));
        self.proxy.set_fault(None);
        assert!(self
            .requests()
            .iter()
            .any(|r| is_op(r, "v3.reserve") && r.fault == Some(ProxyFault::DropRequest)));
        self.b
            .store
            .as_ref()
            .unwrap()
            .unpublished_generation(None)
            .unwrap()
            .unwrap_or_else(|| {
                panic!("expected a staged backup after losing its reservation request: {reply:?}")
            })
    }

    fn wipe_a(&self) {
        use crate::backup_wipe;
        let ask = |fresh| {
            backup_wipe::handle(
                &self.a,
                &json!({"workerUrl":self.worker.base_url(),"fresh":fresh}),
            )
            .unwrap()
        };
        let started = ask(true);
        if started["complete"] != true {
            let deadline = started["readyAtMs"].as_u64().unwrap().to_string();
            let account = self.a.enrollment().unwrap().account_id;
            let client = self.worker.client_for_account(account).unwrap();
            assert!((0..16).any(|_| {
                let reply = client
                    .post_v2_with_header(
                        account,
                        "test-v3?quiet_wipe=1",
                        &json!({"operation":"wipe_fixture","data":{"action":"drain"}}),
                        V2Credential::AccountJwt,
                        "x-engram-test-now-ms",
                        &deadline,
                    )
                    .unwrap();
                assert_eq!(reply.status, 200, "{}", reply.text());
                reply.json().unwrap()["drained"] == true
            }));
            assert_eq!(ask(false)["complete"], true);
        }
    }

    fn publish_successor_on_a(&self) {
        assert_eq!(
            self.a.backup_run_management(&json!({})).unwrap()["published"],
            true
        );
    }

    fn back_up_a_again(&mut self) {
        self.publish_successor_on_a();
        self.a_backup = published(&self.a);
        let mut core = self.core.lock().unwrap();
        core.plan["backup"]["manifest_id"] = json!(hex16(&self.a_backup.manifest_object_id));
        core.plan["backup"]["commit_hash"] = json!(hex32(&self.a_backup.commit_hash));
        core.digest = plan_digest(&core.plan);
    }

    fn requests(&self) -> Vec<ProxiedRequest> {
        self.proxy.take_requests()
    }
}

fn is_op(req: &ProxiedRequest, op: &str) -> bool {
    req.json_body
        .as_ref()
        .is_some_and(|body| body["request"]["op"] == op)
}

fn sent(requests: &[ProxiedRequest]) -> (u64, u64) {
    requests
        .iter()
        .filter(|req| req.method == "PUT" && req.path.starts_with("/o/") && !req.refused)
        .fold((0, 0), |(objects, bytes), req| {
            (objects + 1, bytes + req.request_body_bytes)
        })
}

fn reserved(requests: &[ProxiedRequest]) -> Vec<Value> {
    requests
        .iter()
        .filter(|req| is_op(req, "v3.reserve"))
        .map(|req| req.json_body.as_ref().unwrap()["request"]["sources"].clone())
        .collect()
}

fn restore_b(f: &Fixture, name: &str) -> Vec<Vec<u8>> {
    let target = f.b_home.join(name);
    let reply =
        f.b.restore_run(&json!({"generation":published(&f.b).device_seq,"targetRoot":target}))
            .unwrap();
    let restored = reply["restored"].as_array().unwrap();
    assert_eq!(restored.len(), 4, "{reply}");
    assert!(
        !restored.iter().any(|entry| entry == "left-behind/tree"),
        "{reply}"
    );
    let mut files = vec![
        entry_path(&target, "first/tree").join("large.bin"),
        entry_path(&target, "first/tree").join("small.bin"),
        entry_path(&target, &f.project_id).join("project.bin"),
    ];
    files
        .extend(["first/whole", "first/pages"].map(|entry| only_file(&entry_path(&target, entry))));
    files
        .into_iter()
        .map(|file| fs::read(file).unwrap())
        .collect()
}

fn whole_db_objects(
    state: &EngramState,
    backup: &GenerationRow,
) -> Vec<engram_core::commit::DataRef> {
    crate::capture::local_generation_manifest_entries(
        backup,
        state.keystore.as_ref().unwrap(),
        &state.enrollment().unwrap(),
    )
    .unwrap()
    .into_iter()
    .find(|entry| entry.entry_id == "first/whole")
    .unwrap()
    .items
    .into_iter()
    .flat_map(|item| item.data)
    .collect()
}

fn lock_worker() -> std::sync::MutexGuard<'static, ()> {
    SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[test]
fn first_backup_reuses_restored_files_and_maps_and_survives_deletion() {
    let _slot = kdf();
    let _serial = lock_worker();
    let trial = |marker, keep_note: bool| {
        let f = Fixture::new(marker, true);
        f.restore_a();
        assert!(reuse::read(&f.b).unwrap().is_some());
        if !keep_note {
            reuse::forget(&f.b, None).unwrap();
        }
        changed_page(&f.b_home.join("first/pages.db"), 650);
        f.requests();
        let reply = f.capture();
        assert_eq!(reply["published"], true, "{reply}");
        let requests = f.requests();
        let transferred = sent(&requests);
        eprintln!(
            "first backup (restore note: {keep_note}): {} objects / {} bytes",
            transferred.0, transferred.1
        );
        assert_eq!(
            reply["cloud"]["transferredObjects"], transferred.0,
            "{reply}"
        );
        assert_eq!(reply["cloud"]["transferredBytes"], transferred.1, "{reply}");
        assert_eq!(reply["pageDb"][0]["isBase"], !keep_note, "{reply}");
        assert!(reuse::read(&f.b).unwrap().is_none());
        if keep_note {
            assert!(reply["pageDb"][0]["slabsReused"].as_u64().unwrap() > 0);
            assert!(reply["filetree"]
                .as_array()
                .unwrap()
                .iter()
                .any(|entry| entry["entry"] == "first/tree"
                    && entry["membersReused"].as_u64().unwrap() > 0));
            let b_backup = published(&f.b);
            assert_eq!(
                whole_db_objects(&f.a, &f.a_backup),
                whole_db_objects(&f.b, &b_backup)
            );
            let a_root = pieced_root_for_row(&f.a, &f.a_backup);
            let b_root = pieced_root_for_row(&f.b, &b_backup);
            assert!(
                a_root
                    .pieces
                    .iter()
                    .any(|a| b_root.pieces.iter().any(|b| a.object_id == b.object_id)),
                "an unchanged index piece must be shared"
            );
            assert!(reply["stagedBytes"].as_u64().unwrap() > transferred.1);
            assert_eq!(
                reserved(&requests),
                [json!([{"device":hex16(&f.a_device),"rank":f.a_backup.device_seq.to_string()}])]
            );
            let expected = restore_b(&f, "before-sweep");
            assert_eq!(
                &expected[..3],
                &[noise(500, 300_000), noise(501, 6_000), noise(502, 150_000)]
            );
            for (entry, seed) in [("first/whole", 2), ("first/pages", 650)] {
                let db = rusqlite::Connection::open(only_file(&entry_path(
                    &f.b_home.join("before-sweep"),
                    entry,
                )))
                .unwrap();
                let row: Vec<u8> = db
                    .query_row("SELECT v FROM t WHERE id=2", [], |row| row.get(0))
                    .unwrap();
                assert_eq!(row, noise(seed, 3750));
            }
            let _ = fs::remove_dir_all(f.b_home.join("engram/staging"));
            f.delete_a(true);
            let account = f.b.enrollment().unwrap().account_id;
            let last_a_key = format!(
                "{}/{}",
                hex16(&account),
                hex16(&f.a_backup.manifest_object_id)
            );
            let present =
                || {
                    f.hook(
                    json!({"operation":"sweep_fixture","data":{"action":"head","key":last_a_key}}),
                )["exists"].as_bool().expect("sweep head must answer whether the object exists")
                };
            for round in 0..8 {
                f.hook(json!({"operation":"clock_offset","offset_ms":round * 8 * 24 * 60 * 60 * 1000u64}));
                f.hook(json!({"operation":"run_alarm","task":"Retention"}));
                for phase in ["Mark", "Scan", "Delete", "Verify"] {
                    f.hook(json!({"operation":"run_sweep_phase","phase":phase}));
                }
                f.hook(json!({"operation":"run_alarm","task":"GenerationRemoval"}));
                if !present() {
                    break;
                }
            }
            f.hook(json!({"operation":"clock_offset","offset_ms":0}));
            assert!(
                !present(),
                "A's last manifest must have been swept from object storage"
            );
            assert_eq!(restore_b(&f, "after-sweep"), expected);
        } else {
            assert_eq!(reserved(&requests), [json!([])]);
            assert!(!requests
                .iter()
                .any(|r| r.path == format!("/o/{}", hex16(&f.a_backup.manifest_object_id))));
        }
        transferred
    };
    let with = trial(0x71, true);
    let without = trial(0x72, false);
    eprintln!(
        "first backup: with note {} objects / {} bytes; without note {} objects / {} bytes",
        with.0, with.1, without.0, without.1
    );
    assert!(
        with.0 < without.0 && with.1 < without.1 / 3,
        "with {with:?}, without {without:?}"
    );
}

#[test]
fn deleted_restore_source_retires_the_waiting_capture_and_recaptures_once() {
    let _slot = kdf();
    let _serial = lock_worker();
    let f = Fixture::new(0x73, false);
    f.restore_a();
    let staged = f.stage();
    let before = staged.device_seq;
    f.publish_successor_on_a();
    f.delete_a(false);
    f.requests();
    let reply = f.b.backup_publish(&json!({})).unwrap();
    assert_eq!(reply["published"], true, "{reply}");
    assert_eq!(reply["generation"], before + 1, "{reply}");
    assert!(reuse::read(&f.b).unwrap().is_none());
    let requests = f.requests();
    assert_eq!(
        reserved(&requests),
        [
            json!([{"device":hex16(&f.a_device),"rank":f.a_backup.device_seq.to_string()}]),
            json!([])
        ]
    );
    assert_eq!(requests.iter().filter(|r| is_op(r, "v3.commit")).count(), 1);
}

#[test]
fn expired_reservation_then_source_deletion_still_recaptures_once() {
    let _slot = kdf();
    let _serial = lock_worker();
    let f = Fixture::new(0x7a, false);
    f.restore_a();
    f.publish_successor_on_a();
    let (target, account, wire) = f.deletion_act(false);
    let client = f.worker.client_for_account(account).unwrap();
    let after_expiration =
        (crate::backup_app::now_ms() + engram_core::cloud::v3::decide::MAX_RESERVATION_MS + 60_000)
            .to_string();
    let (report, witnessed) = std::sync::mpsc::channel();
    let mut expire_and_delete = Some(move || -> Result<(), String> {
        let expiry = client
            .post_v2_with_header(
                account,
                "test-v3",
                &json!({"operation":"run_alarm","task":"PublishExpiry"}),
                V2Credential::AccountJwt,
                "x-engram-test-now-ms",
                &after_expiration,
            )
            .map_err(|error| error.to_string())?;
        if expiry.status != 200 {
            return Err(format!("expiry alarm: {}", expiry.text()));
        }
        target
            .post_signed_lifecycle_act(&account, &wire)
            .map_err(|error| format!("{error:?}"))?;
        Ok(())
    });
    f.requests();
    f.proxy.set_fault(Some(Box::new(move |r| {
        if is_op(r, "v3.commit") {
            if let Some(expire_and_delete) = expire_and_delete.take() {
                let _ = report.send(expire_and_delete());
            }
        }
        None
    })));
    let reply = f.b.backup_run_management(&json!({}));
    witnessed
        .try_recv()
        .expect("the first commit reached the proxy")
        .unwrap();
    let reply = reply.unwrap();
    assert_eq!(reply["published"], true, "{reply}");
    assert_eq!(reply["generation"], 2, "{reply}");
    let requests = f.requests();
    let restored = json!([{"device":hex16(&f.a_device),"rank":f.a_backup.device_seq.to_string()}]);
    let reservations = reserved(&requests);
    let (fresh, expired) = reservations.split_last().unwrap();
    assert_eq!(*fresh, json!([]));
    assert!(!expired.is_empty() && expired.iter().all(|sources| sources == &restored));
    assert!(requests.iter().filter(|r| is_op(r, "v3.commit")).count() >= 2);
    assert!(reuse::read(&f.b).unwrap().is_none());
}

#[test]
fn a_waiting_capture_does_not_take_a_new_restore_note_with_the_same_rank() {
    let _slot = kdf();
    let _serial = lock_worker();
    let f = Fixture::new(0x7b, true);
    f.restore_a();
    let first = f.stage().device_seq;
    Ledger::edit(&f.b, |ledger| {
        // The device and rank have not changed, but the newer note does not
        // identify the signed root that was used for this capture.
        ledger.reuse.as_mut().unwrap().commit_hash = hex32(&[0xAA; 32]);
        Ok(true)
    })
    .unwrap();
    f.requests();
    let reply = f.b.backup_publish(&json!({})).unwrap();
    assert_eq!(reply["published"], true);
    assert_eq!(reply["generation"], first + 1);
    assert_eq!(reserved(&f.requests()), [json!([])]);
}

#[test]
fn no_verdict_reading_a_restore_base_keeps_the_note_without_counting_a_failure() {
    let _slot = kdf();
    let _serial = lock_worker();
    let f = Fixture::new(0x74, true);
    f.restore_a();
    let id = hex16(&f.a_backup.manifest_object_id);
    f.requests();
    f.proxy.set_fault(Some(Box::new(move |r| {
        (r.method == "GET" && r.path.ends_with(&format!("/o/{id}")))
            .then_some(ProxyFault::DropRequest)
    })));
    assert_eq!(
        f.b.backup_run_management(&json!({})).unwrap_err().0,
        engram_store::TRANSIENT_DEDUP_READ_CODE
    );
    assert!(reuse::read(&f.b).unwrap().is_some());
    let store = f.b.store.as_ref().unwrap();
    assert!(store.generation(None).unwrap().is_none());
    assert_eq!(
        store
            .capture_attempt()
            .unwrap()
            .unwrap()
            .consecutive_failures,
        0
    );
    let requests = f.requests();
    assert!(requests
        .iter()
        .any(|r| r.fault == Some(ProxyFault::DropRequest)));
    assert_eq!(sent(&requests), (0, 0));
    assert!(reserved(&requests).is_empty());
    f.proxy.set_fault(None);
    assert!(f.capture()["pinnedObjects"].as_u64().unwrap() > 0);
}

#[test]
fn the_scheduled_first_full_backup_waits_without_staging_on_a_metered_network_or_pause() {
    use crate::{
        backup_app, capture,
        signals::{Network, Power, Sourced},
    };
    use engram_core::scheduler::SchedulerInputs;
    let _slot = kdf();
    let _serial = lock_worker();
    // Removing the first computer here would leave this one without a recovery
    // key, and that sentence would take the place of the one tested.
    let f = Fixture::new(0x7c, false);
    f.restore_a();
    let account = f.b.enrollment().unwrap().account_id;
    let store = f.b.store.as_ref().unwrap();
    let mut inputs = SchedulerInputs {
        now_ms: backup_app::now_ms(),
        on_ac: true,
        network_metered: true,
        metered_upload_optin: false,
        last_full_capture_ms: 0,
        last_any_capture_ms: 0,
        event_trigger_pending: false,
    };
    let signals = |value| {
        f.b.signals.record(
            inputs.now_ms / 1000,
            Sourced {
                value: Power::Ac,
                source: None,
            },
            Sourced {
                value,
                source: None,
            },
        );
    };
    let tick = |inputs: &SchedulerInputs| {
        f.runtime
            .block_on(capture::scheduler::capture_scheduler_tick(
                Arc::clone(&f.b),
                inputs,
                |_| json!({}),
            ));
    };
    let no_attempt = || {
        assert!(
            f.requests().is_empty(),
            "the Worker was contacted while the backup was held"
        );
        assert!(
            f.core.lock().unwrap().requests.is_empty(),
            "capture preparation was started"
        );
        assert!(store.capture_attempt().unwrap().is_none());
        assert!(store.generation(None).unwrap().is_none());
        let staging = f.b_home.join("engram/staging");
        assert!(!staging.exists() || fs::read_dir(staging).unwrap().next().is_none());
        assert!(reuse::read(&f.b).unwrap().is_some());
    };
    let refresh_health = || {
        f.b.refresh_health_cache();
        f.b.health_report().1
    };
    let expected = capture::restored_base::METERED_WAIT.trim_end_matches('.');

    signals(Network::Metered);
    f.requests();
    f.core.lock().unwrap().requests.clear();
    tick(&inputs);
    no_attempt();
    let detail = refresh_health();
    assert_eq!(detail.matches(expected).count(), 1, "{detail}");

    store
        .with_backup_app_write(account, |write| {
            write.put_pause(engram_store::BackupPause {
                started_at_ms: inputs.now_ms,
                until_at_ms: None,
            })
        })
        .unwrap();
    let detail = refresh_health();
    assert!(!detail.contains(expected), "{detail}");
    assert!(
        detail.contains("Backups are paused until you resume them"),
        "{detail}"
    );
    signals(Network::Unmetered);
    inputs.network_metered = false;
    f.requests();
    f.core.lock().unwrap().requests.clear();
    tick(&inputs);
    no_attempt();

    store
        .with_backup_app_write(account, |write| write.clear_pause())
        .unwrap();
    tick(&inputs);
    assert!(published(&f.b).full_backup);
    assert!(reuse::read(&f.b).unwrap().is_none());
    assert_eq!(
        reserved(&f.requests()),
        [json!([{"device":hex16(&f.a_device),"rank":f.a_backup.device_seq.to_string()}])]
    );
    assert!(!refresh_health().contains(expected));
}

#[test]
fn a_project_backup_and_first_full_backup_use_both_sources_when_needed() {
    let _slot = kdf();
    let _serial = lock_worker();
    let f = Fixture::new(0x75, true);
    f.restore_a();
    f.requests();
    f.runtime
        .block_on(crate::capture::project::handle(
            &f.b,
            json!({"projectId":"project","requestKey":"after-restore"}),
        ))
        .unwrap();
    let project = published(&f.b);
    assert!(!project.full_backup);
    assert!(reuse::read(&f.b).unwrap().is_some());
    let old = json!({"device":hex16(&f.a_device),"rank":f.a_backup.device_seq.to_string()});
    assert_eq!(reserved(&f.requests()), [json!([old])]);
    assert_eq!(f.capture()["published"], true);
    assert!(published(&f.b).full_backup);
    assert!(reuse::read(&f.b).unwrap().is_none());
    let own = json!({"device":hex16(&f.b.enrollment().unwrap().device_pseudonym),"rank":project.device_seq.to_string()});
    assert_eq!(reserved(&f.requests()), [json!([own, old])]);
    {
        let mut core = f.core.lock().unwrap();
        core.active = true;
        core.state = "running";
    }
    f.ready().unwrap();
    assert!(
        reuse::read(&f.b).unwrap().is_none(),
        "a later restore on a computer with a full upload must not seed reuse"
    );
    f.finish();
}

#[test]
fn remote_wipe_discards_only_a_restore_source_from_before_the_wipe() {
    let _slot = kdf();
    let _serial = lock_worker();
    {
        let f = Fixture::new(0x77, false);
        f.restore_a();
        f.wipe_a();
        assert!(reuse::read(&f.b).unwrap().is_some());
        f.requests();
        let backup = f.capture();
        assert_eq!(backup["published"], true);
        assert_eq!(backup["pinnedObjects"], 0);
        assert_eq!(reserved(&f.requests()), [json!([])]);
        assert!(reuse::read(&f.b).unwrap().is_none());
    }
    {
        let mut f = Fixture::new(0x78, false);
        f.wipe_a();
        f.back_up_a_again();
        f.restore_a();
        f.requests();
        let backup = f.capture();
        assert_eq!(backup["published"], true);
        assert!(backup["pinnedObjects"].as_u64().unwrap() > 0);
        assert_eq!(
            reserved(&f.requests()),
            [json!([{"device": hex16(&f.a_device), "rank":f.a_backup.device_seq.to_string()}])]
        );
    }
}

#[test]
fn the_first_full_upload_makes_other_captures_from_the_restore_stale() {
    let _slot = kdf();
    let _serial = lock_worker();
    let f = Fixture::new(0x79, true);
    f.restore_a();
    let restored = reuse::read(&f.b).unwrap().unwrap();
    let stage = || f.stage().device_seq;
    let first = stage();
    let second = stage();
    let store = f.b.store.as_ref().unwrap();
    let waiting = store.unpublished_generation(Some(second)).unwrap().unwrap();
    let output = f.b.backup_publish(&json!({"generation":first})).unwrap();
    assert_eq!(output["published"], true);
    assert!(reuse::read(&f.b).unwrap().is_none());
    assert!(
        store
            .unpublished_generation(Some(second))
            .unwrap()
            .is_none(),
        "the older plan must not publish after our first full backup"
    );
    // A restart after the store records the upload, but before its note is cleared.
    Ledger::edit(&f.b, |ledger| {
        ledger.reuse = Some(restored);
        Ok(true)
    })
    .unwrap();
    f.requests();
    let next = f.capture();
    assert_eq!(next["published"], true);
    assert!(next["generation"].as_u64().unwrap() > waiting.device_seq);
    assert!(reuse::read(&f.b).unwrap().is_none());
    assert_eq!(
        reserved(&f.requests()),
        [
            json!([{"device":hex16(&f.b.enrollment().unwrap().device_pseudonym),"rank":first.to_string()}])
        ]
    );
}

#[test]
fn the_run_and_note_share_a_durable_write_and_an_old_writer_can_drop_the_note() {
    let _slot = kdf();
    let _serial = lock_worker();
    let f = Fixture::new(0x76, true);
    let home = f.b_home.join("engram");
    let path = home.join("confirmed-restores.json");
    let temp = home.join("confirmed-restores.tmp");
    fs::create_dir(&temp).unwrap();
    assert_eq!(f.ready().unwrap_err(), "restore_record_unavailable");
    assert!(ledger::lookup(&f.b, RUN).unwrap().is_none());
    assert!(reuse::read(&f.b).unwrap().is_none());
    fs::remove_dir(&temp).unwrap();
    f.ready().unwrap();
    let note = reuse::read(&f.b).unwrap().unwrap();
    assert!(ledger::lookup(&f.b, RUN).unwrap().is_some());
    reuse::forget_other_account(&f.b, f.b.enrollment().unwrap().account_id).unwrap();
    assert_eq!(reuse::read(&f.b).unwrap().unwrap(), note);
    // An uncommitted temp file from a killed writer is not the ledger.
    fs::write(&temp, b"{\"runs\":{}}").unwrap();
    assert_eq!(reuse::read(&f.b).unwrap().unwrap(), note);
    #[derive(serde::Deserialize, serde::Serialize)]
    struct PreviousLedger {
        runs: BTreeMap<String, RunRecord>,
    }
    let downgraded: PreviousLedger = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    assert!(downgraded.runs.contains_key(RUN));
    fs::write(&path, serde_json::to_vec(&downgraded).unwrap()).unwrap();
    assert!(reuse::read(&f.b).unwrap().is_none());
    assert!(ledger::lookup(&f.b, RUN).unwrap().is_some());
    f.ready().unwrap();
    f.finish();
    assert_eq!(reuse::read(&f.b).unwrap().unwrap(), note);
    assert!(ledger::lookup(&f.b, RUN).unwrap().is_none());
    reuse::forget_other_account(&f.b, [0; 16]).unwrap();
    assert!(reuse::read(&f.b).unwrap().is_none());
}
