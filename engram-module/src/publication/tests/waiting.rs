use crate::backup_app::{request_keys::Refusal, METERED_SENTENCE};
use crate::capture::project;
use crate::publication::waiting::WAITING_BACKUP_CODE;
use crate::test_support::*;
use crate::*;
use engram_worker_harness::proxy::{ProxyFault, RecordingProxy};
use engram_worker_harness::WorkerHarness;
use serde_json::Value;
use std::time::Duration;

/// A computer with one module and one plain project folder, one published
/// full backup, and a newer full backup that is only staged. The staged one
/// holds the only copy of the module's newer data.
struct Fixture {
    worker: WorkerHarness,
    home: PathBuf,
    state: Arc<EngramState>,
    params: Value,
}

impl Fixture {
    fn new(marker: u8) -> Option<Self> {
        let (worker, home, state, params) = fleet_worker_fixture([marker; 16])?;
        write_fleet_module(&home, "mod-a", "mod-a/tree", 1);
        let root = repos::tests::unlinked_dir(&home).join("project");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("note"), b"project").unwrap();
        register_test_roots(&state, vec![root]);
        let fixture = Self {
            worker,
            home,
            state: Arc::new(state),
            params,
        };
        let first = fixture.run(json!({})).unwrap();
        assert_eq!(first["published"], true, "{first}");
        fixture.write_module(200_000);
        assert_eq!(
            fixture.run(json!({"captureOnly": true})).unwrap()["published"],
            false
        );
        assert_eq!(fixture.ledger(), [(1, true), (2, false)]);
        Some(fixture)
    }

    fn write_module(&self, len: usize) {
        std::fs::write(self.home.join("mod-a/tree/data.bin"), vec![7; len]).unwrap();
    }

    fn run(&self, extra: Value) -> Result<Value, (String, String)> {
        self.state.backup_run_management(&self.with(extra))
    }

    fn with(&self, extra: Value) -> Value {
        let mut params = self.params.clone();
        for (name, value) in extra.as_object().unwrap() {
            params[name] = value.clone();
        }
        params
    }

    /// Parameters that capture one named module, not the fleet.
    fn one_module(&self) -> Value {
        let source = self.home.join("elsewhere");
        std::fs::create_dir_all(source.join("tree")).unwrap();
        std::fs::write(source.join("tree/note"), b"other").unwrap();
        let descriptor = self.home.join("other.json");
        std::fs::write(&descriptor, r#"{"schema_version":1,"module_id":"other","entries":[{"entry_id":"other/tree","class":"portable","mechanism":"filetree","path":"tree"}]}"#).unwrap();
        json!({"descriptorPath": descriptor, "sourceRoot": source})
    }

    fn project_run(&self, key: &str) -> Result<Value, Refusal> {
        tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(project::handle(
                &self.state,
                json!({"projectId": "project", "requestKey": key}),
            ))
    }

    fn store(&self) -> &engram_store::EngramStore {
        self.state.store.as_ref().unwrap()
    }

    /// Every generation this computer still knows, with its published flag.
    fn ledger(&self) -> Vec<(u64, bool)> {
        (1..=10)
            .filter_map(|seq| self.store().generation(Some(seq)).unwrap())
            .map(|row| (row.device_seq, row.published))
            .collect()
    }

    fn module_bytes(&self, generation: u64) -> Option<u64> {
        let row = self.store().generation(Some(generation)).unwrap().unwrap();
        let ks = self.state.enrollment().unwrap();
        let (journal, _) = self.state.resume_generation_journal(&row, &ks).unwrap();
        journal
            .entries
            .get("mod-a/tree")
            .map(|items| items.iter().map(|item| item.raw_len).sum())
    }

    fn history(&self) -> Vec<Value> {
        self.state.backup_history(&json!({})).unwrap()["items"]
            .as_array()
            .unwrap()
            .clone()
    }

    fn account(&self) -> [u8; 16] {
        self.state.enrollment().unwrap().account_id
    }

    fn metered(&self) {
        self.state.signals.record(
            1,
            signals::Sourced {
                value: signals::Power::Ac,
                source: None,
            },
            signals::Sourced {
                value: signals::Network::Metered,
                source: None,
            },
        );
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.home);
    }
}

fn serial() -> (impl Drop, std::sync::MutexGuard<'static, ()>) {
    (
        crate::test_support::kdf(),
        SESSION_FIX_TESTS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    )
}

#[test]
fn a_project_run_uploads_the_waiting_full_backup_first() {
    let _guards = serial();
    let Some(f) = Fixture::new(0xc1) else { return };
    let proxy = RecordingProxy::start(f.worker.base_url()).unwrap();
    f.state.settings.test_cloud_url(&proxy.url());
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let (state, account, record) = (Arc::downgrade(&f.state), f.account(), Arc::clone(&seen));
    proxy.set_fault(Some(Box::new(move |request| {
        if request.method == "PUT" && request.path.starts_with("/o/") {
            let state = state.upgrade()?;
            let mut progress = state.backup_activity.snapshot(Some(account))?;
            progress["stepsAside"] = json!(RunGuard::check_available_over_upload(&state).is_ok());
            record.lock().unwrap().push(progress);
        }
        None
    })));

    // Read now: the waiting backup's files are deleted once the project's backup
    // is uploaded.
    let full = read_times(&f.state, Some(2));

    let reply = f.project_run("first").unwrap();

    assert_eq!(reply["generation"], 3);
    assert_eq!(f.ledger(), [(1, true), (2, true), (3, true)]);
    assert_eq!(
        f.module_bytes(3),
        Some(200_000),
        "the project backup must carry the module data the waiting backup held"
    );
    let partial = read_times(&f.state, Some(3));
    assert_eq!(partial["mod-a/tree"], full["mod-a/tree"]);
    assert!(
        partial.values().max() > full.values().max(),
        "the project itself was read"
    );
    let seen = seen.lock().unwrap();
    assert_eq!(seen.first().unwrap()["phase"], "uploading");
    assert_eq!(seen.first().unwrap()["waitingBackup"], true);
    assert!(
        seen.iter().all(|upload| upload["stepsAside"] == false),
        "a person waits for this answer, which is the finished upload"
    );
    assert!(
        seen.last().unwrap().get("waitingBackup").is_none(),
        "the project's own upload is not the waiting backup"
    );
    let history = f.history();
    assert_eq!(history[0]["generation"], 3);
    assert_eq!(history[0]["trigger"], "manual");
    assert_eq!(history[1]["generation"], 2);
    assert_eq!(history[1]["trigger"], "retry");
    assert_eq!(history[1]["outcome"], "published");
    assert!(history[1]["bytesUploaded"].as_u64().unwrap() > 0);
}

#[test]
fn a_project_run_changes_nothing_when_the_waiting_backup_cannot_upload() {
    let _guards = serial();
    let Some(f) = Fixture::new(0xc2) else { return };
    let proxy = RecordingProxy::start(f.worker.base_url()).unwrap();
    f.state.settings.test_cloud_url(&proxy.url());
    // Leave the waiting backup partly uploaded.
    let interrupt = f.with(json!({
        "testStopAfterFirstUpload": true, "workerUrl": proxy.url(),
    }));
    assert!(f.state.backup_publish(&interrupt).is_err());
    let store = f.store();
    let waiting = store.generation(Some(2)).unwrap().unwrap();
    let evidence = || {
        let attempt = store.publication_attempt(2).unwrap().unwrap();
        (
            f.ledger(),
            store.latest_full_capture_unix().unwrap(),
            store.capture_attempt().unwrap(),
            store.publication_upload_receipts(attempt.pub_id).unwrap(),
            staging_dir_of(&f.state, &waiting).is_dir(),
        )
    };
    let before = evidence();
    assert!(!before.3.is_empty(), "some of the upload must have landed");
    let rows = f.history().len();

    proxy.set_fault(Some(Box::new(|request| {
        request
            .path
            .split('?')
            .next()
            .unwrap()
            .ends_with("/state")
            .then_some(ProxyFault::InternalError)
    })));
    let refusal = f.project_run("same-key").unwrap_err();
    assert_eq!(refusal.code, WAITING_BACKUP_CODE);
    assert_eq!(refusal.detail["retryable"], true);
    assert_eq!(
        refusal.detail["message"],
        "The last full backup is still waiting to upload, so this backup didn't start. \
         Cloud backup failing: the cloud could not be reached."
    );
    assert!(evidence() == before, "the refusal must change nothing");
    let history = f.history();
    assert_eq!(history.len(), rows + 2);
    assert_eq!(history[0]["code"], WAITING_BACKUP_CODE);
    assert_eq!(history[0]["reason"], refusal.detail["message"]);
    assert_eq!(history[1]["trigger"], "retry");
    assert_eq!(history[1]["generation"], 2);
    assert_eq!(history[1]["outcome"], "failed");

    proxy.set_fault(None);
    f.metered();
    proxy.take_requests();
    let refusal = f.project_run("same-key").unwrap_err();
    assert_eq!(refusal.code, WAITING_BACKUP_CODE);
    assert_eq!(refusal.detail["message"], METERED_SENTENCE);
    assert!(evidence() == before);
    assert!(
        proxy.take_requests().is_empty(),
        "nothing uploads on a metered network"
    );

    f.state.signals.last.lock().unwrap().take();
    let reply = f.project_run("same-key").unwrap();
    assert_eq!(
        reply["generation"], 3,
        "a refused key must stay usable for the retry"
    );
    assert_eq!(f.ledger(), [(1, true), (2, true), (3, true)]);
}

#[test]
fn leaving_the_backup_account_stops_a_put_in_flight_and_returning_can_resume_it() {
    use crate::enrollment::account_change::tests::{apply, recording};

    let _guards = serial();
    let Some(f) = Fixture::new(0xca) else { return };
    let proxy = RecordingProxy::start(f.worker.base_url()).unwrap();
    f.state.settings.test_cloud_url(&proxy.url());
    let state = Arc::clone(&f.state);
    let saw_put = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let saw = Arc::clone(&saw_put);
    const SLOW: Duration = Duration::from_secs(40);
    proxy.set_fault(Some(Box::new(move |request| {
        (request.method == "PUT" && !saw.swap(true, std::sync::atomic::Ordering::AcqRel)).then(
            || {
                apply(&state, recording("in_another_account"));
                ProxyFault::DelayResponse(SLOW)
            },
        )
    })));
    let started = std::time::Instant::now();
    let ended = f.project_run("left-during-upload").unwrap_err();
    assert!(saw_put.load(std::sync::atomic::Ordering::Acquire));
    assert!(started.elapsed() < SLOW, "the upload did not step aside");
    assert_eq!(
        ended.waiting_upload_stop,
        Some(state::UploadStopReason::AccountChanged)
    );
    assert_eq!(
        f.ledger(),
        [(1, true), (2, false)],
        "the staged backup is kept"
    );
    assert_eq!(
        f.state.backup_overview(&Value::Null).unwrap()["code"],
        "account_changed"
    );
    proxy.set_fault(None);
    let mut back = recording("in_an_account");
    back["self"]["account_id"] = json!(engram_core::ulid::encode(f.account()));
    apply(&f.state, back);
    assert!(f.project_run("after-returning").is_ok());
    assert_eq!(f.ledger(), [(1, true), (2, true), (3, true)]);
}

/// Somebody asks for a project's backup and then pauses. That stops the full
/// backup that is uploaded first, and also the project's own upload.
#[test]
fn a_pause_stops_a_projects_backup_and_the_full_one_before_it() {
    use crate::backup_app::UPLOAD_PAUSED_SENTENCE;
    let _guards = serial();
    let Some(f) = Fixture::new(0xc9) else { return };
    let proxy = RecordingProxy::start(f.worker.base_url()).unwrap();
    f.state.settings.test_cloud_url(&proxy.url());
    let paused_during_an_upload = |key: &str| {
        const SLOW: Duration = Duration::from_secs(40);
        let (state, account) = (Arc::clone(&f.state), f.account());
        proxy.set_fault(Some(Box::new(move |request| {
            (request.method == "PUT").then(|| {
                let store = state.store.as_ref().unwrap();
                store
                    .with_backup_app_write(account, |write| {
                        write.put_pause(engram_store::BackupPause {
                            started_at_ms: backup_app::now_ms(),
                            until_at_ms: None,
                        })
                    })
                    .unwrap();
                state.pause_running_upload();
                ProxyFault::DelayResponse(SLOW)
            })
        })));
        let began = std::time::Instant::now();
        let refusal = f.project_run(key).unwrap_err();
        assert!(began.elapsed() < SLOW, "it stopped before the slow answers");
        proxy.set_fault(None);
        refusal
    };

    let refusal = paused_during_an_upload("first");
    assert_eq!(refusal.code, WAITING_BACKUP_CODE);
    assert_eq!(
        refusal.waiting_upload_stop,
        Some(state::UploadStopReason::Paused)
    );
    let stored = serde_json::to_value(&refusal).unwrap();
    assert_eq!(
        stored,
        json!({"code":refusal.code, "detail":refusal.detail})
    );
    assert_eq!(
        serde_json::from_value::<Refusal>(stored)
            .unwrap()
            .waiting_upload_stop,
        None
    );
    assert_eq!(refusal.detail["retryable"], true);
    assert_eq!(
        refusal.detail["message"],
        format!(
            "The last full backup is still waiting to upload, so this backup didn't start. \
             {UPLOAD_PAUSED_SENTENCE}"
        )
    );
    let history = f.history();
    assert_eq!(history[1]["code"], "upload_stepped_aside");
    assert_eq!(history[1]["outcome"], "staged");
    assert_eq!(history[1]["reason"], UPLOAD_PAUSED_SENTENCE);
    assert_eq!(f.ledger(), [(1, true), (2, false)]);

    // What somebody asks for after the pause began runs.
    let published = f.state.backup_publish(&f.with(json!({}))).unwrap();
    assert_eq!(published["generation"], 2);

    let refusal = paused_during_an_upload("second");
    assert_eq!(refusal.code, "unavailable");
    assert_eq!(refusal.detail["message"], UPLOAD_PAUSED_SENTENCE);
    assert_eq!(f.ledger(), [(1, true), (2, true), (3, false)]);
    // It goes on when the pause ends.
    f.store()
        .with_backup_app_write(f.account(), |write| write.clear_pause())
        .unwrap();
    let uploaded = tokio::runtime::Runtime::new()
        .unwrap()
        .block_on(drain_staged_backlog(
            Arc::clone(&f.state),
            f.with(json!({})),
        ));
    assert!(uploaded);
    assert_eq!(f.ledger(), [(1, true), (2, true), (3, true)]);
}

#[test]
fn a_backup_that_waits_for_a_week_keeps_what_it_uploaded() {
    use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
    const DAY_MS: u64 = 24 * 60 * 60 * 1_000;
    struct ResetClock;
    impl Drop for ResetClock {
        fn drop(&mut self) {
            cloud::TEST_RESERVATION_CLOCK.set(None);
        }
    }
    let _guards = serial();
    let Some(f) = Fixture::new(0xc8) else { return };
    let proxy = RecordingProxy::start(f.worker.base_url()).unwrap();
    f.state.settings.test_cloud_url(&proxy.url());
    let params = f.with(json!({ "workerUrl": proxy.url() }));
    let mut interrupt = params.clone();
    interrupt["testStopAfterFirstUpload"] = json!(true);
    assert!(f.state.backup_publish(&interrupt).is_err());
    let mut sent = Vec::new();
    let mut requests = || {
        let requests = proxy.take_requests();
        sent.extend(
            requests
                .iter()
                .filter(|request| request.method == "PUT")
                .map(|request| request.path.clone()),
        );
        requests
    };
    requests();

    // The cloud and this computer agree that a week passes.
    let clock = Arc::new(AtomicU64::new(backup_app::now_ms()));
    let _reset = ResetClock;
    cloud::TEST_RESERVATION_CLOCK.set(Some(Arc::clone(&clock)));
    let time = Arc::clone(&clock);
    proxy.set_fault(Some(Box::new(move |request| {
        (request.path.starts_with("/o/") || request.path.ends_with("/publish"))
            .then(|| ProxyFault::ForwardAt(time.load(SeqCst)))
    })));
    f.metered();
    f.state.extend_waiting_reservations(&params);
    assert!(requests().is_empty(), "there is nothing to ask for yet");
    for _ in 0..7 {
        clock.fetch_add(DAY_MS, SeqCst);
        f.state.extend_waiting_reservations(&params);
        let extensions = requests()
            .iter()
            .filter(|request| request.path.ends_with("/publish"))
            .count();
        assert_eq!(extensions, 1);
    }

    f.state.signals.last.lock().unwrap().take();
    let published = f.state.backup_publish(&params).unwrap();
    assert_eq!(published["generation"], 2);
    assert_eq!(f.ledger(), [(1, true), (2, true)]);
    requests();
    let different: std::collections::BTreeSet<_> = sent.iter().collect();
    assert!(sent.len() > 1);
    assert_eq!(
        different.len(),
        sent.len(),
        "an object was sent twice: {sent:?}"
    );
    clock.fetch_add(DAY_MS, SeqCst);
    f.state.extend_waiting_reservations(&params);
    assert!(proxy.take_requests().is_empty(), "nothing waits any more");
}

#[test]
fn unreadable_pieces_keep_their_backups_without_blocking_a_good_sibling() {
    let _guards = serial();
    let Some(f) = Fixture::new(0xd5) else { return };
    let stage = json!({"captureOnly": true});
    for (seq, len) in [(3, 210_000), (4, 220_000)] {
        f.write_module(len);
        f.run(stage.clone()).unwrap();
        let params = f.with(json!({"generation": seq, "testStopAfterFirstUpload": true}));
        f.state.backup_publish(&params).unwrap_err();
        let row = f.store().generation(Some(seq)).unwrap().unwrap();
        let attempt = f.store().publication_attempt(seq).unwrap().unwrap();
        let piece = super::unconfirmed_piece(f.store(), row.manifest_object_id, attempt.pub_id);
        let wire = staging_dir_of(&f.state, &row).join(hex16(&piece));
        std::fs::rename(&wire, wire.with_extension("saved")).unwrap();
        std::fs::create_dir(wire).unwrap();
    }

    let runtime = tokio::runtime::Runtime::new().unwrap();
    assert!(runtime.block_on(drain_staged_backlog(Arc::clone(&f.state), f.params.clone())));
    assert_eq!(f.ledger(), [(1, true), (2, true), (3, false), (4, false)]);
    assert_eq!(
        f.store()
            .last_publish_failure()
            .unwrap()
            .unwrap()
            .generation_seq,
        4
    );

    // The source is missing now. Carry it from the sibling that actually
    // published, not a newer waiting backup that could not read its own data.
    std::fs::remove_dir_all(f.home.join("mod-a/tree")).unwrap();
    f.run(stage.clone()).unwrap();
    assert_eq!(f.module_bytes(5), Some(200_000));
    f.state.refresh_health_cache();
    assert_eq!(
        f.state.health_report().2["captureBackpressureHalted"],
        false
    );
    assert_eq!(
        f.state
            .backup_publish(&f.with(json!({"generation": 5})))
            .unwrap()["published"],
        true
    );
    assert_eq!(f.ledger(), [(1, true), (2, true), (5, true)]);

    // Three unreadable rows still close the gate, so disk problems cannot
    // cause an unbounded queue of captures.
    for _ in 0..3 {
        f.run(stage.clone()).unwrap();
    }
    for row in f.store().list_unpublished_generations().unwrap() {
        let journal = staging_dir_of(&f.state, &row).join("journal.bin");
        std::fs::rename(&journal, journal.with_extension("saved")).unwrap();
        std::fs::create_dir(journal).unwrap();
    }
    assert!(!runtime.block_on(drain_staged_backlog(Arc::clone(&f.state), f.params.clone())));
    assert_eq!(f.store().unpublished_count().unwrap(), 3);
    assert_eq!(f.state.health_report().2["captureBackpressureHalted"], true);
}

#[test]
fn a_long_offline_resume_does_not_reopen_a_pruned_reservation() {
    use std::sync::atomic::AtomicU64;

    let _guards = serial();
    let Some(mut f) = Fixture::new(0xd4) else {
        return;
    };
    let proxy = RecordingProxy::start(f.worker.base_url()).unwrap();
    f.state.settings.test_cloud_url(&proxy.url());
    let params = f.with(json!({"workerUrl": proxy.url()}));
    proxy.set_refusal(Some(Box::new(|r| {
        r.json_body
            .as_ref()
            .and_then(|b| b["request"]["op"].as_str())
            == Some("v3.commit_begin")
    })));
    f.state.backup_publish(&params).unwrap_err();
    let rows = f.store().waiting_publication_reservations().unwrap();
    assert_eq!(rows.len(), 1);
    let old = &rows[0].reservation;
    let receipts = f.store().publication_upload_receipts(old.pub_id).unwrap();
    assert!(!receipts.is_empty());
    let requests = proxy.take_requests();
    assert!(requests.iter().any(|r| r.refused));
    assert_eq!(
        requests
            .iter()
            .filter(|r| r.method == "PUT" && r.path.starts_with("/o/"))
            .count(),
        receipts.len()
    );
    proxy.set_refusal(None);

    let ks = f.state.enrollment().unwrap();
    let mut client = f.worker.client_for_account(ks.account_id).unwrap();
    client
        .mint_worker_token(
            ks.account_id,
            &ed25519_dalek::SigningKey::from_bytes(&ks.device_seed),
            ks.control_head,
            ks.account_generation,
        )
        .unwrap();
    let http = engram_worker_harness::local_http_client().build().unwrap();
    let hook = |at, body: Value| {
        let response = http
            .post(format!(
                "{}/a/{}/test-v3",
                f.worker.base_url(),
                hex16(&ks.account_id)
            ))
            .bearer_auth(client.worker_token().unwrap())
            .header("x-engram-test-now-ms", at)
            .header("content-type", "application/json")
            .body(body.to_string())
            .send()
            .unwrap();
        assert_eq!(response.status(), 200, "{}", response.text().unwrap());
    };
    let offline = old.expires_at + 8 * 24 * 60 * 60 * 1_000;
    hook(
        old.expires_at,
        json!({"operation":"run_alarm", "task":"PublishExpiry"}),
    );
    hook(
        offline,
        json!({"operation":"run_alarm", "task":"ResolveAbandoned"}),
    );
    hook(
        offline,
        json!({"operation":"run_alarm", "task":"PublishExpiry"}),
    );
    let gone = f
        .worker
        .account_rows(
            ks.account_id,
            &format!(
                "SELECT pub_id FROM v3_reservations WHERE pub_id=x'{}'",
                hex16(&old.pub_id),
            ),
        )
        .unwrap();
    assert!(
        gone.is_empty(),
        "the Worker has pruned the former reservation"
    );

    struct ResetClock;
    impl Drop for ResetClock {
        fn drop(&mut self) {
            cloud::TEST_RESERVATION_CLOCK.set(None);
        }
    }
    let _reset = ResetClock;
    cloud::TEST_RESERVATION_CLOCK.set(Some(Arc::new(AtomicU64::new(offline))));
    proxy.set_fault(Some(Box::new(move |r| {
        (r.path.ends_with("/publish") || r.path.starts_with("/o/"))
            .then_some(ProxyFault::ForwardAt(offline))
    })));
    let (code, _) = f.state.backup_publish(&params).unwrap_err();
    assert!(
        !proxy
            .take_requests()
            .iter()
            .any(|r| r.path.ends_with("/publish")),
        "resuming a pruned reservation must not ask the Worker to reopen it"
    );
    assert_eq!(code, engram_store::RESERVATION_ENDED_CODE);
    assert_eq!(
        f.run(json!({"workerUrl": proxy.url()})).unwrap()["published"],
        true
    );
    assert_eq!(f.ledger(), [(1, true), (3, true)]);
}

#[test]
fn an_upload_that_ran_out_of_time_never_counts_as_a_stale_dedup_map() {
    let _guards = serial();
    let Some(f) = Fixture::new(0xc9) else { return };
    let proxy = RecordingProxy::start(f.worker.base_url()).unwrap();
    proxy.set_fault(Some(Box::new(|request| {
        (request.method == "PUT").then_some(ProxyFault::ClaimExpired)
    })));
    for run in 0..=crate::publication::recovery::MAX_CONSECUTIVE_STALE_DEDUP_SELF_HEALS {
        f.write_module(200_001 + run as usize);
        let (code, _) = f.run(json!({ "workerUrl": proxy.url() })).unwrap_err();
        assert_eq!(code, engram_store::RESERVATION_ENDED_CODE, "run {run}");
    }
    let attempt = f.store().capture_attempt().unwrap().unwrap();
    assert_eq!(attempt.consecutive_failures, 0);

    proxy.set_fault(None);
    let reply = f.run(json!({ "workerUrl": proxy.url() })).unwrap();
    assert_eq!(reply["published"], true);
}

#[test]
fn failed_waiting_upload_reads_quota_once_without_signing_in_again() {
    let _guards = serial();
    let Some(f) = Fixture::new(0xd6) else { return };
    let proxy = RecordingProxy::start(f.worker.base_url()).unwrap();
    f.state.settings.test_cloud_url(&proxy.url());
    proxy.set_refusal(Some(Box::new(|request| {
        request
            .json_body
            .as_ref()
            .and_then(|b| b["request"]["op"].as_str())
            == Some("v3.commit_begin")
    })));
    let params = f.with(json!({"workerUrl": proxy.url()}));
    let runtime = tokio::runtime::Runtime::new().unwrap();
    assert!(!runtime.block_on(drain_staged_backlog(Arc::clone(&f.state), params)));

    let failure = f.store().last_publish_failure().unwrap().unwrap();
    assert_eq!(failure.generation_seq, 2);
    assert!(failure.used_bytes.is_some() && failure.quota_bytes.is_some());
    let requests = proxy.take_requests();
    let refused = requests
        .iter()
        .rposition(|request| request.refused)
        .unwrap();
    let after_refusal = &requests[refused + 1..];
    let count = |method, suffix| {
        after_refusal
            .iter()
            .filter(|r| r.method == method && r.path.split('?').next().unwrap().ends_with(suffix))
            .count()
    };
    assert_eq!(
        (count("GET", "/state"), count("POST", "/auth")),
        (1, 0),
        "{after_refusal:?}"
    );
}

#[test]
fn repeated_upload_lapses_report_progress_until_an_upload_finishes() {
    let _guards = serial();
    let Some(f) = Fixture::new(0xd0) else { return };
    let proxy = RecordingProxy::start(f.worker.base_url()).unwrap();
    proxy.set_fault(Some(Box::new(|request| {
        (request.method == "PUT").then_some(ProxyFault::ClaimExpired)
    })));
    let notice = "Keep this computer on and online longer";
    let params = f.with(json!({"workerUrl":proxy.url()}));
    for lapse in 1..=2 {
        if lapse == 2 {
            f.write_module(200_001);
            assert_eq!(
                f.run(json!({"captureOnly":true})).unwrap()["published"],
                false
            );
        }
        // Publish the prepared upload directly. The full backup call can
        // recapture and lose a second reservation before returning.
        let (code, _) = f.state.backup_publish(&params).unwrap_err();
        assert_eq!(code, engram_store::RESERVATION_ENDED_CODE);
        let (_, detail, _, _) = f.state.health_report_with_summary();
        assert_eq!(detail.contains(notice), lapse == 2, "{detail}");
    }
    let overview = f.state.backup_overview(&f.with(json!({}))).unwrap();
    let sentence = overview["sentence"].as_str().unwrap();
    assert!(
        sentence.contains(notice) && sentence.contains("The last upload sent 0 of"),
        "{sentence}"
    );

    proxy.set_fault(None);
    assert_eq!(
        f.run(json!({"workerUrl":proxy.url()})).unwrap()["published"],
        true
    );
    let (_, detail, _, _) = f.state.health_report_with_summary();
    assert!(!detail.contains(notice), "{detail}");
}

#[test]
fn resumed_upload_lapse_notice_counts_already_confirmed_objects_in_the_total() {
    let _guards = serial();
    let Some(f) = Fixture::new(0xd7) else { return };
    let proxy = RecordingProxy::start(f.worker.base_url()).unwrap();
    let params = f.with(json!({"workerUrl": proxy.url()}));
    proxy.set_fault(Some(Box::new(|request| {
        (request.method == "PUT").then_some(ProxyFault::ClaimExpired)
    })));
    let (code, _) = f.state.backup_publish(&params).unwrap_err();
    assert_eq!(code, engram_store::RESERVATION_ENDED_CODE);
    proxy.set_fault(None);
    proxy.take_requests();

    f.write_module(200_001);
    let staged = f.run(json!({"captureOnly": true})).unwrap();
    let seq = staged["generation"].as_u64().unwrap();
    let mut stop = params.clone();
    stop["testStopAfterFirstUpload"] = json!(true);
    f.state.backup_publish(&stop).unwrap_err();
    let claims = proxy
        .take_requests()
        .into_iter()
        .filter_map(|request| request.json_body)
        .filter(|b| b["request"]["op"] == "v3.claim_batch")
        .map(|b| b["request"]["claims"].as_array().unwrap().len())
        .sum::<usize>();
    let attempt = f.store().publication_attempt(seq).unwrap().unwrap();
    let confirmed = f
        .store()
        .publication_upload_receipts(attempt.pub_id)
        .unwrap()
        .len();
    assert_eq!(confirmed, 1);
    assert!(claims > confirmed);

    let mut resume = params.clone();
    resume["testLapseStoredReservation"] = json!(true);
    let (code, _) = f.state.backup_publish(&resume).unwrap_err();
    assert_eq!(code, engram_store::RESERVATION_ENDED_CODE);
    assert!(proxy
        .take_requests()
        .iter()
        .all(|request| request.method != "PUT"));
    let overview = f.state.backup_overview(&f.params).unwrap();
    let sentence = overview["sentence"].as_str().unwrap();
    assert!(
        sentence.contains(&format!("The last upload sent {confirmed} of {claims} ")),
        "{sentence}"
    );
}

#[test]
fn backing_up_one_module_uploads_the_waiting_full_backup_first() {
    let _guards = serial();
    let Some(f) = Fixture::new(0xc3) else { return };
    f.metered();
    let (code, _) = f.run(f.one_module()).unwrap_err();
    assert_eq!(code, WAITING_BACKUP_CODE);
    assert_eq!(f.ledger(), [(1, true), (2, false)]);
    f.state.signals.last.lock().unwrap().take();
    assert_eq!(f.run(f.one_module()).unwrap()["generation"], 3);
    assert_eq!(f.ledger(), [(1, true), (2, true), (3, true)]);
}

#[test]
fn a_published_partial_backup_never_deletes_a_waiting_full_one() {
    let _guards = serial();
    let Some(f) = Fixture::new(0xc4) else { return };
    let mut stage = f.one_module();
    stage["captureOnly"] = json!(true);
    assert_eq!(f.run(stage).unwrap()["generation"], 3);

    // Name the partial one, so that it overtakes the waiting full backup.
    let published = f
        .state
        .backup_publish(&f.with(json!({"generation": 3})))
        .unwrap();
    assert_eq!(published["generation"], 3);
    assert_eq!(f.ledger(), [(1, true), (2, false), (3, true)]);
    assert_eq!(f.module_bytes(2), Some(200_000));

    // The full backup can no longer extend the head, so the drain takes a new
    // one. The old one must outlive a recapture that fails.
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let drain =
        |params| runtime.block_on(drain_staged_backlog(Arc::clone(&f.state), f.with(params)));
    assert!(!drain(json!({"testGenerationClosureLimit": 1})));
    assert_eq!(f.ledger(), [(1, true), (2, false), (3, true)]);
    f.write_module(200_001);
    assert!(drain(json!({})));
    assert_eq!(
        f.ledger(),
        [(1, true), (3, true), (4, true)],
        "the new full backup replaces the one that could not upload"
    );
    assert_eq!(f.module_bytes(4), Some(200_001));
}

#[test]
fn a_waiting_full_backup_uploads_before_a_newer_partial_one() {
    let _guards = serial();
    let Some(f) = Fixture::new(0xc5) else { return };
    let mut stage = f.one_module();
    stage["captureOnly"] = json!(true);
    assert_eq!(f.run(stage).unwrap()["generation"], 3);
    let runtime = tokio::runtime::Runtime::new().unwrap();
    assert!(runtime.block_on(drain_staged_backlog(Arc::clone(&f.state), f.params.clone())));
    assert_eq!(f.ledger(), [(1, true), (2, true)]);
}

#[test]
fn a_project_run_settles_nothing_that_needs_a_full_backup() {
    let _guards = serial();
    let Some(f) = Fixture::new(0xc6) else { return };
    write_fleet_module(&f.home, "mod-b", "mod-b/tree", 2);
    f.run(json!({})).unwrap();
    std::fs::remove_dir_all(f.home.join("mod-b/tree")).unwrap();
    std::fs::write(f.home.join("mod-a/engram-catalog.json"), "{").unwrap();
    f.run(json!({})).unwrap();
    let store = f.store();
    for _ in 0..2 {
        store
            .record_capture_attempt_with_cost(
                Some("capture_failed"),
                Some("a full backup failed"),
                None,
                Some([9; 32]),
                engram_store::CaptureCaller::Scheduler,
            )
            .unwrap();
    }
    let rejected = |label: &str| {
        let status = f.state.status(&json!({}));
        assert_eq!(status["descriptorRejection"]["state"], "active", "{label}");
        let overview = f.state.backup_overview(&json!({})).unwrap();
        assert_eq!(overview["state"], "failing", "{label}: {overview}");
        let missing = &f.state.health_report().2["absentPortableSources"];
        assert_eq!(missing[0]["entryId"], "mod-b/tree", "{label}: {missing}");
        assert_eq!(&status["absentPortableSources"], missing, "{label}");
    };
    rejected("before");
    let streak = store.capture_attempt().unwrap().unwrap();

    f.project_run("project").unwrap();

    rejected("after");
    let after = store.capture_attempt().unwrap().unwrap();
    assert_eq!(after.outcome_code, streak.outcome_code);
    assert_eq!(after.attempted_at, streak.attempted_at);
    assert_eq!(after.phase, None, "the finished run must not look alive");
}

#[test]
fn a_project_run_does_not_count_as_the_nightly_backup() {
    let _guards = serial();
    let Some(f) = Fixture::new(0xc7) else { return };
    f.project_run("first").unwrap();
    let nightly = unix_now_secs() - 40 * 3600;
    rusqlite::Connection::open(f.home.join("engram/store.db"))
        .unwrap()
        .execute(
            "UPDATE generations SET created_at=?1, published_at=?1 WHERE device_seq<=2",
            [nightly],
        )
        .unwrap();

    assert_eq!(f.project_run("second").unwrap()["generation"], 4);

    assert_eq!(
        f.store().latest_full_capture_unix().unwrap(),
        nightly as u64
    );
    let now = backup_app::now_ms();
    let overview = f.state.backup_overview(&json!({})).unwrap();
    assert_eq!(overview["state"], "behind", "{overview}");
    assert_eq!(overview["lastBackupAt"], nightly * 1000);
    assert!(
        overview["nextBackupAt"].as_u64().unwrap() <= now + 60_000,
        "the nightly is overdue: {overview}"
    );
    let computers = f.state.backup_computers(&json!({})).unwrap();
    assert_eq!(computers["items"][0]["state"], "behind");
    assert_eq!(computers["items"][0]["lastGeneration"], 4);
}

impl Fixture {
    /// The same computer with an account that a test can have deleted.
    fn with_erasable_account(marker: u8) -> Option<(Self, RecordingProxy)> {
        let mut f = Self::new(marker)?;
        for name in ["account-erase-test", "account-erase-enabled"] {
            std::fs::write(f.worker.persist_dir().join(name), "").unwrap();
        }
        f.worker.restart().unwrap();
        let proxy = RecordingProxy::start(f.worker.base_url()).unwrap();
        f.params["workerUrl"] = json!(proxy.url());
        f.state.settings.test_cloud_url(&proxy.url());
        Some((f, proxy))
    }

    /// The account service has the account deleted when the second object goes
    /// over the line.
    fn erase_in_the_middle(&self, proxy: &RecordingProxy, method: &'static str) {
        let url = format!("{}/__account-erase-test/erase", self.worker.base_url());
        let account = self.state.enrollment().unwrap().account_id;
        let order = json!({
            "account_id": engram_core::ulid::encode(account),
            "deletion_id": engram_core::ulid::encode([0x72; 16]),
            "started_at_ms": 0,
        });
        let mut objects = 0;
        proxy.set_fault(Some(Box::new(move |request| {
            if request.method == method && request.path.starts_with("/o/") {
                objects += 1;
                if objects == 2 {
                    let client = engram_worker_harness::local_http_client().build().unwrap();
                    let deleted = client
                        .post(&url)
                        .header("content-type", "application/json")
                        .body(order.to_string())
                        .send()
                        .unwrap();
                    assert_eq!(deleted.status(), 200);
                }
            }
            None
        })));
    }

    fn assert_the_page_says_that_the_account_is_gone(&self) {
        self.state.refresh_health_cache();
        let page = self.state.backup_overview(&json!({})).unwrap();
        assert_eq!(page["code"], backup_app::ACCOUNT_GONE_CODE, "{page}");
        assert_eq!(page["sentence"], backup_app::ACCOUNT_GONE_SENTENCE);
    }

    /// Restore the uploaded backup from the cloud.
    fn restore_uploaded(&self, name: &str) -> Result<Value, (String, String)> {
        let data = self.state.keystore.as_ref().unwrap().data_dir();
        let _ = std::fs::remove_dir_all(data.join("staging"));
        let target = self.home.join(name);
        self.state
            .restore_run(&self.with(json!({"generation": 1, "targetRoot": target})))
    }
}

/// How often the cloud was asked about this computer's place.
fn asked_about_its_place(proxy: &RecordingProxy) -> usize {
    let requests = proxy.take_requests();
    requests
        .iter()
        .filter(|request| request.path.ends_with("/sync-challenge"))
        .count()
}

#[test]
fn an_upload_says_that_the_account_was_deleted_in_the_middle() {
    let _guards = serial();
    let Some((f, proxy)) = Fixture::with_erasable_account(0xd1) else {
        return;
    };
    f.erase_in_the_middle(&proxy, "PUT");
    let (code, detail) = f.state.backup_publish(&f.params).unwrap_err();
    assert!(code.ends_with("cloud_purged"), "{code}: {detail}");
    assert_eq!(detail, backup_app::PURGED_SENTENCE);
    f.assert_the_page_says_that_the_account_is_gone();
    let project = f.project_run("after").unwrap_err();
    assert_eq!(project.code, backup_app::ACCOUNT_GONE_CODE);
    assert_eq!(
        project.detail["message"],
        backup_app::ACCOUNT_GONE_SENTENCE,
        "the same as the page"
    );
}

#[test]
fn a_restore_says_that_the_account_was_deleted_in_the_middle() {
    let _guards = serial();
    let Some((f, proxy)) = Fixture::with_erasable_account(0xd3) else {
        return;
    };
    f.erase_in_the_middle(&proxy, "GET");
    proxy.take_requests();
    let refused = f.restore_uploaded("restored").unwrap_err();
    assert_eq!(refused, backup_app::backups_deleted());
    assert_eq!(asked_about_its_place(&proxy), 1);
    f.assert_the_page_says_that_the_account_is_gone();
}

/// The account is there, or nobody can say so. Then the backup is damaged as far
/// as anybody knows.
#[test]
fn a_damaged_backup_stays_damaged_unless_the_account_is_gone() {
    let _guards = serial();
    let Some((f, proxy)) = Fixture::with_erasable_account(0xd4) else {
        return;
    };
    for reachable in [true, false] {
        let mut objects = 0;
        proxy.set_fault(Some(Box::new(move |request| {
            if request.path.ends_with("/sync-challenge") && !reachable {
                return Some(ProxyFault::DropRequest);
            }
            objects += usize::from(request.method == "GET" && request.path.starts_with("/o/"));
            (objects > 1 && request.path.starts_with("/o/")).then_some(ProxyFault::Status(404))
        })));
        proxy.take_requests();
        let (code, detail) = f
            .restore_uploaded(&format!("reachable-{reachable}"))
            .unwrap_err();
        assert_eq!(code, "object_corrupt", "{detail}");
        let asked = asked_about_its_place(&proxy);
        assert!(asked >= 1 && (asked == 1 || !reachable), "{asked}");
        assert!(f.state.setup_of_a_gone_account().is_none());
    }
}
