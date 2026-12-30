use std::{
    fs,
    path::{Path, PathBuf},
};

use cortexkit_restore::{
    folder::{FolderEntry, Handoff},
    plan::Plan,
    run::restore_document_sha256,
};
use engram_core::private_fs;

use super::*;
use crate::{control_flags, keystore::KeystoreFile, test_support::bind_operator, PROTOCOL_VERSION};

mod half_placed;
mod restored_reuse;

const RUN: &str = "rr_confirmed_fixture";
const ACCOUNT: &str = "01JTESTACCT00000000000000Q";
const MODULE: &str = "first";
const DAY: u64 = 24 * 60 * 60 * 1_000;

#[test]
fn terminal_pin_release_accepts_finished() {
    assert!(releases_pin(RunState::Finished));
}
#[test]
fn terminal_pin_release_accepts_expired() {
    assert!(releases_pin(RunState::Expired));
}
#[test]
fn terminal_pin_release_refuses_running() {
    assert!(!releases_pin(RunState::Running));
}
#[test]
fn terminal_pin_release_refuses_stopped() {
    assert!(!releases_pin(RunState::Stopped));
}

#[test]
fn definite_unknown_run_keeps_pin_after_seven_days() {
    assert!(!release_for_observation(
        Err(ServiceError::UnknownRun),
        DAY,
        8 * DAY
    ));
}

#[test]
fn definite_unknown_run_releases_pin_after_nine_days() {
    assert!(release_for_observation(
        Err(ServiceError::UnknownRun),
        DAY,
        10 * DAY
    ));
}

#[test]
fn unanswered_or_unsupported_service_keeps_pin_after_nine_days() {
    for error in [ServiceError::Unavailable, ServiceError::Older] {
        assert!(!release_for_observation(Err(error), DAY, 10 * DAY));
    }
}

#[test]
fn definite_unknown_run_keeps_pin_when_clock_moved_backwards() {
    assert!(!release_for_observation(
        Err(ServiceError::UnknownRun),
        10 * DAY,
        DAY
    ));
}

#[test]
fn ready_retry_cannot_use_the_surviving_subset_of_a_retired_backup() {
    use crate::cloud::tests::{json_step, scripted_server, with_cached_worker_token};

    let backup = Plan::from_value(plan()).unwrap().backup;
    let (target, server) = scripted_server(vec![json_step(
        200,
        json!({
            "rows":[{"device":backup.device,"rank":1,"manifest_id":backup.manifest_id,
                "commit_hash":backup.commit_hash,"state":"retired"},
                {"device":backup.device,"rank":2,"manifest_id":"ab".repeat(16),
                  "commit_hash":"cd".repeat(32),"state":"retained"}], "next":null
        }),
    )]);
    with_cached_worker_token(&target);
    let refusal = pin::find_backup(&target, &[0x35; 16], &backup)
        .err()
        .unwrap();
    assert_eq!(refusal.0, "restore_backup_unavailable");
    let requests = server.join().unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].0, "GET");
}

#[test]
fn lost_renewal_reply_and_busy_worker_keep_the_durable_pin() {
    use crate::cloud::{
        tests::{json_step, scripted_server, with_cached_worker_token, Step},
        CloudRestorePin,
    };

    let dir = tempfile::tempdir().unwrap();
    let state = local_state(dir.path());
    let record = record(&Core::new(plan()));
    Ledger::edit(&state, |ledger| {
        ledger.runs.insert(RUN.into(), record.clone());
        Ok(true)
    })
    .unwrap();
    let (target, server) = scripted_server(vec![
        Step::Drop,
        json_step(503, json!({"code":"worker_busy"})),
    ]);
    with_cached_worker_token(&target);
    let pin = CloudRestorePin::from_run(target, [1; 16], [2; 16], record.rank, record.pin_id);
    let error = pin::check_pin(&pin).unwrap_err();
    assert_eq!(error.0, "restore_cloud_unavailable");
    pin::remember_loss(&state, RUN, &record, &error);
    let saved = ledger::lookup(&state, RUN).unwrap().unwrap();
    assert_eq!(saved.pin_id, record.pin_id);
    assert!(!saved.pin_lost);
    let calls = server.join().unwrap();
    assert_eq!(calls.len(), 2);
    for (_, _, body) in calls {
        let body: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(body["operation"], "pin_renew");
        assert_eq!(body["pin_id"], json!(record.pin_id));
    }
}

struct Core {
    plan: Value,
    digest: String,
    state: &'static str,
    active: bool,
    activity_unavailable: bool,
    activity_reply: Option<(FrameType, Value)>,
    activity_replies: std::collections::VecDeque<(FrameType, Value)>,
    running_replies_left: Option<usize>,
    step: Option<Value>,
    requests: Vec<Value>,
    ready_probe: Option<Box<dyn Fn() + Send>>,
}

impl Core {
    fn new(plan: Value) -> Self {
        Self {
            digest: plan_digest(&plan),
            plan,
            state: "running",
            active: true,
            activity_unavailable: false,
            activity_reply: None,
            activity_replies: Default::default(),
            running_replies_left: None,
            step: None,
            requests: Vec::new(),
            ready_probe: None,
        }
    }

    fn reply(&mut self, call: Value) -> (FrameType, Value) {
        self.requests.push(call.clone());
        let op = call["op"].as_str().unwrap();
        if op == "restore.active" {
            if let Some(reply) = self
                .activity_replies
                .pop_front()
                .or_else(|| self.activity_reply.clone())
            {
                return reply;
            }
            if self.activity_unavailable {
                return (FrameType::Error, json!({"code":"busy"}));
            }
            let value = if self.active {
                json!({"op":op,"run":RUN})
            } else {
                json!({"op":op})
            };
            return (FrameType::Response, value);
        }
        assert_eq!(call["run"], RUN);
        let response = match op {
            "restore.run" => {
                if let Some(left) = &mut self.running_replies_left {
                    if *left == 0 {
                        self.state = "stopped";
                    } else {
                        *left -= 1;
                    }
                }
                let mut reply = json!({"op":op,"run":RUN,"state":self.state,
                    "confirmed_at_ms":1, "plan_sha256":self.digest,"plan":self.plan});
                if let Some(step) = &self.step {
                    reply["step"] = step.clone();
                }
                reply
            }
            "restore.backup_ready" => {
                assert_eq!(call["manifest_id"], self.plan["backup"]["manifest_id"]);
                assert_eq!(call["commit_hash"], self.plan["backup"]["commit_hash"]);
                if let Some(probe) = &self.ready_probe {
                    probe();
                }
                json!({"op":op})
            }
            "restore.prepared" => {
                let step = self.step.as_mut().unwrap();
                assert_eq!(call["folder"], step["folder"]);
                assert_eq!(call["module"], step["module"]);
                let handoff = Handoff::open(
                    Path::new(call["folder"].as_str().unwrap()),
                    call["module"].as_str().unwrap(),
                )
                .unwrap();
                assert_eq!(call["document_sha256"], handoff.document_sha256().unwrap());
                step["document_sha256"] = call["document_sha256"].clone();
                json!({"op":op})
            }
            _ => panic!("unexpected control operation: {op}"),
        };
        (FrameType::Response, response)
    }
}

fn plan_digest(plan: &Value) -> String {
    restore_document_sha256(
        &Plan::from_value(plan.clone())
            .unwrap()
            .canonical_bytes()
            .unwrap(),
    )
}

fn plan() -> Value {
    json!({"schema":"cortexkit.restore-plan/v1", "this_computer":false,
        "here":{"machine_id":"01JTESTACCT00000000000000N"},
        "backup":{"account_id":ACCOUNT,"device":"ab".repeat(16),"manifest_id":"12".repeat(16),
            "commit_hash":"34".repeat(32),"made_at_ms":1},
        "modules":[{"module":MODULE,"how":"copy","version":"1.0.0","entries":["first/store"]},
            {"module":"second","how":"copy","version":"1.0.0","entries":["second/store"]}]})
}

fn connect(state: EngramState, core: Arc<Mutex<Core>>) -> Arc<EngramState> {
    connect_with_restore_calls(state, core, true)
}

fn connect_with_restore_calls(
    mut state: EngramState,
    core: Arc<Mutex<Core>>,
    enabled: bool,
) -> Arc<EngramState> {
    let (writer, mut reader) = mpsc::channel::<Frame>(16);
    state.confirmed_restore =
        Runtime::registered(writer, PROTOCOL_VERSION, &["restore.active".into()]);
    assert!(!state.confirmed_restore.handles(READY));
    state.confirmed_restore.enabled = enabled;
    bind_operator(&state, 7, 1);
    let state = Arc::new(state);
    let route = Arc::downgrade(&state);
    tokio::spawn(async move {
        while let Some(frame) = reader.recv().await {
            assert_eq!(frame.header.channel, 0);
            assert_eq!(frame.header.ty, FrameType::Request);
            let (ty, reply) = core
                .lock()
                .unwrap()
                .reply(serde_json::from_slice(&frame.body).unwrap());
            let reply = Frame::build_with_version(
                PROTOCOL_VERSION,
                ty,
                control_flags(),
                0,
                0,
                frame.header.corr,
                serde_json::to_vec(&reply).unwrap(),
            )
            .unwrap();
            assert!(route.upgrade().unwrap().operator.reply(&reply));
        }
    });
    state
}

async fn invoke(state: &Arc<EngramState>, method: &str, params: Value) -> Result<Value, String> {
    let (writer, mut reader) = mpsc::channel(4);
    let request = Frame::build_with_version(
        PROTOCOL_VERSION,
        FrameType::Request,
        control_flags(),
        7,
        1,
        19,
        serde_json::to_vec(&json!({"method":method,"params":params})).unwrap(),
    )
    .unwrap();
    crate::management::handle_management_request_from(request, &writer, state, None)
        .await
        .unwrap();
    let frame = reader.try_recv().unwrap();
    let value: Value = serde_json::from_slice(&frame.body).unwrap();
    match frame.header.ty {
        FrameType::Response => Ok(value["result"].clone()),
        FrameType::Error => Err(value["code"].as_str().unwrap().to_owned()),
        unexpected => panic!("unexpected management frame {unexpected:?}"),
    }
}

fn prepare_params(module: &str, check_only: bool) -> Value {
    json!({"restore_run":RUN,"module":module,"check_only":check_only})
}

fn step(root: &Path, module: &str) -> (PathBuf, PathBuf, Value) {
    let folder = root.join("prepared").join(module);
    let undo = root.join("undo").join(module);
    for path in [folder.parent().unwrap(), undo.parent().unwrap(), &undo] {
        if !path.exists() {
            private_fs::create_dir(path).unwrap();
        }
    }
    let step = json!({"module": module,"phase":"prepare","folder":folder,"undo":undo});
    (folder, undo, step)
}

fn record(core: &Core) -> RunRecord {
    let backup = &core.plan["backup"];
    RunRecord {
        plan_sha256: core.digest.clone(),
        account: backup["account_id"].as_str().unwrap().into(),
        device: backup["device"].as_str().unwrap().into(),
        manifest_id: backup["manifest_id"].as_str().unwrap().into(),
        commit_hash: backup["commit_hash"].as_str().unwrap().into(),
        pin_id: [0x51; 16],
        pin_lost: false,
        rank: 1,
        key_epoch: 0,
        last_seen_ms: 0,
        modules: BTreeMap::new(),
    }
}

fn local_state(home: &Path) -> EngramState {
    EngramState {
        keystore: Some(KeystoreFile::new(home)),
        ..Default::default()
    }
}

#[tokio::test]
async fn caller_folder_or_digest_is_refused_before_any_service_request() {
    let core = Arc::new(Mutex::new(Core::new(plan())));
    let state = connect(EngramState::default(), Arc::clone(&core));
    for (field, value) in [
        ("folder", json!("/caller/untrusted")),
        ("undo", json!("/caller/untrusted")),
        ("document_sha256", json!("ef".repeat(32))),
    ] {
        let mut params = prepare_params(MODULE, false);
        params[field] = value;
        assert_eq!(
            invoke(&state, PREPARE, params).await,
            Err("invalid_request".into())
        );
    }
    assert!(core.lock().unwrap().requests.is_empty());
}

#[tokio::test]
async fn scoped_calls_and_other_modules_cannot_continue_the_confirmed_run() {
    let core = Arc::new(Mutex::new(Core::new(plan())));
    let state = connect(EngramState::default(), Arc::clone(&core));
    for (principal, scoped, paired) in [
        (
            json!({"kind":"reserved","module_id":"alfonso"}),
            false,
            false,
        ),
        (json!({"kind":"reserved","module_id":"other"}), false, false),
        (
            json!({"kind":"reserved","module_id":"callosum"}),
            true,
            true,
        ),
        (json!({"kind":"direct"}), true, false),
    ] {
        {
            let mut routes = state.management_routes.lock().unwrap();
            let binding = routes.get_mut(&7).unwrap();
            binding.principal = Some(serde_json::from_value(principal).unwrap());
            binding.scoped = scoped;
            binding.paired_desktop = paired;
        }
        assert_eq!(
            invoke(&state, READY, json!({"restore_run":RUN})).await,
            Err("caller_forbidden".into())
        );
    }
    assert!(core.lock().unwrap().requests.is_empty());
}

#[tokio::test]
async fn ready_and_prepare_reject_a_run_that_is_not_running() {
    let core = Arc::new(Mutex::new(Core {
        state: "stopped",
        ..Core::new(plan())
    }));
    let state = connect(EngramState::default(), Arc::clone(&core));
    assert_eq!(
        invoke(&state, READY, json!({"restore_run":RUN})).await,
        Err("run_unknown".into())
    );
    assert_eq!(
        invoke(&state, PREPARE, prepare_params(MODULE, false)).await,
        Err("run_unknown".into())
    );
    assert!(core
        .lock()
        .unwrap()
        .requests
        .iter()
        .all(|request| request["op"] == "restore.run"));
}

#[tokio::test]
async fn finish_does_not_release_on_a_resumable_stop() {
    let dir = tempfile::tempdir().unwrap();
    let core = Arc::new(Mutex::new(Core {
        state: "stopped",
        ..Core::new(plan())
    }));
    let state = connect(local_state(dir.path()), Arc::clone(&core));
    Ledger::edit(&state, |ledger| {
        ledger
            .runs
            .insert(RUN.into(), record(&core.lock().unwrap()));
        Ok(true)
    })
    .unwrap();
    assert_eq!(
        invoke(&state, FINISH, json!({"restore_run":RUN})).await,
        Err("restore_not_terminal".into())
    );
    assert_eq!(
        ledger::lookup(&state, RUN).unwrap().unwrap().pin_id,
        [0x51; 16]
    );
}

#[tokio::test]
async fn terminal_finish_forgets_the_record_after_unenrollment() {
    let dir = tempfile::tempdir().unwrap();
    let core = Arc::new(Mutex::new(Core {
        state: "finished",
        ..Core::new(plan())
    }));
    let state = connect(local_state(dir.path()), Arc::clone(&core));
    Ledger::edit(&state, |ledger| {
        ledger
            .runs
            .insert(RUN.into(), record(&core.lock().unwrap()));
        Ok(true)
    })
    .unwrap();
    assert_eq!(
        invoke(&state, FINISH, json!({"restore_run":RUN}))
            .await
            .unwrap(),
        json!({"released":true})
    );
    assert!(ledger::lookup(&state, RUN).unwrap().is_none());
}

fn write_verified(folder: &Path, undo: &Path, module: &str, plan: &Value) -> ledger::Complete {
    let data = b"verified local payload";
    private_fs::create_dir(folder).unwrap();
    private_fs::create_dir(folder.join("entry")).unwrap();
    fs::write(folder.join("entry/file"), data).unwrap();
    let line = format!("{}  file\n", restore_document_sha256(data));
    let mut entry = FolderEntry::new(format!("{module}/store"), "entry");
    entry.digest = Some(restore_document_sha256(line.as_bytes()));
    let handoff = Handoff::new(module, vec![entry])
        .with_restore_run(RUN)
        .with_run(plan["backup"]["manifest_id"].as_str().unwrap())
        .with_undo(undo.to_str().unwrap());
    handoff.write(folder).unwrap();
    ledger::Complete {
        document_sha256: handoff.document_sha256().unwrap(),
        bytes: data.len() as u64,
        shape:
            crate::restore_runtime::private_target::handoff_publication::FolderShape::read_verified(
                folder,
            ),
    }
}

#[tokio::test]
async fn check_only_without_open_step_counts_a_recorded_folder_and_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let core = Arc::new(Mutex::new(Core::new(plan())));
    let state = connect(local_state(&root), Arc::clone(&core));
    let (folder, undo, _) = step(&root, MODULE);
    let complete = write_verified(&folder, &undo, MODULE, &plan());
    let mut record = record(&core.lock().unwrap());
    record.modules.insert(
        MODULE.into(),
        ledger::ModuleRecord {
            folder: folder.clone(),
            undo: undo.clone(),
            complete: Some(complete.clone()),
        },
    );
    Ledger::edit(&state, |ledger| {
        ledger.runs.insert(RUN.into(), record);
        Ok(true)
    })
    .unwrap();
    let ledger_before = fs::read(root.join("confirmed-restores.json")).unwrap();
    let descriptor_before = fs::read(folder.join("restore.json")).unwrap();
    assert_eq!(
        invoke(&state, PREPARE, prepare_params(MODULE, true))
            .await
            .unwrap()["prepared_bytes"],
        complete.bytes
    );
    assert_eq!(
        fs::read(root.join("confirmed-restores.json")).unwrap(),
        ledger_before
    );
    assert_eq!(
        fs::read(folder.join("restore.json")).unwrap(),
        descriptor_before
    );
    assert!(state.confirmed_restore.jobs.lock().unwrap().is_empty());
    assert_eq!(fs::read_dir(undo).unwrap().count(), 0);
    assert!(core
        .lock()
        .unwrap()
        .requests
        .iter()
        .all(|request| request["op"] == "restore.run"));
}

#[tokio::test]
async fn check_only_without_a_record_or_open_step_counts_zero() {
    let dir = tempfile::tempdir().unwrap();
    let state = connect(
        local_state(dir.path()),
        Arc::new(Mutex::new(Core::new(plan()))),
    );
    assert_eq!(
        invoke(&state, PREPARE, prepare_params(MODULE, true))
            .await
            .unwrap(),
        json!({"phase":"preparing","prepared_bytes":0})
    );
    assert!(ledger::lookup(&state, RUN).unwrap().is_none());
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
}

#[tokio::test]
async fn check_only_counts_zero_for_a_foreign_folder_at_the_recorded_path() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let core = Arc::new(Mutex::new(Core::new(plan())));
    let state = connect(local_state(&root), Arc::clone(&core));
    let (folder, undo, _) = step(&root, MODULE);
    let complete = write_verified(&folder, &undo, MODULE, &plan());
    fs::write(
        folder.join("entry/file"),
        b"not the bytes claimed by the descriptor",
    )
    .unwrap();
    let mut record = record(&core.lock().unwrap());
    record.modules.insert(
        MODULE.into(),
        ledger::ModuleRecord {
            folder: folder.clone(),
            undo,
            complete: Some(complete),
        },
    );
    Ledger::edit(&state, |ledger| {
        ledger.runs.insert(RUN.into(), record);
        Ok(true)
    })
    .unwrap();
    assert_eq!(
        invoke(&state, PREPARE, prepare_params(MODULE, true))
            .await
            .unwrap()["prepared_bytes"],
        0
    );
    assert_eq!(
        fs::read(folder.join("entry/file")).unwrap(),
        b"not the bytes claimed by the descriptor"
    );
}

#[tokio::test]
async fn real_prepare_does_not_replace_a_foreign_folder() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let (folder, _, open) = step(&root, MODULE);
    private_fs::create_dir(&folder).unwrap();
    fs::write(folder.join("foreign"), b"already here").unwrap();
    let core = Arc::new(Mutex::new(Core {
        step: Some(open),
        ..Core::new(plan())
    }));
    let state = connect(local_state(&root), Arc::clone(&core));
    Ledger::edit(&state, |ledger| {
        ledger
            .runs
            .insert(RUN.into(), record(&core.lock().unwrap()));
        Ok(true)
    })
    .unwrap();
    assert_eq!(
        invoke(&state, PREPARE, prepare_params(MODULE, false)).await,
        Err("folder_unreadable".into())
    );
    assert_eq!(fs::read(folder.join("foreign")).unwrap(), b"already here");
    assert!(!folder.join("restore.json").exists());
    assert!(ledger::lookup(&state, RUN)
        .unwrap()
        .unwrap()
        .modules
        .is_empty());
    assert!(core
        .lock()
        .unwrap()
        .requests
        .iter()
        .all(|request| request["op"] == "restore.run"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn schedule_and_backup_run_do_not_capture_during_a_service_restore() {
    let core = Arc::new(Mutex::new(Core::new(plan())));
    let state = connect(EngramState::default(), Arc::clone(&core));
    let attempt = Arc::clone(&state);
    let manual = tokio::task::spawn_blocking(move || {
        attempt.backup_run_management(&json!({"captureOnly":true}))
    })
    .await
    .unwrap();
    assert_eq!(manual.unwrap_err().0, "restore_in_progress");
    crate::capture_scheduler_tick(
        Arc::clone(&state),
        &crate::test_support::due_capture_inputs(),
        |_| json!({"stageOnly":true}),
    )
    .await;
    assert_eq!(
        core.lock()
            .unwrap()
            .requests
            .iter()
            .filter(|request| request["op"] == "restore.active")
            .count(),
        2
    );
    assert!(state.confirmed_restore.active());
}

#[test]
fn scheduler_activity_outage_does_not_touch_cloud_or_count_a_failure_and_logs_once() {
    use crate::test_support::{backup_test_fixture, captured_log, due_capture_inputs, kdf};
    use engram_worker_harness::proxy::RecordingProxy;

    let _slot = kdf();
    let (path, state, _, _) = backup_test_fixture();
    let _cleanup = crate::ProvisionalDirectory::new(path);
    let proxy = RecordingProxy::start("http://127.0.0.1:1".into()).unwrap();
    let mut keys = state.enrollment().unwrap();
    keys.cloud_account = true;
    state
        .keystore
        .as_ref()
        .unwrap()
        .write_legacy_for_test(&keys);
    state.settings.test_cloud_url(&proxy.url());
    let core = Arc::new(Mutex::new(Core {
        activity_unavailable: true,
        ..Core::new(plan())
    }));
    let executor = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let lines = captured_log(|| {
        executor.block_on(async {
            let state = connect(state, Arc::clone(&core));
            for _ in 0..2 {
                crate::capture_scheduler_tick(
                    Arc::clone(&state),
                    &due_capture_inputs(),
                    |network| {
                        assert!(network);
                        json!({})
                    },
                )
                .await;
            }
            assert!(state
                .store
                .as_ref()
                .unwrap()
                .capture_attempt()
                .unwrap()
                .is_none());
            assert_eq!(
                core.lock()
                    .unwrap()
                    .requests
                    .iter()
                    .filter(|request| request["op"] == "restore.active")
                    .count(),
                2
            );
        })
    });
    assert!(
        proxy.take_requests().is_empty(),
        "the scheduler contacted cloud storage on a restore activity refusal"
    );
    assert_eq!(lines.iter().filter(|line| line.contains("The backup schedule will retry when it can check whether a restore is in progress.")).count(), 1);
}

fn pin_operation(request: &engram_worker_harness::proxy::ProxiedRequest, op: &str) -> bool {
    request.path.ends_with("/restore")
        && request
            .json_body
            .as_ref()
            .is_some_and(|body| body["operation"] == op)
}

async fn wait_for_publication(state: &Arc<EngramState>, module: &str) -> Result<Value, String> {
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let reply = invoke(state, PREPARE, prepare_params(module, false)).await?;
            if reply["phase"] == "prepared" {
                return Ok(reply);
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("preparation did not finish")
}

async fn wait_for_unobserved_failure(state: &EngramState, module: &str) {
    tokio::time::timeout(Duration::from_secs(30), async {
        let key = (RUN.to_owned(), module.to_owned());
        loop {
            if state
                .confirmed_restore
                .jobs
                .lock()
                .unwrap()
                .get(&key)
                .is_some_and(|job| job.failed())
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("preparation did not refuse");
}

#[test]
fn confirmed_run_holds_before_ready_reuses_after_restart_recovers_expired_pin_and_finishes_two_modules(
) {
    use crate::test_support::{
        fleet_worker_fixture, kdf, write_fleet_module_entries, SESSION_FIX_TESTS,
    };
    use engram_worker_harness::proxy::{ProxyFault, RecordingProxy};

    let _slot = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some((worker, home, state, params)) = fleet_worker_fixture([0x61; 16]) else {
        return;
    };
    let _cleanup = crate::ProvisionalDirectory::new(home.clone());
    write_fleet_module_entries(&home, MODULE, &[("first/store", "store", 0x11)]);
    write_fleet_module_entries(&home, "second", &[("second/store", "store", 0x22)]);
    assert_eq!(
        state.backup_run_management(&params).unwrap()["published"],
        true
    );
    let ks = state.enrollment().unwrap();
    let spelling = engram_core::ulid::encode(ks.account_id);
    assert_ne!(spelling, spelling.to_ascii_lowercase());
    assert_eq!(
        pin::load_keys(&state, &spelling.to_ascii_lowercase(), None)
            .err()
            .unwrap()
            .0,
        "restore_keys_missing"
    );
    let backup = state
        .store
        .as_ref()
        .unwrap()
        .generation(None)
        .unwrap()
        .unwrap();
    let staged = home
        .join("engram/staging")
        .join(crate::hex16(&backup.pub_id));
    if staged.exists() {
        fs::remove_dir_all(staged).unwrap();
    }
    let mut plan = plan();
    plan["backup"]["account_id"] = json!(engram_core::ulid::encode(ks.account_id));
    plan["backup"]["device"] = json!(crate::hex16(&ks.device_pseudonym));
    plan["backup"]["manifest_id"] = json!(crate::hex16(&backup.manifest_object_id));
    plan["backup"]["commit_hash"] = json!(crate::hex32(&backup.commit_hash));
    let proxy = Arc::new(RecordingProxy::start(worker.base_url()).unwrap());
    state.settings.test_cloud_url(&proxy.url());
    let core = Arc::new(Mutex::new(Core::new(plan)));
    let set = Arc::new(Mutex::new(None::<Value>));
    let held = Arc::clone(&set);
    let observed = Arc::clone(&proxy);
    core.lock().unwrap().ready_probe = Some(Box::new(move || {
        let report = observed.take_requests();
        let pin = report
            .iter()
            .find(|request| pin_operation(request, "pin_set"))
            .expect("backup_ready preceded pin acquisition");
        assert!(
            pin.response_body_bytes.is_some(),
            "backup_ready preceded the pin answer"
        );
        *held.lock().unwrap() = pin.json_body.clone();
    }));
    let root = tempfile::tempdir().unwrap();
    let root_path = root.path().canonicalize().unwrap();
    let (first, first_undo, first_step) = step(&root_path, MODULE);
    let (second, second_undo, second_step) = step(&root_path, "second");
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let unkeyed = connect(EngramState::default(), Arc::clone(&core));
        let ready = json!({"restore_run":RUN});
        assert_eq!(
            invoke(&unkeyed, READY, ready.clone()).await,
            Err("restore_keys_missing".into())
        );
        assert!(core
            .lock()
            .unwrap()
            .requests
            .iter()
            .all(|request| request["op"] == "restore.run"));
        assert!(proxy.take_requests().is_empty());
        drop(unkeyed);

        let state = connect(state, Arc::clone(&core));
        core.lock().unwrap().running_replies_left = Some(1);
        assert_eq!(
            invoke(&state, READY, ready.clone()).await,
            Err("run_unknown".into())
        );
        assert!(ledger::lookup(&state, RUN).unwrap().is_none());
        let abandoned = proxy.take_requests();
        let acquired = abandoned
            .iter()
            .find(|request| pin_operation(request, "pin_set"))
            .unwrap();
        assert!(abandoned
            .iter()
            .any(|request| pin_operation(request, "pin_release")
                && request.json_body.as_ref().unwrap()["pin_id"]
                    == acquired.json_body.as_ref().unwrap()["pin_id"]));
        {
            let mut core = core.lock().unwrap();
            assert!(core
                .requests
                .iter()
                .all(|request| request["op"] == "restore.run"));
            core.running_replies_left = None;
            core.state = "running";
        }
        assert_eq!(
            invoke(&state, READY, ready.clone()).await.unwrap(),
            json!({"ready":true})
        );
        let identity = ledger::lookup(&state, RUN).unwrap().unwrap().pin_id;
        assert_eq!(
            set.lock().unwrap().as_ref().unwrap()["pin_id"],
            json!(identity)
        );
        core.lock().unwrap().ready_probe = None;
        core.lock().unwrap().state = "stopped";
        pin::maintain(&state).await;
        pin::maintain(&state).await;
        assert!(
            proxy.take_requests().is_empty(),
            "maintenance contacted cloud before the held pin was due"
        );
        core.lock().unwrap().state = "running";
        assert_eq!(
            invoke(&state, READY, ready.clone()).await.unwrap()["ready"],
            true
        );
        assert!(proxy
            .take_requests()
            .iter()
            .all(|request| !pin_operation(request, "pin_set")));
        core.lock().unwrap().step = Some(first_step.clone());

        fs::remove_dir(&first_undo).unwrap();
        assert_eq!(
            invoke(&state, PREPARE, prepare_params(MODULE, false))
                .await
                .unwrap()["phase"],
            "preparing"
        );
        wait_for_unobserved_failure(&state, MODULE).await;
        private_fs::create_dir(&first_undo).unwrap();
        assert_eq!(
            invoke(&state, READY, ready.clone()).await.unwrap()["ready"],
            true
        );

        assert_eq!(
            invoke(&state, PREPARE, prepare_params(MODULE, false))
                .await
                .unwrap()["phase"],
            "preparing"
        );
        let first_reply = wait_for_publication(&state, MODULE).await.unwrap();
        assert_eq!(first_reply["bytes_total"], 96_000);
        assert_eq!(
            fs::read(first.join("first_store/data.bin")).unwrap(),
            vec![0x11; 96_000]
        );
        let readings = proxy.take_requests();
        assert!(readings
            .iter()
            .any(|request| request.path.starts_with("/o/")));
        // A cheap replay checks the name, kind and length, not payload. A
        // real preparation in a new runtime will reject these altered bytes.
        let first_payload = first.join("first_store/data.bin");
        fs::write(&first_payload, vec![0x33; 96_000]).unwrap();
        assert_eq!(
            invoke(&state, PREPARE, prepare_params(MODULE, false))
                .await
                .unwrap(),
            first_reply
        );
        assert!(
            proxy
                .take_requests()
                .iter()
                .all(|request| !request.path.starts_with("/o/")),
            "second call downloaded again"
        );

        // A new runtime has no in-memory jobs or lease state. Keep only the
        // same durable data folder and registration's configured cloud.
        let restarted = EngramState {
            store: state.store.clone(),
            keystore: state.keystore.clone(),
            settings: Arc::clone(&state.settings),
            ..Default::default()
        };
        drop(state);
        let state = connect(restarted, Arc::clone(&core));
        core.lock().unwrap().step = None;
        assert_eq!(
            invoke(&state, PREPARE, prepare_params(MODULE, true))
                .await
                .unwrap()["prepared_bytes"],
            96_000
        );
        // No service digest is available for this retry. Its proof must come
        // from the durable receipt and the contents of the old folder.
        core.lock().unwrap().step = Some(first_step);
        assert_eq!(
            wait_for_publication(&state, MODULE).await,
            Err("folder_unreadable".into())
        );
        fs::write(&first_payload, vec![0x11; 96_000]).unwrap();
        assert_eq!(
            wait_for_publication(&state, MODULE).await.unwrap(),
            first_reply
        );
        let restart_requests = proxy.take_requests();
        assert!(restart_requests
            .iter()
            .all(|request| !request.path.starts_with("/o/") && !pin_operation(request, "pin_set")));
        assert!(restart_requests
            .iter()
            .any(|request| pin_operation(request, "pin_renew")
                && request.json_body.as_ref().unwrap()["pin_id"] == json!(identity)));

        core.lock().unwrap().step = Some(second_step);
        // Drop the in-memory lease state to make the next call confirm a
        // renewal on the cloud, as it would immediately after a restart.
        state.confirmed_restore.pins.lock().unwrap().clear();
        // An unsuccessful cloud answer without a definite pin refusal must
        // not discard the identity or permit an implicit replacement pin.
        proxy.set_fault(Some(Box::new(|request| {
            pin_operation(request, "pin_renew").then_some(ProxyFault::Status(400))
        })));
        assert_eq!(
            invoke(&state, PREPARE, prepare_params("second", false)).await,
            Err("restore_cloud_unavailable".into())
        );
        let unchanged = ledger::lookup(&state, RUN).unwrap().unwrap();
        assert_eq!(unchanged.pin_id, identity);
        assert!(!unchanged.pin_lost);
        assert!(!second.exists());
        proxy.take_requests();

        let expiry = set.lock().unwrap().as_ref().unwrap()["expires_at"]
            .as_u64()
            .unwrap();
        // Renewals during the first module advanced expiry. Ask the Worker at
        // that confirmed expiry rather than waiting an hour in real time.
        let renewed_expiry = restart_requests
            .iter()
            .filter(|request| pin_operation(request, "pin_renew"))
            .filter_map(|request| request.json_body.as_ref()?.get("expires_at")?.as_u64())
            .max()
            .unwrap_or(expiry);
        tokio::time::sleep(Duration::from_millis(5)).await;
        proxy.set_fault(Some(Box::new(move |request| {
            pin_operation(request, "pin_renew").then_some(ProxyFault::ForwardAt(renewed_expiry))
        })));
        assert_eq!(
            invoke(&state, PREPARE, prepare_params("second", false)).await,
            Err("restore_pin_lost".into())
        );
        proxy.set_fault(None);
        assert!(ledger::lookup(&state, RUN).unwrap().unwrap().pin_lost);
        assert!(!second.exists());
        assert!(proxy
            .take_requests()
            .iter()
            .all(|request| !request.path.starts_with("/o/") && !pin_operation(request, "pin_set")));
        assert_eq!(
            invoke(&state, READY, ready.clone()).await.unwrap()["ready"],
            true
        );
        let newly_held = ledger::lookup(&state, RUN).unwrap().unwrap();
        assert_ne!(newly_held.pin_id, identity);
        assert!(!newly_held.pin_lost);
        assert!(newly_held.modules.contains_key(MODULE));

        let second_reply = wait_for_publication(&state, "second").await.unwrap();
        assert_ne!(
            second_reply["document_sha256"],
            first_reply["document_sha256"]
        );
        assert_eq!(
            fs::read(second.join("second_store/data.bin")).unwrap(),
            vec![0x22; 96_000]
        );
        assert_eq!(
            invoke(&state, FINISH, ready.clone()).await,
            Err("restore_not_terminal".into())
        );
        assert!(!proxy
            .take_requests()
            .iter()
            .any(|request| pin_operation(request, "pin_release")));
        core.lock().unwrap().state = "finished";
        assert_eq!(
            invoke(&state, FINISH, ready.clone()).await.unwrap(),
            json!({"released":true})
        );
        assert_eq!(
            invoke(&state, FINISH, ready).await.unwrap(),
            json!({"released":true})
        );
        assert!(proxy
            .take_requests()
            .iter()
            .any(|request| pin_operation(request, "pin_release")
                && request.json_body.as_ref().unwrap()["pin_id"] == json!(newly_held.pin_id)));
        assert!(ledger::lookup(&state, RUN).unwrap().is_none());
        assert!(first.is_dir() && second.is_dir() && first_undo.is_dir() && second_undo.is_dir());
    });
}
