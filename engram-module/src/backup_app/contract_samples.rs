use crate::{control_flags, handle_frame, operator_confirm, test_support, EngramState, RunGuard};
use engram_worker_harness::{
    proxy::{ProxyFault, RecordingProxy},
    RuntimeAvailability, WorkerHarness,
};
use serde_json::{json, Value};
use std::{collections::BTreeMap, fs, path::Path, sync::Arc, time::Duration};
use subc_protocol::{session::OperatorConfirmReply, Flags, Frame, FrameType, FLAG_SUBSCRIPTION};
use tokio::sync::mpsc;

const CONTRACT: &str = "engram-backup-app-v1";
const SAMPLE_AT: u64 = 1_800_000_000_000;
const WAIT: Duration = Duration::from_secs(30);

fn assert_no_nulls(value: &Value, at: &str, embedded_result: Option<&str>) {
    if Some(at) == embedded_result {
        assert!(value.is_object(), "{at} must embed a legacy reply object");
        return;
    }
    match value {
        Value::Null => panic!("unexpected null at {at}"),
        Value::Object(fields) => {
            for (field, child) in fields {
                assert_no_nulls(child, &format!("{at}/{field}"), embedded_result);
            }
        }
        Value::Array(items) => {
            for (index, child) in items.iter().enumerate() {
                assert_no_nulls(child, &format!("{at}/{index}"), embedded_result);
            }
        }
        _ => {}
    }
}

struct Samples<'a> {
    root: &'a Path,
    ids: BTreeMap<String, String>,
    replies: BTreeMap<String, Value>,
}

impl Samples<'_> {
    fn save(&mut self, name: &str, method: &str, ty: FrameType, observed: &Value) {
        let frame = match ty {
            FrameType::Response => "response",
            FrameType::Error => "error",
            FrameType::StreamData => "stream_data",
            FrameType::StreamEnd => "stream_end",
            _ => panic!("not a sample reply: {ty:?}"),
        };
        let embedded_result = match (method, ty) {
            (
                "restore.status" | "restore.cancel" | "export.status" | "export.cancel",
                FrameType::Response,
            ) if observed["result"]["phase"] == "done" => Some("/result/result"),
            ("job.watch", FrameType::StreamData) if observed["phase"] == "done" => Some("/result"),
            _ => None,
        };
        assert_no_nulls(observed, "", embedded_result);
        if ty == FrameType::Error {
            assert!(observed["code"].is_string() && observed["detail"].is_object());
        }
        if matches!(method, "restore.start" | "export.start") && ty == FrameType::Response {
            let id = observed["result"]["jobId"].as_str().unwrap();
            assert!(crate::hex_to_16(id).is_some());
            let fixture = format!("{:032x}", self.ids.len() + 1);
            self.ids.entry(id.into()).or_insert(fixture);
        }
        let mut reply = observed.clone();
        if method == "backup.computers" {
            for row in reply["result"]["items"].as_array_mut().unwrap() {
                let own = row["thisComputer"] == true;
                if let Some(name) = row.get_mut("name") {
                    assert!(name.is_string() && own);
                    *name = json!("Example computer");
                }
            }
        }
        self.normalize(&mut reply, "");
        assert!(self
            .replies
            .insert(
                name.into(),
                json!({"method":method, "frame":frame, "reply":reply})
            )
            .is_none());
    }

    fn normalize(&self, value: &mut Value, field: &str) {
        match value {
            Value::Object(fields) => {
                for (field, value) in fields {
                    self.normalize(value, field);
                }
            }
            Value::Array(items) => {
                for item in items {
                    self.normalize(item, field);
                }
            }
            Value::String(s) => {
                if let Some(fixture_id) = self.ids.get(s) {
                    s.clone_from(fixture_id);
                } else if field == "nextCursor" {
                    *s = "<opaque-cursor>".into();
                } else if let Some(path) = s.strip_prefix(self.root.to_str().unwrap()) {
                    *s = if path
                        .strip_prefix("/restore-backups/")
                        .and_then(crate::hex_to_16)
                        .is_some()
                    {
                        "/example/restore-backups/00000000000000000000000000000001".into()
                    } else {
                        format!("/example{path}")
                    };
                }
            }
            // Keep timestamps numeric without recording when this test ran.
            Value::Number(n) => {
                let at = match field {
                    "addedAt" | "setAt" => SAMPLE_AT - 60_000,
                    "capturedAt" | "lastBackupAt" | "startedAt" => SAMPLE_AT,
                    "endedAt" => SAMPLE_AT + 1_000,
                    "nextBackupAt" => SAMPLE_AT + 86_400_000,
                    _ => return,
                };
                assert!(
                    n.as_u64()
                        .is_some_and(|at| (1_000_000_000_000..10_000_000_000_000).contains(&at)),
                    "fixture {field} must be an epoch-millisecond timestamp"
                );
                *n = at.into();
            }
            _ => {}
        }
    }

    fn check(self) {
        let mut bytes =
            serde_json::to_vec_pretty(&json!({"contract":CONTRACT, "samples":self.replies}))
                .unwrap();
        bytes.push(b'\n');
        let checked_in = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("contract-samples")
            .join(CONTRACT)
            .join("replies.json");
        if let Some(path) = std::env::var_os("ENGRAM_BACKUP_APP_SAMPLE_OUTPUT") {
            let path = Path::new(&path);
            assert!(!path.exists(), "sample output must be a new file");
            fs::write(path, bytes).unwrap();
        } else {
            let expected = fs::read_to_string(checked_in).unwrap();
            assert_eq!(String::from_utf8(bytes).unwrap(), expected);
        }
    }
}

async fn backup_replies(route: &mut Route, samples: &mut Samples<'_>, generation: u64) {
    route
        .call(samples, "usage", "backup.usage", json!({}), None)
        .await;
    route
        .call(samples, "overview", "backup.overview", json!({}), None)
        .await;
    route
        .call(samples, "restore-points", "backup.list", json!({}), None)
        .await;
    route
        .call(samples, "computers", "backup.computers", json!({}), None)
        .await;

    route
        .call(
            samples,
            "browse-entries",
            "backup.browse",
            json!({"generation":generation}),
            None,
        )
        .await;
    let query = json!({"generation":generation,"entry":"configs/tree", "limit":1});
    let first = route
        .call(
            samples,
            "browse-children",
            "backup.browse",
            query.clone(),
            None,
        )
        .await;
    let mut second = query.clone();
    second["cursor"] = first["result"]["nextCursor"].clone();
    assert!(second["cursor"].is_string());
    route
        .call(
            samples,
            "browse-children-next",
            "backup.browse",
            second,
            None,
        )
        .await;
    let mut missing = query;
    missing["path"] = json!("missing");
    route
        .call(
            samples,
            "browse-missing-path",
            "backup.browse",
            missing,
            Some("browse_path_not_found"),
        )
        .await;
    route
        .call(samples, "history", "backup.history", json!({}), None)
        .await;
    route
        .call(
            samples,
            "history-invalid-cursor",
            "backup.history",
            json!({"cursor":"bad"}),
            Some("invalid_cursor"),
        )
        .await;

    route
        .call(
            samples,
            "pause",
            "backup.pause",
            json!({"requestKey":"pause"}),
            None,
        )
        .await;
    let corr = route.request("backup.overview_watch", json!({})).await;
    let event = route.next(corr, FrameType::StreamData).await;
    assert_eq!(event["state"], "paused");
    samples.save(
        "overview-watch",
        "backup.overview_watch",
        FrameType::StreamData,
        &event,
    );
    route.cancel_watch(corr).await;
    assert_eq!(route.next(corr, FrameType::StreamEnd).await, json!({}));
    route
        .call(
            samples,
            "resume",
            "backup.resume",
            json!({"requestKey":"resume"}),
            None,
        )
        .await;
    route
        .call(
            samples,
            "pause-key-reused",
            "backup.pause",
            json!({"requestKey":"pause", "until":1}),
            Some("request_key_reused"),
        )
        .await;
}

async fn finished_job(route: &mut Route, id: &Value, phase: &str) -> Value {
    let corr = route.request("job.watch", json!({"jobId":id})).await;
    let terminal = loop {
        let value = route.next(corr, FrameType::StreamData).await;
        if matches!(
            value["phase"].as_str(),
            Some("done" | "cancelled" | "failed")
        ) {
            assert_eq!(value["phase"], phase, "{value}");
            break value;
        }
    };
    let end = route.next(corr, FrameType::StreamEnd).await;
    assert_eq!(end, json!({}));
    // The terminal status is written before the job releases the shared guard.
    tokio::time::timeout(WAIT, async {
        while RunGuard::check_available(&route.state).is_err() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    terminal
}

async fn job_replies(
    route: &mut Route,
    samples: &mut Samples<'_>,
    generation: u64,
    missing_copy_url: &str,
) {
    let restore = route.call(samples, "restore-start", "restore.start", json!({
        "requestKey":"restore", "generation": generation, "targetRoot": samples.root.join("restore")
    }), None).await;
    let id = &restore["result"]["jobId"];
    let terminal = finished_job(route, id, "done").await;
    let status = route
        .call(
            samples,
            "restore-status",
            "restore.status",
            json!({"jobId":id}),
            None,
        )
        .await;
    assert_eq!(status["result"], terminal);
    let cancel = route
        .call(
            samples,
            "restore-cancel-after-finish",
            "restore.cancel",
            json!({"jobId":id,"requestKey":"late-restore-cancel"}),
            None,
        )
        .await;
    assert_eq!(cancel, status);

    for (start_name, status_name, phase) in [
        ("export-start", "export-status", "done"),
        (
            "export-start-with-missing-copy",
            "export-status-failed",
            "failed",
        ),
    ] {
        let mut params = json!({
            "requestKey":start_name, "generationSeq":generation, "dir":samples.root.join(start_name)
        });
        if phase == "failed" {
            params["workerUrl"] = json!(missing_copy_url);
        }
        let export = route
            .call(samples, start_name, "export.start", params, None)
            .await;
        let id = &export["result"]["jobId"];
        let terminal = finished_job(route, id, phase).await;
        if phase == "failed" {
            assert_eq!(terminal["refusal"]["code"], "export_failed");
        }
        let status = route
            .call(
                samples,
                status_name,
                "export.status",
                json!({"jobId":id}),
                None,
            )
            .await;
        assert_eq!(status["result"], terminal);
    }

    // Hold the export at planning so the busy and cancel samples do not race
    // its object reads. Releasing it runs the ordinary cancellation path.
    let (release, wait) = std::sync::mpsc::channel();
    *route.state.backup_jobs.test_before_run.lock().unwrap() = Some(Box::new(move || {
        wait.recv_timeout(WAIT).unwrap();
    }));
    let export = route.call(samples, "export-start-for-cancel", "export.start", json!({
        "requestKey":"export", "generationSeq": generation, "dir": samples.root.join("export")
    }), None).await;
    let id = &export["result"]["jobId"];
    let busy = route.call(samples, "restore-busy", "restore.start", json!({
        "requestKey":"busy-restore", "generation": generation, "targetRoot": samples.root.join("restore-busy")
    }), Some("busy")).await;
    assert_eq!(busy["detail"]["jobId"], *id);
    route
        .call(
            samples,
            "export-cancel",
            "export.cancel",
            json!({"jobId":id,"requestKey":"export-cancel"}),
            None,
        )
        .await;
    release.send(()).unwrap();
    let terminal = finished_job(route, id, "cancelled").await;
    let status = route
        .call(
            samples,
            "export-status-cancelled",
            "export.status",
            json!({"jobId":id}),
            None,
        )
        .await;
    assert_eq!(status["result"], terminal);
    let corr = route.request("job.watch", json!({"jobId":id})).await;
    let event = route.next(corr, FrameType::StreamData).await;
    assert_eq!(event, terminal);
    samples.save(
        "job-watch-terminal",
        "job.watch",
        FrameType::StreamData,
        &event,
    );
    let end = route.next(corr, FrameType::StreamEnd).await;
    samples.save("job-watch-end", "job.watch", FrameType::StreamEnd, &end);
    let corr = route
        .request(
            "job.watch",
            json!({"jobId": "ffffffffffffffffffffffffffffffff"}),
        )
        .await;
    let error = route.next(corr, FrameType::Error).await;
    assert_eq!(error["code"], "unknown_job");
    samples.save("job-watch-unknown", "job.watch", FrameType::Error, &error);
}

#[test]
fn backup_app_contract_samples_match_production_replies() {
    let _kdf = test_support::kdf();
    let runtime = match engram_worker_harness::runtime_availability() {
        RuntimeAvailability::Available(path) => path,
        RuntimeAvailability::Missing(reason) => {
            assert!(
                !engram_worker_harness::worker_runtime_required()
                    && std::env::var_os("ENGRAM_BACKUP_APP_SAMPLE_OUTPUT").is_none(),
                "backup app samples require a local Worker: {reason}"
            );
            eprintln!("SKIP backup app samples: {reason}");
            return;
        }
    };
    let worker = WorkerHarness::start(runtime, &[]).unwrap();
    let account = [0x19; 16];
    let client = worker.client_for_account(account).unwrap();
    let jwt = client.account_jwt();
    let (path, state) = test_support::ceremony_test_state();
    state.settings.test_worker_url(&worker.base_url());
    let quota = 1_000_000_000;
    let enrolled = state
        .enroll(&json!({"accountJwt":jwt,"quotaBytes":quota}))
        .unwrap();
    state
        .recovery_confirm(&json!({"recoveryCode":enrolled["recoveryCode"]}))
        .unwrap();
    let enrollment = state.enrollment().unwrap();
    let bootstrap = crate::cloud::CloudTarget::new(worker.base_url(), jwt.into(), None);
    bootstrap
        .put_wrapper(&enrollment.wrapper_locator, &enrollment.wrapper_wire)
        .unwrap();
    crate::cloud::publish_genesis_blocking(
        &bootstrap,
        account,
        enrollment.device_seed,
        enrollment.genesis_wire.clone(),
        quota,
    )
    .unwrap();

    let source = path.join("upload-source");
    fs::create_dir_all(source.join("tree")).unwrap();
    fs::write(source.join("tree/data.bin"), vec![0x5a; 96_000]).unwrap();
    fs::write(source.join("tree/notes.txt"), b"Example notes\n").unwrap();
    let descriptor = path.join("sample-catalog.json");
    fs::write(&descriptor, r#"{"schema_version":1,"module_id":"configs","entries":[{"entry_id":"configs/tree","class":"portable","mechanism":"filetree","path":"tree"}]}"#).unwrap();
    let params = json!({"descriptorPath":descriptor,"sourceRoot":source,"workerUrl":worker.base_url(),"accountJwt":jwt});
    assert_eq!(
        state.backup_run_management(&params).unwrap()["published"],
        true
    );
    let generation = state
        .store
        .as_ref()
        .unwrap()
        .newest_published_generation()
        .unwrap()
        .unwrap()
        .device_seq;
    let mut samples = Samples {
        root: &path,
        ids: [(
            crate::hex16(&enrollment.device_pseudonym),
            format!("{:032x}", 1),
        )]
        .into(),
        replies: BTreeMap::new(),
    };
    // Hide just the recovery copy for the failure sample, without changing
    // enrollment or publication in the Worker used by the successful export.
    let missing_copy = RecordingProxy::start(worker.base_url()).unwrap();
    missing_copy.set_fault(Some(Box::new(|request| {
        (request.method == "GET" && request.path.starts_with("/wrapper/"))
            .then_some(ProxyFault::Status(404))
    })));
    let mut route = Route::new(state);
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            backup_replies(&mut route, &mut samples, generation).await;
            job_replies(&mut route, &mut samples, generation, &missing_copy.url()).await;
        });
    drop(route);
    fs::remove_dir_all(&path).unwrap();
    samples.check();
}

struct Route {
    state: Arc<EngramState>,
    tx: mpsc::Sender<Frame>,
    rx: mpsc::Receiver<Frame>,
    corr: u64,
}

impl Route {
    fn new(mut state: EngramState) -> Self {
        state.operator = operator_confirm::Connection::new(&["operator.confirm".into()]);
        let (tx, rx) = mpsc::channel(16);
        Self {
            state: Arc::new(state),
            tx,
            rx,
            corr: 0,
        }
    }

    async fn request(&mut self, method: &str, params: Value) -> u64 {
        self.corr += 1;
        let flags = Flags(
            control_flags().0
                | if matches!(method, "backup.overview_watch" | "job.watch") {
                    FLAG_SUBSCRIPTION
                } else {
                    0
                },
        );
        let frame = Frame::build(
            FrameType::Request,
            flags,
            10,
            2,
            self.corr,
            serde_json::to_vec(&json!({"method":method, "params":params})).unwrap(),
        )
        .unwrap();
        handle_frame(frame, &self.tx, &self.state).await.unwrap();
        self.corr
    }

    async fn next(&mut self, corr: u64, expected: FrameType) -> Value {
        loop {
            let frame = tokio::time::timeout(WAIT, self.rx.recv())
                .await
                .expect("management reply timed out")
                .unwrap();
            let body: Value = serde_json::from_slice(&frame.body).unwrap();
            if frame.header.ty == FrameType::Request && frame.header.channel == 0 {
                assert_eq!(body["op"], "operator.confirm");
                let approval = Frame::build(
                    FrameType::Response,
                    control_flags(),
                    0,
                    0,
                    frame.header.corr,
                    serde_json::to_vec(&OperatorConfirmReply::confirmed()).unwrap(),
                )
                .unwrap();
                assert!(self.state.operator.reply(&approval));
                continue;
            }
            assert_eq!(frame.header.corr, corr);
            assert_eq!(frame.header.ty, expected, "{body}");
            return body;
        }
    }

    async fn call(
        &mut self,
        samples: &mut Samples<'_>,
        name: &str,
        method: &str,
        params: Value,
        refusal: Option<&str>,
    ) -> Value {
        let corr = self.request(method, params).await;
        let ty = match refusal {
            Some(_) => FrameType::Error,
            None => FrameType::Response,
        };
        let reply = self.next(corr, ty).await;
        if let Some(code) = refusal {
            assert_eq!(reply["code"], code);
        }
        samples.save(name, method, ty, &reply);
        reply
    }

    async fn cancel_watch(&self, corr: u64) {
        let frame =
            Frame::build(FrameType::Cancel, control_flags(), 10, 2, corr, Vec::new()).unwrap();
        handle_frame(frame, &self.tx, &self.state).await.unwrap();
    }
}
