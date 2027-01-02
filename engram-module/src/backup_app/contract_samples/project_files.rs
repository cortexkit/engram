use super::{sample_dir, EngramState, RunGuard, SAMPLE_AT, VAULT_RECOVERY_KEY, WAIT};
use crate::{control_flags, handle_frame, operator_confirm, test_support, RunKind};
use engram_worker_harness::WorkerHarness;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, fs, path::Path, sync::Arc};
use subc_protocol::{
    scope::{
        FederatedAttributes, FederatedPeerClass, RemoteClaim, ScopeAttributes, ScopeKind,
        ScopeStamp,
    },
    session::{ModuleControlResponse, OperatorConfirmReply},
    ErrorBody, Flags, Frame, FrameType, Principal, FLAG_SUBSCRIPTION,
};
use tokio::sync::mpsc;

mod fixture;

const CONTRACT: &str = "engram-project-files-v1";
const OUTPUT: &str = "ENGRAM_PROJECT_FILES_SAMPLE_OUTPUT";
const RUN: &str = "backup.project_run";
const COMPUTERS: &str = "backup.computers";
const PREVIEW: &str = "project_files.preview";
const BRING: &str = "project_files.bring";
const SOURCES: &str = "project_files.sources";
const WATCH: &str = "project_files.watch";
const PROJECT: &str = "example-project";
const COMPUTER: &str = "00000000000000000000000000000001";
const PEER: &str = "00000000000000000000000000000002";
const NAME: &str = "Example computer";
const PEER_NAME: &str = "Example peer";
const MACHINE: &str = "0123456789abcdef0123456789abcdef";

struct Samples<'a> {
    root: &'a Path,
    computer: String,
    peer: String,
    replies: BTreeMap<String, Value>,
}

impl Samples<'_> {
    fn save(&mut self, name: &str, method: &str, ty: FrameType, observed: &Value) {
        let frame = match ty {
            FrameType::Response => "response",
            FrameType::Error => "error",
            FrameType::StreamData => "stream_data",
            _ => panic!("not a sample reply: {ty:?}"),
        };
        let mut reply = observed.clone();
        self.normalize(&mut reply, "");
        if method == COMPUTERS {
            reply["result"]["items"]
                .as_array_mut()
                .unwrap()
                .sort_by_key(|row| row["computer"].as_str().unwrap().to_owned());
        }
        assert!(self
            .replies
            .insert(
                name.into(),
                json!({"frame":frame,"method":method,"reply":reply})
            )
            .is_none());
    }

    fn normalize(&self, value: &mut Value, field: &str) {
        match value {
            Value::Object(fields) => {
                for (field, child) in fields {
                    self.normalize(child, field);
                }
            }
            Value::Array(items) => {
                for child in items {
                    self.normalize(child, field);
                }
            }
            Value::String(s) if *s == self.computer => *s = COMPUTER.into(),
            Value::String(s) if *s == self.peer => *s = PEER.into(),
            Value::String(s) => {
                if let Some(path) = s.strip_prefix(self.root.to_str().unwrap()) {
                    *s = format!("/example{path}");
                }
            }
            Value::Number(n) => {
                let at = match field {
                    "addedAt" => SAMPLE_AT - 60_000,
                    "lastBackupAt" => SAMPLE_AT,
                    "at" | "broughtAtMs" => SAMPLE_AT + 1_000,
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

    fn check(mut self) {
        let fixture = fs::read_to_string(sample_dir(CONTRACT).join("replies.json")).unwrap();
        let legacy: Value = serde_json::from_str(&fixture).unwrap();
        use crate::management::started::Stage::Before;
        for (sample, code, stage) in [
            ("bring-busy", "busy", Some(Before)),
            (
                "bring-no-operator-key",
                "operator_presence_unavailable",
                Some(Before),
            ),
            ("bring-operator-declined", "operator_declined", Some(Before)),
            ("project-run-busy", "busy", Some(Before)),
            ("project-run-not-enrolled", "not_enrolled", None),
        ] {
            crate::management::app_causes::undo_refusal_cause(
                &mut self.replies.get_mut(sample).unwrap()["reply"],
                &legacy["samples"][sample]["reply"],
                code,
                stage,
            );
        }
        let mut bytes =
            serde_json::to_vec_pretty(&json!({"contract":CONTRACT,"samples":self.replies}))
                .unwrap();
        bytes.push(b'\n');
        if let Some(path) = std::env::var_os(OUTPUT) {
            let path = Path::new(&path);
            assert!(!path.exists(), "sample output must be a new file");
            fs::write(path, bytes).unwrap();
        } else {
            let dir = sample_dir(CONTRACT);
            assert_eq!(
                fs::read_to_string(dir.join("SHA256SUMS")).unwrap(),
                format!("{:x}  replies.json\n", Sha256::digest(fixture.as_bytes()))
            );
            assert_eq!(String::from_utf8(bytes).unwrap(), fixture);
        }
    }
}

#[derive(Default)]
enum Confirmation {
    #[default]
    NoPrompt,
    Approve,
    Decline,
    NoKey,
}

struct Route {
    state: Arc<EngramState>,
    channel: u16,
    epoch: u32,
    tx: mpsc::Sender<Frame>,
    rx: mpsc::Receiver<Frame>,
    corr: u64,
    confirmation: Confirmation,
}

impl Route {
    fn new(state: &Arc<EngramState>, channel: u16, epoch: u32) -> Self {
        let (tx, rx) = mpsc::channel(16);
        Self {
            state: state.clone(),
            channel,
            epoch,
            tx,
            rx,
            corr: u64::from(channel) * 100,
            confirmation: Confirmation::NoPrompt,
        }
    }

    async fn bind(&mut self, frame: Frame, ty: FrameType) -> Value {
        let corr = frame.header.corr;
        handle_frame(frame, &self.tx, &self.state).await.unwrap();
        let body = self.next(0, corr, ty).await;
        if ty == FrameType::Response {
            assert_eq!(body, json!(ModuleControlResponse::RouteBindAck {}));
        }
        body
    }

    async fn request(&mut self, method: &str, params: Value) -> u64 {
        self.corr += 1;
        let flags = Flags(
            control_flags().0
                | if method == WATCH {
                    FLAG_SUBSCRIPTION
                } else {
                    0
                },
        );
        let request = Frame::build(
            FrameType::Request,
            flags,
            self.channel,
            self.epoch,
            self.corr,
            serde_json::to_vec(&json!({"method":method,"params":params})).unwrap(),
        )
        .unwrap();
        handle_frame(request, &self.tx, &self.state).await.unwrap();
        self.corr
    }

    async fn next(&mut self, channel: u16, corr: u64, ty: FrameType) -> Value {
        loop {
            let frame = tokio::time::timeout(WAIT, self.rx.recv())
                .await
                .expect("management reply timed out")
                .unwrap();
            let body: Value = serde_json::from_slice(&frame.body).unwrap();
            if frame.header.ty == FrameType::Request && frame.header.channel == 0 {
                assert_eq!(body["op"], "operator.confirm");
                let (ty, reply) = match std::mem::take(&mut self.confirmation) {
                    Confirmation::NoPrompt => panic!("unexpected confirmation request: {body}"),
                    Confirmation::Approve => (
                        FrameType::Response,
                        json!(OperatorConfirmReply::confirmed()),
                    ),
                    Confirmation::Decline => (
                        FrameType::Error,
                        json!(ErrorBody::new("operator_declined", "operator declined")),
                    ),
                    Confirmation::NoKey => (
                        FrameType::Error,
                        json!({"code":"operator_presence_unavailable","message":"no operator key","detail":{"reason":"no_key"}}),
                    ),
                };
                let reply = Frame::build(
                    ty,
                    control_flags(),
                    0,
                    0,
                    frame.header.corr,
                    serde_json::to_vec(&reply).unwrap(),
                )
                .unwrap();
                handle_frame(reply, &self.tx, &self.state).await.unwrap();
                continue;
            }
            assert_eq!(
                (frame.header.channel, frame.header.corr, frame.header.ty),
                (channel, corr, ty),
                "{body}"
            );
            assert!(
                matches!(self.confirmation, Confirmation::NoPrompt),
                "missing operator prompt: {body}"
            );
            return body;
        }
    }

    async fn call(
        &mut self,
        method: &str,
        params: Value,
        refusal: Option<&str>,
    ) -> (FrameType, Value) {
        let corr = self.request(method, params).await;
        let ty = if refusal.is_some() {
            FrameType::Error
        } else {
            FrameType::Response
        };
        let body = self.next(self.channel, corr, ty).await;
        if let Some(code) = refusal {
            assert_eq!(body["code"], code, "{method}: {body}");
        }
        (ty, body)
    }

    async fn sample(
        &mut self,
        samples: &mut Samples<'_>,
        name: &str,
        method: &str,
        params: Value,
        refusal: Option<&str>,
    ) -> Value {
        let (ty, body) = self.call(method, params, refusal).await;
        samples.save(name, method, ty, &body);
        body
    }

    async fn watch_row(&mut self, samples: &mut Samples<'_>, name: &str, corr: u64) -> Value {
        let body = self.next(self.channel, corr, FrameType::StreamData).await;
        samples.save(name, WATCH, FrameType::StreamData, &body);
        body
    }

    async fn cancel_watch(&mut self, corr: u64) {
        let frame = Frame::build(
            FrameType::Cancel,
            control_flags(),
            self.channel,
            self.epoch,
            corr,
            Vec::new(),
        )
        .unwrap();
        handle_frame(frame, &self.tx, &self.state).await.unwrap();
        assert_eq!(
            self.next(self.channel, corr, FrameType::StreamEnd).await,
            json!({})
        );
    }
}

fn paired_bind(class: FederatedPeerClass, claim: Option<RemoteClaim>) -> Frame {
    let principal = Principal::Reserved {
        module_id: "callosum".into(),
    };
    let peer = FederatedAttributes::new(
        class,
        "example-peer".into(),
        "example-pair".into(),
        "Example paired desktop".into(),
    )
    .with_remote_claim(claim);
    let scope = ScopeStamp::new(principal.clone(), "example-scope", 1, ScopeKind::Federated)
        .with_attributes(ScopeAttributes::default().with_federated(Some(peer)));
    test_support::management_bind_frame(json!(principal), json!(scope))
}

fn run_params(project: &str, key: &str) -> Value {
    json!({"projectId":project,"requestKey":key})
}

async fn capture_first(desktop: &mut Route, samples: &mut Samples<'_>) -> Value {
    let guard = RunGuard::acquire(&desktop.state, RunKind::Backup).unwrap();
    let params = run_params(fixture::SOURCE_PROJECT, "first");
    let busy = desktop
        .sample(
            samples,
            "project-run-busy",
            RUN,
            params.clone(),
            Some("busy"),
        )
        .await;
    assert_eq!(busy["detail"]["retryable"], true);
    drop(guard);
    for (name, project, code) in [
        (
            "project-run-project-not-here",
            "missing",
            "project_not_here",
        ),
        ("project-run-nothing-listed", "unlisted", "nothing_listed"),
    ] {
        desktop
            .sample(samples, name, RUN, run_params(project, name), Some(code))
            .await;
    }
    let first = desktop
        .sample(samples, "project-run", RUN, params.clone(), None)
        .await;
    assert_eq!(
        first["result"]["computer"],
        json!({"id":samples.computer,"name":NAME})
    );
    let folder = &first["result"]["folders"][0];
    assert_eq!(folder["files"], 7);
    assert_eq!(
        folder["skipped"][0]["path"],
        json!(samples.root.join("source/docs"))
    );
    assert!(folder["skipped"][0]["reason"]
        .as_str()
        .unwrap()
        .contains("skip-link"));
    first
}

async fn capture_second(desktop: &mut Route, samples: &mut Samples<'_>, first: &Value) -> Value {
    let mut peer = Route::new(&desktop.state, 9, 3);
    for (name, class, claim) in [
        (
            "project-run-computer-peer-bind-refused",
            FederatedPeerClass::Computer,
            None,
        ),
        (
            "project-run-claimed-route-bind-refused",
            FederatedPeerClass::App,
            Some(RemoteClaim::agent("example-agent")),
        ),
    ] {
        // A refused bind never has a route on which to send backup.project_run.
        let body = peer.bind(paired_bind(class, claim), FrameType::Error).await;
        assert_eq!(body["code"], "management_bind_forbidden");
        samples.save(name, "route.bind", FrameType::Error, &body);
    }
    peer.bind(
        paired_bind(FederatedPeerClass::App, None),
        FrameType::Response,
    )
    .await;
    let paired = peer
        .sample(
            samples,
            "project-run-paired-desktop",
            RUN,
            run_params(fixture::SOURCE_PROJECT, "second"),
            None,
        )
        .await;
    let generation = paired["result"]["generation"].as_u64().unwrap();
    assert!(generation > first["result"]["generation"].as_u64().unwrap());

    let replay = desktop
        .sample(
            samples,
            "project-run-replay",
            RUN,
            run_params(fixture::SOURCE_PROJECT, "first"),
            None,
        )
        .await;
    assert_eq!(replay, *first);
    // The sample shows a computer whose nightly backup is recent too.
    test_support::count_generations_as_full(&desktop.state);
    let computers = desktop
        .sample(samples, "computers", COMPUTERS, json!({}), None)
        .await;
    let items = computers["result"]["items"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    let own = items
        .iter()
        .find(|row| row["thisComputer"] == true)
        .unwrap();
    let other = items
        .iter()
        .find(|row| row["thisComputer"] == false)
        .unwrap();
    assert_eq!(own["computer"], samples.computer);
    assert_eq!(own["lastGeneration"], generation);
    assert_eq!(own["machine"], MACHINE);
    assert_eq!(other["computer"], samples.peer);
    assert_eq!(other["name"], PEER_NAME);
    assert_eq!(other.get("machine"), Some(&Value::Null));
    json!(generation)
}

async fn preview(desktop: &mut Route, samples: &mut Samples<'_>, query: &Value) -> Value {
    let preview = desktop
        .sample(samples, "preview", PREVIEW, query.clone(), None)
        .await;
    let report = &preview["result"];
    for (list, paths) in [
        ("newFiles", json!(["docs/new-a", "docs/new-b"])),
        ("updated", json!(["docs/updated"])),
        (
            "unchanged",
            json!([".engram", "docs/deleted-locally", "docs/unchanged"]),
        ),
        ("keptLocal", json!(["docs/kept"])),
        ("removedOnSource", json!(["docs/removed"])),
    ] {
        assert_eq!(report[list], paths);
    }
    assert_eq!(report["conflictsCount"], 1);
    assert_eq!(report["conflicts"][0]["path"], "docs/conflict");
    let mut page = query.clone();
    page["list"] = json!("newFiles");
    page["limit"] = json!(1);
    let first = desktop
        .sample(samples, "preview-list", PREVIEW, page.clone(), None)
        .await;
    assert_eq!(
        first["result"],
        json!({"generation":report["generation"],"newFiles":["docs/new-a"],"next":"docs/new-a"})
    );
    page["after"] = first["result"]["next"].clone();
    let last = desktop
        .sample(samples, "preview-list-next", PREVIEW, page, None)
        .await;
    assert_eq!(
        last["result"],
        json!({"generation":report["generation"],"newFiles":["docs/new-b"],"next":null})
    );
    let mut target_not_bound = query.clone();
    target_not_bound["targetRoot"] = json!(samples.root.join("not-bound"));
    desktop
        .sample(
            samples,
            "preview-target-not-project-folder",
            PREVIEW,
            target_not_bound,
            Some("target_not_project_folder"),
        )
        .await;
    let mut source_not_backed_up = query.clone();
    source_not_backed_up["from"]["path"] = json!(samples.root.join("not-backed-up"));
    desktop
        .sample(
            samples,
            "preview-source-not-backed-up",
            PREVIEW,
            source_not_backed_up,
            Some("source_not_backed_up"),
        )
        .await;
    preview
}

async fn bring_refusals(desktop: &mut Route, samples: &mut Samples<'_>, query: &Value) {
    let mut params = query.clone();
    params["requestKey"] = json!("bring-refused");
    let guard = RunGuard::acquire(&desktop.state, RunKind::Restore).unwrap();
    let busy = desktop
        .sample(samples, "bring-busy", BRING, params.clone(), Some("busy"))
        .await;
    assert_eq!(busy["detail"]["retryable"], true);
    drop(guard);
    desktop.confirmation = Confirmation::Decline;
    // The person is asked as usual when the daemon is only busy for a moment.
    RunGuard::short_account_work(&desktop.state);
    let declined = desktop
        .sample(
            samples,
            "bring-operator-declined",
            BRING,
            params.clone(),
            Some("operator_declined"),
        )
        .await;
    assert!(declined["detail"].get("reason").is_none());
    desktop.confirmation = Confirmation::NoKey;
    let presence = desktop
        .sample(
            samples,
            "bring-no-operator-key",
            BRING,
            params.clone(),
            Some("operator_presence_unavailable"),
        )
        .await;
    assert_eq!(presence["detail"]["reason"], "no_key");
    params["generation"] = json!(99);
    desktop.confirmation = Confirmation::Approve;
    desktop
        .sample(
            samples,
            "bring-generation-unavailable",
            BRING,
            params,
            Some("generation_unavailable"),
        )
        .await;
}

async fn bring_and_watch(
    desktop: &mut Route,
    samples: &mut Samples<'_>,
    files: &fixture::Files,
    mut query: Value,
    preview: &Value,
) {
    let mut watch = Route::new(&desktop.state, 9, 3);
    let bind = test_support::management_bind_frame(
        json!({"kind":"reserved","module_id":"prefrontal"}),
        Value::Null,
    );
    watch.bind(bind, FrameType::Response).await;
    let corr = watch.request(WATCH, json!({})).await;
    assert_eq!(
        watch.watch_row(samples, "watch-open", corr).await,
        json!({"gap":false})
    );

    query["requestKey"] = json!("bring-with-conflict");
    desktop.confirmation = Confirmation::Approve;
    let brought = desktop
        .sample(samples, "bring", BRING, query.clone(), None)
        .await;
    assert_eq!(brought, *preview);
    let copy = brought["result"]["conflicts"][0]["copy"].as_str().unwrap();
    assert_eq!(fs::read(files.target.join(copy)).unwrap(), b"incoming");
    assert_eq!(
        fs::read(files.target.join("docs/conflict")).unwrap(),
        b"local"
    );
    assert_eq!(
        fs::read(files.target.join("docs/removed")).unwrap(),
        b"original"
    );

    let row = watch.watch_row(samples, "watch-pushed-row", corr).await;
    assert_eq!(row["seq"], 2);
    assert_eq!(row["targetRoot"], json!(files.target));
    assert_eq!(row["conflicts"], 1);
    assert_eq!(row["generation"], brought["result"]["generation"]);
    watch.cancel_watch(corr).await;
    let corr = watch.request(WATCH, json!({"afterSeq":1})).await;
    assert_eq!(
        watch.watch_row(samples, "watch-reopen", corr).await,
        json!({"gap":false})
    );
    assert_eq!(
        watch.watch_row(samples, "watch-replayed-row", corr).await,
        row
    );
    watch.cancel_watch(corr).await;

    let sources = watch
        .sample(
            samples,
            "sources",
            SOURCES,
            json!({"projectId":PROJECT}),
            None,
        )
        .await;
    let source = &sources["result"][0];
    assert_eq!(source["targetRoot"], json!(files.target));
    assert_eq!(
        source["lastBring"]["conflicts"],
        json!({"count":1,"items":brought["result"]["conflicts"]})
    );

    let deleted = files.target.join("docs/deleted-locally");
    fs::remove_file(&deleted).unwrap();
    let replay = desktop
        .sample(samples, "bring-replay", BRING, query.clone(), None)
        .await;
    assert_eq!(replay, brought);
    assert!(!deleted.exists());

    query["requestKey"] = json!("bring-after-local-deletion");
    desktop.confirmation = Confirmation::Approve;
    let after_deletion = desktop
        .sample(samples, "bring-keeps-local-deletion", BRING, query, None)
        .await;
    assert_eq!(
        after_deletion["result"]["generation"],
        brought["result"]["generation"]
    );
    assert_eq!(
        after_deletion["result"]["keptLocal"],
        json!(["docs/deleted-locally", "docs/kept"])
    );
    assert!(!deleted.exists());

    // Age just the first event out of the replay window without waiting for
    // the real clock or creating a thousand unneeded bring operations.
    let db = rusqlite::Connection::open(files.home.join("store.db")).unwrap();
    assert_eq!(
        db.execute("UPDATE project_file_log SET at_ms = 1 WHERE seq = 1", [])
            .unwrap(),
        1
    );
    let corr = watch.request(WATCH, json!({"afterSeq":0})).await;
    assert_eq!(
        watch.watch_row(samples, "watch-gap", corr).await,
        json!({"gap":true})
    );
    assert_eq!(
        watch.next(watch.channel, corr, FrameType::StreamData).await,
        row
    );
    assert_eq!(
        watch.next(watch.channel, corr, FrameType::StreamData).await["seq"],
        3
    );
    watch.cancel_watch(corr).await;
}

#[test]
fn project_files_contract_samples_match_production_replies() {
    let _kdf = test_support::kdf();
    let Some(wrangler) = engram_worker_harness::runtime_or_skip() else {
        assert!(
            std::env::var_os(OUTPUT).is_none(),
            "regenerating samples requires the local Worker"
        );
        return;
    };
    let worker = WorkerHarness::start(wrangler, &[]).unwrap();
    let files = fixture::Files::set_up();
    let (_, mut state) = test_support::ceremony_test_state_at(files.home.clone());
    state.operator = operator_confirm::Connection::new(&["operator.confirm".into()]);
    let state = Arc::new(state);
    let mut desktop = Route::new(&state, 10, 2);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let not_enrolled = runtime.block_on(async {
        desktop
            .bind(
                test_support::desktop_management_bind_frame_at(10, 2),
                FrameType::Response,
            )
            .await;
        desktop
            .call(
                RUN,
                run_params(fixture::SOURCE_PROJECT, "not-enrolled"),
                Some("not_enrolled"),
            )
            .await
    });
    let (computer, peer) = fixture::enroll(&state, &files.home, &worker);
    let mut samples = Samples {
        root: &files.home,
        computer,
        peer,
        replies: BTreeMap::new(),
    };
    samples.save(
        "project-run-not-enrolled",
        RUN,
        not_enrolled.0,
        &not_enrolled.1,
    );
    runtime.block_on(async {
        let _enumeration = fixture::Enumeration::start(&state.connection_file_path, files.enumerate()).await;
        let first = capture_first(&mut desktop, &mut samples).await;
        let query = json!({"projectId":PROJECT,"from":{"computer":samples.computer,"path":files.source},"targetRoot":files.target});

        // Bring the first generation to record the source hashes used for
        // distinguishing local changes from incoming changes on the next run.
        let mut baseline = query.clone();
        baseline["generation"] = first["result"]["generation"].clone();
        baseline["requestKey"] = json!("bring-baseline");
        desktop.confirmation = Confirmation::Approve;
        let (_, seeded) = desktop.call(BRING, baseline, None).await;
        assert_eq!(seeded["result"]["newFilesCount"], 7);
        assert_eq!(fs::read(files.target.join(".engram")).unwrap(), b"docs\n");

        files.edit();
        let generation = capture_second(&mut desktop, &mut samples, &first).await;
        let preview = preview(&mut desktop, &mut samples, &query).await;
        assert_eq!(preview["result"]["generation"], generation);
        assert!(!files.target.join("docs/new-a").exists());
        assert!(!files.target.join(preview["result"]["conflicts"][0]["copy"].as_str().unwrap()).exists());
        assert_eq!(fs::read(files.target.join("docs/updated")).unwrap(), b"original");
        bring_refusals(&mut desktop, &mut samples, &query).await;
        bring_and_watch(&mut desktop, &mut samples, &files, query, &preview).await;
    });
    samples.check();
}
