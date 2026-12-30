use std::collections::BTreeMap;

use tokio::sync::oneshot;

use super::{
    dispatch, dispatch_result, plan_digest, prepare_params, restore_document_sha256,
    wait_for_publication_frame, Core, EngramState, PREPARE,
};
use super::{invoke, json, Arc, Duration, FrameType, Path, PathBuf, Value};

const DIR: &str = "tests/vectors/engram-restore-run-v1";
const OUTPUT: &str = "ENGRAM_RESTORE_RUN_SAMPLE_OUTPUT";

pub(super) fn check_without_worker() {
    assert!(
        std::env::var_os(OUTPUT).is_none(),
        "recording restore samples requires the local Worker"
    );
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join(DIR);
    let bytes = std::fs::read(dir.join("samples.json")).unwrap();
    assert_eq!(
        std::fs::read_to_string(dir.join("SHA256SUMS")).unwrap(),
        checksum(&bytes)
    );
}

fn checksum(bytes: &[u8]) -> String {
    format!("{}  samples.json\n", restore_document_sha256(bytes))
}

pub(super) struct Exchange {
    pub request: Value,
    pub ty: FrameType,
    pub reply: Value,
}

pub(super) struct PausePrepared {
    reached: oneshot::Sender<()>,
    resume: oneshot::Receiver<()>,
}

impl PausePrepared {
    /// Keep a real preparation in flight while polling it. Delaying the
    /// service's acknowledgement leaves the real byte and SQLite counters
    /// intact, without racing a fast download or mocking progress.
    pub fn hold(core: &mut Core) -> (oneshot::Receiver<()>, oneshot::Sender<()>) {
        let (reached, observed) = oneshot::channel();
        let (release, resume) = oneshot::channel();
        assert!(core
            .pause_prepared
            .replace(Self { reached, resume })
            .is_none());
        (observed, release)
    }

    pub async fn wait(self) {
        self.reached.send(()).unwrap();
        self.resume.await.unwrap();
    }

    pub async fn until_held(
        state: &Arc<EngramState>,
        module: &str,
        mut held: oneshot::Receiver<()>,
    ) {
        tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                tokio::select! {
                    result = &mut held => return result.unwrap(),
                    () = tokio::time::sleep(Duration::from_millis(100)) => {
                        let reply = invoke(state, PREPARE, prepare_params(module, false)).await
                            .unwrap_or_else(|code| panic!("{module} preparation refused before acknowledgement: {code}"));
                        assert_eq!(reply["phase"], "preparing");
                    }
                }
            }
        }).await.expect("preparation did not reach its acknowledgement");
    }
}

pub(super) struct Samples {
    root: PathBuf,
    backup: Value,
    documents: BTreeMap<String, String>,
    cases: BTreeMap<String, Value>,
}

impl Samples {
    pub fn new(root: &Path, plan: &Value) -> Self {
        Self {
            root: root.into(),
            backup: plan["backup"].clone(),
            documents: BTreeMap::new(),
            cases: BTreeMap::new(),
        }
    }

    pub async fn invoke(
        &mut self,
        name: &str,
        state: &Arc<EngramState>,
        op: &str,
        params: Value,
    ) -> Result<Value, String> {
        let (ty, response) = dispatch(state, op, params.clone()).await;
        let result = dispatch_result(ty, &response);
        self.add(
            name,
            op,
            params,
            ty,
            if ty == FrameType::Response {
                response["result"].clone()
            } else {
                response
            },
        );
        result
    }

    pub async fn finished(
        &mut self,
        name: &str,
        state: &Arc<EngramState>,
        module: &str,
    ) -> Result<Value, String> {
        let (ty, response) = wait_for_publication_frame(state, module).await;
        let result = dispatch_result(ty, &response);
        self.add(
            name,
            PREPARE,
            prepare_params(module, false),
            ty,
            if ty == FrameType::Response {
                response["result"].clone()
            } else {
                response
            },
        );
        result
    }

    pub fn service_examples(&mut self, core: &Core) {
        self.service("service_backup_ready", core, |e| {
            e.request["op"] == "restore.backup_ready"
        });
        self.service("service_prepared", core, |e| {
            e.request["op"] == "restore.prepared"
        });
        self.service("service_active", core, |e| {
            e.request["op"] == "restore.active" && e.reply.get("run").is_some()
        });
        self.service("service_active_none", core, |e| {
            e.request["op"] == "restore.active" && e.reply.get("run").is_none()
        });
        self.service("service_run_running", core, |e| {
            e.request["op"] == "restore.run"
                && e.reply["state"] == "running"
                && e.reply.get("step").is_none()
                && e.reply["plan"]["backup"] == core.plan["backup"]
        });
        self.service("service_run_prepare", core, |e| {
            e.request["op"] == "restore.run"
                && e.reply["state"] == "running"
                && e.reply["step"]["phase"] == "prepare"
                && e.reply["step"].get("document_sha256").is_none()
        });
        let prepared = &core
            .exchanges
            .iter()
            .find(|e| e.request["op"] == "restore.prepared")
            .unwrap()
            .request;
        self.service("service_run_prepared", core, |e| {
            e.request["op"] == "restore.run"
                && e.reply["state"] == "running"
                && e.reply["step"]["phase"] == "prepare"
                && e.reply["step"]["module"] == prepared["module"]
                && e.reply["step"]["document_sha256"] == prepared["document_sha256"]
        });
        self.service("service_run_stopped", core, |e| {
            e.request["op"] == "restore.run" && e.reply["state"] == "stopped"
        });
        self.service("service_run_finished", core, |e| {
            e.request["op"] == "restore.run" && e.reply["state"] == "finished"
        });
        self.service("service_run_unknown", core, |e| {
            e.request["op"] == "restore.run" && e.reply["code"] == "run_unknown"
        });
    }

    pub fn expect_detail(&self, name: &str, detail: Value) {
        assert_eq!(self.cases[name]["refusal"]["detail"], detail, "{name}");
    }

    fn service(&mut self, name: &str, core: &Core, pick: impl Fn(&Exchange) -> bool) {
        let exchange = core
            .exchanges
            .iter()
            .find(|exchange| pick(exchange))
            .unwrap_or_else(|| panic!("missing service exchange {name}"));
        let mut params = exchange.request.as_object().unwrap().clone();
        let op = params.remove("op").unwrap();
        self.add(
            name,
            op.as_str().unwrap(),
            Value::Object(params),
            exchange.ty,
            exchange.reply.clone(),
        );
    }

    fn add(&mut self, name: &str, op: &str, mut params: Value, ty: FrameType, mut value: Value) {
        let module = params["module"].as_str().map(str::to_owned);
        self.normalize(&mut params, module.as_deref());
        self.normalize(&mut value, module.as_deref());
        let call = json!({"op":op, "params":params});
        let case = match ty {
            FrameType::Response => json!({"name":name,"call":call,"answer":value}),
            FrameType::Error => {
                assert!(value["code"].is_string());
                let mut refusal = json!({"code":value["code"], "detail":value["detail"]});
                if matches!(name, "ready_needs_recovery_key" | "ready_other_key") {
                    assert!(value["message"].is_string());
                    refusal["message"] = value["message"].clone();
                }
                json!({"name":name,"call":call,"refusal":refusal})
            }
            _ => panic!("unexpected frame in {name}: {ty:?}"),
        };
        assert!(
            self.cases.insert(name.into(), case).is_none(),
            "duplicate case {name}"
        );
    }

    fn normalize(&mut self, value: &mut Value, module: Option<&str>) {
        match value {
            Value::Object(fields) => {
                let own_module = fields
                    .get("module")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                let module = own_module.as_deref().or(module);
                let has_plan = fields.get("plan").is_some() && fields.get("plan_sha256").is_some();
                if has_plan {
                    assert_eq!(fields["plan_sha256"], plan_digest(&fields["plan"]));
                }
                for (field, child) in fields.iter_mut() {
                    match field.as_str() {
                        "manifest_id" | "commit_hash" | "device" | "account_id" => {
                            assert_eq!(*child, self.backup[field]);
                            *child = super::plan()["backup"][field].clone();
                        }
                        "undo" | "folder" => {
                            let relative = Path::new(child.as_str().unwrap())
                                .strip_prefix(&self.root)
                                .unwrap();
                            let relative = relative
                                .iter()
                                .map(|part| part.to_str().unwrap())
                                .collect::<Vec<_>>()
                                .join("/");
                            *child = json!(format!("/example/engram-restore/{relative}"));
                        }
                        "document_sha256" => {
                            let module = module.expect("descriptor digest must belong to a module");
                            let actual = child.as_str().unwrap();
                            assert!(crate::hex_to_32(actual).is_some());
                            assert_eq!(
                                self.documents
                                    .entry(module.into())
                                    .or_insert_with(|| actual.into())
                                    .as_str(),
                                actual
                            );
                            *child = json!(restore_document_sha256(
                                format!("confirmed restore fixture: {module}").as_bytes()
                            ));
                        }
                        _ => self.normalize(child, module),
                    }
                }
                if has_plan {
                    let digest = plan_digest(&fields["plan"]);
                    fields.insert("plan_sha256".into(), json!(digest));
                }
            }
            Value::Array(values) => values
                .iter_mut()
                .for_each(|value| self.normalize(value, module)),
            _ => (),
        }
    }

    pub fn check(self) {
        let cases = self.cases.into_values().collect::<Vec<_>>();
        let bytes = format!("{}\n", serde_json::to_string_pretty(&cases).unwrap());
        let checksums = checksum(bytes.as_bytes());
        if let Some(output) = std::env::var_os(OUTPUT) {
            let output = PathBuf::from(output);
            std::fs::create_dir_all(&output).unwrap();
            std::fs::write(output.join("samples.json"), bytes).unwrap();
            std::fs::write(output.join("SHA256SUMS"), checksums).unwrap();
        } else {
            let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join(DIR);
            let expected = std::fs::read_to_string(dir.join("samples.json")).unwrap();
            let expected_cases: Vec<Value> = serde_json::from_str(&expected).unwrap();
            assert_eq!(cases.len(), expected_cases.len());
            for (fresh, saved) in cases.iter().zip(expected_cases) {
                assert_eq!(*fresh, saved, "case {} changed", fresh["name"]);
            }
            assert_eq!(expected, bytes);
            assert_eq!(
                std::fs::read_to_string(dir.join("SHA256SUMS")).unwrap(),
                checksums
            );
        }
    }
}
