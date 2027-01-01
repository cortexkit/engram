//! Capture archive replies at the production module's wire boundary.

mod support;

use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};

use engram_core::{
    archive_file::{write_archive, ArchiveManifest, ArchiveReader, Protection, SealProtection},
    wire_hex,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subc_daemon::{bootstrap::BootstrapConfig, daemon_config::ConfiguredModule};
use subc_protocol::{BindIdentity, Flags, Frame, FrameType, Priority, PROTOCOL_VERSION};
use subc_transport::{read_frame, write_frame};
use tokio::{net::TcpStream, time::Instant};

const WAIT: Duration = Duration::from_secs(30);
const DESKTOP_HARNESS: &str = "engram-archive-samples-desktop";
const UNSTAMPED_HARNESS: &str = "engram-archive-samples";
const DELETE_CONFIRM_SAMPLE_PREFIX: &str = "delete-confirm-";
const MODULE_LOGS_DIR: &str = "archive-sample-participants";
const PASSWORD: &str = "ckagent-v1-fixture-password";
const ACCOUNT_VECTOR: &[u8] =
    include_bytes!("../../engram-core/tests/fixtures/archive-v1/account_keys.ckagent");
const PASSWORD_VECTOR: &[u8] =
    include_bytes!("../../engram-core/tests/fixtures/archive-v1/password.ckagent");
const UNKNOWN_TICKET: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const SESSION: &str = "0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c";
const STREAM: &str = "reserved:entorhinal";
const PAYLOAD: &[u8] = b"archived conversation\n";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn id(n: u8) -> String {
    hex(&[n; 16])
}

fn label() -> Value {
    json!({
        "agentId":"casey", "name":"Casey", "computerName":"Desk",
        "avatarFingerprint":"fixture-avatar",
        "participants":[{"module":"entorhinal", "format":"agent/1"}],
    })
}

#[derive(Default)]
struct Samples(BTreeMap<String, Value>);

impl Samples {
    fn save_request(&mut self, name: &str, method: &str, params: Value, reply: Value) {
        self.save(name, method, reply);
        self.0.get_mut(&format!("{name}.json")).unwrap()["params"] = params;
    }

    fn save(&mut self, name: &str, method: &str, mut reply: Value) {
        if let Some(result) = reply.get_mut("result") {
            // Only archive.read bytes are ciphertext. In particular, keep the
            // source digest, offsets and plaintext bytes of session.read.
            for (field, placeholder) in [
                ("ticket", "<ticket>"),
                ("uploadId", "<upload-id>"),
                ("sha256", "<ciphertext-sha256>"),
            ] {
                if let Some(value) = result.get_mut(field) {
                    *value = json!(placeholder);
                }
            }
            if method == "archive.read" && result["bytes"] != "" {
                result["bytes"] = json!("<ciphertext-bytes>");
            }
            for field in ["cutId", "sourceCutId", "archiveId"] {
                if let Some(value) = result.get_mut(field) {
                    normalize_id(value);
                }
            }
            if let Some(rows) = result.get_mut("archives").and_then(Value::as_array_mut) {
                for row in rows {
                    if let Some(value) = row.get_mut("archiveId") {
                        normalize_id(value);
                    }
                    if let Some(value) = row.get_mut("createdAt") {
                        *value = json!(0);
                    }
                }
            }
        }
        assert!(
            self.0
                .insert(
                    format!("{name}.json"),
                    json!({"method":method, "reply":reply})
                )
                .is_none(),
            "duplicate sample {name}"
        );
    }

    fn observe_discard(&mut self, cloud_requests: [usize; 2]) {
        for (stage, requests) in ["before", "after"].into_iter().zip(cloud_requests) {
            let name = format!("discard-{stage}-release.json");
            self.0.get_mut(&name).unwrap()["observed"] = json!({
                "cloudRequests": requests, "archiveByteIdentical": true, "archiveRestored": true,
            });
        }
    }

    fn check(self, delete_confirm_only: bool) {
        // Write the observed set elsewhere when updating. The test never
        // overwrites a checked-in sample or accepts one as input to a request.
        if let Some(path) = std::env::var_os("ENGRAM_ARCHIVE_SAMPLE_OUTPUT") {
            fs::write(path, serde_json::to_string_pretty(&self.0).unwrap()).unwrap();
            return;
        }
        let directory =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../contract-samples/engram-archive-v1");
        let checked_in: BTreeMap<_, Value> = fs::read_dir(directory)
            .unwrap()
            .map(|entry| entry.unwrap())
            .filter(|entry| entry.path().extension().is_some_and(|ext| ext == "json"))
            // The disk-admission sample uses a Unix sparse file fixture.
            .filter(|entry| cfg!(unix) || entry.file_name() != "takeover-disk-full.json")
            .filter(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with(DELETE_CONFIRM_SAMPLE_PREFIX)
                    == delete_confirm_only
            })
            .map(|entry| {
                (
                    entry.file_name().into_string().unwrap(),
                    serde_json::from_slice(&fs::read(entry.path()).unwrap()).unwrap(),
                )
            })
            .collect();
        assert_eq!(
            self.0.keys().collect::<Vec<_>>(),
            checked_in.keys().collect::<Vec<_>>()
        );
        for (name, mut reply) in self.0 {
            let legacy = &checked_in[&name];
            // These archive methods are management calls from the app or the
            // unrestricted operator, unlike the participant's session methods.
            let cause = match name.as_str() {
                "ticket-wrong-password.json"
                | "read-damaged.json"
                | "import-commit-damaged.json" => Some(("archive_unreadable", "other")),
                "ticket-untrusted-app.json"
                | "list-untrusted-app.json"
                | "delete-untrusted-app.json" => Some(("operator_carrier_required", "permission")),
                "ticket-not-found.json" | "read-not-found.json" | "delete-not-found.json" => {
                    Some(("archive_not_found", "not_found"))
                }
                "ticket-archive-with-backup.json" | "ticket-account-without-backup.json" => {
                    Some(("archive_protection_unavailable", "other"))
                }
                "ticket-account-with-backup.json"
                | "read-too-large.json"
                | "read-past-eof.json"
                | "import-commit-incomplete.json"
                | "import-commit-digest.json"
                | "import-append-too-large.json"
                | "import-append-past-size.json"
                | "import-append-gap.json"
                | "import-append-conflict.json"
                | "import-append-committed.json" => Some(("invalid_request", "input")),
                "delete-in-use.json" => Some(("archive_in_use", "wait")),
                "delete-confirm-presence-unavailable.json" => {
                    Some(("operator_presence_unavailable", "permission"))
                }
                "delete-confirm-declined.json" => Some(("operator_declined", "permission")),
                _ => None,
            };
            if let Some((code, group)) = cause {
                let body = &mut reply["reply"];
                let mut expected = json!({"code":code,"group":group});
                // Reads have no start status. Ticket validation and approval
                // refusals prove nothing started. Other handler errors do not.
                if !name.starts_with("read-") && !name.starts_with("list-") {
                    expected["started"] = if name.starts_with("ticket-")
                        || name.starts_with("delete-confirm-")
                        || name.ends_with("-untrusted-app.json")
                    {
                        json!("no")
                    } else {
                        json!("unknown")
                    };
                }
                assert_eq!(body["detail"]["causes"], json!([expected]), "{name}");
                let detail = body["detail"].as_object_mut().unwrap();
                detail.remove("causes");
                if detail.is_empty() {
                    match legacy["reply"].get("detail") {
                        None => {
                            body.as_object_mut().unwrap().remove("detail");
                        }
                        Some(Value::Null) => body["detail"] = Value::Null,
                        _ => (),
                    }
                }
            }
            assert_eq!(reply, *legacy, "contract sample {name}");
        }
    }
}

fn normalize_id(value: &mut Value) {
    let raw = value
        .as_str()
        .and_then(wire_hex::decode::<16>)
        .expect("wire id");
    assert!(raw.iter().all(|byte| *byte == raw[0]), "unknown fixture id");
    *value = json!(format!("<id-{:02x}>", raw[0]));
}

struct Route(TcpStream, (u16, u32));

impl Route {
    async fn call(&mut self, method: &str, params: Value, refusal: Option<&str>) -> Value {
        let frame = support::route_request_with(
            &mut self.0,
            self.1,
            100,
            json!({"method":method, "params":params}),
            WAIT,
        )
        .await;
        let body: Value = serde_json::from_slice(&frame.body).unwrap();
        if let Some(code) = refusal {
            assert_eq!(frame.header.ty, FrameType::Error, "{method}: {body}");
            assert_eq!(body["code"], code, "{method}: {body}");
        } else {
            assert_eq!(frame.header.ty, FrameType::Response, "{method}: {body}");
        }
        body
    }

    async fn sample(
        &mut self,
        samples: &mut Samples,
        name: &str,
        method: &str,
        params: Value,
        refusal: Option<&str>,
    ) -> Value {
        let reply = self.call(method, params, refusal).await;
        samples.save(name, method, reply.clone());
        reply
    }

    async fn await_status(&mut self, cut: &str, at: &str, wanted: &str) -> Value {
        let deadline = Instant::now() + WAIT;
        loop {
            let reply = self.call("cut.status", json!({"cutId":cut}), None).await;
            if reply.pointer(at).is_some_and(|value| value == wanted) {
                return reply;
            }
            assert!(Instant::now() < deadline, "waiting for {wanted}: {reply}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

struct SampleDaemon {
    temp_dir: PathBuf,
    connection_file: PathBuf,
    vault: support::stub_vault::StubVault,
    task: tokio::task::JoinHandle<Result<(), subc_daemon::bootstrap::BootstrapError>>,
}

impl SampleDaemon {
    async fn start(worker_url: Option<&str>) -> Self {
        Self::start_with_operator_script(worker_url, &"approve\n".repeat(32)).await
    }

    async fn start_with_operator_script(worker_url: Option<&str>, operator_script: &str) -> Self {
        let temp_dir = support::unique_temp_dir("engram-desktop-samples");
        let connection_file = temp_dir.join("subc-conn.json");
        let config_home = temp_dir.join("config");
        if let Some(worker_url) = worker_url {
            support::use_dev_cloud(&config_home, worker_url);
        }
        let engram = configured_module(
            "engram",
            cortexkit_test_support::ckdev_binary(env!("CARGO_BIN_EXE_ck-engram")),
            vec![],
            vec![
                ("XDG_CONFIG_HOME".into(), config_home.display().to_string()),
                support::data_home_env(&temp_dir),
                support::dev_cloud_env(&config_home),
            ],
            true,
        );
        let (args, env) = participant_command(&temp_dir, "entorhinal");
        let participant = configured_module(
            "entorhinal",
            std::env::current_exe().unwrap(),
            args,
            env,
            false,
        );
        let (args, env) = participant_command(&temp_dir, "callosum");
        let other_participant = configured_module(
            "callosum",
            std::env::current_exe().unwrap(),
            args,
            env,
            false,
        );
        let mut config = BootstrapConfig::new(connection_file.clone(), 0)
            .with_test_operator_app_harness_from_env()
            .with_storage_config(Some(subc_daemon::daemon_config::StorageConfig::Sqlite {
                data_home: temp_dir.join("data"),
            }))
            .with_capture_logs_dir(temp_dir.join(MODULE_LOGS_DIR))
            .with_configured_modules([engram, participant, other_participant]);
        #[cfg(target_os = "macos")]
        {
            config = config.with_privacy_trampoline(cortexkit_test_support::ckdev_binary(env!(
                "CARGO_BIN_EXE_ckdev-privacy-trampoline"
            )));
        }
        let script = temp_dir.join("operator.script");
        fs::write(&script, operator_script).unwrap();
        config.operator_script = Some(script);
        config.operator_events = Some(temp_dir.join("operator.events"));
        let mut task = tokio::spawn(subc_daemon::bootstrap::run_with_config(config));
        let deadline = Instant::now() + WAIT;
        while !connection_file.is_file() {
            if task.is_finished() {
                panic!(
                    "sample daemon exited during bootstrap: {:?}",
                    (&mut task).await
                );
            }
            assert!(Instant::now() < deadline, "sample daemon did not start");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let connection = subc_transport::connection_file::read(&connection_file).unwrap();
        support::record_daemon_start(connection.endpoints[0].port, &temp_dir);
        let vault = support::stub_vault::StubVault::start(&connection_file).await;
        Self {
            temp_dir,
            connection_file,
            vault,
            task,
        }
    }

    async fn control(&self, request: Value) -> Value {
        let mut stream = support::connect_consumer(&self.connection_file).await;
        let frame = support::control_rpc(&mut stream, 1, request.clone()).await;
        assert_eq!(
            frame.header.ty,
            FrameType::Response,
            "{request}: {}",
            String::from_utf8_lossy(&frame.body)
        );
        serde_json::from_slice(&frame.body).unwrap()
    }

    async fn engram_status(&self) -> Value {
        let reply = self.control(json!({"op":"supervisor.list"})).await;
        reply["modules"]
            .as_array()
            .unwrap()
            .iter()
            .find(|module| module["module_id"] == "engram")
            .unwrap_or_else(|| panic!("engram not in supervisor.list: {reply}"))
            .clone()
    }

    async fn routes(&self, identity: &Value) -> (Route, Route) {
        (
            open_route(&self.connection_file, None, "management", DESKTOP_HARNESS).await,
            open_route(
                &self.connection_file,
                Some(identity),
                "session-door",
                UNSTAMPED_HARNESS,
            )
            .await,
        )
    }

    async fn stop(&self) {
        for module in ["engram", "entorhinal", "callosum"] {
            self.control(
                json!({"op":"supervisor.set_enabled", "module_id":module, "enabled":false}),
            )
            .await;
        }
    }
}

impl Drop for SampleDaemon {
    fn drop(&mut self) {
        self.task.abort();
        let _ = fs::remove_dir_all(&self.temp_dir);
    }
}

fn configured_module(
    module: &str,
    program: PathBuf,
    args: Vec<String>,
    env: Vec<(String, String)>,
    registration_channel: bool,
) -> ConfiguredModule {
    ConfiguredModule {
        module_id: module.into(),
        program,
        script: None,
        args,
        env,
        log: None,
        enabled: true,
        registration_channel,
        reserved: true,
        reserved_prefixes: vec![],
        protocol: Default::default(),
        overlap: Default::default(),
        carry_containment: false,
        health: Default::default(),
        drain_timeout_ms: Some(2_000),
        register_timeout: WAIT,
        route_bind_relay_timeout_ms: None,
        restart: subc_daemon::RestartPolicy::new(0, Duration::from_millis(50)),
    }
}

struct Device {
    mgmt: Route,
    door: Route,
    identity: Value,
    daemon: SampleDaemon,
}

impl Device {
    async fn start(worker_url: Option<&str>) -> Self {
        Self::from_daemon(SampleDaemon::start(worker_url).await).await
    }

    async fn from_daemon(daemon: SampleDaemon) -> Self {
        let identity = await_participant(&daemon.temp_dir, "entorhinal").await;
        let (mgmt, door) = daemon.routes(&identity).await;
        Self {
            mgmt,
            door,
            identity,
            daemon,
        }
    }

    fn home(&self) -> PathBuf {
        self.daemon.temp_dir.join("data/cortexkit/engram")
    }

    fn db(&self) -> rusqlite::Connection {
        let db = rusqlite::Connection::open(self.home().join("store.db")).unwrap();
        db.busy_timeout(WAIT).unwrap();
        db
    }

    fn file(&self, n: u8) -> PathBuf {
        self.home()
            .join("archives")
            .join(format!("{}.ckagent", id(n)))
    }

    async fn restart(mut self) -> Self {
        let status = self.daemon.engram_status().await;
        let generation = spawn_generation(&status);
        self.daemon
            .control(json!({"op":"supervisor.restart","module_id":"engram"}))
            .await;
        // The daemon acknowledges restart before draining the old process.
        // Wait for a new spawn before opening routes, which separately wait
        // for the replacement to register and declare readiness.
        let deadline = Instant::now() + WAIT;
        loop {
            let status = self.daemon.engram_status().await;
            if spawn_generation(&status) > generation {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "engram did not replace generation {generation}: {status}\n{}",
                engram_output(&self.daemon.connection_file),
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        (self.mgmt, self.door) = self.daemon.routes(&self.identity).await;
        self
    }

    async fn stop(self) {
        drop((self.mgmt, self.door));
        self.daemon.stop().await;
    }
}

fn spawn_generation(status: &Value) -> u64 {
    status["spawn_generation"].as_u64().unwrap_or_else(|| {
        panic!("supervisor.list did not report engram's spawn generation: {status}")
    })
}

fn engram_output(connection_file: &Path) -> String {
    support::module_output(
        connection_file.parent().unwrap(),
        &connection_file.with_file_name(MODULE_LOGS_DIR),
    )
}

async fn open_route(
    connection_file: &Path,
    identity: Option<&Value>,
    service: &str,
    harness: &str,
) -> Route {
    let mut stream = support::connect_consumer(connection_file).await;
    let target = if service == "management" {
        json!({"kind":"management_surface", "module_id":"engram"})
    } else {
        json!({"kind":"internal_service", "module_id":"engram", "service_id":service})
    };
    let deadline = Instant::now() + WAIT;
    let mut corr = 1;
    let body = loop {
        let frame = support::control_rpc(
            &mut stream,
            corr,
            json!({
                "op":"route.open", "target":target, "consumer_identity":identity,
                "identity":BindIdentity::new(harness, "session-1"),
            }),
        )
        .await;
        let body: Value = serde_json::from_slice(&frame.body).unwrap();
        if support::still_starting(&body) && Instant::now() < deadline {
            corr += 1;
            tokio::time::sleep(Duration::from_millis(20)).await;
            continue;
        }
        if frame.header.ty != FrameType::Response {
            panic!(
                "{service} route via {}: {body}\n{}",
                connection_file.display(),
                engram_output(connection_file),
            );
        }
        break body;
    };
    Route(
        stream,
        (
            body["route_channel"].as_u64().unwrap() as u16,
            body["route_epoch"].as_u64().unwrap() as u32,
        ),
    )
}

async fn participant(
    daemon: &support::TestDaemon,
    handle: &subc_daemon::SupervisorHandle,
    module: &str,
) -> (subc_daemon::SupervisedModule, Value) {
    let logs = daemon.temp_dir.join(MODULE_LOGS_DIR);
    let (args, env) = participant_command(&daemon.temp_dir, module);
    let child = support::test_supervisor(
        daemon.registry.clone(),
        subc_daemon::RestartPolicy::new(0, Duration::from_millis(50)),
    )
    .with_handle(handle.clone())
    .with_connection_file_path(&daemon.connection_file_path)
    .with_capture_logs_dir(&logs)
    .spawn(subc_daemon::ModuleSpec {
        module_id: module.into(),
        program: std::env::current_exe().unwrap(),
        args,
        env,
        reserved: true,
        reserved_prefixes: vec![],
        protocol: Default::default(),
        overlap: Default::default(),
        script: None,
        carry_containment: false,
    })
    .unwrap();
    let identity = await_participant(&daemon.temp_dir, module).await;
    (child, identity)
}

fn participant_command(temp_dir: &Path, module: &str) -> (Vec<String>, Vec<(String, String)>) {
    (
        vec![
            "--exact".into(),
            "archive_sample_participant".into(),
            "--ignored".into(),
            "--".into(),
        ],
        vec![
            ("ARCHIVE_SAMPLE_MODULE".into(), module.into()),
            (
                "ARCHIVE_SAMPLE_DAEMON".into(),
                temp_dir.join("subc-conn.json").display().to_string(),
            ),
            (
                "ARCHIVE_SAMPLE_IDENTITY".into(),
                temp_dir
                    .join(format!("{module}.identity"))
                    .display()
                    .to_string(),
            ),
        ],
    )
}

async fn await_participant(temp_dir: &Path, module: &str) -> Value {
    let mailbox = temp_dir.join(format!("{module}.identity"));
    let logs = temp_dir.join(MODULE_LOGS_DIR);
    let deadline = Instant::now() + WAIT;
    loop {
        if let Ok(bytes) = fs::read(&mailbox) {
            return serde_json::from_slice(&bytes).unwrap();
        }
        assert!(
            Instant::now() < deadline,
            "{module} did not register: {}\n{}",
            fs::read_to_string(logs.join(format!("{module}.stdout.log"))).unwrap_or_default(),
            fs::read_to_string(logs.join(format!("{module}.stderr.log"))).unwrap_or_default(),
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
#[ignore = "subprocess that registers a daemon-attested route caller for the sample test"]
async fn archive_sample_participant() {
    let Some(module) = std::env::var_os("ARCHIVE_SAMPLE_MODULE") else {
        return;
    };
    let module = module.into_string().unwrap();
    let nonce = subc_os::launch_nonce::launch_nonce().unwrap().unwrap();
    let path = PathBuf::from(std::env::var_os("ARCHIVE_SAMPLE_DAEMON").unwrap());
    let mut conn = support::connect_consumer(&path).await;
    let hello = subc_protocol::ModuleHelloBody {
        manifest: subc_protocol::manifest::ModuleManifest::builder(&module, "0.1.0")
            .protocol_ver(PROTOCOL_VERSION)
            .build(),
        protocol_ver: PROTOCOL_VERSION,
        control_ops: None,
        launch_nonce: Some(nonce.value().into()),
        module_capabilities: None,
        resume_token: None,
    };
    write_frame(
        &mut conn,
        &Frame::build(
            FrameType::Hello,
            Flags::new(false, Priority::Passive, false),
            0,
            0,
            1,
            serde_json::to_vec(&hello).unwrap(),
        )
        .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(
        read_frame(&mut conn).await.unwrap().unwrap().header.ty,
        FrameType::HelloAck
    );
    let identity = PathBuf::from(std::env::var_os("ARCHIVE_SAMPLE_IDENTITY").unwrap());
    let pending = identity.with_extension("pending");
    fs::write(
        &pending,
        serde_json::to_vec(
            &json!({"kind":"module", "module_id":module, "launch_nonce":nonce.value()}),
        )
        .unwrap(),
    )
    .unwrap();
    fs::rename(pending, identity).unwrap();
    while let Ok(Some(frame)) = read_frame(&mut conn).await {
        let Ok(value) = serde_json::from_slice::<Value>(&frame.body) else {
            continue;
        };
        if frame.header.ty == FrameType::Request && value["op"] == "health.check" {
            let response = Frame::build(
                FrameType::Response,
                frame.header.flags,
                0,
                0,
                frame.header.corr,
                br#"{"status":"healthy"}"#.to_vec(),
            )
            .unwrap();
            write_frame(&mut conn, &response).await.unwrap();
        }
    }
}

fn seal(cut: u8, ticket: Option<&Value>, items: Value) -> Value {
    let mut params = json!({"cutId":id(cut), "items":items, "archive":{"label":label()}});
    if let Some(ticket) = ticket {
        params["archive"]["ticket"] = ticket.clone();
    }
    params
}

fn takeover(cut: u8, archive: u8, ticket: Option<&Value>) -> Value {
    let mut params = json!({"cutId":id(cut), "archive":{"archiveId":id(archive)}});
    if let Some(ticket) = ticket {
        params["archive"]["ticket"] = ticket.clone();
    }
    params
}

fn restore_ticket(archive: u8, password: &str) -> Value {
    json!({"purpose":"restore", "archiveId":id(archive), "password":password})
}

fn issued_ticket(reply: &Value) -> &Value {
    let ticket = &reply["result"]["ticket"];
    assert!(ticket.as_str().and_then(wire_hex::decode::<32>).is_some());
    ticket
}

fn seed_empty_cut(db: &rusqlite::Connection, n: u8, local: bool) {
    let author = [0_u8; 16];
    let cut_id = [n; 16];
    let row = json!({
        "cut_id":cut_id, "items":engram_core::cut::encode_items(&[]).unwrap(),
        "digest":engram_core::cut::items_digest(&[]).unwrap(), "author":author,
        "local":local, "state":"pending", "publish_sent":false, "fenced":local,
        "abort_requested":false, "failure":null, "handoff":{}, "takeover":{},
    });
    db.execute(
        "INSERT INTO session_cuts (cut_id,data,route,receiver) VALUES (?1,?2,'hub',?3)",
        rusqlite::params![
            [n; 16],
            serde_json::to_vec(&row).unwrap(),
            (!local).then_some(author)
        ],
    )
    .unwrap();
}

async fn source_samples(
    device: &mut Device,
    samples: &mut Samples,
    cloud: &AtomicUsize,
) -> (Vec<u8>, [usize; 2]) {
    let db = device.db();
    // Install each source cut and upload job together so the daemon cannot
    // observe a cut before its job exists.
    db.execute_batch("BEGIN IMMEDIATE").unwrap();
    for (n, state) in [(0x16, "failed"), (0x17, "queued")] {
        seed_empty_cut(&db, n, true);
        db.execute(
            "UPDATE session_cuts SET receiver=?2, hub_work=?3,
             data=CAST(json_set(CAST(data AS TEXT), '$.state', ?4, '$.fenced', json(?5)) AS BLOB)
             WHERE cut_id=?1",
            rusqlite::params![
                [n; 16],
                [0x22_u8; 16],
                i64::from(state == "queued"),
                if state == "failed" {
                    "failed"
                } else {
                    "pending"
                },
                if state == "failed" { "false" } else { "true" },
            ],
        )
        .unwrap();
        db.execute(
            "INSERT INTO session_hub_upload_jobs (cut_id,state,failure_code) VALUES (?1,?2,?3)",
            rusqlite::params![
                [n; 16],
                state,
                (state == "failed").then_some("cut_upload_interrupted")
            ],
        )
        .unwrap();
    }
    db.execute_batch("COMMIT").unwrap();
    let failed = device
        .door
        .sample(
            samples,
            "abort-hub-failed",
            "cut.abort",
            json!({"cutId":id(0x16)}),
            None,
        )
        .await;
    assert_eq!(
        failed,
        json!({"result":{"outcome":"failed","reservationDropped":true}})
    );
    let repeat = device
        .door
        .sample(
            samples,
            "abort-hub-failed-repeat",
            "cut.abort",
            json!({"cutId":id(0x16)}),
            None,
        )
        .await;
    assert_eq!(repeat, failed);
    // An upload that waits for its next attempt, and one that ended because this
    // computer was removed from the backup.
    db.execute(
        "UPDATE session_hub_upload_jobs SET object_count=1,failure_detail='object write' WHERE cut_id=?1",
        [[0x17_u8; 16]],
    )
    .unwrap();
    device
        .door
        .sample(
            samples,
            "status-upload-interrupted",
            "cut.status",
            json!({"cutId":id(0x17)}),
            None,
        )
        .await;
    db.execute(
        "UPDATE session_hub_upload_jobs SET object_count=1,failure_code='cut_history_lost',
         failure_detail='not in the backup' WHERE cut_id=?1",
        [[0x16_u8; 16]],
    )
    .unwrap();
    device
        .door
        .sample(
            samples,
            "status-upload-not-in-backup",
            "cut.status",
            json!({"cutId":id(0x16)}),
            None,
        )
        .await;
    let pending = device
        .door
        .sample(
            samples,
            "abort-hub-aborted",
            "cut.abort",
            json!({"cutId":id(0x17)}),
            None,
        )
        .await;
    assert_eq!(
        pending,
        json!({"result":{"outcome":"aborted","reservationDropped":true}})
    );

    device
        .door
        .sample(
            samples,
            "protection-password-required",
            "archive.protection",
            json!({}),
            None,
        )
        .await;
    for params in [json!({"ticket":"unexpected"}), json!([])] {
        let reply = device
            .door
            .call("archive.protection", params, Some("invalid_request"))
            .await;
        assert_eq!(reply["detail"]["field"], "params");
    }
    let cut = json!({"cutId":id(0x10)});
    let archive_ticket = json!({"purpose":"archive", "password":PASSWORD});
    let ticket_reply = device
        .mgmt
        .sample(
            samples,
            "ticket-archive",
            "archive.ticket",
            archive_ticket,
            None,
        )
        .await;
    let ticket = issued_ticket(&ticket_reply);
    device
        .door
        .sample(
            samples,
            "seal-protection-unavailable",
            "cut.seal",
            seal(0x10, None, json!([])),
            Some("archive_protection_unavailable"),
        )
        .await;
    device
        .door
        .sample(
            samples,
            "seal-ticket-unknown",
            "cut.seal",
            seal(0x10, Some(&json!(UNKNOWN_TICKET)), json!([])),
            Some("archive_ticket_unknown"),
        )
        .await;
    device
        .mgmt
        .sample(
            samples,
            "list-before-written",
            "archive.list",
            json!({}),
            None,
        )
        .await;

    // A stored job that has not been queued lets us observe the pending
    // contract without racing the file writer on a fast filesystem.
    let db = device.db();
    let pinned_label = serde_json::to_string(
        &serde_json::from_value::<engram_core::archive_file::ArchiveLabel>(label()).unwrap(),
    )
    .unwrap();
    for (n, name, failure) in [
        (0x11, "status-writing", None),
        (0x12, "status-write-disk-full", Some(("disk_full", None))),
        (
            0x13,
            "status-write-fsync-failed",
            Some(("verify_failed", Some("fsync"))),
        ),
        (
            0x14,
            "status-write-interrupted",
            Some(("interrupted", None)),
        ),
        (
            0x15,
            "status-write-account-changed",
            Some(("interrupted", Some("account"))),
        ),
        (
            0x18,
            "status-write-history-untrusted",
            Some(("cut_history_untrusted", None)),
        ),
        (
            0x19,
            "status-write-not-in-backup",
            Some(("cut_history_lost", Some("not in the backup"))),
        ),
    ] {
        seed_empty_cut(&db, n, true);
        let (state, code, detail) = match failure {
            Some((code, detail)) => ("failed", Some(code), detail),
            None => ("writing", None, None),
        };
        db.execute(
            "INSERT INTO session_archive_jobs (cut_id,protection,ticket_fingerprint,label_json,created_at,state,failure_code,failure_detail)
             VALUES (?1,'password',?2,?3,1,?4,?5,?6)",
            rusqlite::params![[n; 16], Sha256::digest([0; 32]).as_slice(), pinned_label, state, code, detail],
        ).unwrap();
        let pending = json!({"cutId":id(n)});
        device
            .door
            .sample(samples, name, "cut.status", pending.clone(), None)
            .await;
        if failure.is_none() {
            device
                .door
                .sample(
                    samples,
                    "seal-writing-replay",
                    "cut.seal",
                    seal(n, Some(&json!(UNKNOWN_TICKET)), json!([])),
                    None,
                )
                .await;
            device
                .door
                .sample(
                    samples,
                    "release-not-written",
                    "cut.release",
                    pending.clone(),
                    Some("archive_not_written"),
                )
                .await;
            device
                .door
                .sample(
                    samples,
                    "handoff-unavailable",
                    "cut.handoff",
                    pending.clone(),
                    Some("hub_cut_step_unavailable"),
                )
                .await;
        }
        device.door.call("cut.abort", pending, None).await;
    }
    drop(db);

    device
        .door
        .call(
            "session.admit",
            json!({"sessionRef":SESSION, "fromOffset":0, "bytes":hex(PAYLOAD)}),
            None,
        )
        .await;
    let items = |session: &str| json!([{"sessionRef":session, "stream":STREAM, "endOffset":PAYLOAD.len(), "digest":hex(&Sha256::digest(PAYLOAD))}]);
    // The older part of this session ended with the cloud backup.
    device
        .door
        .call(
            "session.admit",
            json!({"sessionRef":id(0x0e), "fromOffset":0, "bytes":hex(PAYLOAD)}),
            None,
        )
        .await;
    device
        .db()
        .execute(
            "INSERT INTO session_lost_prefixes(session_ref,stream,lost_through) VALUES(?1,?2,4)",
            rusqlite::params![[0x0e_u8; 16], STREAM],
        )
        .unwrap();
    device
        .door
        .sample(
            samples,
            "seal-history-lost",
            "cut.seal",
            seal(0x1a, Some(ticket), items(&id(0x0e))),
            Some("cut_history_lost"),
        )
        .await;
    let mut request = seal(0x10, Some(ticket), items(SESSION));
    request["agentId"] = json!("casey");
    request["claimEpoch"] = json!(1);
    device.door.call("cut.seal", request.clone(), None).await;
    let written = device
        .door
        .await_status(&id(0x10), "/result/archive/state", "written")
        .await;
    samples.save("status-written", "cut.status", written);
    let mut example = request.clone();
    example["archive"]["ticket"] = json!("<ticket>");
    samples.save_request(
        "seal-with-owner",
        "cut.seal",
        example,
        device.door.call("cut.seal", request.clone(), None).await,
    );
    let original_file = fs::read(device.file(0x10)).unwrap();
    let discard = json!({"sessionRef":SESSION});
    let start = cloud.load(Ordering::SeqCst);
    device
        .door
        .sample(
            samples,
            "discard-before-release",
            "session.discard",
            discard.clone(),
            Some("trim_cut_reserved"),
        )
        .await;
    let cloud_before = cloud.load(Ordering::SeqCst);
    assert_eq!(
        fs::read(device.file(0x10)).unwrap(),
        original_file,
        "discard changed the unreleased archive"
    );
    device
        .door
        .sample(
            samples,
            "takeover-source-not-released",
            "cut.takeover",
            takeover(0x33, 0x10, None),
            Some("archive_not_found"),
        )
        .await;
    device
        .mgmt
        .sample(
            samples,
            "delete-in-use",
            "archive.delete",
            json!({"archiveId":id(0x10)}),
            Some("archive_in_use"),
        )
        .await;
    let mut changed = request.clone();
    changed["archive"]["label"]["name"] = json!("Renamed");
    device
        .door
        .sample(
            samples,
            "seal-id-reused",
            "cut.seal",
            changed,
            Some("id_reused"),
        )
        .await;
    let released = device
        .door
        .sample(samples, "release-archive", "cut.release", cut.clone(), None)
        .await;
    assert_eq!(
        released,
        device.door.call("cut.release", cut.clone(), None).await
    );
    let settled = device
        .door
        .await_status(&id(0x10), "/result/handoff/state", "expiring")
        .await;
    samples.save("status-released", "cut.status", settled);
    // Release queues handoff settlement. Observe discard after the local
    // handoff reaches its terminal state, not while that job is still pending.
    let after_start = cloud.load(Ordering::SeqCst);
    let discarded = device
        .door
        .sample(
            samples,
            "discard-after-release",
            "session.discard",
            discard,
            None,
        )
        .await;
    assert_eq!(discarded["result"]["floor"], PAYLOAD.len());
    let cloud_after = cloud.load(Ordering::SeqCst);
    device
        .door
        .sample(samples, "seal-released-replay", "cut.seal", request, None)
        .await;
    device
        .door
        .sample(
            samples,
            "abort-after-release",
            "cut.abort",
            cut,
            Some("cut_handoff_started"),
        )
        .await;

    let bytes = fs::read(device.file(0x10)).unwrap();
    assert_eq!(bytes, original_file, "discard changed the released archive");
    let size = bytes.len() as u64;
    let read = |offset, length| json!({"archiveId":id(0x10), "offset":offset, "length":length});
    let first = device
        .mgmt
        .sample(samples, "read-chunk", "archive.read", read(0, 5), None)
        .await;
    let tail = device
        .mgmt
        .sample(samples, "read-clamped", "archive.read", read(5, size), None)
        .await;
    let eof = device
        .mgmt
        .sample(samples, "read-eof", "archive.read", read(size, 10), None)
        .await;
    let reassembled = [
        first["result"]["bytes"].as_str().unwrap(),
        tail["result"]["bytes"].as_str().unwrap(),
    ]
    .concat();
    assert_eq!(reassembled, hex(&bytes));
    assert_eq!(eof["result"]["bytes"], "");
    for response in [first, tail, eof] {
        assert_eq!(response["result"]["sha256"], hex(&Sha256::digest(&bytes)));
    }
    device
        .mgmt
        .sample(
            samples,
            "read-past-eof",
            "archive.read",
            read(size + 1, 0),
            Some("invalid_request"),
        )
        .await;
    device
        .mgmt
        .sample(
            samples,
            "read-too-large",
            "archive.read",
            read(0, 1_048_577),
            Some("invalid_request"),
        )
        .await;
    device
        .mgmt
        .sample(
            samples,
            "read-not-found",
            "archive.read",
            json!({"archiveId":id(0x99), "offset":0, "length":1}),
            Some("archive_not_found"),
        )
        .await;
    (bytes, [cloud_before - start, cloud_after - after_start])
}

async fn kept_archive_samples(device: &mut Device, samples: &mut Samples) {
    let session = id(0x6d);
    let cut = id(0x6c);
    device
        .door
        .call(
            "session.admit",
            json!({"sessionRef":session,"fromOffset":0,"bytes":hex(PAYLOAD)}),
            None,
        )
        .await;
    let ticket = device
        .mgmt
        .call(
            "archive.ticket",
            json!({"purpose":"archive","password":PASSWORD}),
            None,
        )
        .await;
    let items = json!([{"sessionRef":session,"stream":STREAM,"endOffset":PAYLOAD.len(),"digest":hex(&Sha256::digest(PAYLOAD))}]);
    device
        .door
        .call(
            "cut.seal",
            seal(0x6c, Some(issued_ticket(&ticket)), items),
            None,
        )
        .await;
    device
        .door
        .await_status(&cut, "/result/archive/state", "written")
        .await;
    let file = fs::read(device.file(0x6c)).unwrap();
    // The test changes the live end after writing the archive so the final
    // check refuses an ordinary release.
    assert_eq!(
        device
            .db()
            .execute(
                &format!(
                    "UPDATE {} SET end_offset=end_offset+1 WHERE session_ref=?1",
                    engram_store::test_history_tables().offsets
                ),
                [[0x6d_u8; 16]],
            )
            .unwrap(),
        1
    );
    device
        .door
        .call(
            "cut.release",
            json!({"cutId":cut}),
            Some("cut_end_mismatch"),
        )
        .await;
    let keep = json!({"cutId":cut,"keepCopy":true});
    let reply = device.door.call("cut.release", keep.clone(), None).await;
    samples.save_request("release-archive-keep-copy", "cut.release", keep, reply);
    device
        .door
        .sample(
            samples,
            "status-archive-kept-copy",
            "cut.status",
            json!({"cutId":cut}),
            None,
        )
        .await;
    assert_eq!(fs::read(device.file(0x6c)).unwrap(), file);
}

async fn import(route: &mut Route, key: &str, bytes: &[u8]) -> Value {
    let begun = route
        .call(
            "archive.import_begin",
            json!({"callerKey":key, "size":bytes.len()}),
            None,
        )
        .await;
    let upload = &begun["result"]["uploadId"];
    route
        .call(
            "archive.import_append",
            json!({"uploadId":upload, "offset":0, "bytes":hex(bytes)}),
            None,
        )
        .await;
    json!({"uploadId":upload, "sha256":hex(&Sha256::digest(bytes))})
}

async fn import_samples(route: &mut Route, samples: &mut Samples, bytes: &[u8]) {
    let size = bytes.len();
    let params = json!({"callerKey":"restore-copy", "size":size});
    let begun = route
        .sample(
            samples,
            "import-begin",
            "archive.import_begin",
            params.clone(),
            None,
        )
        .await;
    let upload = &begun["result"]["uploadId"];
    assert!(upload.as_str().and_then(wire_hex::decode::<16>).is_some());
    assert_eq!(
        route
            .call("archive.import_begin", params.clone(), None)
            .await,
        begun
    );
    route
        .sample(
            samples,
            "import-begin-id-reused",
            "archive.import_begin",
            json!({"callerKey":"restore-copy", "size":size + 1}),
            Some("id_reused"),
        )
        .await;
    route
        .sample(
            samples,
            "import-begin-disk-full",
            "archive.import_begin",
            json!({"callerKey":"no-space", "size":u64::MAX}),
            Some("receiver_disk_full"),
        )
        .await;
    let append =
        |offset: usize, bytes: &str| json!({"uploadId":upload, "offset":offset, "bytes":bytes});
    let status = json!({"uploadId":upload});
    route
        .sample(
            samples,
            "import-status-open",
            "archive.import_status",
            status.clone(),
            None,
        )
        .await;
    let commit = json!({"uploadId":upload, "sha256":hex(&Sha256::digest(bytes))});
    route
        .sample(
            samples,
            "import-commit-incomplete",
            "archive.import_commit",
            commit.clone(),
            Some("invalid_request"),
        )
        .await;
    route
        .sample(
            samples,
            "import-append-gap",
            "archive.import_append",
            append(1, "00"),
            Some("invalid_request"),
        )
        .await;
    route
        .sample(
            samples,
            "import-append-too-large",
            "archive.import_append",
            append(0, &"00".repeat(1_048_577)),
            Some("invalid_request"),
        )
        .await;
    route
        .sample(
            samples,
            "import-append-past-size",
            "archive.import_append",
            append(size, "00"),
            Some("invalid_request"),
        )
        .await;
    let prefix = append(0, &hex(&bytes[..5]));
    let appended = route
        .sample(
            samples,
            "import-append",
            "archive.import_append",
            prefix.clone(),
            None,
        )
        .await;
    assert_eq!(
        route.call("archive.import_append", prefix, None).await,
        appended
    );
    route
        .sample(
            samples,
            "import-append-conflict",
            "archive.import_append",
            append(0, &hex(&[bytes[0] ^ 1])),
            Some("invalid_request"),
        )
        .await;
    route
        .sample(
            samples,
            "import-append-overlap",
            "archive.import_append",
            append(2, &hex(&bytes[2..])),
            None,
        )
        .await;
    route
        .sample(
            samples,
            "import-commit-digest",
            "archive.import_commit",
            json!({"uploadId":upload, "sha256":"00".repeat(32)}),
            Some("invalid_request"),
        )
        .await;
    let committed = route
        .sample(
            samples,
            "import-commit",
            "archive.import_commit",
            commit.clone(),
            None,
        )
        .await;
    assert_eq!(
        route.call("archive.import_commit", commit, None).await,
        committed
    );
    assert_eq!(
        route.call("archive.import_begin", params, None).await,
        begun
    );
    route
        .sample(
            samples,
            "import-status-committed",
            "archive.import_status",
            status,
            None,
        )
        .await;
    route
        .sample(
            samples,
            "import-append-committed",
            "archive.import_append",
            append(0, ""),
            Some("invalid_request"),
        )
        .await;
    route
        .sample(
            samples,
            "import-upload-not-found",
            "archive.import_status",
            json!({"uploadId":id(0x99)}),
            Some("not_found"),
        )
        .await;

    let mut changed = bytes.to_vec();
    *changed.last_mut().unwrap() ^= 1;
    let collision = import(route, "collision", &changed).await;
    route
        .sample(
            samples,
            "import-commit-id-reused",
            "archive.import_commit",
            collision,
            Some("id_reused"),
        )
        .await;
    let damaged = import(route, "damaged", b"not an archive").await;
    route
        .sample(
            samples,
            "import-commit-damaged",
            "archive.import_commit",
            damaged,
            Some("archive_unreadable"),
        )
        .await;
}

fn seed_record(
    device: &Device,
    archive: u8,
    created_at: i64,
    protection: &str,
    bytes: Option<&[u8]>,
) {
    if let Some(bytes) = bytes {
        fs::write(device.file(archive), bytes).unwrap();
    }
    let bytes = bytes.unwrap_or_default();
    let db = device.db();
    db.execute(
        "INSERT INTO session_archive_records (archive_id,size,sha256,created_at,protection,spent) VALUES (?1,?2,?3,?4,?5,0)",
        rusqlite::params![[archive; 16], i64::try_from(bytes.len()).unwrap(), Sha256::digest(bytes).as_slice(), created_at, protection],
    ).unwrap();
}

async fn restore_samples(mut device: Device, samples: &mut Samples, bytes: &[u8]) -> Device {
    import_samples(&mut device.mgmt, samples, bytes).await;
    let staging = import(&mut device.mgmt, "foreign-account", ACCOUNT_VECTOR).await;
    let upload_id = wire_hex::decode::<16>(staging["uploadId"].as_str().unwrap()).unwrap();
    device.db().execute(
        "UPDATE session_archive_import_uploads SET state='publishing', archive_id=?2, sha256=?3 WHERE upload_id=?1",
        rusqlite::params![upload_id, [0x41_u8; 16], Sha256::digest(ACCOUNT_VECTOR).as_slice()],
    ).unwrap();
    device
        .mgmt
        .sample(
            samples,
            "import-status-publishing",
            "archive.import_status",
            json!({"uploadId":staging["uploadId"]}),
            None,
        )
        .await;
    device
        .mgmt
        .call("archive.import_commit", staging, None)
        .await;
    // Keep the vector's fixed date from changing its place relative to the
    // runtime-generated archives when the test machine's date changes.
    device
        .db()
        .execute(
            "UPDATE session_archive_records SET created_at=5 WHERE archive_id=?1",
            [[0x41_u8; 16]],
        )
        .unwrap();
    seed_record(&device, 0x42, 4, "password", Some(PASSWORD_VECTOR));
    seed_record(&device, 0x43, 3, "account_keys", Some(b"damaged archive"));
    seed_record(&device, 0x44, 2, "account_keys", None);
    device
        .mgmt
        .sample(
            samples,
            "list-without-backup",
            "archive.list",
            json!({}),
            None,
        )
        .await;

    device
        .mgmt
        .sample(
            samples,
            "ticket-wrong-password",
            "archive.ticket",
            restore_ticket(0x10, "wrong fixture password"),
            Some("archive_unreadable"),
        )
        .await;
    device
        .mgmt
        .sample(
            samples,
            "ticket-account-without-backup",
            "archive.ticket",
            restore_ticket(0x41, PASSWORD),
            Some("archive_protection_unavailable"),
        )
        .await;
    device
        .mgmt
        .sample(
            samples,
            "ticket-not-found",
            "archive.ticket",
            restore_ticket(0x44, PASSWORD),
            Some("archive_not_found"),
        )
        .await;
    device
        .door
        .sample(
            samples,
            "takeover-missing-file",
            "cut.takeover",
            takeover(0x20, 0x44, None),
            Some("archive_not_found"),
        )
        .await;
    device
        .door
        .sample(
            samples,
            "takeover-damaged",
            "cut.takeover",
            takeover(0x20, 0x43, None),
            Some("archive_unreadable"),
        )
        .await;
    device
        .door
        .sample(
            samples,
            "takeover-protection-unavailable",
            "cut.takeover",
            takeover(0x20, 0x41, None),
            Some("archive_protection_unavailable"),
        )
        .await;
    device
        .door
        .sample(
            samples,
            "takeover-ticket-unknown",
            "cut.takeover",
            takeover(0x20, 0x10, None),
            Some("archive_ticket_unknown"),
        )
        .await;
    device
        .door
        .sample(
            samples,
            "seal-import-id-reused",
            "cut.seal",
            seal(0x10, None, json!([])),
            Some("id_reused"),
        )
        .await;
    let ticket_reply = device
        .mgmt
        .sample(
            samples,
            "ticket-restore",
            "archive.ticket",
            restore_ticket(0x10, PASSWORD),
            None,
        )
        .await;
    let ticket = issued_ticket(&ticket_reply);
    device
        .door
        .sample(
            samples,
            "takeover-ticket-wrong-archive",
            "cut.takeover",
            takeover(0x20, 0x42, Some(ticket)),
            Some("archive_ticket_unknown"),
        )
        .await;

    let file = device.file(0x10);
    let header = ArchiveReader::read_header(bytes, Some([0x10; 16])).unwrap();
    let Protection::Password(params) = header.header().protection else {
        panic!("the source archive must be password protected");
    };
    let mut different_key = Vec::new();
    write_archive(
        &mut different_key,
        &ArchiveManifest::new([0x10; 16], vec![], serde_json::from_value(label()).unwrap()),
        1,
        SealProtection::Password {
            params,
            wrap_key: &[0x5a; 32],
        },
        |_, _| unreachable!("an empty manifest has no streams"),
    )
    .unwrap();
    fs::write(&file, different_key).unwrap();
    let wrong_key = device
        .door
        .sample(
            samples,
            "takeover-wrong-password",
            "cut.takeover",
            takeover(0x20, 0x10, Some(ticket)),
            Some("archive_unreadable"),
        )
        .await;
    assert_eq!(wrong_key["detail"]["reason"], "password");

    // Admission walks lengths; a damaged stream frame is deliberately left
    // to the importer. The corrupted bytes never become an accepted stream.
    let mut broken = bytes.to_vec();
    broken.push(0);
    fs::write(&file, &broken).unwrap();
    device
        .mgmt
        .sample(
            samples,
            "read-damaged",
            "archive.read",
            json!({"archiveId":id(0x10), "offset":0, "length":1}),
            Some("archive_unreadable"),
        )
        .await;
    device
        .door
        .sample(
            samples,
            "takeover-trailing-bytes",
            "cut.takeover",
            takeover(0x20, 0x10, Some(ticket)),
            Some("archive_unreadable"),
        )
        .await;
    broken.truncate(bytes.len() - 1);
    fs::write(&file, &broken).unwrap();
    assert_eq!(
        device
            .door
            .call(
                "cut.takeover",
                takeover(0x20, 0x10, Some(ticket)),
                Some("archive_unreadable")
            )
            .await["detail"]["reason"],
        "damaged"
    );
    fs::write(&file, PASSWORD_VECTOR).unwrap();
    assert_eq!(
        device
            .door
            .call(
                "cut.takeover",
                takeover(0x20, 0x10, Some(ticket)),
                Some("archive_unreadable")
            )
            .await["detail"]["reason"],
        "damaged"
    );
    broken = bytes.to_vec();
    *broken.last_mut().unwrap() ^= 1;
    fs::write(&file, &broken).unwrap();
    let broken_cut = json!({"cutId":id(0x24)});
    device
        .door
        .call("cut.takeover", takeover(0x24, 0x10, Some(ticket)), None)
        .await;
    let failed = device
        .door
        .await_status(&id(0x24), "/result/takeover/state", "failed")
        .await;
    assert_eq!(failed["result"]["takeover"]["code"], "verify_failed");
    samples.save("status-restore-verify-failed", "cut.status", failed);
    device
        .door
        .sample(
            samples,
            "accept-restore-closed",
            "cut.accept",
            broken_cut.clone(),
            Some("cut_takeover_closed"),
        )
        .await;
    device
        .door
        .sample(samples, "abort-restore", "cut.abort", broken_cut, None)
        .await;
    fs::write(&file, bytes).unwrap();

    // Seed an admitted import with no live ticket. Restart recovery, not
    // the test fixture, determines its terminal job outcome.
    let db = device.db();
    seed_empty_cut(&db, 0x25, false);
    db.execute(
        "INSERT INTO session_hub_takeover_jobs (cut_id,author,manifest_sha256,sealed_key,phase,job_state)
         VALUES (?1,zeroblob(16),zeroblob(32),zeroblob(81),'importing','running')",
        [[0x25_u8; 16]],
    ).unwrap();
    db.execute(
        "INSERT INTO session_archive_restore_links (cut_id,archive_id,protection,ticket_fingerprint,agent_id,participants_json)
         VALUES (?1,?2,'password',?3,'casey',?4)",
        rusqlite::params![[0x25_u8; 16], [0x10_u8; 16], Sha256::digest([0; 32]).as_slice(), label()["participants"].to_string()],
    ).unwrap();
    drop(db);
    device = device.restart().await;
    let failed = device
        .door
        .await_status(&id(0x25), "/result/takeover/state", "failed")
        .await;
    assert_eq!(
        failed["result"]["takeover"]["code"],
        "archive_ticket_unknown"
    );
    samples.save("status-restore-ticket-lost", "cut.status", failed);
    let interrupted = json!({"cutId":id(0x25)});
    device
        .door
        .sample(
            samples,
            "accept-restore-ticket-lost",
            "cut.accept",
            interrupted.clone(),
            Some("archive_ticket_unknown"),
        )
        .await;
    device
        .door
        .sample(
            samples,
            "cut-read-ticket-lost",
            "cut.read",
            interrupted.clone(),
            Some("archive_ticket_unknown"),
        )
        .await;
    device.door.call("cut.abort", interrupted, None).await;

    let ticket_reply = device
        .mgmt
        .call("archive.ticket", restore_ticket(0x10, PASSWORD), None)
        .await;
    let ticket = issued_ticket(&ticket_reply);
    let restore = takeover(0x20, 0x10, Some(ticket));
    device
        .door
        .sample(
            samples,
            "takeover-restore",
            "cut.takeover",
            restore.clone(),
            None,
        )
        .await;
    device
        .door
        .sample(
            samples,
            "takeover-ticket-bound",
            "cut.takeover",
            takeover(0x21, 0x10, Some(ticket)),
            Some("id_reused"),
        )
        .await;
    let taken = device
        .door
        .await_status(&id(0x20), "/result/takeover/state", "taken")
        .await;
    samples.save("status-restore-taken", "cut.status", taken);
    assert_eq!(
        device
            .mgmt
            .call(
                "archive.delete",
                json!({"archiveId":id(0x10)}),
                Some("archive_in_use")
            )
            .await,
        samples.0["delete-in-use.json"]["reply"]
    );
    let cut = json!({"cutId":id(0x20)});
    let manifest = device
        .door
        .sample(samples, "cut-read-restore", "cut.read", cut.clone(), None)
        .await;
    let read = device
        .door
        .sample(
            samples,
            "session-read-restore",
            "session.read",
            json!({"cutId":id(0x20), "sessionRef":SESSION, "fromOffset":0, "limit":1048576}),
            None,
        )
        .await;
    assert_eq!(manifest["result"]["items"][0]["floor"], 0);
    assert_eq!(
        manifest["result"]["items"][0]["floor"],
        read["result"]["floor"]
    );
    assert_eq!(read["result"]["bytes"], hex(PAYLOAD));
    assert_eq!(read["result"]["digest"], hex(&Sha256::digest(PAYLOAD)));
    assert_eq!(read["result"]["sourceCutId"], id(0x10));
    device
        .door
        .sample(samples, "accept-restore", "cut.accept", cut.clone(), None)
        .await;
    device
        .door
        .sample(samples, "release-restore", "cut.release", cut, None)
        .await;
    device
        .door
        .sample(
            samples,
            "takeover-released-replay",
            "cut.takeover",
            restore,
            None,
        )
        .await;
    device
        .door
        .sample(
            samples,
            "takeover-id-reused",
            "cut.takeover",
            takeover(0x20, 0x10, Some(&json!(UNKNOWN_TICKET))),
            Some("id_reused"),
        )
        .await;
    let identical = import(&mut device.mgmt, "identical", bytes).await;
    assert_eq!(
        device
            .mgmt
            .call("archive.import_commit", identical, None)
            .await["result"]["archiveId"],
        id(0x10)
    );
    assert!(device
        .db()
        .query_row(
            "SELECT spent FROM session_archive_records WHERE archive_id=?1",
            [[0x10_u8; 16]],
            |row| row.get::<_, bool>(0)
        )
        .unwrap());
    device
}

async fn trimmed_restore_sample(source: &mut Device, samples: &mut Samples) {
    let session = id(0x0d);
    let prefix = b"trimmed prefix\n";
    let payload = [prefix.as_slice(), PAYLOAD].concat();
    for (from, bytes) in [(0, prefix.as_slice()), (prefix.len(), PAYLOAD)] {
        source
            .door
            .call(
                "session.admit",
                json!({"sessionRef":session,"fromOffset":from,"bytes":hex(bytes)}),
                None,
            )
            .await;
    }
    // Install the state of a completed trim without requiring cloud retention.
    let db = source.db();
    let args = rusqlite::params![[0x0d_u8; 16], STREAM, prefix.len() as i64];
    assert_eq!(
        db.execute(
            &format!(
                "INSERT INTO {floors}
             SELECT session_ref,stream,end_offset,sha_chaining,sha_tail FROM {index}
             WHERE session_ref=?1 AND stream=?2 AND end_offset=?3",
                floors = engram_store::test_history_tables().floors,
                index = engram_store::test_history_tables().index
            ),
            args,
        )
        .unwrap(),
        1
    );
    assert_eq!(
        db.execute(
            &format!(
                "DELETE FROM {records} WHERE session_ref=?1 AND seq IN (
                SELECT seq FROM {index} WHERE session_ref=?1 AND stream=?2 AND end_offset<=?3
             )",
                records = engram_store::test_history_tables().records,
                index = engram_store::test_history_tables().index
            ),
            args,
        )
        .unwrap(),
        1
    );
    db.execute(
        &format!(
            "DELETE FROM {index} WHERE session_ref=?1 AND stream=?2 AND end_offset<=?3",
            index = engram_store::test_history_tables().index
        ),
        args,
    )
    .unwrap();
    drop(db);

    let ticket = source
        .mgmt
        .call(
            "archive.ticket",
            json!({"purpose":"archive","password":PASSWORD}),
            None,
        )
        .await;
    let items = json!([{"sessionRef":session,"stream":STREAM,"endOffset":payload.len(),
        "digest":hex(&Sha256::digest(&payload))}]);
    source
        .door
        .call(
            "cut.seal",
            seal(0x30, Some(issued_ticket(&ticket)), items),
            None,
        )
        .await;
    source
        .door
        .await_status(&id(0x30), "/result/archive/state", "written")
        .await;
    source
        .door
        .call("cut.release", json!({"cutId":id(0x30)}), None)
        .await;

    let mut receiver = Device::start(None).await;
    let bytes = fs::read(source.file(0x30)).unwrap();
    let upload = import(&mut receiver.mgmt, "trimmed-stream", &bytes).await;
    receiver
        .mgmt
        .call("archive.import_commit", upload, None)
        .await;
    let ticket = receiver
        .mgmt
        .call("archive.ticket", restore_ticket(0x30, PASSWORD), None)
        .await;
    receiver
        .door
        .call(
            "cut.takeover",
            takeover(0x31, 0x30, Some(issued_ticket(&ticket))),
            None,
        )
        .await;
    receiver
        .door
        .await_status(&id(0x31), "/result/takeover/state", "taken")
        .await;
    let manifest = receiver
        .door
        .sample(
            samples,
            "cut-read-restore-trimmed",
            "cut.read",
            json!({"cutId":id(0x31)}),
            None,
        )
        .await;
    let read = receiver
        .door
        .call(
            "session.read",
            json!({"cutId":id(0x31),"sessionRef":session,"fromOffset":prefix.len(),"limit":1024}),
            None,
        )
        .await;
    assert_eq!(read["result"]["bytes"], hex(PAYLOAD));
    assert_eq!(read["result"]["floor"], prefix.len());
    assert_eq!(
        manifest["result"]["items"][0]["floor"],
        read["result"]["floor"]
    );
    receiver.stop().await;
}

async fn account_samples(mut device: Device, samples: &mut Samples) {
    // Use real enrollment keys in the vault, without a remote cloud account.
    // Only the recorded cloud-backup flag is staged before the restart.
    let enrolled = device
        .mgmt
        .call("engram.enroll", json!({"localOnly":true}), None)
        .await;
    assert_eq!(enrolled["result"]["complete"], true);
    let local = device
        .door
        .call("archive.protection", json!({}), None)
        .await;
    assert_eq!(local, json!({"result":{"protection":"password_required"}}));
    let keystore = device.home().join("keystore.json");
    let mut state: Value = serde_json::from_slice(&fs::read(&keystore).unwrap()).unwrap();
    state["cloud_account"] = json!(true);
    fs::write(&keystore, serde_json::to_vec(&state).unwrap()).unwrap();
    device = device.restart().await;

    device
        .door
        .sample(
            samples,
            "protection-account-keys",
            "archive.protection",
            json!({}),
            None,
        )
        .await;
    device
        .mgmt
        .sample(
            samples,
            "ticket-archive-with-backup",
            "archive.ticket",
            json!({"purpose":"archive", "password":PASSWORD}),
            Some("archive_protection_unavailable"),
        )
        .await;
    device
        .mgmt
        .sample(
            samples,
            "ticket-account-with-backup",
            "archive.ticket",
            restore_ticket(0x41, PASSWORD),
            Some("invalid_request"),
        )
        .await;
    device
        .door
        .sample(
            samples,
            "seal-ticket-with-backup",
            "cut.seal",
            seal(0x31, Some(&json!(UNKNOWN_TICKET)), json!([])),
            Some("archive_protection_unavailable"),
        )
        .await;
    device
        .door
        .sample(
            samples,
            "takeover-account-with-ticket",
            "cut.takeover",
            takeover(0x31, 0x41, Some(&json!(UNKNOWN_TICKET))),
            Some("invalid_request"),
        )
        .await;
    let foreign = device
        .door
        .sample(
            samples,
            "takeover-foreign-account",
            "cut.takeover",
            takeover(0x31, 0x41, None),
            Some("archive_unreadable"),
        )
        .await;
    assert_eq!(foreign["detail"]["reason"], "account");
    #[cfg(unix)]
    sample_takeover_disk_full(&mut device, samples, &keystore).await;

    let cut = json!({"cutId":id(0x30)});
    device
        .door
        .call("cut.seal", seal(0x30, None, json!([])), None)
        .await;
    device
        .door
        .await_status(&id(0x30), "/result/archive/state", "written")
        .await;
    // The local account row includes the whole label, and the password
    // archive accepted above stays spent across an identical re-import.
    device
        .mgmt
        .sample(
            samples,
            "list-account-archives",
            "archive.list",
            json!({}),
            None,
        )
        .await;
    device
        .door
        .sample(
            samples,
            "abort-written-archive",
            "cut.abort",
            cut.clone(),
            None,
        )
        .await;
    device
        .door
        .sample(samples, "status-aborted-archive", "cut.status", cut, None)
        .await;
    device
        .mgmt
        .sample(
            samples,
            "delete-archive",
            "archive.delete",
            json!({"archiveId":id(0x42)}),
            None,
        )
        .await;
    device
        .mgmt
        .sample(
            samples,
            "delete-not-found",
            "archive.delete",
            json!({"archiveId":id(0x42)}),
            Some("archive_not_found"),
        )
        .await;
    let support::stub_vault::StubReply::Response(locked) =
        support::stub_vault::refusal("vault_locked")
    else {
        unreachable!("vault lock is a method refusal")
    };
    device.daemon.vault.state.lock().unwrap().script =
        Some(support::stub_vault::Scripted::Response(locked));
    device = device.restart().await;
    device
        .door
        .sample(
            samples,
            "protection-unavailable",
            "archive.protection",
            json!({}),
            Some("unavailable"),
        )
        .await;
    device.stop().await;
}

#[cfg(unix)]
async fn sample_takeover_disk_full(device: &mut Device, samples: &mut Samples, keystore: &Path) {
    use engram_core::{
        archive_file::AccountKey,
        hub_cut::{ManifestItem, Midstate},
        session_index::RunningSha256,
    };

    let keys: Value = serde_json::from_slice(&support::keystore_bytes(keystore)).unwrap();
    let account_id = serde_json::from_value(keys["account_id"].clone()).unwrap();
    let (epoch, master_key): (u32, [u8; 32]) =
        serde_json::from_value(keys["bmks"][0].clone()).unwrap();
    // A restore from a file needs room for one copy of its largest stream, so
    // a stream larger than the free space is refused. The file stays sparse.
    let len = fs4::available_space(device.home()).unwrap() + 32 * 1024 * 1024;
    let manifest = ArchiveManifest::new(
        [0x45; 16],
        vec![ManifestItem {
            digest: [0; 32],
            end_offset: len,
            floor: 0,
            index: 0,
            midstate: Midstate {
                chaining: RunningSha256::new().chaining_value(),
                tail: vec![],
            },
            plain_length: len,
            records: vec![(1, len)],
            seq_head: 1,
            session_ref: wire_hex::decode(SESSION).unwrap(),
            stream: STREAM.into(),
        }],
        serde_json::from_value(label()).unwrap(),
    );

    // Admission authenticates the manifest and walks lengths before the disk
    // check. Leave the stream extent sparse so the test needs no actual data
    // or disk pressure; the receiver must refuse before reading a frame.
    let mut prefix = Vec::new();
    let mut stream_started = false;
    let stopped = write_archive(
        &mut prefix,
        &manifest,
        1,
        SealProtection::AccountKeys(AccountKey {
            account_id,
            epoch,
            master_key: &master_key,
        }),
        |_, _| {
            stream_started = true;
            Err(std::io::Error::other(
                "sparse admission fixture has no stream bytes",
            ))
        },
    );
    assert!(stopped.is_err() && stream_started);
    let wire_len = u64::from_le_bytes(prefix[prefix.len() - 8..].try_into().unwrap());
    seed_record(device, 0x45, 1, "account_keys", Some(&prefix));
    fs::OpenOptions::new()
        .write(true)
        .open(device.file(0x45))
        .unwrap()
        .set_len(prefix.len() as u64 + wire_len)
        .unwrap();
    device
        .door
        .sample(
            samples,
            "takeover-disk-full",
            "cut.takeover",
            takeover(0x32, 0x45, None),
            Some("receiver_disk_full"),
        )
        .await;
    device
        .mgmt
        .call("archive.delete", json!({"archiveId":id(0x45)}), None)
        .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn archive_delete_requires_operator_confirmation() {
    if support::run_as_ckdev_test_with_env([("SUBC_TEST_OPERATOR_APP_HARNESS", DESKTOP_HARNESS)]) {
        return;
    }
    let mut samples = Samples::default();
    for (script, refusal, spent) in [
        ("decline\n", Some(("declined", "operator_declined")), true),
        (
            "unavailable\n",
            Some(("presence-unavailable", "operator_presence_unavailable")),
            false,
        ),
        ("approve\n", None, false),
    ] {
        let daemon = SampleDaemon::start_with_operator_script(None, script).await;
        let mut device = Device::from_daemon(daemon).await;
        let events = device.daemon.temp_dir.join("operator.events");
        let upload = import(&mut device.mgmt, "delete-confirm", PASSWORD_VECTOR).await;
        let committed = device
            .mgmt
            .call("archive.import_commit", upload, None)
            .await;
        let archive = committed["result"]["archiveId"].as_str().unwrap();
        let path = device
            .home()
            .join("archives")
            .join(format!("{archive}.ckagent"));
        if spent {
            let raw = wire_hex::decode::<16>(archive).unwrap();
            assert_eq!(
                device
                    .db()
                    .execute(
                        "UPDATE session_archive_records SET spent=1 WHERE archive_id=?1",
                        [raw],
                    )
                    .unwrap(),
                1
            );
        }
        let params = json!({"archiveId":archive});
        let before = device.mgmt.call("archive.list", json!({}), None).await;
        assert_eq!(before["result"]["archives"][0]["archiveId"], archive);
        assert_eq!(before["result"]["archives"][0]["spent"], spent);

        let mut untrusted = open_route(
            &device.daemon.connection_file,
            None,
            "management",
            UNSTAMPED_HARNESS,
        )
        .await;
        untrusted
            .call(
                "archive.delete",
                params.clone(),
                Some("operator_carrier_required"),
            )
            .await;
        device
            .mgmt
            .call(
                "archive.delete",
                json!({"archiveId":"AB".repeat(16)}),
                Some("invalid_request"),
            )
            .await;
        assert!(support::prompt_events(&events).is_empty());
        assert_eq!(fs::read(&path).unwrap(), PASSWORD_VECTOR);
        assert_eq!(
            device.mgmt.call("archive.list", json!({}), None).await,
            before
        );

        let reply = device
            .mgmt
            .call("archive.delete", params, refusal.map(|(_, code)| code))
            .await;
        let after = device.mgmt.call("archive.list", json!({}), None).await;
        if let Some((name, code)) = refusal {
            assert_eq!(reply["detail"]["daemonCode"], code);
            assert_eq!(fs::read(&path).unwrap(), PASSWORD_VECTOR);
            assert_eq!(after, before);
            samples.save(
                &format!("{DELETE_CONFIRM_SAMPLE_PREFIX}{name}"),
                "archive.delete",
                reply,
            );
        } else {
            assert_eq!(reply["result"], json!({}));
            assert_eq!(
                fs::metadata(&path).unwrap_err().kind(),
                std::io::ErrorKind::NotFound
            );
            assert_eq!(after["result"]["archives"], json!([]));
        }
        let prompts = support::prompt_events(&events);
        assert_eq!(prompts.len(), 1, "{script:?} must show exactly one prompt");
        let text = prompts[0]["text"].as_str().unwrap();
        assert!(
            text.contains(&format!(
                "permanently delete Fonso archive {archive}; this may be the only copy"
            )),
            "{text}"
        );
        drop(untrusted);
        device.stop().await;
    }
    samples.check(true);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn archive_contract_samples_match_production_replies() {
    if support::run_as_ckdev_test_with_env([("SUBC_TEST_OPERATOR_APP_HARNESS", DESKTOP_HARNESS)]) {
        return;
    }
    let _kdf_slot = support::kdf();
    let mut samples = Samples::default();
    let cloud_probe = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let cloud_url = format!("http://{}", cloud_probe.local_addr().unwrap());
    let cloud_requests = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&cloud_requests);
    let probe = tokio::spawn(async move {
        while let Ok((_connection, _)) = cloud_probe.accept().await {
            seen.fetch_add(1, Ordering::SeqCst);
        }
    });
    let mut source = Device::start(Some(&cloud_url)).await;
    let other_identity = await_participant(&source.daemon.temp_dir, "callosum").await;
    let mut other_door = open_route(
        &source.daemon.connection_file,
        Some(&other_identity),
        "session-door",
        UNSTAMPED_HARNESS,
    )
    .await;
    other_door
        .sample(
            &mut samples,
            "protection-caller-forbidden",
            "archive.protection",
            json!({}),
            Some("caller_forbidden"),
        )
        .await;
    drop(other_door);
    let handle = subc_daemon::SupervisorHandle::new();
    let relay = support::start_daemon_with_storage_and_supervisor(handle.clone()).await;
    let (_relay, identity) = participant(&relay, &handle, "callosum").await;
    let (relay, _module, _consumer, _) = support::open_route_on(relay).await;
    let mut relay_route = open_route(
        &relay.connection_file_path,
        Some(&identity),
        "management",
        UNSTAMPED_HARNESS,
    )
    .await;
    relay_route
        .sample(
            &mut samples,
            "ticket-relay-forbidden",
            "archive.ticket",
            json!({"purpose":"archive", "password":PASSWORD}),
            Some("caller_forbidden"),
        )
        .await;

    let (bytes, discard_cloud_requests) =
        source_samples(&mut source, &mut samples, &cloud_requests).await;
    let mut unstamped = open_route(
        &source.daemon.connection_file,
        None,
        "management",
        UNSTAMPED_HARNESS,
    )
    .await;
    for (name, method, params) in [
        ("list-untrusted-app", "archive.list", json!({})),
        (
            "delete-untrusted-app",
            "archive.delete",
            json!({"archiveId":id(0x10)}),
        ),
        (
            "ticket-untrusted-app",
            "archive.ticket",
            json!({"purpose":"archive", "password":PASSWORD}),
        ),
    ] {
        unstamped
            .sample(
                &mut samples,
                name,
                method,
                params,
                Some("operator_carrier_required"),
            )
            .await;
    }
    assert_eq!(fs::read(source.file(0x10)).unwrap(), bytes);
    drop(unstamped);
    let receiver = restore_samples(Device::start(None).await, &mut samples, &bytes).await;
    trimmed_restore_sample(&mut source, &mut samples).await;
    kept_archive_samples(&mut source, &mut samples).await;
    assert_eq!(
        cloud_requests.load(Ordering::SeqCst),
        0,
        "the unenrolled source contacted the cloud stand-in"
    );
    samples.observe_discard(discard_cloud_requests);
    probe.abort();
    source.stop().await;
    account_samples(receiver, &mut samples).await;
    samples.check(false);
}
