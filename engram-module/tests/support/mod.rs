#![allow(dead_code)]

#[path = "../../../engram-core/src/test_support.rs"]
mod kdf_support;
pub(crate) use kdf_support::kdf;

use std::{net::Ipv4Addr, path::Path, path::PathBuf, process, time::Duration};

use serde_json::Value;
use subc_daemon::{serve_listener, ControlHandler, Registry, Router, ServerAuth};
use subc_protocol::{BindIdentity, Flags, FrameType, Priority, RouteTarget};
use subc_transport::{
    authenticate_client, connection_file, generate_daemon_id, generate_key, read_frame,
    write_atomic, write_frame, ConnectionInfo, Endpoint, SCHEMA_VERSION,
};
use tokio::{
    net::{TcpListener, TcpStream},
    process::{Child, Command},
    time::{sleep, timeout, Instant},
};

pub(crate) const MODULE_ID: &str = "engram";
const SETUP_TIMEOUT: Duration = Duration::from_secs(10);
const READ_TIMEOUT: Duration = Duration::from_secs(30);

/// The executable tests run in place of cargo's `ck-engram` build.
///
/// On this machine a `ck-*` process name means a placed production binary, so
/// a test module must never show up as `ck-engram` beside the live one. Tests
/// run a `ckdev-engram` hard link to the same build instead; a hard link keeps
/// the inode, so macOS does not scan it again. The link is refreshed whenever
/// cargo has rebuilt the binary, and is published by rename so concurrent test
/// processes never see a half-written file.
pub(crate) fn ckdev_engram() -> &'static Path {
    static LINK: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    LINK.get_or_init(|| {
        let built = Path::new(env!("CARGO_BIN_EXE_ck-engram"));
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("ckdev");
        std::fs::create_dir_all(&dir).expect("create the ckdev directory");
        let link = dir.join("ckdev-engram");
        if !same_file(built, &link) {
            let staged = dir.join(format!("ckdev-engram.{}.tmp", process::id()));
            let _ = std::fs::remove_file(&staged);
            if std::fs::hard_link(built, &staged).is_err() {
                // A different volume cannot hold a hard link.
                std::fs::copy(built, &staged).expect("copy ck-engram to ckdev-engram");
            }
            std::fs::rename(&staged, &link).expect("publish ckdev-engram");
        }
        link
    })
}

fn same_file(a: &Path, b: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    match (std::fs::metadata(a), std::fs::metadata(b)) {
        (Ok(a), Ok(b)) => a.dev() == b.dev() && a.ino() == b.ino(),
        _ => false,
    }
}

pub(crate) fn unique_temp_dir(label: &str) -> PathBuf {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    std::env::temp_dir().join(format!("{label}-{}-{n}", process::id()))
}

pub(crate) struct TestDaemon {
    pub(crate) registry: std::sync::Arc<Registry>,
    pub(crate) connection_file_path: PathBuf,
    pub(crate) temp_dir: PathBuf,
    task: tokio::task::JoinHandle<Result<(), subc_daemon::ServerError>>,
}

impl Drop for TestDaemon {
    fn drop(&mut self) {
        self.task.abort();
        let _ = std::fs::remove_dir_all(&self.temp_dir);
    }
}

pub(crate) async fn start_daemon() -> TestDaemon {
    start_daemon_inner(false).await
}

pub(crate) async fn start_daemon_with_storage() -> TestDaemon {
    start_daemon_inner(true).await
}

/// A daemon whose channel-0 handler checks HELLOs and consumer identities
/// against the launch nonces `supervisor` records when it spawns a module,
/// as the real daemon does for the modules it supervises.
pub(crate) async fn start_daemon_with_supervisor(
    supervisor: subc_daemon::SupervisorHandle,
) -> TestDaemon {
    start_daemon_with(false, Some(supervisor)).await
}

/// `start_daemon_with_supervisor` with managed storage, for supervised
/// modules that need a store: engram without one refuses `backup.run` with
/// `no_storage`.
pub(crate) async fn start_daemon_with_storage_and_supervisor(
    supervisor: subc_daemon::SupervisorHandle,
) -> TestDaemon {
    start_daemon_with(true, Some(supervisor)).await
}

async fn start_daemon_inner(with_storage: bool) -> TestDaemon {
    start_daemon_with(with_storage, None).await
}

async fn start_daemon_with(
    with_storage: bool,
    supervisor: Option<subc_daemon::SupervisorHandle>,
) -> TestDaemon {
    let temp_dir = unique_temp_dir("engram-e2e-daemon");
    std::fs::create_dir_all(&temp_dir).unwrap();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let connection_file_path = temp_dir.join("subc-conn.json");
    let conn = ConnectionInfo {
        schema: SCHEMA_VERSION,
        endpoints: vec![Endpoint {
            host: Ipv4Addr::LOCALHOST.to_string(),
            port,
        }],
        key: generate_key().unwrap(),
        daemon_id: generate_daemon_id().unwrap(),
        pid: process::id(),
        daemon_ver: "test-engram-e2e".to_owned(),
        wire_version: Some(subc_protocol::PROTOCOL_VERSION),
    };
    write_atomic(&connection_file_path, &conn).unwrap();

    let registry = std::sync::Arc::new(Registry::default());
    let mut control = ControlHandler::new(std::sync::Arc::clone(&registry));
    if with_storage {
        control =
            control.with_storage_config(Some(subc_daemon::daemon_config::StorageConfig::Sqlite {
                data_home: temp_dir.join("data"),
            }));
    }
    if let Some(supervisor) = supervisor {
        control = control.with_supervisor(supervisor);
    }
    let router = std::sync::Arc::new(Router::with_control_handler(std::sync::Arc::new(control)));
    let auth = ServerAuth::new(conn.key, conn.daemon_id, conn.daemon_ver);
    let task = tokio::spawn(serve_listener(listener, router, auth));
    TestDaemon {
        registry,
        connection_file_path,
        temp_dir,
        task,
    }
}

pub(crate) struct ModuleProcess {
    child: Child,
}

impl Drop for ModuleProcess {
    fn drop(&mut self) {
        let _ = self.child.start_kill();
    }
}

/// Every stderr line of a module process started with
/// `open_engram_route_with_storage_logged`, in order. Each line is also
/// echoed to the test's own stderr, so a failing test still shows it.
#[derive(Clone, Default)]
pub(crate) struct ModuleLog {
    lines: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    lease_timeline: std::sync::Arc<std::sync::Mutex<Option<std::fs::File>>>,
}

impl ModuleLog {
    /// Persist only lease diagnostics, not enrollment credentials, in the Worker bundle.
    pub(crate) fn keep_lease_timeline(&self, file: std::fs::File) {
        *self.lease_timeline.lock().unwrap() = Some(file);
    }

    pub(crate) fn lines(&self) -> Vec<String> {
        self.lines
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .clone()
    }

    /// Copy the child's stderr into this log until the child closes it.
    fn follow(&self, stderr: tokio::process::ChildStderr) {
        use tokio::io::AsyncBufReadExt;
        let lines = std::sync::Arc::clone(&self.lines);
        let lease_timeline = std::sync::Arc::clone(&self.lease_timeline);
        tokio::spawn(async move {
            let mut reader = tokio::io::BufReader::new(stderr).lines();
            while let Ok(Some(line)) = reader.next_line().await {
                eprintln!("{line}");
                if line.starts_with("session lease ") {
                    use std::io::Write;
                    if let Some(file) = lease_timeline.lock().unwrap().as_mut() {
                        writeln!(file, "{line}").expect("write session lease timeline");
                    }
                }
                lines
                    .lock()
                    .unwrap_or_else(|poison| poison.into_inner())
                    .push(line);
            }
        });
    }
}

fn spawn_engram_module(subc_connection_file: &Path) -> ModuleProcess {
    spawn_engram_module_with(subc_connection_file, None)
}

fn spawn_engram_module_with(subc_connection_file: &Path, log: Option<&ModuleLog>) -> ModuleProcess {
    let mut command = Command::new(ckdev_engram());
    command
        .arg("--subc")
        .arg(subc_connection_file)
        .env("SUBC_MODULE_ID", MODULE_ID)
        .env(
            "XDG_CONFIG_HOME",
            subc_connection_file.parent().unwrap().join("config"),
        )
        .stderr(if log.is_some() {
            process::Stdio::piped()
        } else {
            process::Stdio::inherit()
        })
        .kill_on_drop(true);
    let mut child = command.spawn().expect("spawn ckdev-engram");
    if let Some(log) = log {
        log.follow(child.stderr.take().expect("piped module stderr"));
    }
    ModuleProcess { child }
}

pub(crate) async fn wait_for_registration(registry: &Registry, module_id: &str, wait: Duration) {
    let deadline = Instant::now() + wait;
    loop {
        if registry.get_module(module_id).unwrap().is_some() {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "module {module_id} did not register within {wait:?}"
        );
        sleep(Duration::from_millis(20)).await;
    }
}

pub(crate) async fn connect_consumer(connection_file_path: &Path) -> TcpStream {
    let conn = connection_file::read(connection_file_path).unwrap();
    let endpoint = conn.endpoints.first().unwrap();
    let mut stream = timeout(
        READ_TIMEOUT,
        TcpStream::connect((endpoint.host.as_str(), endpoint.port)),
    )
    .await
    .expect("consumer connection must not hang")
    .unwrap();
    authenticate_client(&mut stream, &conn, Duration::from_secs(2))
        .await
        .unwrap();
    stream
}

async fn read_frame_timeout(stream: &mut TcpStream) -> subc_protocol::Frame {
    read_frame_timeout_with(stream, READ_TIMEOUT).await
}

pub(crate) async fn read_frame_timeout_with(
    stream: &mut TcpStream,
    wait: Duration,
) -> subc_protocol::Frame {
    timeout(wait, async {
        read_frame(stream)
            .await
            .unwrap()
            .expect("connection should stay open")
    })
    .await
    .expect("timed out waiting for a frame")
}

pub(crate) async fn control_rpc(
    stream: &mut TcpStream,
    corr: u64,
    body: Value,
) -> subc_protocol::Frame {
    let frame = subc_protocol::Frame::build(
        FrameType::Request,
        Flags::new(false, Priority::Passive, false),
        0,
        0,
        corr,
        serde_json::to_vec(&body).unwrap(),
    )
    .unwrap();
    timeout(READ_TIMEOUT, async {
        write_frame(stream, &frame).await.unwrap();
        loop {
            let frame = read_frame_timeout(stream).await;
            if frame.header.channel == 0
                && matches!(frame.header.ty, FrameType::Response | FrameType::Error)
                && frame.header.corr == corr
            {
                return frame;
            }
        }
    })
    .await
    .expect("control RPC never received its correlated reply")
}

async fn catalog_list(stream: &mut TcpStream, corr: u64) -> Vec<Value> {
    let frame = control_rpc(stream, corr, serde_json::json!({ "op": "catalog.list" })).await;
    assert_eq!(frame.header.ty, FrameType::Response);
    let value: Value = serde_json::from_slice(&frame.body).unwrap();
    value["modules"].as_array().cloned().unwrap_or_default()
}

pub(crate) async fn route_open(
    stream: &mut TcpStream,
    project_root: &Path,
    corr: u64,
) -> (u16, u32) {
    let target = RouteTarget::ManagementSurface {
        module_id: MODULE_ID.to_string(),
    };
    let identity = BindIdentity::new(project_root, "engram-e2e", "session-1");
    let frame = control_rpc(
        stream,
        corr,
        serde_json::json!({ "op": "route.open", "target": target, "identity": identity }),
    )
    .await;
    assert_eq!(frame.header.ty, FrameType::Response);
    let value: Value = serde_json::from_slice(&frame.body).unwrap();
    (
        value["route_channel"].as_u64().unwrap() as u16,
        value["route_epoch"].as_u64().unwrap_or(0) as u32,
    )
}

/// A frame deadline for requests that do REAL WORK behind the wire.
///
/// `READ_TIMEOUT` is sized for management calls that answer from memory. A
/// `backup.run` against a live Worker captures the fleet, seals objects, pages a
/// declaration, uploads, and commits a head inside ONE request/response pair, so
/// thirty seconds is not a slow answer, it is the wrong question. Measured at
/// 111s and 120s solo for the real-Worker trial; under a parallel gate it is
/// longer still, and the timeout fired there while passing in isolation.
pub(crate) const CLOUD_WORK_TIMEOUT: Duration = Duration::from_secs(600);

pub(crate) async fn route_request(
    stream: &mut TcpStream,
    route: (u16, u32),
    corr: u64,
    body: Value,
) -> subc_protocol::Frame {
    route_request_with(stream, route, corr, body, READ_TIMEOUT).await
}

pub(crate) async fn route_request_with(
    stream: &mut TcpStream,
    route: (u16, u32),
    corr: u64,
    body: Value,
    wait: Duration,
) -> subc_protocol::Frame {
    let frame = subc_protocol::Frame::build(
        FrameType::Request,
        Flags::new(false, Priority::Interactive, false),
        route.0,
        route.1,
        corr,
        serde_json::to_vec(&body).unwrap(),
    )
    .unwrap();
    // A stream of unrelated frames must not reset the request's hang deadline.
    timeout(wait, async {
        write_frame(stream, &frame).await.unwrap();
        loop {
            let frame = read_frame_timeout_with(stream, wait).await;
            if frame.header.corr == corr
                && matches!(frame.header.ty, FrameType::Response | FrameType::Error)
            {
                engram_worker_harness::record_rpc_reply(
                    body["method"].as_str().unwrap_or("<unknown>"),
                    &frame.body,
                    frame.header.ty == FrameType::Error,
                );
                return frame;
            }
        }
    })
    .await
    .expect("route RPC never received its correlated reply")
}

pub(crate) async fn open_engram_route() -> (TestDaemon, ModuleProcess, TcpStream, (u16, u32)) {
    open_route_on(start_daemon().await).await
}

pub(crate) async fn open_engram_route_with_storage(
) -> (TestDaemon, ModuleProcess, TcpStream, (u16, u32)) {
    open_route_on(start_daemon_with_storage().await).await
}

/// `open_engram_route_with_storage` whose module's stderr is kept in the
/// returned `ModuleLog`, for tests that assert on what the module logs.
pub(crate) async fn open_engram_route_with_storage_logged(
) -> (TestDaemon, ModuleProcess, TcpStream, (u16, u32), ModuleLog) {
    let daemon = start_daemon_with_storage().await;
    let log = ModuleLog::default();
    let (module, consumer, route) = start_module_route_with(&daemon, Some(&log)).await;
    (daemon, module, consumer, route, log)
}

async fn open_route_on(daemon: TestDaemon) -> (TestDaemon, ModuleProcess, TcpStream, (u16, u32)) {
    let (module, consumer, route) = start_module_route(&daemon).await;
    (daemon, module, consumer, route)
}

/// Kill the module with SIGKILL, as a crash would, and start a new module
/// process on the SAME daemon, so it finds the dead process's keystore and
/// SQLite store exactly as they were left. Returns the new process and a fresh
/// route to it; the old consumer's route died with the old process.
///
/// The daemon refuses a second active registration under one module id, so
/// the new process is started only after the daemon has noticed the old
/// connection drop and removed its registration.
pub(crate) async fn crash_and_restart_engram_route(
    daemon: &TestDaemon,
    mut module: ModuleProcess,
) -> (ModuleProcess, TcpStream, (u16, u32)) {
    module.child.kill().await.expect("kill the module process");
    let deadline = Instant::now() + SETUP_TIMEOUT;
    while daemon.registry.get_module(MODULE_ID).unwrap().is_some() {
        assert!(
            Instant::now() < deadline,
            "the killed module's registration did not clear within {SETUP_TIMEOUT:?}"
        );
        sleep(Duration::from_millis(20)).await;
    }
    start_module_route(daemon).await
}

async fn start_module_route(daemon: &TestDaemon) -> (ModuleProcess, TcpStream, (u16, u32)) {
    start_module_route_with(daemon, None).await
}

async fn start_module_route_with(
    daemon: &TestDaemon,
    log: Option<&ModuleLog>,
) -> (ModuleProcess, TcpStream, (u16, u32)) {
    let module = spawn_engram_module_with(&daemon.connection_file_path, log);
    wait_for_registration(&daemon.registry, MODULE_ID, SETUP_TIMEOUT).await;
    let project_root = unique_temp_dir("engram-e2e-project");
    std::fs::create_dir_all(&project_root).unwrap();
    let mut consumer = connect_consumer(&daemon.connection_file_path).await;
    let modules = catalog_list(&mut consumer, 1).await;
    assert!(
        modules
            .iter()
            .any(|module| module["module_id"] == MODULE_ID),
        "engram should be in the catalog: {modules:?}"
    );
    let route = route_open(&mut consumer, &project_root, 2).await;
    let _ = std::fs::remove_dir_all(&project_root);
    (module, consumer, route)
}
