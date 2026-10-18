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

pub(crate) fn unique_temp_dir(label: &str) -> PathBuf {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    std::env::temp_dir().join(format!("{label}-{}-{n}", process::id()))
}

pub(crate) struct TestDaemon {
    pub(crate) registry: std::sync::Arc<Registry>,
    pub(crate) connection_file_path: PathBuf,
    pub(crate) temp_dir: PathBuf,
    forwarding: std::sync::Arc<subc_daemon::ForwardingTable>,
    task: tokio::task::JoinHandle<Result<(), subc_daemon::ServerError>>,
}

impl TestDaemon {
    /// Share the router's control-channel (channel 0) request forwarding table.
    /// Supervised health probes need it to route RPCs to the modules they check.
    pub(crate) fn forwarding(&self) -> std::sync::Arc<subc_daemon::ForwardingTable> {
        std::sync::Arc::clone(&self.forwarding)
    }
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

/// A daemon with managed storage whose route.bind relay budget is `budget`
/// instead of the production 12s, so a test can make a bind that waits on
/// module startup fail in seconds.
pub(crate) async fn start_daemon_with_storage_and_bind_budget(budget: Duration) -> TestDaemon {
    start_daemon_configured(true, None, Some(budget)).await
}

async fn start_daemon_with(
    with_storage: bool,
    supervisor: Option<subc_daemon::SupervisorHandle>,
) -> TestDaemon {
    start_daemon_configured(with_storage, supervisor, None).await
}

async fn start_daemon_configured(
    with_storage: bool,
    supervisor: Option<subc_daemon::SupervisorHandle>,
    bind_budget: Option<Duration>,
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
    if let Some(budget) = bind_budget {
        control = control.with_route_bind_relay_timeout(budget);
    }
    let router = std::sync::Arc::new(Router::with_control_handler(std::sync::Arc::new(control)));
    let forwarding = router.forwarding();
    let auth = ServerAuth::new(conn.key, conn.daemon_id, conn.daemon_ver);
    daemon_starts()
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
        .insert(port, (Instant::now(), temp_dir.clone()));
    let task = tokio::spawn(serve_listener(listener, router, auth));
    TestDaemon {
        registry,
        connection_file_path,
        temp_dir,
        forwarding,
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

pub(crate) fn spawn_engram_module(subc_connection_file: &Path) -> ModuleProcess {
    spawn_engram_module_with(subc_connection_file, None)
}

fn spawn_engram_module_with(subc_connection_file: &Path, log: Option<&ModuleLog>) -> ModuleProcess {
    let mut command = Command::new(cortexkit_test_support::ckdev_binary(env!(
        "CARGO_BIN_EXE_ck-engram"
    )));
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

/// How long a registered module may take to declare itself ready. For engram
/// that is opening and migrating its managed store, which on a loaded build
/// server has taken longer than the daemon's 12s route.bind budget. Before
/// engram declared readiness, that store work was bounded by the bind budget
/// on the first route.open, and failed with `module_timeout` when it ran over.
/// The bound here only stops a module that never becomes ready from hanging
/// the test; it does not stand in for a readiness signal.
const READINESS_TIMEOUT: Duration = Duration::from_secs(60);

/// Wait until `module_id` is registered (within `wait`) AND has declared
/// itself ready for new routes (within `READINESS_TIMEOUT` of registering),
/// which is the daemon's own admission signal for `route.open`.
///
/// Registration alone is not enough: the daemon registers engram when it
/// answers engram's HELLO, but engram then opens and migrates its managed
/// store before its frame loop reads anything. A route.open sent in that
/// window was relayed as a route.bind nobody read and, when the store work
/// outlasted the daemon's 12s bind budget on a loaded machine, failed as
/// `module_timeout`. Engram now registers as not ready and declares itself
/// ready once its frame loop runs; until then the daemon refuses route.open
/// as `module_warming`. A module that never declares readiness (the stub
/// modules some tests register) reads as ready from registration on.
pub(crate) async fn wait_for_registration(registry: &Registry, module_id: &str, wait: Duration) {
    let registered_by = Instant::now() + wait;
    while registry.get_module(module_id).unwrap().is_none() {
        assert!(
            Instant::now() < registered_by,
            "module {module_id} did not register within {wait:?}"
        );
        sleep(Duration::from_millis(20)).await;
    }
    let registered_at = Instant::now();
    loop {
        match registry.get_module(module_id).unwrap() {
            Some(registration) if registration.ready => return,
            registration => assert!(
                registered_at.elapsed() < READINESS_TIMEOUT,
                "module {module_id} registered but did not declare itself ready within \
                 {READINESS_TIMEOUT:?} (still registered: {})",
                registration.is_some()
            ),
        }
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

/// When each test daemon started listening and its temp directory, keyed by
/// its port, so a setup failure on a consumer stream can say how long after
/// daemon start it came and find that daemon's managed store.
type DaemonStarts = std::collections::HashMap<u16, (Instant, PathBuf)>;

fn daemon_starts() -> &'static std::sync::Mutex<DaemonStarts> {
    static STARTS: std::sync::OnceLock<std::sync::Mutex<DaemonStarts>> = std::sync::OnceLock::new();
    STARTS.get_or_init(Default::default)
}

fn daemon_of(stream: &TcpStream) -> Option<(Instant, PathBuf)> {
    let peer = stream.peer_addr().ok()?;
    daemon_starts()
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
        .get(&peer.port())
        .cloned()
}

fn since_daemon_start(stream: &TcpStream) -> String {
    match daemon_of(stream) {
        Some((started, _)) => format!("{:?}", started.elapsed()),
        None => "unknown (no daemon recorded for this stream)".to_owned(),
    }
}

fn unix_now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

/// When the engram module's managed store applied its schema migrations,
/// relative to `sent_unix` (when the refused request was sent), read from the
/// `applied_at_unix` column the store's migration runner stamps on each one.
/// The module opens and migrates its store after the daemon has registered
/// it and before its frame loop reads anything, so this says whether that
/// startup work was still running while the request waited.
fn store_migration_timeline(stream: &TcpStream, sent_unix: i64) -> String {
    let Some((_, temp_dir)) = daemon_of(stream) else {
        return "store: unknown daemon".to_owned();
    };
    let path = temp_dir
        .join("data/cortexkit")
        .join(MODULE_ID)
        .join("store.db");
    if !path.exists() {
        return format!("store: none at {}", path.display());
    }
    let read = || -> rusqlite::Result<(i64, Option<i64>, Option<i64>)> {
        let conn = rusqlite::Connection::open_with_flags(
            &path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )?;
        conn.busy_timeout(Duration::from_secs(2))?;
        conn.query_row(
            "SELECT COUNT(*), MIN(applied_at_unix), MAX(applied_at_unix) FROM cortexkit_schema_version",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
    };
    let now = unix_now_secs() - sent_unix;
    match read() {
        Ok((count, Some(first), Some(last))) => format!(
            "store: {count} migrations applied from {:+}s to {:+}s relative to the request \
             (now {now:+}s)",
            first - sent_unix,
            last - sent_unix,
        ),
        Ok(_) => format!("store: no migration applied yet (now {now:+}s after the request)"),
        // A store whose first migration has not committed yet may not even
        // have the version table.
        Err(error) => format!("store: unreadable at {}: {error}", path.display()),
    }
}

/// Return a control reply's JSON body, or panic naming what the daemon said
/// instead: the decoded subc `ErrorBody` (code, message, detail), the request
/// that was refused, and how long after daemon start the refusal came.
fn expect_control_response(
    stream: &TcpStream,
    frame: &subc_protocol::Frame,
    request: &str,
    context: impl FnOnce() -> String,
) -> Value {
    if frame.header.ty == FrameType::Response {
        return serde_json::from_slice(&frame.body).unwrap();
    }
    let elapsed = since_daemon_start(stream);
    let context = context();
    match serde_json::from_slice::<subc_protocol::ErrorBody>(&frame.body) {
        Ok(error) if frame.header.ty == FrameType::Error => panic!(
            "{request} refused {elapsed} after daemon start: code={} message={:?} detail={}; {context}",
            error.code,
            error.message,
            error
                .detail
                .map_or_else(|| "none".to_owned(), |detail| detail.to_string()),
        ),
        _ => panic!(
            "{request} answered with a {:?} frame {elapsed} after daemon start, not a Response: {}; {context}",
            frame.header.ty,
            String::from_utf8_lossy(&frame.body)
        ),
    }
}

async fn catalog_list(stream: &mut TcpStream, corr: u64) -> Vec<Value> {
    let frame = control_rpc(stream, corr, serde_json::json!({ "op": "catalog.list" })).await;
    let value = expect_control_response(stream, &frame, "catalog.list", String::new);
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
    let sent_unix = unix_now_secs();
    let frame = control_rpc(
        stream,
        corr,
        serde_json::json!({ "op": "route.open", "target": target, "identity": identity }),
    )
    .await;
    let value = expect_control_response(
        stream,
        &frame,
        &format!("route.open of the {MODULE_ID} management surface"),
        || store_migration_timeline(stream, sent_unix),
    );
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
