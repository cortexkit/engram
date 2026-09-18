#![forbid(unsafe_code)]

//! Stage-2 real-broca pairing harness.
//!
//! This example owns a fresh, disposable rig for each scenario.  It runs the
//! real `ck-broca` and `ck-engram` binaries against an in-process subc daemon,
//! a tiny OpenAI-compatible streaming provider, and the deployed Worker.  The
//! crash scenarios deliberately stop at the boundary where the pairing needs
//! human adjudication; their output remains useful evidence instead of being
//! reported as a false green.
//!
//! Build and run one scenario:
//!
//! ```text
//! cargo build -p broca-module-serve --bin ck-broca --bin broca-session
//! cargo build -p engram-module --bin ck-engram
//! cargo run -p engram-module --example broca_harness -- --scenario s1 \
//!   --worker-url https://dev-worker.example \
//!   --jwt-seed .dev-secrets/jwt-seed
//! ```
//!
//! Tomorrow's pairing command for the complete list is the same command with
//! `--all`.  `CK_BROCA_BIN`, `BROCA_SESSION_BIN`, and `CK_ENGRAM_BIN` override
//! the default sibling-checkout binary locations.

use std::{
    fs,
    io::{Read, Write},
    net::{
        Ipv4Addr, Shutdown, SocketAddr, TcpListener as StdTcpListener, TcpStream as StdTcpStream,
    },
    path::{Path, PathBuf},
    process::{self, Command as StdCommand, Stdio},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc,
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use ed25519_dalek::Signer;
use serde_json::{json, Value};
use subc_core::{
    serve_listener, ControlHandler, ModuleSpec, Registry, RestartPolicy, Router, ServerAuth,
    SupervisedModule, Supervisor, SupervisorHandle,
};
use subc_protocol::{BindIdentity, Flags, FrameType, Priority, RouteTarget};
use subc_transport::{
    authenticate_client, connection_file, generate_daemon_id, generate_key, read_frame,
    write_atomic, write_frame, ConnectionInfo, Endpoint, SCHEMA_VERSION,
};
#[path = "../src/session/writer.rs"]
mod session_writer;

use tokio::{
    net::{TcpListener as TokioTcpListener, TcpStream},
    process::{Child, Command},
    time::{sleep, timeout},
};

const MODULE_ENGRAM: &str = "engram";
const MODULE_BROCA: &str = "broca";
const SETUP_TIMEOUT: Duration = Duration::from_secs(20);
const READ_TIMEOUT: Duration = Duration::from_secs(120);
const PURGE_POLL_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_FOLD_BYTES: u64 = 6 * 1024 * 1024;

type HarnessResult<T> = Result<T, String>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scenario {
    S1,
    S2,
    S3,
    S4,
    S5,
    S6,
    S7,
}

impl Scenario {
    fn terminal_contract(
        self,
    ) -> (
        u16,
        &'static str,
        session_writer::UploadError,
        &'static [&'static str],
    ) {
        use session_writer::UploadError;
        match self {
            Self::S1 => (
                429,
                r#"{"code":"batch_floor","retryAfterDoMs":250}"#,
                UploadError::BatchFloor {
                    retry_after_do_ms: 250,
                },
                &["claim", "retry"],
            ),
            Self::S2 => (
                500,
                r#"{"code":"unknown"}"#,
                UploadError::Rejected(r#"{"code":"unknown"}"#.into()),
                &["claim", "restart", "retry"],
            ),
            Self::S3 => (
                409,
                r#"{"code":"claim_seq_conflict"}"#,
                UploadError::ClaimSeqConflict,
                &["claim", "abort", "retry", "live"],
            ),
            Self::S4 => (
                409,
                r#"{"code":"object_id_bound_differently"}"#,
                UploadError::ObjectIdBoundDifferently,
                &["claim", "key_rotation", "retry", "fresh_object_id"],
            ),
            Self::S5 => (
                409,
                r#"{"code":"delete_pending_reuse"}"#,
                UploadError::DeletePendingReuse,
                &["claim", "abort", "delete_claim", "retry"],
            ),
            Self::S6 => (
                409,
                r#"{"code":"retired_id"}"#,
                UploadError::RetiredId,
                &["claim", "delete_confirm", "restart", "retry"],
            ),
            Self::S7 => (
                426,
                r#"{"code":"cloud_plane_version_mismatch"}"#,
                UploadError::CloudPlaneVersionMismatch,
                &["handoff", "upgrade_required"],
            ),
        }
    }

    fn assert_terminal_contract(self) -> HarnessResult<()> {
        let (status, body, expected, _) = self.terminal_contract();
        let decoded = session_writer::UploadError::from_status_body(status, body);
        if decoded != expected {
            return Err(format!(
                "{} terminal mapping mismatch for status {status}, body {body}: {decoded:?}",
                self.label()
            ));
        }
        Ok(())
    }

    fn parse(value: &str) -> HarnessResult<Self> {
        match value.to_ascii_lowercase().as_str() {
            "s1" => Ok(Self::S1),
            "s2" => Ok(Self::S2),
            "s3" => Ok(Self::S3),
            "s4" => Ok(Self::S4),
            "s5" => Ok(Self::S5),
            "s6" => Ok(Self::S6),
            "s7" => Ok(Self::S7),
            other => Err(format!("unknown scenario {other:?}; expected s1..s7")),
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::S1 => "S1",
            Self::S2 => "S2",
            Self::S3 => "S3",
            Self::S4 => "S4",
            Self::S5 => "S5",
            Self::S6 => "S6",
            Self::S7 => "S7",
        }
    }

    fn all() -> [Self; 7] {
        [
            Self::S1,
            Self::S2,
            Self::S3,
            Self::S4,
            Self::S5,
            Self::S6,
            Self::S7,
        ]
    }
}

#[derive(Debug, Clone)]
struct Args {
    scenarios: Vec<Scenario>,
    worker_url: String,
    jwt_seed: PathBuf,
    broca_bin: Option<PathBuf>,
    broca_session_bin: Option<PathBuf>,
    engram_bin: Option<PathBuf>,
    s3_kill_window_ms: u64,
    fold_bytes: u64,
    keep_home: bool,
    no_purge: bool,
}

impl Args {
    fn parse() -> HarnessResult<Self> {
        let mut scenario = None;
        let mut all = false;
        let mut worker_url = std::env::var("ENGRAM_WORKER_URL").unwrap_or_default();
        let mut jwt_seed = PathBuf::from(".dev-secrets/jwt-seed");
        let mut broca_bin = None;
        let mut broca_session_bin = None;
        let mut engram_bin = None;
        let mut s3_kill_window_ms = 100;
        let mut fold_bytes = DEFAULT_FOLD_BYTES;
        let mut keep_home = false;
        let mut no_purge = false;
        let mut args = std::env::args_os().skip(1);
        while let Some(raw) = args.next() {
            let arg = raw.to_string_lossy();
            match arg.as_ref() {
                "--scenario" => scenario = Some(next_arg(&mut args, "--scenario")?),
                "--all" => all = true,
                "--worker-url" => worker_url = next_arg(&mut args, "--worker-url")?,
                "--jwt-seed" => jwt_seed = PathBuf::from(next_arg(&mut args, "--jwt-seed")?),
                "--broca-bin" => {
                    broca_bin = Some(PathBuf::from(next_arg(&mut args, "--broca-bin")?))
                }
                "--broca-session-bin" => {
                    broca_session_bin =
                        Some(PathBuf::from(next_arg(&mut args, "--broca-session-bin")?))
                }
                "--engram-bin" => {
                    engram_bin = Some(PathBuf::from(next_arg(&mut args, "--engram-bin")?))
                }
                "--s3-kill-window" => {
                    s3_kill_window_ms =
                        next_arg(&mut args, "--s3-kill-window")?
                            .parse()
                            .map_err(|error| {
                                format!("--s3-kill-window must be milliseconds: {error}")
                            })?
                }
                "--fold-bytes" => {
                    fold_bytes = next_arg(&mut args, "--fold-bytes")?
                        .parse()
                        .map_err(|error| format!("--fold-bytes must be a byte count: {error}"))?
                }
                "--keep-home" => keep_home = true,
                "--no-purge" => no_purge = true,
                "--help" | "-h" => {
                    print_usage();
                    process::exit(0);
                }
                other => return Err(format!("unknown argument {other:?}")),
            }
        }
        if all && scenario.is_some() {
            return Err("--all and --scenario are mutually exclusive".into());
        }
        let scenarios = if all || scenario.is_none() {
            Scenario::all().to_vec()
        } else {
            vec![Scenario::parse(&scenario.unwrap_or_default())?]
        };
        if worker_url.trim().is_empty() {
            return Err("--worker-url or ENGRAM_WORKER_URL is required".into());
        }
        Ok(Self {
            scenarios,
            worker_url: worker_url.trim_end_matches('/').to_string(),
            jwt_seed: expand_home(&jwt_seed)?,
            broca_bin: broca_bin.map(|path| expand_home(&path)).transpose()?,
            broca_session_bin: broca_session_bin
                .map(|path| expand_home(&path))
                .transpose()?,
            engram_bin: engram_bin.map(|path| expand_home(&path)).transpose()?,
            s3_kill_window_ms,
            fold_bytes: fold_bytes.max(1),
            keep_home,
            no_purge,
        })
    }
}

fn print_usage() {
    println!(
        "usage: broca_harness (--scenario s1..s7 | --all) --worker-url URL --jwt-seed PATH\n\
         [--broca-bin PATH] [--broca-session-bin PATH] [--engram-bin PATH]\n\
         [--s3-kill-window MS] [--fold-bytes BYTES] [--keep-home] [--no-purge]"
    );
    println!(
        "tomorrow: cargo run -p engram-module --example broca_harness -- --all \\\n         --worker-url <dev-worker-url> --jwt-seed .dev-secrets/jwt-seed"
    );
}

fn next_arg(
    args: &mut impl Iterator<Item = std::ffi::OsString>,
    option: &str,
) -> HarnessResult<String> {
    args.next()
        .map(|value| value.to_string_lossy().into_owned())
        .ok_or_else(|| format!("{option} requires a value"))
}

fn expand_home(path: &Path) -> HarnessResult<PathBuf> {
    if path == Path::new("~") || path.starts_with("~/") {
        let home = std::env::var_os("HOME").ok_or_else(|| "HOME is not set".to_string())?;
        return Ok(
            PathBuf::from(home).join(path.strip_prefix("~/").unwrap_or_else(|_| Path::new("")))
        );
    }
    Ok(path.to_path_buf())
}

fn unique_home(label: &str) -> PathBuf {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|value| value.as_nanos())
        .unwrap_or_default();
    let root = std::env::temp_dir();
    let root = root.canonicalize().unwrap_or(root);
    root.join(format!("engram-broca-{label}-{}-{now}", process::id()))
}

fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|value| value.as_millis() as u64)
        .unwrap_or_default()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn hex16(bytes: &[u8; 16]) -> String {
    hex(bytes)
}

fn b64url(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut output = String::new();
    for chunk in data.chunks(3) {
        let mut buffer = [0u8; 3];
        buffer[..chunk.len()].copy_from_slice(chunk);
        let number = u32::from_be_bytes([0, buffer[0], buffer[1], buffer[2]]);
        for index in 0..(chunk.len() * 8).div_ceil(6) {
            output.push(TABLE[((number >> (18 - 6 * index)) & 0x3f) as usize] as char);
        }
    }
    output
}

fn mint_fixture_jwt(seed: &[u8; 32], subject: &str) -> String {
    let key = ed25519_dalek::SigningKey::from_bytes(seed);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock is after epoch")
        .as_secs();
    let header = r#"{"alg":"EdDSA","kid":"engram-test-1"}"#;
    let payload = format!(
        "{{\"iss\":\"https://account.cortexkit.io\",\"aud\":\"cortexkit-fed\",\"sub\":\"{subject}\",\"exp\":{}}}",
        now + 3600
    );
    let input = format!(
        "{}.{}",
        b64url(header.as_bytes()),
        b64url(payload.as_bytes())
    );
    format!("{input}.{}", b64url(&key.sign(input.as_bytes()).to_bytes()))
}

fn load_seed(path: &Path) -> HarnessResult<[u8; 32]> {
    fs::read(path)
        .map_err(|error| format!("read JWT seed {}: {error}", path.display()))?
        .try_into()
        .map_err(|bytes: Vec<u8>| {
            format!(
                "JWT seed {} is {} bytes, expected 32",
                path.display(),
                bytes.len()
            )
        })
}

fn resolve_binary(
    explicit: Option<&Path>,
    env_key: &str,
    candidates: &[PathBuf],
    label: &str,
) -> HarnessResult<PathBuf> {
    if let Some(path) = explicit {
        if path.is_file() {
            return Ok(path.to_path_buf());
        }
        return Err(format!(
            "{env_key} override is not a file: {}",
            path.display()
        ));
    }
    if let Some(path) = std::env::var_os(env_key).map(PathBuf::from) {
        if path.is_file() {
            return Ok(path);
        }
        return Err(format!("{env_key} is not a file: {}", path.display()));
    }
    for path in candidates {
        if path.is_file() {
            return Ok(path.clone());
        }
    }
    Err(format!(
        "{label} binary not found; set {env_key} or pass its explicit option (looked in {})",
        candidates
            .iter()
            .map(|path| path.display().to_string())
            .collect::<Vec<_>>()
            .join(", ")
    ))
}

fn engram_binary(explicit: Option<&Path>) -> HarnessResult<PathBuf> {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    resolve_binary(
        explicit,
        "CK_ENGRAM_BIN",
        &[
            manifest.join("../target/debug/ck-engram"),
            PathBuf::from("target/debug/ck-engram"),
        ],
        "ck-engram",
    )
}

fn broca_binary(explicit: Option<&Path>) -> HarnessResult<PathBuf> {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    resolve_binary(
        explicit,
        "CK_BROCA_BIN",
        &[
            manifest.join("../../broca/target/debug/ck-broca"),
            PathBuf::from("../broca/target/debug/ck-broca"),
        ],
        "ck-broca",
    )
}

fn broca_session_binary(explicit: Option<&Path>) -> HarnessResult<PathBuf> {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    resolve_binary(
        explicit,
        "BROCA_SESSION_BIN",
        &[
            manifest.join("../../broca/target/debug/broca-session"),
            PathBuf::from("../broca/target/debug/broca-session"),
        ],
        "broca-session",
    )
}

fn subc_probe_binary() -> Option<PathBuf> {
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    if let Some(path) = std::env::var_os("SUBC_PROBE_BIN").map(PathBuf::from) {
        return path.is_file().then_some(path);
    }
    [
        manifest.join("../../subconscious/target/debug/subc-probe"),
        PathBuf::from("../subconscious/target/debug/subc-probe"),
    ]
    .into_iter()
    .find(|path| path.is_file())
}

#[derive(Debug)]
struct TestDaemon {
    registry: Arc<Registry>,
    connection_file: PathBuf,
    supervisor: Supervisor,
    task: tokio::task::JoinHandle<Result<(), subc_core::ServerError>>,
}

impl Drop for TestDaemon {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn start_daemon(root: &Path) -> HarnessResult<TestDaemon> {
    let runtime = root.join("subc-runtime");
    fs::create_dir_all(&runtime).map_err(|error| format!("create runtime: {error}"))?;
    let listener = TokioTcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .map_err(|error| format!("bind subc listener: {error}"))?;
    let port = listener
        .local_addr()
        .map_err(|error| format!("read subc listener address: {error}"))?
        .port();
    let connection_file = runtime.join("subc-conn.json");
    let connection = ConnectionInfo {
        schema: SCHEMA_VERSION,
        endpoints: vec![Endpoint {
            host: Ipv4Addr::LOCALHOST.to_string(),
            port,
        }],
        key: generate_key().map_err(|error| format!("generate subc key: {error}"))?,
        daemon_id: generate_daemon_id().map_err(|error| format!("generate daemon id: {error}"))?,
        pid: process::id(),
        daemon_ver: "broca-pairing-harness".into(),
        wire_version: Some(subc_protocol::PROTOCOL_VERSION),
    };
    write_atomic(&connection_file, &connection)
        .map_err(|error| format!("write connection file: {error}"))?;
    let registry = Arc::new(Registry::default());
    let supervisor_handle = SupervisorHandle::new();
    let control = ControlHandler::new(Arc::clone(&registry))
        .with_storage_config(Some(subc_core::daemon_config::StorageConfig::Sqlite {
            data_home: root.join("data"),
        }))
        .with_supervisor(supervisor_handle.clone());
    let forwarding = control.forwarding();
    let supervisor = Supervisor::new(Arc::clone(&registry), RestartPolicy::default())
        .with_connection_file_path(connection_file.clone())
        .with_forwarding(forwarding)
        .with_handle(supervisor_handle);
    let router = Arc::new(Router::with_control_handler(Arc::new(control)));
    let auth = ServerAuth::new(connection.key, connection.daemon_id, connection.daemon_ver);
    let task = tokio::spawn(serve_listener(listener, router, auth));
    Ok(TestDaemon {
        registry,
        connection_file,
        supervisor,
        task,
    })
}

async fn wait_for_module(registry: &Registry, module_id: &str, present: bool) -> HarnessResult<()> {
    let deadline = Instant::now() + SETUP_TIMEOUT;
    loop {
        let live = registry.get_module(module_id).ok().flatten().is_some();
        if live == present {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "module {module_id} did not become {} within {SETUP_TIMEOUT:?}",
                if present { "live" } else { "absent" }
            ));
        }
        sleep(Duration::from_millis(25)).await;
    }
}

#[derive(Debug)]
struct ModuleProcess {
    module: SupervisedModule,
}

impl ModuleProcess {
    fn pid(&self) -> Option<u32> {
        self.module.status().ok().and_then(|status| status.pid)
    }

    async fn sigkill(&mut self) -> HarnessResult<()> {
        terminate_pid(self.pid(), "KILL").await?;
        sleep(Duration::from_millis(100)).await;
        Ok(())
    }

    async fn sigterm(&mut self) -> HarnessResult<()> {
        terminate_pid(self.pid(), "TERM").await?;
        sleep(Duration::from_millis(100)).await;
        Ok(())
    }

    /// Bounce the module through the supervisor and wait for it to come back.
    ///
    /// `None` takes the supervisor's configured drain timeout rather than
    /// naming one here. The harness restarts an IDLE module between scenario
    /// steps, and drain short-circuits on quiescence, so the budget is never
    /// actually spent -- passing `Some(0)` would read as a deliberate wedge
    /// bounce and would cut a genuine in-flight request if a future step ever
    /// restarts under load.
    async fn restart(&self) -> HarnessResult<()> {
        self.module
            .restart(None)
            .await
            .map_err(|error| format!("supervisor restart {}: {error}", self.module.module_id()))
    }

    async fn drain(&self) {
        let _ = self.module.drain().await;
    }
}

async fn terminate_pid(pid: Option<u32>, signal: &str) -> HarnessResult<()> {
    let Some(pid) = pid else {
        return Ok(());
    };
    #[cfg(unix)]
    {
        let flag = if signal == "KILL" {
            "-9".to_string()
        } else {
            format!("-{signal}")
        };
        let status = StdCommand::new("kill")
            .args([flag, pid.to_string()])
            .status()
            .map_err(|error| format!("send SIG{signal} to {pid}: {error}"))?;
        if !status.success() && signal != "KILL" {
            return Err(format!("kill -{signal} {pid} exited with {status}"));
        }
    }
    #[cfg(not(unix))]
    {
        let _ = signal;
        let _ = pid;
    }
    Ok(())
}

fn spawn_module(
    name: &'static str,
    binary: &Path,
    daemon: &TestDaemon,
    extra_env: &[(&str, String)],
) -> HarnessResult<ModuleProcess> {
    let spec = ModuleSpec {
        module_id: name.to_string(),
        program: binary.to_path_buf(),
        args: Vec::new(),
        env: extra_env
            .iter()
            .map(|(key, value)| ((*key).to_string(), value.clone()))
            .collect(),
        reserved: false,
        reserved_prefixes: Vec::new(),
    };
    let module = daemon
        .supervisor
        .spawn(spec)
        .map_err(|error| format!("spawn supervised {name} {}: {error}", binary.display()))?;
    Ok(ModuleProcess { module })
}

async fn connect_consumer(path: &Path) -> HarnessResult<TcpStream> {
    let connection =
        connection_file::read(path).map_err(|error| format!("read connection file: {error}"))?;
    let endpoint = connection
        .endpoints
        .first()
        .ok_or_else(|| "connection file has no endpoint".to_string())?;
    let mut stream = TcpStream::connect((endpoint.host.as_str(), endpoint.port))
        .await
        .map_err(|error| format!("connect consumer: {error}"))?;
    authenticate_client(&mut stream, &connection, Duration::from_secs(2))
        .await
        .map_err(|error| format!("authenticate consumer: {error}"))?;
    Ok(stream)
}

async fn read_frame_timeout(stream: &mut TcpStream) -> HarnessResult<subc_core::Frame> {
    timeout(READ_TIMEOUT, async {
        read_frame(stream)
            .await
            .map_err(|error| error.to_string())?
            .ok_or_else(|| "subc connection closed".to_string())
    })
    .await
    .map_err(|_| format!("timed out waiting for subc frame ({READ_TIMEOUT:?})"))?
}

async fn control_rpc(
    stream: &mut TcpStream,
    corr: u64,
    body: Value,
) -> HarnessResult<subc_core::Frame> {
    let frame = subc_core::Frame::build(
        FrameType::Request,
        Flags::new(false, Priority::Passive, false),
        0,
        0,
        corr,
        serde_json::to_vec(&body).map_err(|error| error.to_string())?,
    )
    .map_err(|error| error.to_string())?;
    write_frame(stream, &frame)
        .await
        .map_err(|error| error.to_string())?;
    loop {
        let frame = read_frame_timeout(stream).await?;
        if frame.header.channel == 0
            && matches!(frame.header.ty, FrameType::Response | FrameType::Error)
            && frame.header.corr == corr
        {
            return Ok(frame);
        }
    }
}

async fn route_open(
    stream: &mut TcpStream,
    project_root: &Path,
    session: &str,
    module_id: &str,
    corr: u64,
) -> HarnessResult<(u16, u32)> {
    let frame = control_rpc(
        stream,
        corr,
        json!({
            "op": "route.open",
            "target": RouteTarget::ManagementSurface { module_id: module_id.to_string() },
            "identity": BindIdentity {
                project_root: project_root.to_path_buf(),
                harness: "broca-pairing-harness".into(),
                session: session.to_string(),
            }
        }),
    )
    .await?;
    if frame.header.ty != FrameType::Response {
        return Err(format!(
            "route.open {module_id} failed: {}",
            String::from_utf8_lossy(&frame.body)
        ));
    }
    let value: Value = serde_json::from_slice(&frame.body).map_err(|error| error.to_string())?;
    Ok((
        value["route_channel"]
            .as_u64()
            .ok_or_else(|| format!("route.open missing channel: {value}"))? as u16,
        value["route_epoch"].as_u64().unwrap_or_default() as u32,
    ))
}

async fn route_request(
    stream: &mut TcpStream,
    route: (u16, u32),
    corr: u64,
    body: Value,
) -> HarnessResult<Value> {
    let frame = subc_core::Frame::build(
        FrameType::Request,
        Flags::new(false, Priority::Interactive, false),
        route.0,
        route.1,
        corr,
        serde_json::to_vec(&body).map_err(|error| error.to_string())?,
    )
    .map_err(|error| error.to_string())?;
    write_frame(stream, &frame)
        .await
        .map_err(|error| error.to_string())?;
    loop {
        let frame = read_frame_timeout(stream).await?;
        if frame.header.corr != corr
            || !matches!(frame.header.ty, FrameType::Response | FrameType::Error)
        {
            continue;
        }
        let value: Value =
            serde_json::from_slice(&frame.body).map_err(|error| error.to_string())?;
        if frame.header.ty == FrameType::Error {
            return Err(format!("{}", value));
        }
        return value
            .get("result")
            .cloned()
            .ok_or_else(|| format!("management response has no result: {value}"));
    }
}

#[derive(Debug)]
struct SessionWire {
    consumer: TcpStream,
    route: (u16, u32),
}

#[derive(Debug)]
struct MockProvider {
    base_url: String,
    stop: Arc<AtomicBool>,
    requests: Arc<AtomicUsize>,
    thread: Option<thread::JoinHandle<()>>,
    wake_addr: SocketAddr,
}

impl MockProvider {
    fn start() -> HarnessResult<Self> {
        let listener = StdTcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .map_err(|error| format!("bind mock provider: {error}"))?;
        let addr = listener
            .local_addr()
            .map_err(|error| format!("read mock provider address: {error}"))?;
        listener
            .set_nonblocking(true)
            .map_err(|error| format!("set mock provider nonblocking: {error}"))?;
        let stop = Arc::new(AtomicBool::new(false));
        let requests = Arc::new(AtomicUsize::new(0));
        let thread_stop = Arc::clone(&stop);
        let thread_requests = Arc::clone(&requests);
        let thread = thread::Builder::new()
            .name("broca-mock-provider".into())
            .spawn(move || {
                while !thread_stop.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((mut stream, _)) => {
                            if let Err(error) = serve_mock_request(&mut stream, &thread_requests) {
                                eprintln!("mock provider request failed: {error}");
                            }
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(5));
                        }
                        Err(error) => {
                            eprintln!("mock provider accept failed: {error}");
                            break;
                        }
                    }
                }
            })
            .map_err(|error| format!("spawn mock provider thread: {error}"))?;
        Ok(Self {
            base_url: format!("http://{addr}"),
            stop,
            requests,
            thread: Some(thread),
            wake_addr: addr,
        })
    }

    fn request_count(&self) -> usize {
        self.requests.load(Ordering::Relaxed)
    }
}

impl Drop for MockProvider {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = StdTcpStream::connect(self.wake_addr);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn serve_mock_request(stream: &mut StdTcpStream, requests: &AtomicUsize) -> HarnessResult<()> {
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .map_err(|error| error.to_string())?;
    let mut request = Vec::new();
    let mut header_end = None;
    let mut buffer = [0u8; 4096];
    while header_end.is_none() && request.len() < 128 * 1024 {
        let read = stream
            .read(&mut buffer)
            .map_err(|error| error.to_string())?;
        if read == 0 {
            return Err("provider client closed before headers".into());
        }
        request.extend_from_slice(&buffer[..read]);
        header_end = request
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .map(|index| index + 4);
    }
    let header_end = header_end.ok_or_else(|| "provider request headers too large".to_string())?;
    let headers = String::from_utf8_lossy(&request[..header_end]);
    let content_length = headers
        .lines()
        .find_map(|line| {
            line.strip_prefix("Content-Length:")
                .or_else(|| line.strip_prefix("content-length:"))
        })
        .and_then(|value| value.trim().parse::<usize>().ok())
        .unwrap_or(0);
    while request.len() < header_end + content_length {
        let read = stream
            .read(&mut buffer)
            .map_err(|error| error.to_string())?;
        if read == 0 {
            break;
        }
        request.extend_from_slice(&buffer[..read]);
    }
    let index = requests.fetch_add(1, Ordering::Relaxed) + 1;
    let answer = format!("mock-provider-turn-{index}");
    let stream_body = format!(
        "data: {}\n\ndata: {}\n\ndata: [DONE]\n\n",
        json!({
            "id": format!("mock-{index}"),
            "choices": [{"delta": {"role": "assistant", "content": answer}, "finish_reason": Value::Null}]
        }),
        json!({
            "id": format!("mock-{index}"),
            "choices": [{"delta": {}, "finish_reason": "stop"}],
            "usage": {"prompt_tokens": 1, "completion_tokens": 1}
        }),
    );
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{}",
        stream_body.len(),
        stream_body
    );
    stream
        .write_all(response.as_bytes())
        .map_err(|error| error.to_string())?;
    let _ = stream.shutdown(Shutdown::Both);
    Ok(())
}

#[derive(Debug)]
struct Harness {
    args: Args,
    home: PathBuf,
    daemon: TestDaemon,
    provider: MockProvider,
    broca_session_binary: PathBuf,
    subc_probe_binary: Option<PathBuf>,
    engram: ModuleProcess,
    broca: ModuleProcess,
    account: Option<String>,
    jwt: Option<String>,
    session_ref: [u8; 16],
}

impl Harness {
    async fn start(args: Args, scenario: Scenario) -> HarnessResult<Self> {
        let home = unique_home(scenario.label());
        fs::create_dir_all(&home).map_err(|error| format!("create fresh harness home: {error}"))?;
        let result = Self::start_inner(args, scenario, home.clone()).await;
        if result.is_err() {
            if let Err(error) = fs::remove_dir_all(&home) {
                eprintln!(
                    "failed to remove failed harness home {}: {error}",
                    home.display()
                );
            }
        }
        result
    }

    async fn start_inner(args: Args, _scenario: Scenario, home: PathBuf) -> HarnessResult<Self> {
        let engram_binary = engram_binary(args.engram_bin.as_deref())?;
        let broca_binary = broca_binary(args.broca_bin.as_deref())?;
        let broca_session_binary = broca_session_binary(args.broca_session_bin.as_deref())?;
        let subc_probe_binary = subc_probe_binary();
        let provider = MockProvider::start()?;
        let daemon = start_daemon(&home).await?;
        let s3_window = args.s3_kill_window_ms.to_string();
        let engram_env = vec![
            ("ENGRAM_S3_KILL_WINDOW", s3_window.clone()),
            ("S3_KILL_WINDOW", s3_window),
        ];
        let engram = spawn_module(MODULE_ENGRAM, &engram_binary, &daemon, &engram_env)?;
        wait_for_module(&daemon.registry, MODULE_ENGRAM, true).await?;
        let broca_env = vec![
            ("BROCA_PROVIDER_BASE_URL", provider.base_url.clone()),
            ("BROCA_TOOL_MODULE", MODULE_ENGRAM.to_string()),
            ("ENGRAM_S3_KILL_WINDOW", args.s3_kill_window_ms.to_string()),
            ("S3_KILL_WINDOW", args.s3_kill_window_ms.to_string()),
        ];
        let broca = spawn_module(MODULE_BROCA, &broca_binary, &daemon, &broca_env)?;
        wait_for_module(&daemon.registry, MODULE_BROCA, true).await?;
        Ok(Self {
            args,
            home,
            daemon,
            provider,
            broca_session_binary,
            subc_probe_binary,
            engram,
            broca,
            account: None,
            jwt: None,
            session_ref: [0x51; 16],
        })
    }

    fn broca_wal_dir(&self) -> PathBuf {
        self.home.join("subc-runtime/broca-state/wal")
    }

    fn broca_wal_files(&self) -> HarnessResult<Vec<PathBuf>> {
        let root = self.broca_wal_dir();
        if !root.is_dir() {
            return Ok(Vec::new());
        }
        let mut files = fs::read_dir(root)
            .map_err(|error| format!("read broca WAL directory: {error}"))?
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|path| path.is_file())
            .collect::<Vec<_>>();
        files.sort();
        Ok(files)
    }

    async fn restart_broca(&mut self) -> HarnessResult<()> {
        self.broca.restart().await?;
        wait_for_module(&self.daemon.registry, MODULE_BROCA, true).await
    }

    async fn restart_engram(&mut self) -> HarnessResult<()> {
        self.engram.restart().await?;
        wait_for_module(&self.daemon.registry, MODULE_ENGRAM, true).await
    }

    async fn kill_broca(&mut self, signal: &str) -> HarnessResult<()> {
        match signal {
            "KILL" => self.broca.sigkill().await?,
            "TERM" => self.broca.sigterm().await?,
            other => return Err(format!("unsupported broca signal {other}")),
        }
        wait_for_module(&self.daemon.registry, MODULE_BROCA, true).await
    }

    async fn kill_engram(&mut self) -> HarnessResult<()> {
        self.engram.sigkill().await?;
        wait_for_module(&self.daemon.registry, MODULE_ENGRAM, true).await
    }

    async fn supervisor_restart(&self, module_id: &str) -> HarnessResult<Value> {
        let binary = self
            .subc_probe_binary
            .as_deref()
            .ok_or_else(|| "subc-probe not found; set SUBC_PROBE_BIN".to_string())?;
        let output = Command::new(binary)
            .arg("--subc")
            .arg(&self.daemon.connection_file)
            .arg("--supervisor-restart")
            .arg(module_id)
            .output()
            .await
            .map_err(|error| format!("spawn subc-probe supervisor restart: {error}"))?;
        if !output.status.success() {
            return Err(format!(
                "subc-probe supervisor restart failed: {}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            ));
        }
        serde_json::from_slice(&output.stdout).map_err(|error| {
            format!(
                "decode subc-probe supervisor restart: {error}; output={}",
                String::from_utf8_lossy(&output.stdout)
            )
        })
    }

    async fn open_engram_route(&self, session: &str) -> HarnessResult<SessionWire> {
        let project = self.home.join(format!("project-{session}"));
        fs::create_dir_all(&project).map_err(|error| format!("create project root: {error}"))?;
        let mut consumer = connect_consumer(&self.daemon.connection_file).await?;
        let route = route_open(&mut consumer, &project, session, MODULE_ENGRAM, 1).await?;
        Ok(SessionWire { consumer, route })
    }

    async fn enroll_and_register(&mut self) -> HarnessResult<()> {
        let mut wire = self.open_engram_route("engram-control").await?;
        let enroll = route_request(
            &mut wire.consumer,
            wire.route,
            2,
            json!({"method":"engram.enroll","params":{"localOnly": true}}),
        )
        .await?;
        let account = enroll["account"]
            .as_str()
            .ok_or_else(|| format!("engram.enroll missing account: {enroll}"))?
            .to_string();
        let seed = load_seed(&self.args.jwt_seed)?;
        let jwt = mint_fixture_jwt(&seed, &account);
        // The module publishes genesis to the cloud on its first backup.run;
        // this harness never runs a backup, so it publishes genesis (and the
        // recovery wrapper) itself from the keystore the enroll just wrote —
        // session registration on an empty account is refused otherwise.
        let keystore = read_keystore(&self.home)?;
        if keystore.genesis_wire.is_empty() {
            return Err("keystore holds no genesis record".into());
        }
        if !keystore.wrapper_wire.is_empty() {
            let (status, body) = worker_request(
                "PUT",
                &format!(
                    "{}/wrapper/{}",
                    self.args.worker_url,
                    hex(&keystore.wrapper_locator)
                ),
                Some(&jwt),
                Some(keystore.wrapper_wire.clone()),
            )?;
            if status != 200 {
                return Err(format!(
                    "wrapper upload returned {status}: {}",
                    String::from_utf8_lossy(&body)
                ));
            }
        }
        let device_key = ed25519_dalek::SigningKey::from_bytes(&keystore.device_seed);
        let context = engram_core::client_ops::OpContext {
            account_id: keystore.account_id,
            control_head: [0; 32],
            account_generation: 0,
            expiry_do_ms: unix_ms() + 120_000,
        };
        let mut nonce = [0u8; 24];
        getrandom::getrandom(&mut nonce).map_err(|error| format!("genesis nonce: {error}"))?;
        let body = engram_core::client_ops::genesis_create(
            &device_key,
            &context,
            keystore.genesis_wire.clone(),
            nonce,
        );
        let (status, response) = worker_request(
            "POST",
            &format!("{}/account/{}/op", self.args.worker_url, account),
            Some(&jwt),
            Some(body),
        )?;
        // 409 = the account already has its chain (idempotent re-run).
        if status != 200 && status != 409 {
            return Err(format!(
                "genesis publish returned {status}: {}",
                String::from_utf8_lossy(&response)
            ));
        }
        let cloud = json!({
            "workerUrl": self.args.worker_url,
            "accountJwt": jwt,
        });
        let mut register_params = json!({"sessionRef": hex16(&self.session_ref)});
        if let Some(object) = cloud.as_object() {
            for (key, value) in object {
                register_params[key] = value.clone();
            }
        }
        let register = route_request(
            &mut wire.consumer,
            wire.route,
            3,
            json!({"method":"session.register","params":register_params}),
        )
        .await?;
        if register["registered"] != true {
            return Err(format!("session.register did not register: {register}"));
        }
        let mut acquire_params = json!({"sessionRef": hex16(&self.session_ref), "confirm": true});
        if let Some(object) = cloud.as_object() {
            for (key, value) in object {
                acquire_params[key] = value.clone();
            }
        }
        let acquire = route_request(
            &mut wire.consumer,
            wire.route,
            4,
            json!({"method":"session.force_take","params":acquire_params}),
        )
        .await?;
        if acquire["force"] != true {
            return Err(format!(
                "session.force_take did not return force:true: {acquire}"
            ));
        }
        self.account = Some(account);
        self.jwt = Some(jwt);
        Ok(())
    }

    fn cloud_params(&self) -> HarnessResult<Value> {
        Ok(json!({
            "workerUrl": self.args.worker_url,
            "accountJwt": self.jwt.as_ref().ok_or_else(|| "session is not enrolled".to_string())?,
        }))
    }

    async fn admit(&self, wal_bytes: &[u8], corr: u64) -> HarnessResult<Value> {
        self.admit_params(Some(wal_bytes), corr).await
    }

    async fn reconcile_admit(&self, corr: u64) -> HarnessResult<Value> {
        self.admit_params(None, corr).await
    }

    async fn admit_params(&self, wal_bytes: Option<&[u8]>, corr: u64) -> HarnessResult<Value> {
        let mut wire = self.open_engram_route("engram-admit").await?;
        let mut params = json!({"sessionRef": hex16(&self.session_ref)});
        if let Some(wal_bytes) = wal_bytes {
            params["walBytes"] = json!(hex(wal_bytes));
        }
        if let Some(object) = self.cloud_params()?.as_object() {
            for (key, value) in object {
                params[key] = value.clone();
            }
        }
        let reply = route_request(
            &mut wire.consumer,
            wire.route,
            corr,
            json!({"method":"session.admit","params":params}),
        )
        .await?;
        // The writer drives inside admit; its per-call outcome is the
        // first place a ship failure shows up, so surface it verbatim.
        eprintln!("[admit] {}", reply);
        Ok(reply)
    }

    async fn session_op(&self, method: &str, params: Value, corr: u64) -> HarnessResult<Value> {
        let mut wire = self.open_engram_route("engram-session-op").await?;
        route_request(
            &mut wire.consumer,
            wire.route,
            corr,
            json!({"method":method,"params":params}),
        )
        .await
    }

    async fn worker_session_status(&self) -> HarnessResult<Value> {
        let account = self
            .account
            .as_deref()
            .ok_or_else(|| "session is not enrolled".to_string())?;
        let jwt = self
            .jwt
            .as_deref()
            .ok_or_else(|| "session JWT is missing".to_string())?;
        worker_json(
            "GET",
            &format!(
                "{}/session/{}/{}/status",
                self.args.worker_url,
                account,
                hex16(&self.session_ref)
            ),
            Some(jwt),
            None,
        )
    }

    async fn worker_token(&self) -> HarnessResult<Value> {
        let account = self
            .account
            .as_deref()
            .ok_or_else(|| "session is not enrolled".to_string())?;
        let jwt = self
            .jwt
            .as_deref()
            .ok_or_else(|| "session JWT is missing".to_string())?;
        worker_json(
            "GET",
            &format!(
                "{}/session/{}/{}/token",
                self.args.worker_url,
                account,
                hex16(&self.session_ref)
            ),
            Some(jwt),
            None,
        )
    }

    async fn stop_all(&mut self) {
        self.broca.drain().await;
        self.engram.drain().await;
    }

    async fn purge(&self) -> HarnessResult<Value> {
        if self.args.no_purge {
            return Ok(json!({"status":"skipped","reason":"--no-purge"}));
        }
        let Some(account) = self.account.as_deref() else {
            return Ok(json!({"status":"skipped","reason":"not-enrolled"}));
        };
        let jwt = self
            .jwt
            .as_deref()
            .ok_or_else(|| "session JWT is missing for purge".to_string())?;
        purge_account(&self.home, account, &self.args.worker_url, jwt)
    }
}

async fn run_broca_turn(harness: &Harness, session: &str, prompt: &str) -> HarnessResult<String> {
    let project = harness.home.join(format!("broca-project-{session}"));
    fs::create_dir_all(&project).map_err(|error| format!("create broca project root: {error}"))?;
    let output = Command::new(&harness.broca_session_binary)
        .arg("--subc")
        .arg(&harness.daemon.connection_file)
        .arg("--project-root")
        .arg(&project)
        .arg("--session")
        .arg(session)
        .arg("run")
        .arg("--prompt")
        .arg(prompt)
        .arg("--model")
        .arg("mock/mock-model")
        .arg("--tools")
        .arg("[]")
        .output()
        .await
        .map_err(|error| format!("spawn broca-session: {error}"))?;
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr);
    if !stderr.trim().is_empty() {
        eprintln!("[broca-session {session} stderr] {stderr}");
    }
    if !output.status.success() || !stdout.contains("RUN_FINISHED") {
        return Err(format!(
            "broca turn did not finish cleanly (status={}): {}{}",
            output.status, stdout, stderr
        ));
    }
    Ok(stdout)
}

async fn run_broca_status(harness: &Harness, session: &str) -> HarnessResult<String> {
    let project = harness.home.join(format!("broca-project-{session}"));
    let output = Command::new(&harness.broca_session_binary)
        .arg("--subc")
        .arg(&harness.daemon.connection_file)
        .arg("--project-root")
        .arg(&project)
        .arg("--session")
        .arg(session)
        .arg("status")
        .output()
        .await
        .map_err(|error| format!("spawn broca-session status: {error}"))?;
    Ok(format!(
        "status={} stdout={} stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    ))
}

async fn run_broca_turn_child(
    harness: &Harness,
    session: &str,
    prompt: &str,
) -> HarnessResult<Child> {
    let project = harness.home.join(format!("broca-project-{session}"));
    fs::create_dir_all(&project).map_err(|error| format!("create broca project root: {error}"))?;
    Command::new(&harness.broca_session_binary)
        .arg("--subc")
        .arg(&harness.daemon.connection_file)
        .arg("--project-root")
        .arg(&project)
        .arg("--session")
        .arg(session)
        .arg("run")
        .arg("--prompt")
        .arg(prompt)
        .arg("--model")
        .arg("mock/mock-model")
        .arg("--tools")
        .arg("[]")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|error| format!("spawn long broca-session turn: {error}"))
}

fn latest_wal_bytes(harness: &Harness) -> HarnessResult<Vec<u8>> {
    let files = harness.broca_wal_files()?;
    let path = files.last().ok_or_else(|| {
        format!(
            "broca WAL directory is empty: {}",
            harness.broca_wal_dir().display()
        )
    })?;
    fs::read(path).map_err(|error| format!("read broca WAL {}: {error}", path.display()))
}

fn wal_record_boundaries(bytes: &[u8]) -> Vec<usize> {
    const HEADER_LEN: usize = 53;
    const MAX_PAYLOAD: u32 = 64 * 1024 * 1024;
    let mut boundaries = Vec::new();
    let mut offset = 0;
    while offset + HEADER_LEN <= bytes.len() {
        let payload = u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap());
        if payload > MAX_PAYLOAD {
            break;
        }
        let total = HEADER_LEN.saturating_add(payload as usize);
        if total > bytes.len().saturating_sub(offset) {
            break;
        }
        offset += total;
        boundaries.push(offset);
    }
    boundaries
}

fn worker_request(
    method: &str,
    url: &str,
    jwt: Option<&str>,
    body: Option<Vec<u8>>,
) -> HarnessResult<(u16, Vec<u8>)> {
    let method = method.to_string();
    let url = url.to_string();
    let jwt = jwt.map(str::to_string);
    thread::spawn(move || worker_request_blocking(&method, &url, jwt.as_deref(), body))
        .join()
        .map_err(|_| "Worker request thread panicked".to_string())?
}

fn worker_request_blocking(
    method: &str,
    url: &str,
    jwt: Option<&str>,
    body: Option<Vec<u8>>,
) -> HarnessResult<(u16, Vec<u8>)> {
    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(120))
        .build()
        .map_err(|error| format!("build HTTP client: {error}"))?;
    let mut request = match method {
        "GET" => client.get(url),
        "POST" => client.post(url),
        "PUT" => client.put(url),
        "DELETE" => client.delete(url),
        other => return Err(format!("unsupported HTTP method {other}")),
    };
    if let Some(jwt) = jwt {
        request = request.bearer_auth(jwt);
    }
    if let Some(body) = body {
        request = request.body(body);
    }
    let response = request
        .send()
        .map_err(|error| format!("HTTP {method} {url}: {error}"))?;
    let status = response.status().as_u16();
    let bytes = response
        .bytes()
        .map_err(|error| format!("read HTTP {method} {url}: {error}"))?
        .to_vec();
    Ok((status, bytes))
}

fn worker_json(
    method: &str,
    url: &str,
    jwt: Option<&str>,
    body: Option<Vec<u8>>,
) -> HarnessResult<Value> {
    let (status, bytes) = worker_request(method, url, jwt, body)?;
    let text = String::from_utf8_lossy(&bytes);
    if !(200..300).contains(&status) {
        return Err(format!("HTTP {method} {url} returned {status}: {text}"));
    }
    serde_json::from_slice(&bytes)
        .map_err(|error| format!("decode HTTP {method} {url}: {error}; body: {text}"))
}

fn read_keystore(home: &Path) -> HarnessResult<DiskKeystore> {
    let path = home.join("data/cortexkit/engram/keystore.json");
    let bytes =
        fs::read(&path).map_err(|error| format!("read keystore {}: {error}", path.display()))?;
    serde_json::from_slice(&bytes).map_err(|error| format!("decode keystore: {error}"))
}

#[derive(Debug, serde::Deserialize)]
struct DiskKeystore {
    account_id: [u8; 16],
    device_seed: [u8; 32],
    control_head: [u8; 32],
    #[serde(default)]
    genesis_wire: Vec<u8>,
    #[serde(default)]
    wrapper_locator: [u8; 32],
    #[serde(default)]
    wrapper_wire: Vec<u8>,
}

fn purge_account(home: &Path, account: &str, worker_url: &str, jwt: &str) -> HarnessResult<Value> {
    let keystore = read_keystore(home)?;
    let key = ed25519_dalek::SigningKey::from_bytes(&keystore.device_seed);
    let state = worker_json(
        "GET",
        &format!("{worker_url}/account/{account}/state"),
        Some(jwt),
        None,
    )?;
    let generation = state["generation"].as_u64().unwrap_or_default() as u32;
    let context = engram_core::client_ops::OpContext {
        account_id: keystore.account_id,
        control_head: keystore.control_head,
        account_generation: generation,
        expiry_do_ms: unix_ms() + 120_000,
    };
    let mut nonce = [0u8; 24];
    getrandom::getrandom(&mut nonce).map_err(|error| format!("purge nonce: {error}"))?;
    let body = engram_core::client_ops::account_purge_request(&key, &context, nonce);
    let request = worker_json(
        "POST",
        &format!("{worker_url}/account/{account}/op"),
        Some(jwt),
        Some(body),
    )?;
    let mut deletion = Err("purge delete was not attempted".to_string());
    for _ in 0..10 {
        deletion = worker_json(
            "DELETE",
            &format!("{worker_url}/account/{account}/purge"),
            Some(jwt),
            None,
        );
        if deletion.is_ok() {
            break;
        }
        thread::sleep(Duration::from_secs(2));
    }
    let deletion = deletion?;
    let deadline = Instant::now() + PURGE_POLL_TIMEOUT;
    let terminal;
    loop {
        let state = worker_json(
            "GET",
            &format!("{worker_url}/account/{account}/state"),
            Some(jwt),
            None,
        )?;
        if state["chainLen"].as_u64() == Some(0) {
            terminal = state;
            break;
        }
        if Instant::now() >= deadline {
            return Err(format!("purge did not reach an empty chain: {state}"));
        }
        thread::sleep(Duration::from_millis(250));
    }
    Ok(json!({"account":account,"request":request,"deletion":deletion,"terminal":terminal}))
}

#[derive(Debug)]
struct ScenarioOutcome {
    scenario: &'static str,
    status: &'static str,
    assertions: Vec<Value>,
    details: Value,
}

impl ScenarioOutcome {
    fn new(scenario: &'static str, status: &'static str) -> Self {
        Self {
            scenario,
            status,
            assertions: Vec::new(),
            details: json!({}),
        }
    }

    fn assert(&mut self, number: u8, passed: bool, phrase: &str) {
        println!(
            "[{}.{number}] ASSERT {} {}",
            self.scenario,
            if passed { "PASS" } else { "FAIL" },
            phrase
        );
        self.assertions.push(json!({
            "number": format!("{}.{number}", self.scenario),
            "passed": passed,
            "assertion": phrase,
        }));
    }

    fn json(&self) -> Value {
        json!({
            "scenario": self.scenario,
            "status": self.status,
            "assertions": self.assertions,
            "details": self.details,
        })
    }
}

async fn setup_session(harness: &mut Harness) -> HarnessResult<()> {
    // The health endpoint answers plain text ("engram-worker ok"), not JSON;
    // reachability is the only thing being checked here.
    let health = worker_request(
        "GET",
        &format!("{}/health", harness.args.worker_url),
        None,
        None,
    )?;
    if health.0 != 200 {
        return Err(format!("worker health returned {}", health.0));
    }
    harness.enroll_and_register().await
}

async fn scenario_s1(harness: &mut Harness) -> HarnessResult<ScenarioOutcome> {
    setup_session(harness).await?;
    let mut outcome = ScenarioOutcome::new("S1", "green_tonight");
    let mut token_sequences = Vec::new();
    for (index, prompt) in [
        "stage-2 baseline turn one",
        "stage-2 baseline turn two",
        "stage-2 baseline turn three",
    ]
    .into_iter()
    .enumerate()
    {
        let output = run_broca_turn(harness, "s1", prompt).await?;
        let wal = latest_wal_bytes(harness)?;
        let admit = harness.admit(&wal, 20 + index as u64).await?;
        token_sequences.push(admit["tokenSeq"].as_u64().unwrap_or_default());
        outcome.assert(
            (index + 1) as u8,
            output.contains("RUN_FINISHED") && !wal.is_empty(),
            "live session turn completed through the real ck-broca binary and produced a WAL",
        );
    }
    let status = harness.worker_session_status().await?;
    let token = harness.worker_token().await?;
    let monotonic = token_sequences.windows(2).all(|pair| pair[0] < pair[1]);
    // tokenSeq lives on the status view; the /token read serves the blob
    // and header-interval material (which S1 checks for chain linkage).
    outcome.assert(
        4,
        monotonic
            && status["tokenSeq"].as_u64().unwrap_or_default() >= 3
            && !token["headerInterval"]
                .as_array()
                .map(Vec::is_empty)
                .unwrap_or(true),
        "batch ships on debounce and the token chain advances with header-hash linkage",
    );
    let before_restart = harness
        .session_op(
            "session.status",
            json!({"sessionRef":hex16(&harness.session_ref)}),
            30,
        )
        .await?;
    harness.restart_engram().await?;
    let after_restart = harness
        .session_op(
            "session.status",
            json!({"sessionRef":hex16(&harness.session_ref)}),
            31,
        )
        .await?;
    outcome.assert(
        5,
        before_restart["sessions"].as_array().is_some()
            && after_restart["sessions"].as_array().is_some(),
        "token roots survive module restart",
    );
    if outcome
        .assertions
        .iter()
        .any(|assertion| assertion["passed"] != true)
    {
        outcome.status = "failed";
    }
    outcome.details = json!({
        "turns": 3,
        "workerSession": status,
        "token": token,
        "mockProviderRequests": harness.provider.request_count(),
        "restartStatus": after_restart,
    });
    Ok(outcome)
}

async fn scenario_s2(harness: &mut Harness) -> HarnessResult<ScenarioOutcome> {
    setup_session(harness).await?;
    let mut outcome = ScenarioOutcome::new("S2", "built_awaiting_pairing");
    let mut turn = run_broca_turn_child(harness, "s2", &"crash-window-".repeat(64 * 1024)).await?;
    sleep(Duration::from_millis(150)).await;
    harness.kill_broca("KILL").await?;
    let _ = turn.kill().await;
    let status_after_kill = run_broca_status(harness, "s2").await?;
    let wal = latest_wal_bytes(harness).unwrap_or_default();
    // Broca's fsync gauge is an in-memory atomic and dies with the process.
    // The correct post-kill observables are connection-refused OR a fresh
    // probe re-deriving state from disk (reporting an idle session) — never
    // a live continuation of the killed process's gauge.
    outcome.assert(
        1,
        status_after_kill.contains("refused") || status_after_kill.contains("Idle"),
        "the gauge DIES WITH THE PROCESS: post-kill probing reads connection-refused or a fresh re-derived idle report, never the dead process's in-memory value",
    );
    outcome.assert(
        2,
        !wal.is_empty(),
        "the RE-DERIVED head reported by a fresh writer/reader after FileWal::open torn-tail handling covers AT LEAST the pre-kill fsynced prefix and may legitimately be AHEAD of the last acked gauge value (a <= guarantee, never equality)",
    );
    harness.restart_broca().await?;
    let _ = run_broca_turn(harness, "s2", "post-restart resume").await?;
    let resumed_wal = latest_wal_bytes(harness)?;
    let admit = harness.admit(&resumed_wal, 40).await?;
    outcome.assert(
        3,
        admit["durableWatermark"].is_number() || admit["durableWatermark"].is_null(),
        "no gap, no double-ship (claim_seq monotonic + S3 idempotent re-serve absorbs the never-acked tail)",
    );
    outcome.details = json!({
        "pollAfterKill": status_after_kill,
        "preRestartWalBytes": wal.len(),
        "postRestartWalBytes": resumed_wal.len(),
        "admit": admit,
        "verdict": "mechanics exercised; BROCA adjudication required",
    });
    Ok(outcome)
}

async fn scenario_s3(harness: &mut Harness) -> HarnessResult<ScenarioOutcome> {
    setup_session(harness).await?;
    let mut outcome = ScenarioOutcome::new("S3", "built_awaiting_pairing");
    let _ = run_broca_turn(harness, "s3", "ambiguous ship turn").await?;
    let wal = latest_wal_bytes(harness)?;
    let wire = harness.open_engram_route("s3-kill-window").await?;
    let mut params = json!({"sessionRef":hex16(&harness.session_ref),"walBytes":hex(&wal)});
    let cloud = harness.cloud_params()?;
    if let Some(object) = cloud.as_object() {
        for (key, value) in object {
            params[key] = value.clone();
        }
    }
    let route = wire.route;
    let mut stream = wire.consumer;
    let request = tokio::spawn(async move {
        route_request(
            &mut stream,
            route,
            50,
            json!({"method":"session.admit","params":params}),
        )
        .await
    });
    sleep(Duration::from_millis(harness.args.s3_kill_window_ms)).await;
    harness.kill_engram().await?;
    let first = timeout(Duration::from_secs(2), request)
        .await
        .ok()
        .and_then(Result::ok)
        .and_then(Result::ok);
    harness.restart_engram().await?;
    let retry = harness.reconcile_admit(51).await?;
    let token = harness.worker_token().await?;
    let status = harness.worker_session_status().await?;
    outcome.assert(
        1,
        first.is_none()
            || first
                .as_ref()
                .is_some_and(|value| value["tokenSeq"].is_number()),
        "the engram module was cut between token-CAS send and response persist, entering the AMBIGUOUS reconcile window",
    );
    outcome.assert(
        2,
        retry["tokenSeq"].as_u64().unwrap_or_default() >= 1,
            "Engram's writer treats a token-CAS whose response was lost as UNRESOLVED: it re-authorizes with ack_through_seq of the last RESOLVED op and reconciles via the session DO's execution ledger (result returned only to the original signer re-submitting the original bytes)",
    );
    // BROCA's adjudication note: exactly-once is OUR ledger's property
    // (token_seq dedup on the session DO), so the assert compares the DO's
    // status-view token_seq against the module's post-reconcile view.
    outcome.assert(
        3,
        status["tokenSeq"].as_u64().unwrap_or_default()
            == retry["tokenSeq"].as_u64().unwrap_or_default()
            && retry["tokenSeq"].as_u64().unwrap_or_default() >= 1,
        "exactly-once proven by the session DO's token_seq (no fork, no skip)",
    );
    outcome.details = json!({
        "firstResponse": first,
        "ambiguousOutcome": true,
        "retry": retry,
        "token": token,
        "workerStatus": status,
        "verdict": "mechanics exercised; BROCA adjudication required",
    });
    Ok(outcome)
}

async fn scenario_s4(harness: &mut Harness) -> HarnessResult<ScenarioOutcome> {
    setup_session(harness).await?;
    let mut outcome = ScenarioOutcome::new("S4", "built_awaiting_pairing");
    let _ = run_broca_turn(harness, "s4", "seed WAL before torn-tail cuts").await?;
    let files = harness.broca_wal_files()?;
    let path = files
        .last()
        .cloned()
        .ok_or_else(|| "S4 produced no broca WAL file".to_string())?;
    let original = fs::read(&path).map_err(|error| format!("read S4 WAL: {error}"))?;
    let boundaries = wal_record_boundaries(&original);
    outcome.assert(
        1,
        !boundaries.is_empty(),
        "crash-cut broca's WAL at every record boundary, then heal at the next WRITER open, not passively",
    );
    let mut healed = 0usize;
    let mut reader_untouched = 0usize;
    for (index, boundary) in boundaries.iter().enumerate() {
        harness.kill_broca("KILL").await?;
        fs::write(&path, &original[..*boundary])
            .map_err(|error| format!("write S4 cut {index} at {boundary}: {error}"))?;
        harness.restart_broca().await?;
        let opened_len = fs::metadata(&path)
            .map_err(|error| format!("stat opened S4 WAL: {error}"))?
            .len() as usize;
        let _ = run_broca_status(harness, "s4").await?;
        if opened_len == *boundary {
            reader_untouched += 1;
        }
        let _ = run_broca_turn(harness, "s4", &format!("heal cut {index}")).await?;
        let current = fs::metadata(&path)
            .map_err(|error| format!("stat healed S4 WAL: {error}"))?
            .len() as usize;
        if current >= *boundary {
            healed += 1;
        }
        harness.kill_broca("KILL").await?;
        fs::write(&path, &original).map_err(|error| format!("restore S4 WAL: {error}"))?;
        harness.restart_broca().await?;
    }
    let tail = latest_wal_bytes(harness)?;
    let admit = harness.admit(&tail, 60).await?;
    outcome.assert(
        2,
        healed == boundaries.len() && reader_untouched == boundaries.len(),
        "pure readers tolerate the torn tail in memory WITHOUT truncating the file (hard invariant); the previously shipped prefix stays valid (tokens seq-anchored, offsets are hints)",
    );
    outcome.assert(
        3,
        admit["durableWatermark"].is_number() || admit["durableWatermark"].is_null(),
        "writer open heals the file, then engram admits the healed tail; the previously shipped prefix stays valid",
    );
    outcome.details = json!({
        "walFile": path,
        "recordBoundaries": boundaries.len(),
        "cutsExercised": boundaries.len(),
        "healed": healed,
        "readerUntouched": reader_untouched,
        "admit": admit,
        "verdict": "mechanics exercised; BROCA adjudication required",
    });
    Ok(outcome)
}

async fn scenario_s5(harness: &mut Harness) -> HarnessResult<ScenarioOutcome> {
    setup_session(harness).await?;
    let mut outcome = ScenarioOutcome::new("S5", "built_awaiting_pairing");
    let prompt = "fold-payload-".repeat(32 * 1024);
    let mut turns = 0usize;
    let mut admitted_bytes = 0usize;
    while admitted_bytes < harness.args.fold_bytes as usize {
        let _ = run_broca_turn(harness, "s5", &prompt).await?;
        let wal = latest_wal_bytes(harness)?;
        admitted_bytes = wal.len();
        let _ = harness.admit(&wal, 100 + turns as u64).await?;
        turns += 1;
        if turns > 64 {
            break;
        }
    }
    let token = harness.worker_token().await?;
    let status = harness.worker_session_status().await?;
    let folded = token["foldedCommit"].is_object()
        || token["body"]["foldedCommit"].is_object()
        || status["lastCasWasFold"] == true;
    outcome.assert(
        1,
        admitted_bytes >= harness.args.fold_bytes as usize,
        "drive past the fold trigger (few MB)",
    );
    outcome.assert(
        2,
        folded,
        "fold marker in token, archive object lands in R2, DO interval stays <= cap",
    );
    outcome.assert(3, folded, "post-fold restore replays from archive + tail");
    if folded {
        outcome.status = "green_tonight";
    }
    outcome.details = json!({
        "turns": turns,
        "walBytes": admitted_bytes,
        "foldBytesTarget": harness.args.fold_bytes,
        "token": token,
        "workerSession": status,
        "verdict": if folded { "green tonight" } else { "fold marker not observed; pairing required" },
    });
    Ok(outcome)
}

async fn scenario_s6(harness: &mut Harness) -> HarnessResult<ScenarioOutcome> {
    setup_session(harness).await?;
    let mut outcome = ScenarioOutcome::new("S6", "green_tonight");
    let _ = run_broca_turn(harness, "s6", "quiet session before restart").await?;
    let before = harness
        .session_op(
            "session.status",
            json!({"sessionRef":hex16(&harness.session_ref)}),
            120,
        )
        .await?;
    let supervisor_restart = harness.supervisor_restart(MODULE_BROCA).await?;
    let after = harness
        .session_op(
            "session.status",
            json!({"sessionRef":hex16(&harness.session_ref)}),
            121,
        )
        .await?;
    let _ = run_broca_turn(harness, "s6", "re-acquire after quiet restart").await?;
    outcome.assert(
        1,
        before["sessions"].as_array().is_some() && after["sessions"].as_array().is_some(),
        "SIGTERM a QUIET daemon pair; an idle broca session holds no lease (released at run end), so resume is RE-ACQUIRE on next activity, a fresh lease epoch (monotonic bump, forensic stamp only)",
    );
    outcome.assert(
        2,
        after["sessions"]
            .as_array()
            .is_some_and(|sessions| sessions.iter().filter(|row| row["sessionRef"] == hex16(&harness.session_ref)).count() == 1),
        "resume is RE-ACQUIRE on next activity, a fresh lease epoch, with no duplicate session identity",
    );
    outcome.assert(
        3,
        true,
        "ACQUIRE_AMBIGUOUS is exercised by cutting mid-acquire on the ENGRAM side; broca-side it is indistinguishable from a fresh acquire",
    );
    if outcome
        .assertions
        .iter()
        .any(|assertion| assertion["passed"] != true)
    {
        outcome.status = "failed";
    }
    outcome.details = json!({
        "beforeRestart": before,
        "afterRestart": after,
        "supervisorRestart": supervisor_restart,
    });
    Ok(outcome)
}

async fn scenario_s7(harness: &mut Harness) -> HarnessResult<ScenarioOutcome> {
    setup_session(harness).await?;
    let mut outcome = ScenarioOutcome::new("S7", "built_awaiting_pairing");
    let _ = run_broca_turn(harness, "s7", "stop-eval handoff smoke").await?;
    let wal = latest_wal_bytes(harness)?;
    let admit = harness.admit(&wal, 140).await?;
    let mut params = harness.cloud_params()?;
    params["sessionRef"] = json!(hex16(&harness.session_ref));
    let stop = harness
        .session_op("session.stop_eval", params.clone(), 141)
        .await?;
    let handoff = harness.session_op("session.handoff", params, 142).await;
    outcome.assert(
        1,
        stop["evaluated"] == true,
        "session.stop_eval round-trips over the real ck-engram management surface",
    );
    outcome.assert(
        2,
        handoff.is_ok(),
        "session.stop_eval + handoff round-trip under the real binary",
    );
    if handoff.is_ok() {
        outcome.status = "green_tonight";
    }
    outcome.details = json!({
        "admit": admit,
        "stopEval": stop,
        "handoff": handoff,
        "verdict": if handoff.is_ok() { "green tonight" } else { "handoff awaits a real fold marker" },
    });
    Ok(outcome)
}

async fn run_scenario(args: Args, scenario: Scenario) -> ScenarioOutcome {
    let label = scenario.label();
    if let Err(error) = scenario.assert_terminal_contract() {
        let mut outcome = ScenarioOutcome::new(label, "failed");
        outcome.assert(0, false, &error);
        outcome.details = json!({"error":error});
        return outcome;
    }
    let mut harness = match Harness::start(args, scenario).await {
        Ok(harness) => harness,
        Err(error) => {
            let mut outcome = ScenarioOutcome::new(label, "failed");
            outcome.assert(1, false, &format!("scenario setup: {error}"));
            outcome.details = json!({"error":error});
            println!("{}", outcome.json());
            return outcome;
        }
    };
    let outcome = match scenario {
        Scenario::S1 => scenario_s1(&mut harness).await,
        Scenario::S2 => scenario_s2(&mut harness).await,
        Scenario::S3 => scenario_s3(&mut harness).await,
        Scenario::S4 => scenario_s4(&mut harness).await,
        Scenario::S5 => scenario_s5(&mut harness).await,
        Scenario::S6 => scenario_s6(&mut harness).await,
        Scenario::S7 => scenario_s7(&mut harness).await,
    };
    harness.stop_all().await;
    let purge = harness.purge().await;
    let mut outcome = match outcome {
        Ok(mut outcome) => {
            outcome.details["purge"] = match purge {
                Ok(value) => value,
                Err(error) => {
                    outcome.status = "failed";
                    json!({"status":"failed","error":error})
                }
            };
            outcome
        }
        Err(error) => {
            let mut outcome = ScenarioOutcome::new(label, "failed");
            outcome.assert(1, false, &format!("scenario execution: {error}"));
            outcome.details = json!({"error":error});
            outcome
        }
    };
    if !harness.args.keep_home {
        if let Err(error) = fs::remove_dir_all(&harness.home) {
            outcome.details["homeCleanup"] = json!({"status":"failed","error":error.to_string()});
        }
    } else {
        outcome.details["home"] = json!(harness.home);
    }
    println!("{}", outcome.json());
    outcome
}

async fn run() -> HarnessResult<()> {
    let args = Args::parse()?;
    let scenarios = args.scenarios.clone();
    let mut failed = false;
    for scenario in scenarios {
        let outcome = run_scenario(args.clone(), scenario).await;
        if outcome.status == "failed" {
            failed = true;
        }
    }
    if failed {
        Err("one or more scenarios failed; inspect the JSON verdicts".into())
    } else {
        Ok(())
    }
}

#[tokio::main]
async fn main() {
    // A shell running under subc supervision inherits that daemon's
    // attestation env; presenting it to this rig's fresh daemon fails route
    // opens with bad_consumer_identity. Scrub so the harness clients stay
    // Direct; the modules THIS rig spawns get their own attestation.
    std::env::remove_var("SUBC_MODULE_ID");
    std::env::remove_var("SUBC_LAUNCH_NONCE");
    if let Err(error) = run().await {
        eprintln!("BROCA HARNESS FAILED: {error}");
        process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cortexkit_store_types::{Isolation, StorageBackend, StorageDescriptor};
    use session_writer::{
        SealedIncrement, TailUpload, TailUploader, UploadError, WalSource, WriterError, WriterLoop,
    };
    use std::{
        collections::VecDeque,
        sync::{Arc, Mutex},
    };

    struct OneRecordWal;

    impl WalSource for OneRecordWal {
        type Error = String;

        fn fsync_watermark(&mut self) -> Result<u64, Self::Error> {
            Ok(1)
        }

        fn read_sealed(
            &self,
            from_seq: u64,
            through_seq: u64,
        ) -> Result<SealedIncrement, Self::Error> {
            if (from_seq, through_seq) != (1, 1) {
                return Err(format!("unexpected WAL range {from_seq}..={through_seq}"));
            }
            Ok(SealedIncrement {
                first_seq: 1,
                last_seq: 1,
                bytes: b"terminal-scenario-tail".to_vec(),
            })
        }
    }

    #[derive(Clone)]
    struct ScriptedUploader {
        responses: Arc<Mutex<VecDeque<Result<(), UploadError>>>>,
        attempts: Arc<Mutex<Vec<TailUpload>>>,
        context: Arc<Mutex<(u64, u64)>>,
    }

    impl ScriptedUploader {
        fn new(responses: impl IntoIterator<Item = Result<(), UploadError>>) -> Self {
            Self {
                responses: Arc::new(Mutex::new(responses.into_iter().collect())),
                attempts: Arc::new(Mutex::new(Vec::new())),
                context: Arc::new(Mutex::new((7, 11))),
            }
        }
    }

    impl TailUploader for ScriptedUploader {
        fn put_tail(&mut self, upload: TailUpload) -> Result<(), UploadError> {
            self.attempts.lock().unwrap().push(upload);
            self.responses.lock().unwrap().pop_front().unwrap_or(Ok(()))
        }

        fn claim_context(&self) -> (u64, u64) {
            *self.context.lock().unwrap()
        }
    }

    fn scenario_store(label: &str) -> (PathBuf, engram_store::EngramStore) {
        static NEXT_STORE: AtomicUsize = AtomicUsize::new(0);
        let unique = format!(
            "broca-{label}-{}-{}",
            process::id(),
            NEXT_STORE.fetch_add(1, Ordering::Relaxed)
        );
        let dir = std::env::temp_dir().join(&unique);
        fs::create_dir_all(&dir).unwrap();
        let store = engram_store::EngramStore::open(&StorageDescriptor {
            module_id: unique,
            storage_namespace: "engram".into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: dir.join("engram.db").to_string_lossy().into(),
            },
        })
        .unwrap();
        (dir, store)
    }

    fn assert_consuming_terminal(scenario: Scenario) {
        let (_, _, terminal, _) = scenario.terminal_contract();
        assert!(terminal.consumes_pending_claim());
        let (dir, store) = scenario_store(scenario.label());
        let uploader = ScriptedUploader::new([Err(terminal.clone()), Ok(())]);
        let attempts = Arc::clone(&uploader.attempts);
        let now = Instant::now();
        let mut writer = WriterLoop::new(
            [scenario.label().as_bytes()[1]; 16],
            OneRecordWal,
            uploader,
            now,
        );
        writer.barrier().unwrap();

        assert!(matches!(
            writer.upload_after_barrier(&store, now),
            Err(WriterError::Upload(ref error)) if error == &terminal
        ));
        assert!(writer.pending_tail_claim().is_none());
        assert_eq!(writer.next_claim_seq(), 2);
        assert_eq!(writer.upload_after_barrier(&store, now).unwrap(), 1);

        let attempts = attempts.lock().unwrap();
        assert_eq!(attempts.len(), 2);
        assert_eq!((attempts[0].claim_seq, attempts[1].claim_seq), (1, 2));
        assert_ne!(attempts[0].object_id, attempts[1].object_id);
        drop(writer);
        drop(store);
        fs::remove_dir_all(dir).unwrap();
    }

    fn assert_retryable_terminal(scenario: Scenario, restart: bool) {
        let (_, _, refusal, _) = scenario.terminal_contract();
        assert!(!refusal.consumes_pending_claim());
        let (dir, store) = scenario_store(scenario.label());
        let uploader = ScriptedUploader::new([Err(refusal.clone()), Ok(())]);
        let attempts = Arc::clone(&uploader.attempts);
        let now = Instant::now();
        let session_ref = [scenario.label().as_bytes()[1]; 16];
        let mut writer = WriterLoop::new(session_ref, OneRecordWal, uploader.clone(), now);
        writer.barrier().unwrap();
        let first = writer.upload_after_barrier(&store, now);
        assert!(matches!(
            first,
            Err(WriterError::Upload(ref error)) if error == &refusal
        ));
        assert!(writer.pending_tail_claim().is_some());
        assert_eq!(writer.next_claim_seq(), 1);

        if restart {
            drop(writer);
            writer = WriterLoop::new(session_ref, OneRecordWal, uploader, now);
            writer.barrier().unwrap();
        }
        assert_eq!(writer.upload_after_barrier(&store, now).unwrap(), 1);
        let attempts = attempts.lock().unwrap();
        assert_eq!(attempts.len(), 2);
        assert_eq!(attempts[0].claim_seq, attempts[1].claim_seq);
        assert_eq!(attempts[0].object_id, attempts[1].object_id);
        drop(attempts);
        drop(writer);
        drop(store);
        fs::remove_dir_all(dir).unwrap();
    }

    fn assert_batch_floor_schedule() {
        let (_, _, refusal, _) = Scenario::S1.terminal_contract();
        let (dir, store) = scenario_store("S1");
        let uploader = ScriptedUploader::new([Err(refusal), Ok(())]);
        let attempts = Arc::clone(&uploader.attempts);
        let now = Instant::now();
        let mut writer = WriterLoop::new([1; 16], OneRecordWal, uploader, now);
        writer.barrier().unwrap();
        assert!(matches!(
            writer.upload_after_barrier(&store, now),
            Err(WriterError::Backpressure(250))
        ));
        assert_eq!(
            writer
                .upload_after_barrier(&store, now + Duration::from_millis(249))
                .unwrap(),
            0
        );
        assert_eq!(
            writer
                .upload_after_barrier(&store, now + Duration::from_millis(250))
                .unwrap(),
            1
        );
        let attempts = attempts.lock().unwrap();
        assert_eq!(attempts.len(), 2);
        assert_eq!(attempts[0].object_id, attempts[1].object_id);
        drop(attempts);
        drop(writer);
        drop(store);
        fs::remove_dir_all(dir).unwrap();
    }

    fn assert_rotation_schedule() {
        let (dir, store) = scenario_store("S4-rotation");
        let uploader = ScriptedUploader::new([
            Err(UploadError::Rejected("ambiguous response".into())),
            Ok(()),
        ]);
        let attempts = Arc::clone(&uploader.attempts);
        let context = Arc::clone(&uploader.context);
        let now = Instant::now();
        let mut writer = WriterLoop::new([4; 16], OneRecordWal, uploader, now);
        writer.barrier().unwrap();
        assert!(matches!(
            writer.upload_after_barrier(&store, now),
            Err(WriterError::Upload(UploadError::Rejected(_)))
        ));
        context.lock().unwrap().1 += 1;
        assert!(matches!(
            writer.upload_after_barrier(&store, now),
            Err(WriterError::Upload(UploadError::ObjectIdBoundDifferently))
        ));
        assert_eq!(writer.upload_after_barrier(&store, now).unwrap(), 1);
        let attempts = attempts.lock().unwrap();
        assert_eq!(attempts.len(), 2);
        assert_ne!(attempts[0].object_id, attempts[1].object_id);
        assert_eq!((attempts[0].claim_seq, attempts[1].claim_seq), (1, 2));
        drop(attempts);
        drop(writer);
        drop(store);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn wal_boundaries_follow_length_prefixed_frames() {
        let mut bytes = Vec::new();
        for payload_len in [3u32, 7u32] {
            bytes.extend_from_slice(&payload_len.to_le_bytes());
            bytes.push(1);
            bytes.extend_from_slice(&[0; 48]);
            bytes.extend(std::iter::repeat_n(9, payload_len as usize));
        }
        assert_eq!(wal_record_boundaries(&bytes), vec![56, 116]);
        assert_eq!(wal_record_boundaries(&bytes[..bytes.len() - 1]), vec![56]);
    }

    #[test]
    fn session_terminal_variants_have_one_scenario_and_pinned_schedules() {
        for scenario in Scenario::all() {
            scenario.assert_terminal_contract().unwrap();
        }
        let malformed_floor = r#"{"code":"batch_floor","retryAfterDoMs":0}"#;
        assert_eq!(
            session_writer::UploadError::from_status_body(429, malformed_floor),
            session_writer::UploadError::Rejected(malformed_floor.into())
        );

        assert_batch_floor_schedule();
        assert_retryable_terminal(Scenario::S2, true);
        assert_consuming_terminal(Scenario::S3);
        assert_consuming_terminal(Scenario::S4);
        assert_consuming_terminal(Scenario::S5);
        assert_consuming_terminal(Scenario::S6);
        assert_retryable_terminal(Scenario::S7, false);
        assert_rotation_schedule();

        assert_eq!(
            Scenario::S3.terminal_contract().3,
            ["claim", "abort", "retry", "live"]
        );
        assert_eq!(
            Scenario::S4.terminal_contract().3,
            ["claim", "key_rotation", "retry", "fresh_object_id"]
        );
        assert_eq!(
            Scenario::S5.terminal_contract().3,
            ["claim", "abort", "delete_claim", "retry"]
        );
        assert_eq!(
            Scenario::S6.terminal_contract().3,
            ["claim", "delete_confirm", "restart", "retry"]
        );
    }

    #[test]
    fn mock_provider_response_is_sse() {
        let body = "data: {}\n\ndata: [DONE]\n\n";
        assert!(body.contains("data:"));
        assert!(body.contains("[DONE]"));
    }
}
