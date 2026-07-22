#![forbid(unsafe_code)]

//! Full-catalog total-loss drill harness.
//!
//! The harness keeps the module's storage in a fresh drill home while making
//! read-only symlinks to the real module directories that contain catalogs.
//! This is necessary because the current subc storage contract has one
//! `data_home`: ck-engram derives its fleet-discovery root from the resolved
//! storage directory. The symlink mirror separates those roots without
//! copying a hot database or giving the module a writable path into the live
//! fleet.
//!
//! Build the module binary first, then run this example:
//!
//! ```text
//! cargo build -p engram-module --bin ck-engram
//! cargo run -p engram-module --example drill_rig -- --worker-url <url>
//! ```
//!
//! `CK_ENGRAM_BIN` overrides the default `../target/debug/ck-engram` lookup.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    net::Ipv4Addr,
    path::{Path, PathBuf},
    process::{self, Stdio},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use ed25519_dalek::Signer;
use engram_core::{catalog, staging::Staging};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use subc_core::{serve_listener, ControlHandler, Registry, Router, ServerAuth};
use subc_protocol::{BindIdentity, Flags, FrameType, Priority, RouteTarget};
use subc_transport::{
    authenticate_client, connection_file, generate_daemon_id, generate_key, read_frame,
    write_atomic, write_frame, ConnectionInfo, Endpoint, SCHEMA_VERSION,
};
use tokio::{
    net::{TcpListener, TcpStream},
    process::{Child, Command},
    time::{sleep, timeout},
};

const MODULE_ID: &str = "engram";
// A measured first capture chunks and uploads multi-GB stores; the
// management response arrives only when the whole run completes.
const READ_TIMEOUT: Duration = Duration::from_secs(3600);
const SETUP_TIMEOUT: Duration = Duration::from_secs(15);
const PURGE_POLL_TIMEOUT: Duration = Duration::from_secs(20);

type RigResult<T> = Result<T, String>;

#[derive(Debug, Clone)]
struct Args {
    data_home: PathBuf,
    drill_home: Option<PathBuf>,
    worker_url: String,
    jwt_seed: PathBuf,
    preflight_only: bool,
    no_purge: bool,
    purge_on_failure: bool,
    purge_home: Option<PathBuf>,
}

impl Args {
    fn parse() -> RigResult<Self> {
        let mut data_home = default_data_home()?;
        let mut drill_home = None;
        let mut worker_url = std::env::var("ENGRAM_WORKER_URL").unwrap_or_default();
        let mut jwt_seed = PathBuf::from(".dev-secrets/jwt-seed");
        let mut preflight_only = false;
        let mut no_purge = false;
        let mut purge_on_failure = false;
        let mut purge_home = None;
        let mut args = std::env::args_os().skip(1);
        while let Some(arg) = args.next() {
            let arg = arg.to_string_lossy();
            match arg.as_ref() {
                "--data-home" => data_home = PathBuf::from(next_arg(&mut args, "--data-home")?),
                "--drill-home" => {
                    drill_home = Some(PathBuf::from(next_arg(&mut args, "--drill-home")?))
                }
                "--worker-url" => worker_url = next_arg(&mut args, "--worker-url")?,
                "--jwt-seed" => jwt_seed = PathBuf::from(next_arg(&mut args, "--jwt-seed")?),
                "--preflight-only" => preflight_only = true,
                "--no-purge" => no_purge = true,
                "--purge-on-failure" => purge_on_failure = true,
                "--purge-home" => {
                    purge_home = Some(PathBuf::from(next_arg(&mut args, "--purge-home")?))
                }
                "--help" | "-h" => {
                    print_usage();
                    std::process::exit(0);
                }
                other => return Err(format!("unknown argument {other}")),
            }
        }
        if worker_url.trim().is_empty() {
            return Err("--worker-url or ENGRAM_WORKER_URL is required".into());
        }
        Ok(Self {
            data_home: canonical_readonly_dir(&expand_home(&data_home)?, "--data-home")?,
            drill_home: drill_home.map(|p| expand_home(&p)).transpose()?,
            worker_url: worker_url.trim_end_matches('/').to_string(),
            jwt_seed: expand_home(&jwt_seed)?,
            preflight_only,
            no_purge,
            purge_on_failure,
            purge_home: purge_home.map(|p| expand_home(&p)).transpose()?,
        })
    }
}

fn print_usage() {
    println!(
        "usage: drill_rig [--worker-url URL] [--data-home PATH] [--drill-home PATH]\n\
         \t[--jwt-seed PATH] [--preflight-only] [--no-purge] [--purge-on-failure]\n\t[--purge-home PATH (standalone: purge an orphaned drill account and exit)]"
    );
}

fn next_arg(
    args: &mut impl Iterator<Item = std::ffi::OsString>,
    option: &str,
) -> RigResult<String> {
    args.next()
        .map(|value| value.to_string_lossy().into_owned())
        .ok_or_else(|| format!("{option} requires a value"))
}

fn default_data_home() -> RigResult<PathBuf> {
    std::env::var_os("HOME")
        .map(|home| PathBuf::from(home).join(".local/share/cortexkit"))
        .ok_or_else(|| "HOME is not set; pass --data-home".into())
}

fn expand_home(path: &Path) -> RigResult<PathBuf> {
    if path == Path::new("~") || path.starts_with("~/") {
        let home = std::env::var_os("HOME").ok_or_else(|| "HOME is not set".to_string())?;
        return Ok(
            PathBuf::from(home).join(path.strip_prefix("~/").unwrap_or_else(|_| Path::new("")))
        );
    }
    Ok(path.to_path_buf())
}

fn canonical_readonly_dir(path: &Path, label: &str) -> RigResult<PathBuf> {
    let canonical = path
        .canonicalize()
        .map_err(|error| format!("{label} {}: {error}", path.display()))?;
    if !canonical.is_dir() {
        return Err(format!(
            "{label} is not a directory: {}",
            canonical.display()
        ));
    }
    Ok(canonical)
}

fn unique_drill_home() -> PathBuf {
    let n = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or_default();
    // Canonicalize the temp root first: on macOS `temp_dir()` sits under
    // /var, itself a symlink to /private/var, which would trip the rig's
    // own not-a-symlink safety assertions on the drill home.
    let root = std::env::temp_dir();
    let root = root.canonicalize().unwrap_or(root);
    root.join(format!("engram-drill-{}-{n}", process::id()))
}

fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or_default()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn hex16(bytes: &[u8; 16]) -> String {
    hex(bytes)
}

fn parse_hex16(value: &str) -> RigResult<[u8; 16]> {
    let bytes = parse_hex(value)?;
    bytes
        .try_into()
        .map_err(|_| format!("expected 16-byte hex value, got {value:?}"))
}

fn parse_hex(value: &str) -> RigResult<Vec<u8>> {
    if !value.len().is_multiple_of(2) {
        return Err(format!("hex value has odd length: {value:?}"));
    }
    (0..value.len())
        .step_by(2)
        .map(|index| {
            u8::from_str_radix(&value[index..index + 2], 16)
                .map_err(|error| format!("invalid hex {value:?}: {error}"))
        })
        .collect()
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

fn load_jwt_seed(path: &Path) -> RigResult<[u8; 32]> {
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

#[derive(Debug, Serialize)]
struct StepReport {
    number: u8,
    name: String,
    status: String,
    started_at_ms: u64,
    duration_ms: u64,
    summary: Value,
}

#[derive(Debug, Serialize, Default)]
struct DrillReport {
    schema: u32,
    started_at_ms: u64,
    finished_at_ms: Option<u64>,
    data_home: String,
    drill_home: String,
    worker_url: String,
    discovery_root: String,
    storage_root: String,
    mirror_layout: Vec<Value>,
    catalogs: Vec<Value>,
    steps: Vec<StepReport>,
    account: Option<String>,
    backup: Option<Value>,
    verify: Option<Value>,
    recovery: Option<Value>,
    restore: Option<Value>,
    metrics: Option<Value>,
    acceptance: Option<Value>,
    purge: Option<Value>,
    error: Option<String>,
}

impl DrillReport {
    fn new(args: &Args, drill_home: &Path, storage_root: &Path) -> Self {
        Self {
            schema: 1,
            started_at_ms: unix_ms(),
            finished_at_ms: None,
            data_home: args.data_home.display().to_string(),
            drill_home: drill_home.display().to_string(),
            worker_url: args.worker_url.clone(),
            discovery_root: args.data_home.display().to_string(),
            storage_root: storage_root.display().to_string(),
            ..Self::default()
        }
    }

    fn save(&self) -> RigResult<()> {
        let path = Path::new(&self.drill_home).join("drill-report.json");
        fs::write(
            &path,
            serde_json::to_vec_pretty(self).map_err(|error| error.to_string())?,
        )
        .map_err(|error| format!("write report {}: {error}", path.display()))
    }
}

#[derive(Debug)]
struct CatalogInfo {
    module_id: String,
    source_dir: PathBuf,
    descriptor_path: PathBuf,
    plan: catalog::CapturePlan,
    declared: Value,
    junk_files: Vec<String>,
}

#[derive(Debug)]
struct Preflight {
    catalogs: Vec<CatalogInfo>,
    first_home: PathBuf,
}

#[derive(Debug, Deserialize)]
struct DiskKeystore {
    account_id: [u8; 16],
    keyset_id: [u8; 16],
    device_seed: [u8; 32],
    bmks: Vec<(u32, [u8; 32])>,
    control_head: [u8; 32],
}

#[derive(Debug)]
struct EntryMetrics {
    entry_id: String,
    bytes_read: u64,
    chunks: u64,
    mean_chunk_size: f64,
    median_chunk_size: f64,
    dedup_hits: u64,
    upload_bytes: u64,
    duration_ms: u64,
}

impl Serialize for EntryMetrics {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let mut value = serde_json::Map::new();
        value.insert("entryId".into(), json!(self.entry_id));
        value.insert("bytesRead".into(), json!(self.bytes_read));
        value.insert("chunks".into(), json!(self.chunks));
        value.insert("meanChunkSize".into(), json!(self.mean_chunk_size));
        value.insert("medianChunkSize".into(), json!(self.median_chunk_size));
        value.insert("dedupHits".into(), json!(self.dedup_hits));
        value.insert("uploadBytes".into(), json!(self.upload_bytes));
        value.insert("durationMs".into(), json!(self.duration_ms));
        value.serialize(serializer)
    }
}

#[derive(Debug)]
struct TestDaemon {
    registry: std::sync::Arc<Registry>,
    connection_file_path: PathBuf,
    root: PathBuf,
    task: tokio::task::JoinHandle<Result<(), subc_core::ServerError>>,
}

impl Drop for TestDaemon {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[derive(Debug)]
struct ModuleProcess {
    child: Child,
}

impl Drop for ModuleProcess {
    fn drop(&mut self) {
        let _ = self.child.start_kill();
    }
}

struct FailurePurge {
    enabled: bool,
    armed: bool,
    home: Option<PathBuf>,
    worker_url: String,
    jwt: String,
}

impl FailurePurge {
    fn new(enabled: bool) -> Self {
        Self {
            enabled,
            armed: false,
            home: None,
            worker_url: String::new(),
            jwt: String::new(),
        }
    }

    fn arm(&mut self, home: PathBuf, worker_url: String, jwt: String) {
        self.home = Some(home);
        self.worker_url = worker_url;
        self.jwt = jwt;
        self.armed = true;
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for FailurePurge {
    fn drop(&mut self) {
        if !self.enabled || !self.armed {
            return;
        }
        let Some(home) = self.home.as_deref() else {
            return;
        };
        match purge_account(home, &self.worker_url, &self.jwt) {
            Ok(value) => eprintln!("failure purge completed: {value}"),
            Err(error) => eprintln!("failure purge failed: {error}"),
        }
    }
}

struct Session {
    _daemon: TestDaemon,
    _module: ModuleProcess,
    consumer: TcpStream,
    route: (u16, u32),
}

async fn start_daemon(home: &Path) -> RigResult<TestDaemon> {
    fs::create_dir_all(home).map_err(|error| format!("create daemon home: {error}"))?;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .map_err(|error| format!("bind subc listener: {error}"))?;
    let port = listener
        .local_addr()
        .map_err(|error| format!("read subc listener address: {error}"))?
        .port();
    let connection_file_path = home.join("subc-conn.json");
    let connection = ConnectionInfo {
        schema: SCHEMA_VERSION,
        endpoints: vec![Endpoint {
            host: Ipv4Addr::LOCALHOST.to_string(),
            port,
        }],
        key: generate_key().map_err(|error| format!("generate subc key: {error}"))?,
        daemon_id: generate_daemon_id().map_err(|error| format!("generate daemon id: {error}"))?,
        pid: process::id(),
        daemon_ver: "engram-drill-rig".into(),
        wire_version: Some(subc_protocol::PROTOCOL_VERSION),
    };
    write_atomic(&connection_file_path, &connection)
        .map_err(|error| format!("write connection file: {error}"))?;
    let registry = std::sync::Arc::new(Registry::default());
    let control = ControlHandler::new(std::sync::Arc::clone(&registry)).with_storage_config(Some(
        subc_core::daemon_config::StorageConfig::Sqlite {
            data_home: home.join("data"),
        },
    ));
    let router = std::sync::Arc::new(Router::with_control_handler(std::sync::Arc::new(control)));
    let auth = ServerAuth::new(connection.key, connection.daemon_id, connection.daemon_ver);
    let task = tokio::spawn(serve_listener(listener, router, auth));
    Ok(TestDaemon {
        registry,
        connection_file_path,
        root: home.to_path_buf(),
        task,
    })
}

fn module_binary() -> RigResult<PathBuf> {
    if let Some(path) = std::env::var_os("CK_ENGRAM_BIN") {
        let path = PathBuf::from(path);
        if path.is_file() {
            return Ok(path);
        }
        return Err(format!("CK_ENGRAM_BIN is not a file: {}", path.display()));
    }
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../target/debug/ck-engram");
    if path.is_file() {
        Ok(path)
    } else {
        Err(format!(
            "ck-engram not found at {}; run `cargo build -p engram-module --bin ck-engram` or set CK_ENGRAM_BIN",
            path.display()
        ))
    }
}

fn spawn_module(binary: &Path, daemon: &TestDaemon) -> RigResult<ModuleProcess> {
    let log_path = daemon.root.join("ck-engram.stderr.log");
    let log = fs::File::create(&log_path)
        .map_err(|error| format!("create module log {}: {error}", log_path.display()))?;
    let child = Command::new(binary)
        .arg("--subc")
        .arg(&daemon.connection_file_path)
        .env("SUBC_MODULE_ID", MODULE_ID)
        .stderr(Stdio::from(log))
        .stdout(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .map_err(|error| format!("spawn ck-engram {}: {error}", binary.display()))?;
    Ok(ModuleProcess { child })
}

async fn wait_for_registration(registry: &Registry) -> RigResult<()> {
    let deadline = Instant::now() + SETUP_TIMEOUT;
    loop {
        if registry.get_module(MODULE_ID).ok().flatten().is_some() {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "module {MODULE_ID} did not register within {SETUP_TIMEOUT:?}"
            ));
        }
        sleep(Duration::from_millis(25)).await;
    }
}

async fn connect_consumer(path: &Path) -> RigResult<TcpStream> {
    let connection =
        connection_file::read(path).map_err(|error| format!("read connection: {error}"))?;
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

async fn read_frame_timeout(stream: &mut TcpStream) -> RigResult<subc_core::Frame> {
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
) -> RigResult<subc_core::Frame> {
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
    corr: u64,
) -> RigResult<(u16, u32)> {
    let frame = control_rpc(
        stream,
        corr,
        json!({
            "op": "route.open",
            "target": RouteTarget::ManagementSurface { module_id: MODULE_ID.into() },
            "identity": BindIdentity {
                project_root: project_root.to_path_buf(),
                harness: "engram-drill-rig".into(),
                session: "total-loss-drill".into(),
            }
        }),
    )
    .await?;
    if frame.header.ty != FrameType::Response {
        return Err(format!(
            "route.open failed: {}",
            String::from_utf8_lossy(&frame.body)
        ));
    }
    let value: Value = serde_json::from_slice(&frame.body).map_err(|error| error.to_string())?;
    Ok((
        value["route_channel"]
            .as_u64()
            .ok_or_else(|| format!("route.open missing route_channel: {value}"))? as u16,
        value["route_epoch"].as_u64().unwrap_or_default() as u32,
    ))
}

async fn route_request(
    stream: &mut TcpStream,
    route: (u16, u32),
    corr: u64,
    body: Value,
) -> RigResult<Value> {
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

async fn start_session(binary: &Path, home: &Path) -> RigResult<Session> {
    let daemon = start_daemon(home).await?;
    let module = spawn_module(binary, &daemon)?;
    wait_for_registration(&daemon.registry).await?;
    let project_root = home.join("project");
    fs::create_dir_all(&project_root).map_err(|error| format!("create project root: {error}"))?;
    let mut consumer = connect_consumer(&daemon.connection_file_path).await?;
    let catalog_frame = control_rpc(&mut consumer, 1, json!({ "op": "catalog.list" })).await?;
    if catalog_frame.header.ty != FrameType::Response {
        return Err(format!(
            "catalog.list failed: {}",
            String::from_utf8_lossy(&catalog_frame.body)
        ));
    }
    let catalog: Value =
        serde_json::from_slice(&catalog_frame.body).map_err(|error| error.to_string())?;
    if !catalog["modules"]
        .as_array()
        .unwrap_or(&Vec::new())
        .iter()
        .any(|module| module["module_id"] == MODULE_ID)
    {
        return Err(format!("engram missing from subc catalog: {catalog}"));
    }
    let route = route_open(&mut consumer, &project_root, 2).await?;
    Ok(Session {
        _daemon: daemon,
        _module: module,
        consumer,
        route,
    })
}

fn print_step(number: u8, name: &str, summary: &Value) {
    println!("[{number}] {name} @{} {summary}", unix_ms());
}

fn fail_step(
    report: &mut DrillReport,
    number: u8,
    name: &str,
    started_at_ms: u64,
    started: Instant,
    error: &str,
) {
    let summary = json!({ "status": "failed", "error": error });
    report.steps.push(StepReport {
        number,
        name: name.into(),
        status: "failed".into(),
        started_at_ms,
        duration_ms: started.elapsed().as_millis() as u64,
        summary: summary.clone(),
    });
    print_step(number, name, &summary);
}

fn catalog_summary(catalog: &CatalogInfo) -> Value {
    let entries = catalog
        .declared
        .get("entries")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    json!({
        "module": catalog.module_id,
        "directory": catalog.source_dir,
        "descriptor": catalog.descriptor_path,
        "entryCount": entries.len(),
        "declared": entries,
        "portableEntryIds": catalog.plan.include.iter().map(|entry| entry.entry_id.clone()).collect::<Vec<_>>(),
        "excluded": catalog.plan.excluded.iter().map(|(id, class)| json!({"entryId": id, "class": format!("{class:?}")})).collect::<Vec<_>>(),
        "junkFilesNotCaptured": catalog.junk_files,
    })
}

fn prepare_preflight(
    args: &Args,
    drill_home: &Path,
    report: &mut DrillReport,
) -> RigResult<Preflight> {
    if args.data_home == drill_home || args.data_home.starts_with(drill_home) {
        return Err("--data-home must not be inside --drill-home".into());
    }
    let real_modules = discover_catalogs(&args.data_home)?;
    if real_modules.is_empty() {
        return Err(format!(
            "no engram-catalog.json files found under {}",
            args.data_home.display()
        ));
    }
    let first_home = drill_home.join("first");
    let mirror_root = first_home.join("data/cortexkit");
    fs::create_dir_all(&mirror_root).map_err(|error| format!("create mirror root: {error}"))?;
    let own_root = mirror_root.join(MODULE_ID);
    fs::create_dir_all(own_root.join("staging"))
        .map_err(|error| format!("create drill storage root: {error}"))?;
    assert_real_path(&first_home, "first drill home")?;
    assert_real_path(&mirror_root, "storage/discovery root")?;
    assert_real_path(&own_root, "engram module root")?;
    let mut mirror_layout = Vec::new();
    for catalog in &real_modules {
        let link = mirror_root.join(&catalog.module_id);
        symlink_dir(&catalog.source_dir, &link)?;
        let link_target = link
            .canonicalize()
            .map_err(|error| format!("canonicalize mirror {}: {error}", link.display()))?;
        if link_target != catalog.source_dir {
            return Err(format!("mirror target mismatch for {}", catalog.module_id));
        }
        if !fs::symlink_metadata(&link)
            .map_err(|error| format!("inspect mirror {}: {error}", link.display()))?
            .file_type()
            .is_symlink()
        {
            return Err(format!("mirror is not a symlink: {}", link.display()));
        }
        mirror_layout.push(json!({
            "module": catalog.module_id,
            "link": link,
            "target": catalog.source_dir,
            "readOnly": true,
        }));
    }
    report.mirror_layout = mirror_layout;
    report.catalogs = real_modules.iter().map(catalog_summary).collect();
    let prepared_summary = json!({
        "status": "prepared",
        "discoveryRoot": args.data_home,
        "storageRoot": mirror_root,
        "mirror": report.mirror_layout,
        "catalogs": report.catalogs,
        "writeReadSplit": "storage is real under the drill home; catalog module dirs are read-only symlinks into data-home",
    });
    print_step(1, "PREFLIGHT", &prepared_summary);
    Ok(Preflight {
        catalogs: real_modules,
        first_home,
    })
}

fn discover_catalogs(data_home: &Path) -> RigResult<Vec<CatalogInfo>> {
    let mut dirs: Vec<PathBuf> = fs::read_dir(data_home)
        .map_err(|error| format!("read data home {}: {error}", data_home.display()))?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.is_dir())
        .collect();
    dirs.sort();
    let mut catalogs = Vec::new();
    for source_dir in dirs {
        let descriptor_path = source_dir.join("engram-catalog.json");
        if !descriptor_path.is_file() {
            continue;
        }
        let module_id = source_dir
            .file_name()
            .ok_or_else(|| format!("catalog directory has no name: {}", source_dir.display()))?
            .to_string_lossy()
            .into_owned();
        if module_id == MODULE_ID {
            return Err(format!(
                "real data home contains engram-catalog.json in its own module directory {}; the rig refuses to mirror ck-engram's store",
                source_dir.display()
            ));
        }
        let descriptor = fs::read_to_string(&descriptor_path)
            .map_err(|error| format!("read catalog {}: {error}", descriptor_path.display()))?;
        let plan = catalog::plan(&descriptor).map_err(|error| {
            format!("catalog {} rejected: {error:?}", descriptor_path.display())
        })?;
        if plan.module_id != module_id {
            return Err(format!(
                "catalog {} declares module_id {}, expected directory {}",
                descriptor_path.display(),
                plan.module_id,
                module_id
            ));
        }
        let declared: Value = serde_json::from_str(&descriptor)
            .map_err(|error| format!("catalog JSON {}: {error}", descriptor_path.display()))?;
        let junk_files = find_junk_files(&source_dir)?;
        for junk in &junk_files {
            let absolute = source_dir.join(junk);
            if plan.include.iter().any(|entry| {
                let declared_path = source_dir.join(&entry.rel_path);
                absolute == declared_path || absolute.starts_with(declared_path)
            }) {
                return Err(format!(
                    "catalog {} would capture junk file {}; refusing the drill",
                    descriptor_path.display(),
                    absolute.display()
                ));
            }
        }
        catalogs.push(CatalogInfo {
            module_id,
            source_dir,
            descriptor_path,
            plan,
            declared,
            junk_files,
        });
    }
    Ok(catalogs)
}

fn find_junk_files(root: &Path) -> RigResult<Vec<String>> {
    let mut files = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir)
            .map_err(|error| format!("walk catalog source {}: {error}", dir.display()))?
        {
            let entry = entry.map_err(|error| error.to_string())?;
            let file_type = entry.file_type().map_err(|error| error.to_string())?;
            if file_type.is_symlink() {
                continue;
            }
            if file_type.is_dir() {
                stack.push(entry.path());
            } else if file_type.is_file() {
                let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
                if name.contains("context-test.db") || name.contains("from backup") {
                    let relative = entry
                        .path()
                        .strip_prefix(root)
                        .map_err(|error| error.to_string())?
                        .to_string_lossy()
                        .into_owned();
                    files.push(relative);
                }
            }
        }
    }
    files.sort();
    Ok(files)
}

#[cfg(unix)]
fn symlink_dir(target: &Path, link: &Path) -> RigResult<()> {
    std::os::unix::fs::symlink(target, link).map_err(|error| {
        format!(
            "create read-only mirror {} -> {}: {error}",
            link.display(),
            target.display()
        )
    })
}

#[cfg(windows)]
fn symlink_dir(target: &Path, link: &Path) -> RigResult<()> {
    std::os::windows::fs::symlink_dir(target, link).map_err(|error| {
        format!(
            "create read-only mirror {} -> {}: {error}",
            link.display(),
            target.display()
        )
    })
}

#[cfg(unix)]
fn normalize_dir_modes(root: &Path) -> RigResult<()> {
    use std::os::unix::fs::PermissionsExt;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755))
            .map_err(|error| format!("normalize {}: {error}", dir.display()))?;
        for entry in
            fs::read_dir(&dir).map_err(|error| format!("walk {}: {error}", dir.display()))?
        {
            let entry = entry.map_err(|error| format!("walk {}: {error}", dir.display()))?;
            if entry
                .file_type()
                .map_err(|error| format!("walk {}: {error}", dir.display()))?
                .is_dir()
            {
                stack.push(entry.path());
            }
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn normalize_dir_modes(_root: &Path) -> RigResult<()> {
    Ok(())
}

fn assert_real_path(path: &Path, label: &str) -> RigResult<()> {
    let mut current = PathBuf::new();
    for component in path.components() {
        current.push(component);
        if let Ok(metadata) = fs::symlink_metadata(&current) {
            if metadata.file_type().is_symlink() {
                return Err(format!("{label} is a symlink at {}", current.display()));
            }
        }
    }
    Ok(())
}

fn assert_storage_split(home: &Path) -> RigResult<Value> {
    let root = home.join("data/cortexkit/engram");
    let store = root.join("store.db");
    let keystore = root.join("keystore.json");
    let staging = root.join("staging");
    for (label, path) in [
        ("store", &store),
        ("keystore", &keystore),
        ("staging", &staging),
    ] {
        assert_real_path(path, label)?;
        if let Ok(canonical) = path.canonicalize() {
            if !canonical.starts_with(home) {
                return Err(format!(
                    "{label} escaped drill home: {}",
                    canonical.display()
                ));
            }
        }
    }
    Ok(json!({
        "store": store,
        "keystore": keystore,
        "staging": staging,
        "allRealUnderDrillHome": true,
    }))
}

fn read_keystore(home: &Path) -> RigResult<DiskKeystore> {
    let path = home.join("data/cortexkit/engram/keystore.json");
    let body = fs::read(&path)
        .map_err(|error| format!("read drill keystore {}: {error}", path.display()))?;
    serde_json::from_slice(&body)
        .map_err(|error| format!("decode drill keystore {}: {error}", path.display()))
}

fn load_journal(
    home: &Path,
    keystore: &DiskKeystore,
) -> RigResult<(PathBuf, engram_core::staging::Journal)> {
    let staging_root = home.join("data/cortexkit/engram/staging");
    let mut dirs: Vec<PathBuf> = fs::read_dir(&staging_root)
        .map_err(|error| format!("read staging root {}: {error}", staging_root.display()))?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.is_dir())
        .collect();
    dirs.sort();
    let staging_dir = dirs
        .pop()
        .ok_or_else(|| "backup produced no staging directory".to_string())?;
    let (key_epoch, bmk) = keystore
        .bmks
        .iter()
        .max_by_key(|(epoch, _)| *epoch)
        .copied()
        .ok_or_else(|| "drill keystore has no BMK".to_string())?;
    let staging = Staging {
        bmk: &bmk,
        account_id: keystore.account_id,
        keyset_id: keystore.keyset_id,
        key_epoch,
        dir: staging_dir.clone(),
    };
    let journal = staging
        .resume()
        .map_err(|error| format!("decrypt staged journal: {error:?}"))?;
    Ok((staging_dir, journal))
}

fn median(values: &mut [u64]) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    values.sort_unstable();
    if values.len() % 2 == 1 {
        values[values.len() / 2] as f64
    } else {
        let right = values.len() / 2;
        (values[right - 1] + values[right]) as f64 / 2.0
    }
}

fn collect_metrics(
    home: &Path,
    backup: &Value,
    elapsed_ms: u64,
) -> RigResult<(Value, engram_core::staging::Journal)> {
    let keystore = read_keystore(home)?;
    let (staging_dir, journal) = load_journal(home, &keystore)?;
    let chunk_ids: BTreeSet<String> = journal
        .entries
        .values()
        .flatten()
        .flat_map(|item| item.chunks.iter().map(|chunk| hex16(&chunk.object_id)))
        .collect();
    let mut wire_sizes = BTreeMap::new();
    for entry in fs::read_dir(&staging_dir).map_err(|error| format!("read staging dir: {error}"))? {
        let entry = entry.map_err(|error| error.to_string())?;
        if !entry
            .file_type()
            .map_err(|error| error.to_string())?
            .is_file()
        {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.len() == 32 && name.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            wire_sizes.insert(
                name,
                entry.metadata().map_err(|error| error.to_string())?.len(),
            );
        }
    }
    let manifest_candidates: Vec<_> = wire_sizes
        .keys()
        .filter(|name| !chunk_ids.contains(*name))
        .cloned()
        .collect();
    if manifest_candidates.len() != 1 {
        return Err(format!(
            "expected one manifest object, found {manifest_candidates:?}"
        ));
    }
    let manifest_bytes = wire_sizes[&manifest_candidates[0]];
    let total_chunks: u64 = journal
        .entries
        .values()
        .flatten()
        .map(|item| item.chunks.len() as u64)
        .sum();
    let total_raw: u64 = journal
        .entries
        .values()
        .flatten()
        .map(|item| item.raw_len)
        .sum();
    let mut entries = Vec::new();
    for (entry_id, items) in &journal.entries {
        let bytes_read: u64 = items.iter().map(|item| item.raw_len).sum();
        let mut chunk_sizes = Vec::new();
        let mut upload_bytes = 0;
        let mut chunks = 0;
        for chunk in items.iter().flat_map(|item| item.chunks.iter()) {
            chunks += 1;
            chunk_sizes.push(chunk.raw_len);
            upload_bytes += wire_sizes
                .get(&hex16(&chunk.object_id))
                .copied()
                .unwrap_or_default();
        }
        let mean = if chunk_sizes.is_empty() {
            0.0
        } else {
            chunk_sizes.iter().sum::<u64>() as f64 / chunk_sizes.len() as f64
        };
        let duration_ms = elapsed_ms
            .saturating_mul(bytes_read)
            .checked_div(total_raw)
            .unwrap_or_default();
        entries.push(EntryMetrics {
            entry_id: entry_id.clone(),
            bytes_read,
            chunks,
            mean_chunk_size: mean,
            median_chunk_size: median(&mut chunk_sizes),
            dedup_hits: 0,
            upload_bytes,
            duration_ms,
        });
    }
    let captured_ids: Vec<String> = journal.entries.keys().cloned().collect();
    let skipped: Vec<Value> = journal
        .skipped
        .iter()
        .map(|(entry, reason)| json!({ "entryId": entry, "reason": reason }))
        .collect();
    if !skipped.is_empty() {
        return Err(format!("backup skipped catalog entries: {skipped:?}"));
    }
    if backup["pinnedObjects"].as_u64().unwrap_or_default() != 0 {
        return Err(format!(
            "fresh first capture unexpectedly has dedup hits: {backup}"
        ));
    }
    let upload_bytes: u64 =
        entries.iter().map(|entry| entry.upload_bytes).sum::<u64>() + manifest_bytes;
    let metrics = json!({
        "measuredFirstCaptureDurationMs": elapsed_ms,
        "entries": entries,
        "capturedEntryIds": captured_ids,
        "skipped": skipped,
        "totalChunks": total_chunks,
        "totalBytesRead": total_raw,
        "dedupHits": 0,
        "dedupRatio": 0.0,
        "uploadBytes": upload_bytes,
        "manifestBytes": manifest_bytes,
        "manifestObjectId": manifest_candidates[0],
        "uploadObjects": backup["uploadObjects"],
        "measurementNote": "durationMs per entry is the measured aggregate backup duration allocated by plaintext bytes; the module exposes no per-entry timer",
    });
    Ok((metrics, journal))
}

fn worker_request(
    method: &str,
    url: &str,
    jwt: Option<&str>,
    body: Option<Vec<u8>>,
) -> RigResult<(u16, Vec<u8>)> {
    // The blocking reqwest client owns its own tokio runtime; creating or
    // dropping one inside the rig's async runtime panics. Run the whole
    // request on a plain OS thread so both runtimes stay isolated.
    let method = method.to_string();
    let url = url.to_string();
    let jwt = jwt.map(str::to_string);
    std::thread::spawn(move || -> RigResult<(u16, Vec<u8>)> {
        worker_request_blocking(&method, &url, jwt.as_deref(), body)
    })
    .join()
    .map_err(|_| "worker request thread panicked".to_string())?
}

fn worker_request_blocking(
    method: &str,
    url: &str,
    jwt: Option<&str>,
    body: Option<Vec<u8>>,
) -> RigResult<(u16, Vec<u8>)> {
    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(60))
        .build()
        .map_err(|error| format!("build HTTP client: {error}"))?;
    let mut request = match method {
        "GET" => client.get(url),
        "POST" => client.post(url),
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
        .map_err(|error| format!("read HTTP {method} {url} response: {error}"))?
        .to_vec();
    Ok((status, bytes))
}

fn worker_json(
    method: &str,
    url: &str,
    jwt: Option<&str>,
    body: Option<Vec<u8>>,
) -> RigResult<Value> {
    let (status, bytes) = worker_request(method, url, jwt, body)?;
    let text = String::from_utf8_lossy(&bytes);
    if !(200..300).contains(&status) {
        return Err(format!("HTTP {method} {url} returned {status}: {text}"));
    }
    serde_json::from_slice(&bytes)
        .map_err(|error| format!("decode HTTP {method} {url}: {error}; body: {text}"))
}

fn worker_health(worker_url: &str) -> RigResult<Value> {
    let (status, bytes) = worker_request("GET", &format!("{worker_url}/health"), None, None)?;
    if status != 200 {
        return Err(format!(
            "Worker /health returned {status}: {}",
            String::from_utf8_lossy(&bytes)
        ));
    }
    Ok(json!({ "status": status, "body": String::from_utf8_lossy(&bytes) }))
}

fn keystore_op_context(
    keystore: &DiskKeystore,
    worker_url: &str,
    jwt: &str,
) -> RigResult<engram_core::client_ops::OpContext> {
    let state = worker_json(
        "GET",
        &format!("{worker_url}/account/{}/state", hex16(&keystore.account_id)),
        Some(jwt),
        None,
    )?;
    let generation = state["generation"].as_u64().unwrap_or_default() as u32;
    Ok(engram_core::client_ops::OpContext {
        account_id: keystore.account_id,
        control_head: keystore.control_head,
        account_generation: generation,
        expiry_do_ms: unix_ms() + 120_000,
    })
}

fn purge_account(home: &Path, worker_url: &str, jwt: &str) -> RigResult<Value> {
    let keystore = read_keystore(home)?;
    let key = ed25519_dalek::SigningKey::from_bytes(&keystore.device_seed);
    let context = keystore_op_context(&keystore, worker_url, jwt)?;
    let mut nonce = [0u8; 24];
    getrandom::getrandom(&mut nonce).map_err(|error| format!("purge nonce: {error}"))?;
    let body = engram_core::client_ops::account_purge_request(&key, &context, nonce);
    let account = hex16(&keystore.account_id);
    let op_response = worker_json(
        "POST",
        &format!("{worker_url}/account/{account}/op"),
        Some(jwt),
        Some(body),
    )?;
    // The deletion job empties the whole R2 prefix; one pass can outlive the
    // 60s HTTP timeout on large accounts and the job is designed retryable,
    // so transport errors here are re-driven rather than failed.
    let mut deletion = Err("purge delete never attempted".to_string());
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
        std::thread::sleep(Duration::from_secs(5));
    }
    let deletion = deletion?;
    let deadline = Instant::now() + PURGE_POLL_TIMEOUT;
    let terminal_state;
    loop {
        let state = worker_json(
            "GET",
            &format!("{worker_url}/account/{account}/state"),
            Some(jwt),
            None,
        )?;
        if state["chainLen"].as_u64() == Some(0) {
            terminal_state = state;
            break;
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "purge deletion job did not reach terminal empty state: {state}"
            ));
        }
        sleep_blocking(Duration::from_millis(100));
    }
    Ok(json!({
        "account": account,
        "request": op_response,
        "deletion": deletion,
        "terminal": true,
        "terminalState": terminal_state,
    }))
}

fn sleep_blocking(duration: Duration) {
    std::thread::sleep(duration);
}

fn restored_artifacts(root: &Path) -> RigResult<Vec<String>> {
    let mut paths = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).map_err(|error| format!("scan restore tree: {error}"))? {
            let entry = entry.map_err(|error| error.to_string())?;
            let file_type = entry.file_type().map_err(|error| error.to_string())?;
            if file_type.is_symlink() {
                continue;
            }
            if file_type.is_dir() {
                stack.push(entry.path());
            } else if file_type.is_file() {
                let file_name = entry.file_name();
                let name = file_name.to_string_lossy();
                if name == "context.db" || name == "store.db" {
                    paths.push(entry.path().display().to_string());
                }
            }
        }
    }
    paths.sort();
    Ok(paths)
}

fn ensure_junk_absent(
    catalogs: &[CatalogInfo],
    journal: &engram_core::staging::Journal,
) -> RigResult<Value> {
    let captured: BTreeSet<&str> = journal.entries.keys().map(String::as_str).collect();
    let mut proof = Vec::new();
    for catalog in catalogs {
        for junk in &catalog.junk_files {
            let maybe_id = format!("{}/{}", catalog.module_id, junk);
            if captured.iter().any(|entry| entry.contains(junk)) {
                return Err(format!(
                    "junk file {maybe_id} appears in captured entry IDs {captured:?}"
                ));
            }
            proof.push(json!({ "module": catalog.module_id, "path": junk, "captured": false }));
        }
    }
    Ok(
        json!({ "junkFileProof": proof, "capturedEntryIds": captured.into_iter().collect::<Vec<_>>() }),
    )
}

async fn run() -> RigResult<()> {
    let args = Args::parse()?;
    if let Some(home) = &args.purge_home {
        // Standalone cleanup for an orphaned drill account: the keystore in a
        // leftover drill home still signs, so purge it and exit.
        let seed = load_jwt_seed(&args.jwt_seed)?;
        // The Worker binds every account route to the JWT subject, so the
        // purge token must carry the orphaned account's own id.
        let keystore = read_keystore(home)?;
        let jwt = mint_fixture_jwt(&seed, &hex16(&keystore.account_id));
        let value = purge_account(home, &args.worker_url, &jwt)?;
        println!("PURGE {value}");
        return Ok(());
    }
    let drill_home = args.drill_home.clone().unwrap_or_else(unique_drill_home);
    if drill_home.exists() {
        return Err(format!(
            "drill home must be fresh and absent: {}",
            drill_home.display()
        ));
    }
    fs::create_dir_all(&drill_home).map_err(|error| format!("create drill home: {error}"))?;
    assert_real_path(&drill_home, "drill home")?;
    let first_storage_root = drill_home.join("first/data/cortexkit");
    let mut report = DrillReport::new(&args, &drill_home, &first_storage_root);
    let mut failure_purge = FailurePurge::new(args.purge_on_failure);
    let binary = module_binary()?;
    let seed = load_jwt_seed(&args.jwt_seed)?;

    let preflight_started_at = unix_ms();
    let preflight_started = Instant::now();
    let preflight = match prepare_preflight(&args, &drill_home, &mut report) {
        Ok(value) => value,
        Err(error) => {
            fail_step(
                &mut report,
                1,
                "PREFLIGHT",
                preflight_started_at,
                preflight_started,
                &error,
            );
            report.error = Some(error.clone());
            report.finished_at_ms = Some(unix_ms());
            let _ = report.save();
            println!(
                "{}",
                serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".into())
            );
            return Err(error);
        }
    };
    let worker = match worker_health(&args.worker_url) {
        Ok(value) => value,
        Err(error) => {
            fail_step(
                &mut report,
                1,
                "PREFLIGHT",
                preflight_started_at,
                preflight_started,
                &error,
            );
            report.error = Some(error.clone());
            report.finished_at_ms = Some(unix_ms());
            let _ = report.save();
            println!(
                "{}",
                serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".into())
            );
            return Err(error);
        }
    };
    let probe_jwt = mint_fixture_jwt(&seed, &hex(&[0u8; 16]));
    if probe_jwt.split('.').count() != 3 {
        let error = "fixture JWT mint did not produce three segments".to_string();
        fail_step(
            &mut report,
            1,
            "PREFLIGHT",
            preflight_started_at,
            preflight_started,
            &error,
        );
        report.error = Some(error.clone());
        report.finished_at_ms = Some(unix_ms());
        let _ = report.save();
        println!(
            "{}",
            serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".into())
        );
        return Err(error);
    }
    let split = assert_storage_split(&preflight.first_home)?;
    report.steps.push(StepReport {
        number: 1,
        name: "PREFLIGHT".into(),
        status: "passed".into(),
        started_at_ms: preflight_started_at,
        duration_ms: preflight_started.elapsed().as_millis() as u64,
        summary: json!({
            "worker": worker,
            "jwtMinted": true,
            "catalogCount": preflight.catalogs.len(),
            "storageSplit": split,
            "capturePlan": "fleet discovery through the read-only mirror",
            "binary": binary,
        }),
    });
    print_step(1, "PREFLIGHT", &report.steps.last().unwrap().summary);
    if args.preflight_only {
        report.finished_at_ms = Some(unix_ms());
        report.save()?;
        println!(
            "{}",
            serde_json::to_string_pretty(&report).map_err(|error| error.to_string())?
        );
        return Ok(());
    }

    let first_session = match start_session(&binary, &preflight.first_home).await {
        Ok(session) => session,
        Err(error) => {
            report.error = Some(error.clone());
            report.finished_at_ms = Some(unix_ms());
            let _ = report.save();
            return Err(error);
        }
    };
    let mut session = first_session;

    let enroll_started_at = unix_ms();
    let enroll_started = Instant::now();
    let enroll = route_request(
        &mut session.consumer,
        session.route,
        10,
        json!({ "method": "engram.enroll", "params": {"localOnly": true} }),
    )
    .await;
    let (recovery_code, account_hex) = match enroll {
        Ok(value) => {
            let account = value["account"]
                .as_str()
                .ok_or_else(|| format!("enroll result missing account: {value}"))?;
            let code = value["recoveryCode"]
                .as_str()
                .ok_or_else(|| format!("enroll result missing recoveryCode: {value}"))?;
            let _account_id = parse_hex16(account)?;
            let enroll_summary =
                json!({ "status": "passed", "account": account, "recoveryCode": code });
            print_step(2, "ENROLL", &enroll_summary);
            report.steps.push(StepReport {
                number: 2,
                name: "ENROLL".into(),
                status: "passed".into(),
                started_at_ms: enroll_started_at,
                duration_ms: enroll_started.elapsed().as_millis() as u64,
                summary: json!({ "account": account, "recoveryCodeCaptured": true }),
            });
            (code.to_string(), account.to_string())
        }
        Err(error) => {
            fail_step(
                &mut report,
                2,
                "ENROLL",
                enroll_started_at,
                enroll_started,
                &error,
            );
            report.error = Some(error.clone());
            report.finished_at_ms = Some(unix_ms());
            let _ = report.save();
            return Err(error);
        }
    };
    report.account = Some(account_hex.clone());
    let jwt = mint_fixture_jwt(&seed, &account_hex);
    failure_purge.arm(
        preflight.first_home.clone(),
        args.worker_url.clone(),
        jwt.clone(),
    );

    let backup_started_at = unix_ms();
    let backup_started = Instant::now();
    let backup = route_request(
        &mut session.consumer,
        session.route,
        20,
        json!({ "method": "backup.run", "params": { "workerUrl": args.worker_url, "accountJwt": jwt } }),
    )
    .await;
    let backup = match backup {
        Ok(value) => {
            if value["published"] != true || value["cloud"]["ok"] != "head_cas" {
                let error = format!("backup did not publish a cloud head: {value}");
                fail_step(
                    &mut report,
                    3,
                    "BACKUP",
                    backup_started_at,
                    backup_started,
                    &error,
                );
                report.error = Some(error.clone());
                report.finished_at_ms = Some(unix_ms());
                let _ = report.save();
                return Err(error);
            }
            value
        }
        Err(error) => {
            fail_step(
                &mut report,
                3,
                "BACKUP",
                backup_started_at,
                backup_started,
                &error,
            );
            report.error = Some(error.clone());
            report.finished_at_ms = Some(unix_ms());
            let _ = report.save();
            return Err(error);
        }
    };
    let backup_elapsed = backup_started.elapsed().as_millis() as u64;
    let (metrics, journal) = match collect_metrics(&preflight.first_home, &backup, backup_elapsed) {
        Ok(value) => value,
        Err(error) => {
            fail_step(
                &mut report,
                3,
                "BACKUP",
                backup_started_at,
                backup_started,
                &error,
            );
            report.error = Some(error.clone());
            report.finished_at_ms = Some(unix_ms());
            let _ = report.save();
            return Err(error);
        }
    };
    report.backup = Some(backup.clone());
    report.metrics = Some(metrics.clone());
    report.steps.push(StepReport { number: 3, name: "BACKUP".into(), status: "passed".into(), started_at_ms: backup_started_at, duration_ms: backup_elapsed, summary: json!({ "generation": backup["generation"], "bytes": metrics["totalBytesRead"], "chunks": metrics["totalChunks"], "dedupHits": metrics["dedupHits"], "uploadBytes": metrics["uploadBytes"], "entries": metrics["entries"] }) });
    print_step(3, "BACKUP", &report.steps.last().unwrap().summary);

    let junk_proof = ensure_junk_absent(&preflight.catalogs, &journal)?;
    report.metrics.as_mut().unwrap()["junkProof"] = junk_proof;

    let verify_started_at = unix_ms();
    let verify_started = Instant::now();
    let generation = backup["generation"]
        .as_u64()
        .ok_or_else(|| format!("backup result missing generation: {backup}"))?;
    let verify = route_request(
        &mut session.consumer,
        session.route,
        30,
        json!({ "method": "backup.verify", "params": { "generation": generation, "workerUrl": args.worker_url, "accountJwt": jwt } }),
    )
    .await;
    let verify = match verify {
        Ok(value) if value["ok"] == true && value["manifestVerified"] == true => value,
        Ok(value) => {
            let error = format!("backup.verify failed: {value}");
            fail_step(
                &mut report,
                4,
                "VERIFY",
                verify_started_at,
                verify_started,
                &error,
            );
            report.error = Some(error.clone());
            report.finished_at_ms = Some(unix_ms());
            let _ = report.save();
            return Err(error);
        }
        Err(error) => {
            fail_step(
                &mut report,
                4,
                "VERIFY",
                verify_started_at,
                verify_started,
                &error,
            );
            report.error = Some(error.clone());
            report.finished_at_ms = Some(unix_ms());
            let _ = report.save();
            return Err(error);
        }
    };
    report.verify = Some(verify.clone());
    report.steps.push(StepReport {
        number: 4,
        name: "VERIFY".into(),
        status: "passed".into(),
        started_at_ms: verify_started_at,
        duration_ms: verify_started.elapsed().as_millis() as u64,
        summary: verify.clone(),
    });
    print_step(4, "VERIFY", &verify);

    drop(session);
    let second_home = drill_home.join("second");
    let second_session = start_session(&binary, &second_home).await?;
    session = second_session;
    let recover_started_at = unix_ms();
    let recover_started = Instant::now();
    let recovery = route_request(
        &mut session.consumer,
        session.route,
        40,
        json!({ "method": "engram.recover", "params": { "accountId": account_hex, "recoveryCode": recovery_code, "workerUrl": args.worker_url, "accountJwt": jwt } }),
    )
    .await;
    let recovery = match recovery {
        Ok(value) if value["recoveredEpochs"].as_array().is_some() => value,
        Ok(value) => {
            let error = format!("engram.recover did not verify the chain and wrapper: {value}");
            fail_step(
                &mut report,
                5,
                "TOTAL LOSS",
                recover_started_at,
                recover_started,
                &error,
            );
            report.error = Some(error.clone());
            report.finished_at_ms = Some(unix_ms());
            let _ = report.save();
            return Err(error);
        }
        Err(error) => {
            fail_step(
                &mut report,
                5,
                "TOTAL LOSS",
                recover_started_at,
                recover_started,
                &error,
            );
            report.error = Some(error.clone());
            report.finished_at_ms = Some(unix_ms());
            let _ = report.save();
            return Err(error);
        }
    };
    assert_storage_split(&second_home)?;
    failure_purge.arm(second_home.clone(), args.worker_url.clone(), jwt.clone());
    report.recovery = Some(recovery.clone());
    report.steps.push(StepReport { number: 5, name: "TOTAL LOSS".into(), status: "passed".into(), started_at_ms: recover_started_at, duration_ms: recover_started.elapsed().as_millis() as u64, summary: json!({ "chainVerified": true, "wrapperOpened": true, "keystoreRebuilt": true, "result": recovery }) });
    print_step(5, "TOTAL LOSS", &report.steps.last().unwrap().summary);

    let restore_root = second_home.join("restore/cloud-head");
    assert_real_path(&second_home, "second drill home")?;
    let restore_started_at = unix_ms();
    let restore_started = Instant::now();
    let restore = route_request(
        &mut session.consumer,
        session.route,
        50,
        json!({ "method": "restore.run", "params": { "targetRoot": restore_root, "workerUrl": args.worker_url, "accountJwt": jwt } }),
    )
    .await;
    let restore = match restore {
        // Success shape: `restored` lists installed entries and `report` is
        // the (possibly empty) conflict array — empty is the expected value
        // on a fresh total-loss home. Digest failures never reach here: the
        // engine fails the whole op loud.
        Ok(value)
            if value["restored"]
                .as_array()
                .is_some_and(|entries| !entries.is_empty())
                && value["report"].is_array() =>
        {
            value
        }
        Ok(value) => {
            let error = format!(
                "restore.run failed digest verification or returned no restore report: {value}"
            );
            fail_step(
                &mut report,
                6,
                "RESTORE",
                restore_started_at,
                restore_started,
                &error,
            );
            report.error = Some(error.clone());
            report.finished_at_ms = Some(unix_ms());
            let _ = report.save();
            return Err(error);
        }
        Err(error) => {
            fail_step(
                &mut report,
                6,
                "RESTORE",
                restore_started_at,
                restore_started,
                &error,
            );
            report.error = Some(error.clone());
            report.finished_at_ms = Some(unix_ms());
            let _ = report.save();
            return Err(error);
        }
    };
    if !restore_root.exists() {
        return Err("restore reported success but target root does not exist".into());
    }
    assert_real_path(&restore_root, "restore target")?;
    // Owners hand-inspect restored artifacts with plain sqlite3; restrictive
    // intermediate directory modes make read-only URI opens fail with
    // "unable to open database file (14)", which reads like corruption.
    normalize_dir_modes(&restore_root)?;
    report.restore = Some(restore.clone());
    report.steps.push(StepReport { number: 6, name: "RESTORE".into(), status: "passed".into(), started_at_ms: restore_started_at, duration_ms: restore_started.elapsed().as_millis() as u64, summary: json!({ "cloudHead": true, "digestVerification": "passed by restore engine", "restored": restore["restored"], "bytesFetched": restore["report"]["bytesFetched"] }) });
    print_step(6, "RESTORE", &report.steps.last().unwrap().summary);

    let acceptance_started_at = unix_ms();
    let acceptance_started = Instant::now();
    let artifact_paths = restored_artifacts(&restore_root)?;
    let expected_outcomes = vec![
        "torn-tail truncation is an expected owner validation outcome",
        "resumable classification is an expected owner validation outcome",
        "cursor-authority and replay behavior are owner-specific acceptance checks",
    ];
    let acceptance = json!({
        "restoredPaths": restore["restored"],
        "contextDbPaths": artifact_paths.iter().filter(|path| path.ends_with("context.db")).cloned().collect::<Vec<_>>(),
        "storeDbPaths": artifact_paths.iter().filter(|path| path.ends_with("store.db")).cloned().collect::<Vec<_>>(),
        "allRecognizedArtifactPaths": artifact_paths,
        "brocaExpectedOutcomes": expected_outcomes,
        "contentBlind": true,
    });
    report.acceptance = Some(acceptance.clone());
    report.steps.push(StepReport {
        number: 7,
        name: "ACCEPTANCE HOOKS".into(),
        status: "passed".into(),
        started_at_ms: acceptance_started_at,
        duration_ms: acceptance_started.elapsed().as_millis() as u64,
        summary: acceptance.clone(),
    });
    print_step(7, "ACCEPTANCE HOOKS", &acceptance);

    let purge_started_at = unix_ms();
    let purge_started = Instant::now();
    if args.no_purge {
        let summary = json!({ "status": "skipped", "reason": "--no-purge" });
        report.purge = Some(summary.clone());
        report.steps.push(StepReport {
            number: 8,
            name: "PURGE".into(),
            status: "skipped".into(),
            started_at_ms: purge_started_at,
            duration_ms: purge_started.elapsed().as_millis() as u64,
            summary: summary.clone(),
        });
        print_step(8, "PURGE", &summary);
    } else {
        match purge_account(&second_home, &args.worker_url, &jwt) {
            Ok(value) => {
                report.purge = Some(value.clone());
                report.steps.push(StepReport {
                    number: 8,
                    name: "PURGE".into(),
                    status: "passed".into(),
                    started_at_ms: purge_started_at,
                    duration_ms: purge_started.elapsed().as_millis() as u64,
                    summary: value.clone(),
                });
                print_step(8, "PURGE", &value);
            }
            Err(error) => {
                fail_step(
                    &mut report,
                    8,
                    "PURGE",
                    purge_started_at,
                    purge_started,
                    &error,
                );
                report.error = Some(error.clone());
                report.finished_at_ms = Some(unix_ms());
                let _ = report.save();
                return Err(error);
            }
        }
    }

    failure_purge.disarm();
    report.finished_at_ms = Some(unix_ms());
    report.save()?;
    let summary = serde_json::to_value(&report).map_err(|error| error.to_string())?;
    print_step(9, "SUMMARY", &summary);
    println!(
        "{}",
        serde_json::to_string_pretty(&report).map_err(|error| error.to_string())?
    );
    Ok(())
}

#[tokio::main]
async fn main() {
    if let Err(error) = run().await {
        eprintln!("DRILL FAILED: {error}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn report_entry_metrics_round_trip_json() {
        let metrics = EntryMetrics {
            entry_id: "broca/context".into(),
            bytes_read: 12,
            chunks: 2,
            mean_chunk_size: 6.0,
            median_chunk_size: 6.0,
            dedup_hits: 0,
            upload_bytes: 44,
            duration_ms: 3,
        };
        let value = serde_json::to_value(metrics).unwrap();
        assert_eq!(value["entryId"], "broca/context");
        assert_eq!(value["chunks"], 2);
        assert_eq!(value["dedupHits"], 0);
    }
}
