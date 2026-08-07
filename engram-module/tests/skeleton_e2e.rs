#![forbid(unsafe_code)]

//! Module skeleton exit gate: prove the management surface end-to-end
//! over the REAL subc wire, against an IN-PROCESS subc daemon.
//!
//! Topology (consumer → subc → ck-engram → back):
//!   - stand up an in-process subc daemon (loopback TCP + HMAC auth,
//!     the real `serve_listener` + `Router` + `ControlHandler`);
//!   - spawn the REAL `ck-engram` binary as a subc client; it
//!     HELLO-registers a ManagementSurface and connects back;
//!   - authenticate a consumer, `catalog.list`, `route.open` the
//!     surface, then drive the three ops on the route channel;
//!   - assert `backup.status` answers the honest not-enrolled shape,
//!     `backup.run` refuses with the typed `not_enrolled` error, and
//!     an unknown method gets `unknown_method` — the design's
//!     stop-loudly discipline observed on the wire, not just in unit
//!     tests.

use std::{net::Ipv4Addr, path::Path, path::PathBuf, process, time::Duration};

use serde_json::Value;
use subc_core::{serve_listener, ControlHandler, Registry, Router, ServerAuth};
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

const MODULE_ID: &str = "engram";
const SETUP_TIMEOUT: Duration = Duration::from_secs(10);
const READ_TIMEOUT: Duration = Duration::from_secs(10);

fn unique_temp_dir(label: &str) -> PathBuf {
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    std::env::temp_dir().join(format!("{label}-{}-{n}", process::id()))
}

// ---- in-process daemon ------------------------------------------------------

struct TestDaemon {
    registry: std::sync::Arc<Registry>,
    connection_file_path: PathBuf,
    temp_dir: PathBuf,
    task: tokio::task::JoinHandle<Result<(), subc_core::ServerError>>,
}

impl Drop for TestDaemon {
    fn drop(&mut self) {
        self.task.abort();
        let _ = std::fs::remove_dir_all(&self.temp_dir);
    }
}

async fn start_daemon() -> TestDaemon {
    start_daemon_inner(false).await
}

/// Daemon with a central storage policy: HELLO_ACK delivers a resolved
/// per-module descriptor under this temp dir (the enroll/backup path).
async fn start_daemon_with_storage() -> TestDaemon {
    start_daemon_inner(true).await
}

async fn start_daemon_inner(with_storage: bool) -> TestDaemon {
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
            control.with_storage_config(Some(subc_core::daemon_config::StorageConfig::Sqlite {
                data_home: temp_dir.join("data"),
            }));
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

// ---- the real module process ------------------------------------------------

struct ModuleProcess {
    child: Child,
}

impl Drop for ModuleProcess {
    fn drop(&mut self) {
        let _ = self.child.start_kill();
    }
}

fn spawn_engram_module(subc_connection_file: &Path) -> ModuleProcess {
    let mut command = Command::new(env!("CARGO_BIN_EXE_ck-engram"));
    command
        .arg("--subc")
        .arg(subc_connection_file)
        .env("SUBC_MODULE_ID", MODULE_ID)
        .env(
            "XDG_CONFIG_HOME",
            subc_connection_file.parent().unwrap().join("config"),
        )
        .stderr(process::Stdio::inherit())
        .kill_on_drop(true);
    let child = command.spawn().expect("spawn ck-engram");
    ModuleProcess { child }
}

async fn wait_for_registration(registry: &Registry, module_id: &str, wait: Duration) {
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

// ---- consumer-side wire driver ----------------------------------------------

async fn connect_consumer(connection_file_path: &Path) -> TcpStream {
    let conn = connection_file::read(connection_file_path).unwrap();
    let endpoint = conn.endpoints.first().unwrap();
    let mut stream = TcpStream::connect((endpoint.host.as_str(), endpoint.port))
        .await
        .unwrap();
    authenticate_client(&mut stream, &conn, Duration::from_secs(2))
        .await
        .unwrap();
    stream
}

async fn read_frame_timeout(stream: &mut TcpStream) -> subc_core::Frame {
    read_frame_timeout_with(stream, READ_TIMEOUT).await
}

async fn read_frame_timeout_with(stream: &mut TcpStream, wait: Duration) -> subc_core::Frame {
    timeout(wait, async {
        read_frame(stream)
            .await
            .unwrap()
            .expect("connection should stay open")
    })
    .await
    .expect("timed out waiting for a frame")
}

async fn control_rpc(stream: &mut TcpStream, corr: u64, body: Value) -> subc_core::Frame {
    let frame = subc_core::Frame::build(
        FrameType::Request,
        Flags::new(false, Priority::Passive, false),
        0,
        0,
        corr,
        serde_json::to_vec(&body).unwrap(),
    )
    .unwrap();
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
}

async fn catalog_list(stream: &mut TcpStream, corr: u64) -> Vec<Value> {
    let frame = control_rpc(stream, corr, serde_json::json!({ "op": "catalog.list" })).await;
    assert_eq!(frame.header.ty, FrameType::Response);
    let value: Value = serde_json::from_slice(&frame.body).unwrap();
    value["modules"].as_array().cloned().unwrap_or_default()
}

async fn route_open(stream: &mut TcpStream, project_root: &Path, corr: u64) -> (u16, u32) {
    let target = RouteTarget::ManagementSurface {
        module_id: MODULE_ID.to_string(),
    };
    let identity = BindIdentity {
        project_root: project_root.to_path_buf(),
        harness: "engram-e2e".to_string(),
        session: "session-1".to_string(),
    };
    let frame = control_rpc(
        stream,
        corr,
        serde_json::json!({ "op": "route.open", "target": target, "identity": identity }),
    )
    .await;
    assert_eq!(
        frame.header.ty,
        FrameType::Response,
        "route.open should succeed: {}",
        String::from_utf8_lossy(&frame.body)
    );
    let value: Value = serde_json::from_slice(&frame.body).unwrap();
    (
        value["route_channel"].as_u64().unwrap() as u16,
        value["route_epoch"].as_u64().unwrap_or(0) as u32,
    )
}

/// Send a management request; return the terminal frame (Response OR
/// Error — callers assert the contract).
async fn route_request(
    stream: &mut TcpStream,
    route: (u16, u32),
    corr: u64,
    body: Value,
) -> subc_core::Frame {
    let (route_channel, route_epoch) = route;
    let frame = subc_core::Frame::build(
        FrameType::Request,
        Flags::new(false, Priority::Interactive, false),
        route_channel,
        route_epoch,
        corr,
        serde_json::to_vec(&body).unwrap(),
    )
    .unwrap();
    write_frame(stream, &frame).await.unwrap();
    loop {
        let frame = read_frame_timeout(stream).await;
        if frame.header.corr == corr
            && matches!(frame.header.ty, FrameType::Response | FrameType::Error)
        {
            return frame;
        }
    }
}

// ---- orchestration ------------------------------------------------------------

async fn open_engram_route() -> (TestDaemon, ModuleProcess, TcpStream, (u16, u32)) {
    open_route_on(start_daemon().await).await
}

async fn open_engram_route_with_storage() -> (TestDaemon, ModuleProcess, TcpStream, (u16, u32)) {
    open_route_on(start_daemon_with_storage().await).await
}

async fn open_route_on(daemon: TestDaemon) -> (TestDaemon, ModuleProcess, TcpStream, (u16, u32)) {
    let module = spawn_engram_module(&daemon.connection_file_path);
    wait_for_registration(&daemon.registry, MODULE_ID, SETUP_TIMEOUT).await;

    let project_root = unique_temp_dir("engram-e2e-project");
    std::fs::create_dir_all(&project_root).unwrap();

    let mut consumer = connect_consumer(&daemon.connection_file_path).await;
    let modules = catalog_list(&mut consumer, 1).await;
    assert!(
        modules.iter().any(|m| m["module_id"] == MODULE_ID),
        "engram should be in the catalog: {modules:?}"
    );

    let route_channel = route_open(&mut consumer, &project_root, 2).await;
    let _ = std::fs::remove_dir_all(&project_root);
    (daemon, module, consumer, route_channel)
}

// ---- tests --------------------------------------------------------------------

/// The full wire path: HELLO registration → catalog → route.open →
/// backup.status answers the honest not-enrolled shape.
#[tokio::test]
async fn skeleton_round_trips_backup_status_over_the_wire() {
    let (_daemon, _module, mut consumer, route_channel) = open_engram_route().await;

    let frame = route_request(
        &mut consumer,
        route_channel,
        3,
        serde_json::json!({ "method": "backup.status", "params": {} }),
    )
    .await;
    assert_eq!(frame.header.ty, FrameType::Response);
    let body: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(body["result"]["enrolled"], serde_json::json!(false));
    assert_eq!(
        body["result"]["stage"]["backup"],
        serde_json::json!("not_enrolled")
    );
    assert_eq!(
        body["result"]["stage"]["resume"],
        serde_json::json!("nothing_to_publish")
    );
}

/// Stop-loudly on the wire: mutates refuse with typed errors while
/// enrollment does not exist; unknown methods are named.
#[tokio::test]
async fn skeleton_mutates_refuse_and_unknown_method_names_itself() {
    let (_daemon, _module, mut consumer, route_channel) = open_engram_route().await;

    for (corr, method) in [
        (10u64, "backup.run"),
        (11, "backup.publish"),
        (12, "restore.run"),
    ] {
        let frame = route_request(
            &mut consumer,
            route_channel,
            corr,
            serde_json::json!({ "method": method, "params": {} }),
        )
        .await;
        assert_eq!(frame.header.ty, FrameType::Error, "{method} must refuse");
        let body: Value = serde_json::from_slice(&frame.body).unwrap();
        assert_eq!(body["code"], serde_json::json!("not_enrolled"), "{method}");
    }

    let frame = route_request(
        &mut consumer,
        route_channel,
        13,
        serde_json::json!({ "method": "bogus.op", "params": {} }),
    )
    .await;
    assert_eq!(frame.header.ty, FrameType::Error);
    let body: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(body["code"], serde_json::json!("unknown_method"));

    // engram.enroll without managed storage (this daemon resolves no
    // storage descriptor): typed no_storage refusal — the keystore has
    // no home, so the ceremony must not run.
    let frame = route_request(
        &mut consumer,
        route_channel,
        14,
        serde_json::json!({ "method": "engram.enroll", "params": {"localOnly": true} }),
    )
    .await;
    assert_eq!(frame.header.ty, FrameType::Error);
    let body: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(body["code"], serde_json::json!("no_storage"));
}

/// The enroll → backup.run → generation-advance loop over the real
/// wire: the module receives managed storage via HELLO_ACK, enrolls
/// (real ceremony: BMK, device key, recovery code), captures a real
/// source tree through the full local pipeline, and status reflects
/// every step from persisted state — including across a second
/// backup.run (device_seq advances).
#[tokio::test]
async fn enroll_and_backup_over_the_wire() {
    let (daemon, _module, mut consumer, route_channel) = open_engram_route_with_storage().await;

    // Pre-enroll: status says not enrolled, store ready.
    let frame = route_request(
        &mut consumer,
        route_channel,
        20,
        serde_json::json!({ "method": "backup.status", "params": {} }),
    )
    .await;
    let body: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(body["result"]["enrolled"], serde_json::json!(false));
    assert_eq!(body["result"]["storeReady"], serde_json::json!(true));

    // Enroll: a recovery code comes back and remains resumable until typed confirmation.
    let frame = route_request(
        &mut consumer,
        route_channel,
        21,
        serde_json::json!({ "method": "engram.enroll", "params": {"localOnly": true} }),
    )
    .await;
    assert_eq!(frame.header.ty, FrameType::Response);
    let body: Value = serde_json::from_slice(&frame.body).unwrap();
    let code = body["result"]["recoveryCode"].as_str().unwrap().to_string();
    assert_eq!(code.len(), 34, "26+2 symbols in 7 dash-joined groups");
    let account = body["result"]["account"].as_str().unwrap().to_string();

    // An uncertain-response retry returns the identical code, not fresh material.
    let frame = route_request(
        &mut consumer,
        route_channel,
        22,
        serde_json::json!({ "method": "engram.enroll", "params": {"localOnly": true} }),
    )
    .await;
    assert_eq!(frame.header.ty, FrameType::Response);
    let retry: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(retry["result"]["recoveryCode"], serde_json::json!(code));

    let frame = route_request(
        &mut consumer,
        route_channel,
        220,
        serde_json::json!({ "method": "engram.recovery_confirm", "params": {"recoveryCode": code} }),
    )
    .await;
    assert_eq!(frame.header.ty, FrameType::Response);

    // Confirmation completes enrollment and prevents subsequent enrollment attempts.
    let frame = route_request(
        &mut consumer,
        route_channel,
        221,
        serde_json::json!({ "method": "engram.enroll", "params": {"localOnly": true} }),
    )
    .await;
    assert_eq!(frame.header.ty, FrameType::Error);
    let body: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(body["code"], serde_json::json!("already_enrolled"));

    // A real source tree + descriptor.
    let src = daemon.temp_dir.join("src");
    std::fs::create_dir_all(src.join("tree")).unwrap();
    std::fs::write(src.join("tree/a.toml"), b"alpha = 1\n").unwrap();
    std::fs::write(src.join("tree/b.bin"), vec![7u8; 100_000]).unwrap();
    let descriptor_path = daemon.temp_dir.join("engram-catalog.json");
    std::fs::write(
        &descriptor_path,
        r#"{"schema_version":1,"module_id":"configs","entries":[
            {"entry_id":"configs/tree","class":"portable","mechanism":"filetree","path":"tree"}
        ]}"#,
    )
    .unwrap();

    // backup.run: the full local pipeline.
    let frame = route_request(
        &mut consumer,
        route_channel,
        23,
        serde_json::json!({ "method": "backup.run", "params": {
            "descriptorPath": descriptor_path.to_string_lossy(),
            "sourceRoot": src.to_string_lossy(),
            "captureOnly": true,
        }}),
    )
    .await;
    assert_eq!(
        frame.header.ty,
        FrameType::Response,
        "backup.run should succeed: {}",
        String::from_utf8_lossy(&frame.body)
    );
    let body: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(body["result"]["generation"], serde_json::json!(1));
    assert_eq!(body["result"]["entries"], serde_json::json!(1));
    assert_eq!(body["result"]["published"], serde_json::json!(false));
    assert!(body["result"]["totalChunks"].as_u64().unwrap() >= 2);
    assert_eq!(
        body["result"]["pinnedObjects"],
        serde_json::json!(0),
        "first run: nothing to pin"
    );

    // Run again: device_seq advances (the §6 per-device chain), and
    // the dedup map warmed by run 1 turns every unchanged chunk into a
    // pin — nothing re-uploads for identical content (§5.3).
    let frame = route_request(
        &mut consumer,
        route_channel,
        24,
        serde_json::json!({ "method": "backup.run", "params": {
            "descriptorPath": descriptor_path.to_string_lossy(),
            "sourceRoot": src.to_string_lossy(),
            "captureOnly": true,
        }}),
    )
    .await;
    let body: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(body["result"]["generation"], serde_json::json!(2));
    assert_eq!(
        body["result"]["pinnedObjects"], body["result"]["totalChunks"],
        "unchanged content must dedup fully on the second run: {body}"
    );
    assert_eq!(
        body["result"]["uploadObjects"],
        serde_json::json!(1),
        "only the manifest uploads"
    );

    // Status now: enrolled, same account.
    let frame = route_request(
        &mut consumer,
        route_channel,
        25,
        serde_json::json!({ "method": "backup.status", "params": {} }),
    )
    .await;
    let body: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(body["result"]["enrolled"], serde_json::json!(true));
    assert_eq!(body["result"]["account"], serde_json::json!(account));
    assert_eq!(
        body["result"]["stage"]["backup"],
        serde_json::json!("enrolled_local_only")
    );
    assert_eq!(
        body["result"]["stage"]["resume"],
        serde_json::json!("backup.publish")
    );
    assert_eq!(
        body["result"]["lastGeneration"]["generation"],
        serde_json::json!(2)
    );
    assert_eq!(body["result"]["staleness"], serde_json::json!("fresh"));

    // restore.run generation 1 into a fresh root: the ORIGINAL bytes
    // come back although the source tree has since changed — the
    // full backup→restore loop over the wire. First a DRY RUN: the
    // plan reports adds, nothing lands on disk.
    std::fs::write(src.join("tree/a.toml"), b"alpha = MUTATED\n").unwrap();
    let restore_root = daemon.temp_dir.join("restored");
    let frame = route_request(
        &mut consumer,
        route_channel,
        30,
        serde_json::json!({ "method": "restore.run", "params": {
            "generation": 1,
            "targetRoot": restore_root.to_string_lossy(),
            "dryRun": true,
        }}),
    )
    .await;
    let body: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(body["result"]["dryRun"], serde_json::json!(true));
    assert_eq!(
        body["result"]["plan"][0]["action"],
        serde_json::json!("add")
    );
    assert!(!restore_root.exists(), "dry run must write nothing");

    let frame = route_request(
        &mut consumer,
        route_channel,
        26,
        serde_json::json!({ "method": "restore.run", "params": {
            "generation": 1,
            "targetRoot": restore_root.to_string_lossy(),
        }}),
    )
    .await;
    assert_eq!(
        frame.header.ty,
        FrameType::Response,
        "restore.run should succeed: {}",
        String::from_utf8_lossy(&frame.body)
    );
    let body: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(body["result"]["generation"], serde_json::json!(1));
    assert_eq!(
        body["result"]["restored"],
        serde_json::json!(["configs/tree"])
    );
    let restored = std::fs::read(restore_root.join("configs_tree/a.toml")).unwrap();
    assert_eq!(
        restored, b"alpha = 1\n",
        "generation-1 bytes, not the mutated file"
    );
    let big = std::fs::read(restore_root.join("configs_tree/b.bin")).unwrap();
    assert_eq!(big, vec![7u8; 100_000]);

    // Unknown generation refuses typed.
    let frame = route_request(
        &mut consumer,
        route_channel,
        27,
        serde_json::json!({ "method": "restore.run", "params": {
            "generation": 99,
            "targetRoot": restore_root.to_string_lossy(),
        }}),
    )
    .await;
    assert_eq!(frame.header.ty, FrameType::Error);
    let body: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(body["code"], serde_json::json!("not_found"));

    // Restore generation 2 — its manifest references generation 1's
    // objects via dedup (cross-publication staging lookup).
    let restore_root2 = daemon.temp_dir.join("restored2");
    let frame = route_request(
        &mut consumer,
        route_channel,
        28,
        serde_json::json!({ "method": "restore.run", "params": {
            "generation": 2,
            "targetRoot": restore_root2.to_string_lossy(),
        }}),
    )
    .await;
    assert_eq!(
        frame.header.ty,
        FrameType::Response,
        "restore of a dedup'd generation should succeed: {}",
        String::from_utf8_lossy(&frame.body)
    );
    let restored = std::fs::read(restore_root2.join("configs_tree/b.bin")).unwrap();
    assert_eq!(restored, vec![7u8; 100_000]);

    // OVERWRITE GATE: drift a restored file, then restore again WITHOUT
    // overwrite — typed refusal naming the conflict, file untouched.
    std::fs::write(restore_root2.join("configs_tree/a.toml"), b"drifted\n").unwrap();
    let frame = route_request(
        &mut consumer,
        route_channel,
        31,
        serde_json::json!({ "method": "restore.run", "params": {
            "generation": 2,
            "targetRoot": restore_root2.to_string_lossy(),
        }}),
    )
    .await;
    assert_eq!(frame.header.ty, FrameType::Error);
    let body: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(body["code"], serde_json::json!("would_overwrite"));
    assert_eq!(
        std::fs::read(restore_root2.join("configs_tree/a.toml")).unwrap(),
        b"drifted\n",
        "refused restore must not touch the target"
    );

    // With overwrite:true it proceeds, and the drifted state is kept
    // in the pre-restore backup (keepBackup defaults on).
    let frame = route_request(
        &mut consumer,
        route_channel,
        32,
        serde_json::json!({ "method": "restore.run", "params": {
            "generation": 2,
            "targetRoot": restore_root2.to_string_lossy(),
            "overwrite": true,
        }}),
    )
    .await;
    assert_eq!(
        frame.header.ty,
        FrameType::Response,
        "{}",
        String::from_utf8_lossy(&frame.body)
    );
    let body: Value = serde_json::from_slice(&frame.body).unwrap();
    let backup = body["result"]["preRestoreBackup"].as_str().unwrap();
    assert_eq!(
        std::fs::read(restore_root2.join("configs_tree/a.toml")).unwrap(),
        b"alpha = 1\n",
        "generation-2 bytes restored (captured before the mutation)"
    );
    assert_eq!(
        std::fs::read(std::path::Path::new(backup).join("configs_tree/a.toml")).unwrap(),
        b"drifted\n",
        "pre-restore state retained in the backup dir"
    );
}

/// A paths-filtered restore only reads and materializes the selected
/// manifest entry. Removing the other entry's staged chunks makes an
/// accidental over-fetch fail, while the selected entry still restores.
#[tokio::test]
async fn selective_restore_filters_entries_and_fails_closed() {
    let (daemon, _module, mut consumer, route) = open_engram_route_with_storage().await;

    let frame = route_request(
        &mut consumer,
        route,
        70,
        serde_json::json!({ "method": "engram.enroll", "params": {"localOnly": true} }),
    )
    .await;
    assert_eq!(frame.header.ty, FrameType::Response);

    let src = daemon.temp_dir.join("selective-src");
    std::fs::create_dir_all(src.join("selected")).unwrap();
    std::fs::create_dir_all(src.join("unselected")).unwrap();
    std::fs::write(src.join("selected/selected.wal"), b"selected wal\n").unwrap();
    let mut unselected = Vec::with_capacity(100_000);
    let mut x: u64 = 0x9E3779B97F4A7C15;
    while unselected.len() < 100_000 {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        unselected.extend_from_slice(&x.to_le_bytes());
    }
    std::fs::write(src.join("unselected/unselected.wal"), &unselected).unwrap();
    let descriptor_path = daemon.temp_dir.join("selective-catalog.json");
    std::fs::write(
        &descriptor_path,
        r#"{"schema_version":1,"module_id":"broca","entries":[
            {"entry_id":"wal/selected.wal","class":"portable","mechanism":"filetree","path":"selected"},
            {"entry_id":"wal/unselected.wal","class":"portable","mechanism":"filetree","path":"unselected"}
        ]}"#,
    )
    .unwrap();

    let frame = route_request(
        &mut consumer,
        route,
        71,
        serde_json::json!({ "method": "backup.run", "params": {
            "descriptorPath": descriptor_path.to_string_lossy(),
            "sourceRoot": src.to_string_lossy(),
            "captureOnly": true,
        }}),
    )
    .await;
    assert_eq!(
        frame.header.ty,
        FrameType::Response,
        "{}",
        String::from_utf8_lossy(&frame.body)
    );

    // Remove the large unselected payload from local staging. A selective
    // restore must not ask StagingSource for it.
    let staging_root = daemon.temp_dir.join("data/cortexkit/engram/staging");
    let publication_dir = std::fs::read_dir(&staging_root)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let removed = std::fs::read_dir(&publication_dir)
        .unwrap()
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .is_some_and(|name| name.to_string_lossy().len() == 32)
                && std::fs::metadata(path).unwrap().len() > 20_000
        })
        .map(|path| std::fs::remove_file(path).unwrap())
        .count();
    assert!(
        removed > 0,
        "the unselected random WAL should have staged chunks"
    );

    let selected_root = daemon.temp_dir.join("selected-restore");
    let frame = route_request(
        &mut consumer,
        route,
        72,
        serde_json::json!({ "method": "restore.run", "params": {
            "generation": 1,
            "targetRoot": selected_root.to_string_lossy(),
            "paths": ["wal/selected.wal"],
        }}),
    )
    .await;
    assert_eq!(
        frame.header.ty,
        FrameType::Response,
        "{}",
        String::from_utf8_lossy(&frame.body)
    );
    let body: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(
        body["result"]["paths"],
        serde_json::json!(["wal/selected.wal"])
    );
    assert_eq!(
        body["result"]["restored"],
        serde_json::json!(["wal/selected.wal"])
    );
    assert_eq!(
        std::fs::read(selected_root.join("wal_selected.wal/selected.wal")).unwrap(),
        b"selected wal\n"
    );
    assert_eq!(std::fs::read_dir(&selected_root).unwrap().count(), 1);

    let dry_root = daemon.temp_dir.join("selective-dry-run");
    let frame = route_request(
        &mut consumer,
        route,
        73,
        serde_json::json!({ "method": "restore.run", "params": {
            "generation": 1,
            "targetRoot": dry_root.to_string_lossy(),
            "paths": ["wal/selected.wal"],
            "dryRun": true,
        }}),
    )
    .await;
    assert_eq!(
        frame.header.ty,
        FrameType::Response,
        "{}",
        String::from_utf8_lossy(&frame.body)
    );
    let body: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(body["result"]["dryRun"], serde_json::json!(true));
    assert_eq!(
        body["result"]["paths"],
        serde_json::json!(["wal/selected.wal"])
    );
    assert!(body["result"]["plan"]
        .as_array()
        .unwrap()
        .iter()
        .all(|change| change["entry"] == "wal/selected.wal"));
    assert!(!dry_root.exists(), "dry run must not mutate the target");

    let unmatched_root = daemon.temp_dir.join("unmatched-restore");
    std::fs::create_dir_all(&unmatched_root).unwrap();
    std::fs::write(unmatched_root.join("sentinel"), b"keep").unwrap();
    let frame = route_request(
        &mut consumer,
        route,
        74,
        serde_json::json!({ "method": "restore.run", "params": {
            "generation": 1,
            "targetRoot": unmatched_root.to_string_lossy(),
            "paths": ["wal/missing.wal"],
        }}),
    )
    .await;
    assert_eq!(frame.header.ty, FrameType::Error);
    let body: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(body["code"], serde_json::json!("restore_paths_unmatched"));
    assert!(body["message"]
        .as_str()
        .unwrap()
        .contains("wal/missing.wal"));
    assert_eq!(
        std::fs::read(unmatched_root.join("sentinel")).unwrap(),
        b"keep"
    );

    let empty_root = daemon.temp_dir.join("empty-restore");
    std::fs::create_dir_all(&empty_root).unwrap();
    std::fs::write(empty_root.join("sentinel"), b"keep").unwrap();
    let frame = route_request(
        &mut consumer,
        route,
        75,
        serde_json::json!({ "method": "restore.run", "params": {
            "generation": 1,
            "targetRoot": empty_root.to_string_lossy(),
            "paths": [],
        }}),
    )
    .await;
    assert_eq!(frame.header.ty, FrameType::Error);
    let body: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(body["code"], serde_json::json!("restore_paths_unmatched"));
    assert!(body["message"].as_str().unwrap().contains("[]"));
    assert_eq!(std::fs::read(empty_root.join("sentinel")).unwrap(), b"keep");
}

/// LIVE cloud publication: the full backup.run with a real deployed
/// Worker — enroll, publish genesis, capture + publish to the cloud,
/// verify the account state advanced. `#[ignore]` because it needs a
/// deployed engram-worker + the dev JWT fixture; run explicitly:
///   ENGRAM_WORKER_URL=https://... ENGRAM_JWT_SEED=path \
///   cargo test -p engram-module --test skeleton_e2e -- --ignored
#[tokio::test]
#[ignore]
async fn live_cloud_backup_publishes() {
    let Ok(worker_url) = std::env::var("ENGRAM_WORKER_URL") else {
        panic!("set ENGRAM_WORKER_URL");
    };
    let seed_path = std::env::var("ENGRAM_JWT_SEED").expect("set ENGRAM_JWT_SEED");

    let (daemon, _module, mut consumer, route) = open_engram_route_with_storage().await;

    // Enroll (local ceremony).
    let frame = route_request(
        &mut consumer,
        route,
        40,
        serde_json::json!({ "method": "engram.enroll", "params": {"localOnly": true} }),
    )
    .await;
    assert_eq!(frame.header.ty, FrameType::Response);
    let body: Value = serde_json::from_slice(&frame.body).unwrap();
    let account_hex = body["result"]["account"].as_str().unwrap().to_string();
    let recovery_code = body["result"]["recoveryCode"].as_str().unwrap().to_string();

    // Mint a JWT for this account with the dev fixture key.
    let seed: [u8; 32] = std::fs::read(&seed_path).unwrap().try_into().unwrap();
    let jwt = mint_fixture_jwt(&seed, &account_hex);

    let src = daemon.temp_dir.join("src");
    std::fs::create_dir_all(src.join("tree")).unwrap();
    std::fs::write(src.join("tree/live.txt"), b"live cloud bytes\n").unwrap();
    let descriptor_path = daemon.temp_dir.join("engram-catalog.json");
    std::fs::write(
        &descriptor_path,
        r#"{"schema_version":1,"module_id":"configs","entries":[
            {"entry_id":"configs/tree","class":"portable","mechanism":"filetree","path":"tree"}
        ]}"#,
    )
    .unwrap();

    let frame = route_request(
        &mut consumer,
        route,
        41,
        serde_json::json!({ "method": "backup.run", "params": {
            "descriptorPath": descriptor_path.to_string_lossy(),
            "sourceRoot": src.to_string_lossy(),
            "workerUrl": worker_url,
            "accountJwt": jwt,
        }}),
    )
    .await;
    assert_eq!(
        frame.header.ty,
        FrameType::Response,
        "live cloud backup should publish: {}",
        String::from_utf8_lossy(&frame.body)
    );
    let body: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(
        body["result"]["published"],
        serde_json::json!(true),
        "{body}"
    );
    assert_eq!(
        body["result"]["cloud"]["ok"],
        serde_json::json!("head_cas"),
        "{body}"
    );

    // THE POINT OF THE PRODUCT: delete every locally staged object
    // (simulating a fresh machine that only holds the keystore +
    // store), then restore FROM THE CLOUD.
    let staging_root = daemon.temp_dir.join("data/cortexkit/engram/staging");
    std::fs::remove_dir_all(&staging_root).expect("staged objects existed");
    assert!(!staging_root.exists());

    let restore_root = daemon.temp_dir.join("restored-from-cloud");
    let frame = route_request(
        &mut consumer,
        route,
        42,
        serde_json::json!({ "method": "restore.run", "params": {
            "generation": 1,
            "targetRoot": restore_root.to_string_lossy(),
            "workerUrl": worker_url,
            "accountJwt": jwt,
        }}),
    )
    .await;
    assert_eq!(
        frame.header.ty,
        FrameType::Response,
        "cloud restore should succeed: {}",
        String::from_utf8_lossy(&frame.body)
    );
    let restored = std::fs::read(restore_root.join("configs_tree/live.txt")).unwrap();
    assert_eq!(
        restored, b"live cloud bytes\n",
        "cloud round trip is byte-identical"
    );

    // ---- STAGED-DIR RETENTION ----------------------------------------
    // A second cloud publication sweeps the FIRST generation's staging
    // (published + older), keeps its own, and restore of generation 1
    // still works via cloud GETs.
    std::fs::write(src.join("tree/live.txt"), b"second generation\n").unwrap();
    let frame = route_request(
        &mut consumer,
        route,
        45,
        serde_json::json!({ "method": "backup.run", "params": {
            "descriptorPath": descriptor_path.to_string_lossy(),
            "sourceRoot": src.to_string_lossy(),
            "workerUrl": worker_url,
            "accountJwt": jwt,
        }}),
    )
    .await;
    assert_eq!(
        frame.header.ty,
        FrameType::Response,
        "{}",
        String::from_utf8_lossy(&frame.body)
    );
    let body: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(body["result"]["published"], serde_json::json!(true));
    let staging_root2 = daemon.temp_dir.join("data/cortexkit/engram/staging");
    let remaining: Vec<_> = std::fs::read_dir(&staging_root2)
        .map(|rd| rd.flatten().count())
        .into_iter()
        .collect();
    assert_eq!(
        remaining,
        vec![1],
        "only the newest published staging dir survives"
    );

    let g1_root = daemon.temp_dir.join("g1-after-retention");
    let frame = route_request(
        &mut consumer,
        route,
        46,
        serde_json::json!({ "method": "restore.run", "params": {
            "generation": 1,
            "targetRoot": g1_root.to_string_lossy(),
            "workerUrl": worker_url,
            "accountJwt": jwt,
        }}),
    )
    .await;
    assert_eq!(
        frame.header.ty,
        FrameType::Response,
        "generation 1 must restore from cloud after its staging was swept: {}",
        String::from_utf8_lossy(&frame.body)
    );
    assert_eq!(
        std::fs::read(g1_root.join("configs_tree/live.txt")).unwrap(),
        b"live cloud bytes\n"
    );

    // ---- TOTAL-LOSS DRILL --------------------------------------------
    // A SECOND daemon with a fresh, empty data home = a brand-new
    // machine holding nothing but {account id + recovery code + JWT}.
    drop(consumer);
    let (daemon2, _module2, mut consumer2, route2) = open_engram_route_with_storage().await;

    let frame = route_request(
        &mut consumer2,
        route2,
        50,
        serde_json::json!({ "method": "engram.recover", "params": {
            "accountId": account_hex,
            "recoveryCode": recovery_code,
            "workerUrl": worker_url,
            "accountJwt": jwt,
        }}),
    )
    .await;
    assert_eq!(
        frame.header.ty,
        FrameType::Response,
        "total-loss recovery should succeed: {}",
        String::from_utf8_lossy(&frame.body)
    );
    let body: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(body["result"]["recoveredEpochs"], serde_json::json!([0]));

    // The recovered machine's status: enrolled, same account.
    let frame = route_request(
        &mut consumer2,
        route2,
        51,
        serde_json::json!({ "method": "backup.status", "params": {} }),
    )
    .await;
    let body: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(body["result"]["enrolled"], serde_json::json!(true));
    assert_eq!(body["result"]["account"], serde_json::json!(account_hex));

    // DATA RECOVERY: no local generations ledger exists on this
    // machine — omitting 'generation' restores the CLOUD HEAD (the
    // lost device's last published state), signature verified against
    // the recovered roster snapshot.
    let recovered_data = daemon2.temp_dir.join("recovered-data");
    let frame = route_request(
        &mut consumer2,
        route2,
        52,
        serde_json::json!({ "method": "restore.run", "params": {
            "targetRoot": recovered_data.to_string_lossy(),
            "workerUrl": worker_url,
            "accountJwt": jwt,
        }}),
    )
    .await;
    assert_eq!(
        frame.header.ty,
        FrameType::Response,
        "cloud-head restore on the recovered machine should succeed: {}",
        String::from_utf8_lossy(&frame.body)
    );
    let restored = std::fs::read(recovered_data.join("configs_tree/live.txt")).unwrap();
    assert_eq!(
        restored, b"second generation\n",
        "the lost machine's LATEST data (the cloud head) is back from nothing but the code"
    );

    // Point-in-time by seq still refuses honestly (no local ledger).
    let frame = route_request(
        &mut consumer2,
        route2,
        53,
        serde_json::json!({ "method": "restore.run", "params": {
            "generation": 1,
            "targetRoot": daemon2.temp_dir.join("x").to_string_lossy(),
            "workerUrl": worker_url,
            "accountJwt": jwt,
        }}),
    )
    .await;
    assert_eq!(frame.header.ty, FrameType::Error);
    let body: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(body["code"], serde_json::json!("not_found"), "{body}");
}

fn mint_fixture_jwt(seed: &[u8; 32], sub: &str) -> String {
    use ed25519_dalek::Signer;
    let key = ed25519_dalek::SigningKey::from_bytes(seed);
    let b64 = |data: &[u8]| -> String {
        const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::new();
        for chunk in data.chunks(3) {
            let mut buf = [0u8; 3];
            buf[..chunk.len()].copy_from_slice(chunk);
            let n = u32::from_be_bytes([0, buf[0], buf[1], buf[2]]);
            for i in 0..(chunk.len() * 8).div_ceil(6) {
                out.push(T[((n >> (18 - 6 * i)) & 0x3F) as usize] as char);
            }
        }
        out
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let header = r#"{"alg":"EdDSA","kid":"engram-test-1"}"#;
    let payload = format!(
        "{{\"iss\":\"https://account.cortexkit.io\",\"aud\":\"cortexkit-fed\",\"sub\":\"{sub}\",\"exp\":{}}}",
        now + 3600
    );
    let input = format!("{}.{}", b64(header.as_bytes()), b64(payload.as_bytes()));
    let sig = key.sign(input.as_bytes());
    format!("{input}.{}", b64(&sig.to_bytes()))
}

/// backup.verify: full-coverage restorability check over the wire —
/// green on an intact generation, then a corrupted staged object is
/// NAMED in the failure report (digest/AEAD class), never silently
/// passed.
#[tokio::test]
async fn verify_catches_corruption() {
    let (daemon, _module, mut consumer, route) = open_engram_route_with_storage().await;

    // Enroll + one generation.
    let frame = route_request(
        &mut consumer,
        route,
        60,
        serde_json::json!({ "method": "engram.enroll", "params": {"localOnly": true} }),
    )
    .await;
    assert_eq!(frame.header.ty, FrameType::Response);
    let src = daemon.temp_dir.join("src");
    std::fs::create_dir_all(src.join("tree")).unwrap();
    // Incompressible content (xorshift stream) so the sealed chunk
    // stays large enough to find and corrupt mid-ciphertext — a
    // periodic pattern would compress to nearly nothing.
    let mut data = Vec::with_capacity(50_000);
    let mut x: u64 = 0x9E3779B97F4A7C15;
    while data.len() < 50_000 {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        data.extend_from_slice(&x.to_le_bytes());
    }
    std::fs::write(src.join("tree/data.bin"), &data).unwrap();
    let descriptor_path = daemon.temp_dir.join("engram-catalog.json");
    std::fs::write(
        &descriptor_path,
        r#"{"schema_version":1,"module_id":"configs","entries":[
            {"entry_id":"configs/tree","class":"portable","mechanism":"filetree","path":"tree"}
        ]}"#,
    )
    .unwrap();
    let frame = route_request(
        &mut consumer,
        route,
        61,
        serde_json::json!({ "method": "backup.run", "params": {
            "descriptorPath": descriptor_path.to_string_lossy(),
            "sourceRoot": src.to_string_lossy(),
            "captureOnly": true,
        }}),
    )
    .await;
    assert_eq!(frame.header.ty, FrameType::Response);

    // Full verify: green.
    let frame = route_request(
        &mut consumer,
        route,
        62,
        serde_json::json!({ "method": "backup.verify", "params": { "generation": 1 } }),
    )
    .await;
    assert_eq!(
        frame.header.ty,
        FrameType::Response,
        "verify: {}",
        String::from_utf8_lossy(&frame.body)
    );
    let body: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(body["result"]["ok"], serde_json::json!(true));
    assert!(body["result"]["chunksChecked"].as_u64().unwrap() >= 1);
    assert!(body["result"]["scope"]
        .as_str()
        .unwrap()
        .starts_with("FULL"));

    // Corrupt one staged chunk on disk (flip a ciphertext byte —
    // stock storage would serve it happily; the AEAD must not).
    let staging_root = daemon.temp_dir.join("data/cortexkit/engram/staging");
    let pub_dir = std::fs::read_dir(&staging_root)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let chunk = std::fs::read_dir(&pub_dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .find(|p| {
            let n = p.file_name().unwrap().to_string_lossy().into_owned();
            n.len() == 32 && std::fs::metadata(p).unwrap().len() > 20_000
        })
        .expect("a staged chunk object");
    let mut bytes = std::fs::read(&chunk).unwrap();
    let at = bytes.len() - 10;
    bytes[at] ^= 1;
    std::fs::write(&chunk, &bytes).unwrap();

    let frame = route_request(
        &mut consumer,
        route,
        63,
        serde_json::json!({ "method": "backup.verify", "params": { "generation": 1 } }),
    )
    .await;
    let body: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(
        body["result"]["ok"],
        serde_json::json!(false),
        "corruption must fail verify"
    );
    let failures = body["result"]["failures"].as_array().unwrap();
    assert_eq!(failures.len(), 1);
    assert_eq!(failures[0]["path"], serde_json::json!("data.bin"));
}

/// Fleet discovery capture: modules drop engram-catalog.json at their
/// data-dir roots; backup.run with NO params discovers, captures the
/// enrolled ones, reports the rest honestly, and restore brings a
/// discovered module's tree back byte-identical.
#[tokio::test]
async fn fleet_discovery_backup() {
    let (daemon, _module, mut consumer, route) = open_engram_route_with_storage().await;

    // Enroll.
    let frame = route_request(
        &mut consumer,
        route,
        50,
        serde_json::json!({ "method": "engram.enroll", "params": {"localOnly": true} }),
    )
    .await;
    assert_eq!(frame.header.ty, FrameType::Response);

    // Two sibling "modules" in the daemon data home: one enrolled with
    // a descriptor + real files, one bare.
    let data_home = daemon.temp_dir.join("data/cortexkit");
    let alpha = data_home.join("alphamod");
    std::fs::create_dir_all(alpha.join("docs")).unwrap();
    std::fs::write(alpha.join("docs/readme.md"), b"alpha docs\n").unwrap();
    std::fs::write(
        alpha.join("engram-catalog.json"),
        r#"{"schema_version":1,"module_id":"alphamod","entries":[
            {"entry_id":"alphamod/docs","class":"portable","mechanism":"filetree","path":"docs"},
            {"entry_id":"alphamod/cache","class":"rebuild","mechanism":"filetree","path":"cache"}
        ]}"#,
    )
    .unwrap();
    std::fs::create_dir_all(data_home.join("baremod")).unwrap();

    // Fleet backup: no params.
    let frame = route_request(
        &mut consumer,
        route,
        51,
        serde_json::json!({ "method": "backup.run", "params": {"captureOnly": true} }),
    )
    .await;
    assert_eq!(
        frame.header.ty,
        FrameType::Response,
        "fleet backup should succeed: {}",
        String::from_utf8_lossy(&frame.body)
    );
    let body: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(
        body["result"]["entries"],
        serde_json::json!(1),
        "alpha's docs entry"
    );
    let fleet = body["result"]["fleet"].as_array().unwrap();
    let statuses: Vec<(String, String)> = fleet
        .iter()
        .map(|s| {
            (
                s["module"].as_str().unwrap().to_string(),
                s["status"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    assert!(statuses.contains(&("alphamod".into(), "captured".into())));
    assert!(statuses.contains(&("baremod".into(), "not_enrolled".into())));

    // Restore alpha's entry into a fresh root.
    let restore_root = daemon.temp_dir.join("fleet-restored");
    let frame = route_request(
        &mut consumer,
        route,
        52,
        serde_json::json!({ "method": "restore.run", "params": {
            "generation": 1,
            "entry": "alphamod/docs",
            "targetRoot": restore_root.to_string_lossy(),
        }}),
    )
    .await;
    assert_eq!(
        frame.header.ty,
        FrameType::Response,
        "restore: {}",
        String::from_utf8_lossy(&frame.body)
    );
    let restored = std::fs::read(restore_root.join("alphamod_docs/readme.md")).unwrap();
    assert_eq!(restored, b"alpha docs\n");
}

/// Repro for the production teardown class (three health kills on
/// 2026-07-20): the supervisor's health probe must answer within its 5s
/// deadline WHILE a wire-driven publish is in flight. The mock cloud
/// parks the publish's first HTTP call for ~15 seconds, longer than the
/// probe deadline — with the read loop parked (pre-8360fd2) every probe
/// in that window dies; with concurrent dispatch they must all answer.
#[tokio::test]
async fn health_probe_answers_while_a_wire_publish_is_in_flight() {
    let (daemon, _module, mut consumer, route) = open_engram_route_with_storage().await;

    // Enroll + stage one local generation so backup.publish has work.
    let frame = route_request(
        &mut consumer,
        route,
        60,
        serde_json::json!({ "method": "engram.enroll", "params": {"localOnly": true} }),
    )
    .await;
    assert_eq!(frame.header.ty, FrameType::Response);

    let src = daemon.temp_dir.join("probe-src");
    std::fs::create_dir_all(src.join("tree")).unwrap();
    std::fs::write(src.join("tree/data.bin"), vec![7u8; 256 * 1024]).unwrap();
    let descriptor_path = daemon.temp_dir.join("probe-catalog.json");
    std::fs::write(
        &descriptor_path,
        r#"{"schema_version":1,"module_id":"probe","entries":[
            {"entry_id":"probe/tree","class":"portable","mechanism":"filetree","path":"tree"}
        ]}"#,
    )
    .unwrap();
    let frame = route_request(
        &mut consumer,
        route,
        61,
        serde_json::json!({ "method": "backup.run", "params": {
            "descriptorPath": descriptor_path.to_string_lossy(),
            "sourceRoot": src.to_string_lossy(),
            "captureOnly": true,
        }}),
    )
    .await;
    assert_eq!(frame.header.ty, FrameType::Response);

    // A cloud that accepts one TCP connection and then just sits on it:
    // the publish's first HTTP call blocks in flight until the mock
    // drops ~15s later. No protocol fidelity needed — the point is a
    // long-lived in-flight management op, not a successful publish.
    let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    let cloud_url = format!("http://{}", listener.local_addr().unwrap());
    let mock = std::thread::spawn(move || {
        let mut held = Vec::new();
        // Hold PAST the module's 30s session-scheduler tick: the prod
        // kills began exactly one tick after publish start, so the probe
        // window must cross at least two ticks to be evidence.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(75);
        listener.set_nonblocking(true).unwrap();
        while std::time::Instant::now() < deadline {
            if let Ok((stream, _)) = listener.accept() {
                held.push(stream); // never answered; reqwest waits
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    });

    // Wiring sanity: the probe must answer instantly while the module
    // is idle — otherwise the hammer below measures test plumbing, not
    // the defect.
    let mut probe_stream = connect_consumer(&daemon.connection_file_path).await;
    let started = Instant::now();
    let frame = control_rpc(
        &mut probe_stream,
        99,
        serde_json::json!({ "op": "supervisor.health_probe", "module_id": MODULE_ID }),
    )
    .await;
    assert_eq!(
        frame.header.ty,
        FrameType::Response,
        "idle probe must answer: {}",
        String::from_utf8_lossy(&frame.body)
    );
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "idle probe was already slow"
    );
    eprintln!("[repro] idle probe ok in {:?}", started.elapsed());

    // Fire backup.publish WITHOUT waiting for its response.
    let (route_channel, route_epoch) = route;
    let publish = subc_core::Frame::build(
        FrameType::Request,
        Flags::new(false, Priority::Interactive, false),
        route_channel,
        route_epoch,
        62,
        serde_json::to_vec(&serde_json::json!({ "method": "backup.publish", "params": {
            "workerUrl": cloud_url,
            "accountJwt": "probe-jwt",
        }}))
        .unwrap(),
    )
    .unwrap();
    write_frame(&mut consumer, &publish).await.unwrap();

    // Hammer supervisor health probes through the daemon while the
    // publish sits in flight. Every probe must answer well inside the
    // 5s supervisor deadline; three misses is a production teardown.
    let mut saw_in_flight_metric = false;
    for i in 0u64..35 {
        sleep(Duration::from_millis(2000)).await;
        let started = Instant::now();
        let frame = control_rpc(
            &mut probe_stream,
            100 + i,
            serde_json::json!({ "op": "supervisor.health_probe", "module_id": MODULE_ID }),
        )
        .await;
        let elapsed = started.elapsed();
        eprintln!(
            "[repro] probe {i} answered as {:?} in {elapsed:?}",
            frame.header.ty
        );
        assert_eq!(
            frame.header.ty,
            FrameType::Response,
            "probe {i} errored while a publish was in flight: {}",
            String::from_utf8_lossy(&frame.body)
        );
        assert!(
            elapsed < Duration::from_secs(5),
            "probe {i} took {elapsed:?} — the supervisor would have counted a failure"
        );
        // The wedged-op metric must surface the stuck publish (name +
        // age) so `ck health` shows a wedge instead of a waiting client
        // discovering it.
        let body = String::from_utf8_lossy(&frame.body);
        if body.contains("oldestOpMethod") && body.contains("backup.publish") {
            saw_in_flight_metric = true;
        }
    }
    assert!(
        saw_in_flight_metric,
        "no probe reported the in-flight backup.publish via oldestOpMethod"
    );

    // The publish eventually fails against the dead mock — that error
    // (not a hang, not a dropped frame) must still arrive on the wire.
    // The mock parks connections for ~20s and reqwest waits out its own
    // timeouts, so allow well past the probe window.
    eprintln!("[repro] probes done; awaiting publish terminal frame");
    let frame = timeout(Duration::from_secs(200), async {
        loop {
            let frame = read_frame_timeout_with(&mut consumer, Duration::from_secs(190)).await;
            if frame.header.corr == 62
                && matches!(frame.header.ty, FrameType::Response | FrameType::Error)
            {
                break frame;
            }
        }
    })
    .await
    .expect("publish must terminate on the wire, never hang");
    assert_eq!(
        frame.header.ty,
        FrameType::Error,
        "mock cloud cannot succeed"
    );
    mock.join().unwrap();
}
