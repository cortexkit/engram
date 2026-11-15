//! Native v3 session scenarios using real Worker and supervised participants.

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
const RECOVERY_NOTES: &[u8] = b"native session recovery fixture\n";
const ABORT_WIRE_LEN: u64 = (engram_core::agent_sync::limits::CUT_MANIFEST_BODY_CAP
    - engram_core::cut::MAX_ITEMS * engram_core::cut::ITEM_LEN) as u64;

use crate::support;

use ed25519_dalek::SigningKey;
use engram_worker_harness::{
    hex,
    proxy::{ProxiedRequest, ProxyFault, RecordingProxy},
    runtime_availability, RuntimeAvailability, V2Credential, WorkerHarness,
};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use subc_protocol::FrameType;

// Real Worker processes contend for startup resources; serialize the scenarios.
// Tokio's non-poisoning mutex also lets later scenarios run after a failure.
fn serial() -> tokio::sync::MutexGuard<'static, ()> {
    SERIAL.blocking_lock()
}

use support::{
    control_rpc, open_engram_route_with_storage_logged, route_request_with, CLOUD_WORK_TIMEOUT,
    MODULE_ID,
};

fn required_runtime() -> Option<std::path::PathBuf> {
    match runtime_availability() {
        RuntimeAvailability::Available(path) => Some(path),
        RuntimeAvailability::Missing(reason) => {
            // Use the shared runtime requirement so a missing Worker cannot
            // silently skip this suite when CI requires real-Worker coverage.
            if engram_worker_harness::worker_runtime_required() {
                panic!("real-Worker runtime is required: {reason}; install it with `npm ci --prefix engram-worker --ignore-scripts`, or set `ENGRAM_ALLOW_WORKER_RUNTIME_SKIP=1` to explicitly allow this test to skip");
            }
            eprintln!("SKIP v3_session_scenarios: real-Worker runtime is absent: {reason}");
            None
        }
    }
}

async fn rpc(
    stream: &mut tokio::net::TcpStream,
    route: (u16, u32),
    corr: u64,
    method: &str,
    params: Value,
) -> Value {
    rpc_with_wait(stream, route, corr, method, params, CLOUD_WORK_TIMEOUT).await
}

async fn rpc_with_wait(
    stream: &mut tokio::net::TcpStream,
    route: (u16, u32),
    corr: u64,
    method: &str,
    params: Value,
    wait: std::time::Duration,
) -> Value {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(90);
    loop {
        let frame = route_request_with(
            stream,
            route,
            corr,
            json!({"method": method, "params": params}),
            wait,
        )
        .await;
        let reply: Value = serde_json::from_slice(&frame.body).unwrap();
        if frame.header.ty == FrameType::Response {
            return reply;
        }
        // A v3 writer must bind and verify the current container before
        // admitting bytes. This refusal precedes the append, so retrying the
        // identical offset cannot duplicate a record.
        assert!(
            method == "session.admit"
                && reply["code"] == "lease_acquiring"
                && tokio::time::Instant::now() < deadline,
            "{method} (corr {corr}) failed: {reply}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

async fn rpc_error(
    stream: &mut tokio::net::TcpStream,
    route: (u16, u32),
    corr: u64,
    method: &str,
    params: Value,
) -> Value {
    let frame = route_request_with(
        stream,
        route,
        corr,
        serde_json::json!({ "method": method, "params": params }),
        CLOUD_WORK_TIMEOUT,
    )
    .await;
    assert_eq!(
        frame.header.ty,
        FrameType::Error,
        "{method} unexpectedly succeeded: {}",
        String::from_utf8_lossy(&frame.body)
    );
    serde_json::from_slice(&frame.body).unwrap()
}

fn bytes<const N: usize>(value: &Value, field: &str) -> [u8; N] {
    let values = value[field].as_array().expect("keystore byte array");
    assert_eq!(values.len(), N, "keystore {field} length");
    std::array::from_fn(|index| values[index].as_u64().unwrap() as u8)
}

fn fixed_hex<const N: usize>(value: &str) -> [u8; N] {
    assert_eq!(value.len(), N * 2, "fixed-width hex");
    std::array::from_fn(|index| u8::from_str_radix(&value[index * 2..index * 2 + 2], 16).unwrap())
}

/// Enroll device A, confirm its recovery code, and publish one generation so
/// the genesis record and the generation exist on the Worker. Returns A's
/// recovery code and its keystore.
async fn enroll_and_publish_for_recovery(
    consumer: &mut tokio::net::TcpStream,
    route: (u16, u32),
    temp_dir: &std::path::Path,
    worker_url: &str,
    account_jwt: &str,
) -> (String, Value) {
    let enrolled = rpc(
        consumer,
        route,
        10,
        "engram.enroll",
        serde_json::json!({
            "accountJwt": account_jwt,
            "quotaBytes": 96_u64 * 1024 * 1024 * 1024,
        }),
    )
    .await;
    let recovery_code = enrolled["result"]["recoveryCode"]
        .as_str()
        .unwrap()
        .to_string();
    rpc(
        consumer,
        route,
        11,
        "engram.recovery_confirm",
        serde_json::json!({ "recoveryCode": recovery_code }),
    )
    .await;
    let source = temp_dir.join("recovery-src");
    std::fs::create_dir_all(source.join("tree")).unwrap();
    std::fs::write(source.join("tree/notes.txt"), RECOVERY_NOTES).unwrap();
    let descriptor = temp_dir.join("recovery-catalog.json");
    std::fs::write(
        &descriptor,
        r#"{"schema_version":1,"module_id":"configs","entries":[{"entry_id":"configs/tree","class":"portable","mechanism":"filetree","path":"tree"}]}"#,
    )
    .unwrap();
    let published = rpc(
        consumer,
        route,
        12,
        "backup.run",
        serde_json::json!({
            "descriptorPath": descriptor,
            "sourceRoot": source,
            "workerUrl": worker_url,
            "accountJwt": account_jwt,
        }),
    )
    .await;
    assert_eq!(published["result"]["published"], true, "{published}");
    let keystore: Value = serde_json::from_slice(
        &std::fs::read(temp_dir.join("data/cortexkit/engram/keystore.json")).unwrap(),
    )
    .unwrap();
    (recovery_code, keystore)
}

/// The keystore the module under `temp_dir` holds right now.
fn read_keystore(temp_dir: &std::path::Path) -> Value {
    serde_json::from_slice(
        &std::fs::read(temp_dir.join("data/cortexkit/engram/keystore.json")).unwrap(),
    )
    .unwrap()
}

/// Recover on the fresh machine behind `consumer` with A's recovery code:
/// `engram.recover`, then `engram.recovery_confirm`. Returns both replies.
async fn recover_on_fresh_machine(
    consumer: &mut tokio::net::TcpStream,
    route: (u16, u32),
    worker_url: &str,
    account_jwt: &str,
    account_id: [u8; 16],
    recovery_code: &str,
) -> (Value, Value) {
    let recovered = rpc(
        consumer,
        route,
        30,
        "engram.recover",
        serde_json::json!({
            "workerUrl": worker_url,
            "accountJwt": account_jwt,
            "accountId": hex(&account_id),
            "recoveryCode": recovery_code,
        }),
    )
    .await;
    assert_eq!(
        recovered["result"]["recoveryConfirmationRequired"], true,
        "{recovered}"
    );
    let confirmed = rpc(
        consumer,
        route,
        31,
        "engram.recovery_confirm",
        serde_json::json!({
            "recoveryCode": recovery_code,
            "workerUrl": worker_url,
            "accountJwt": account_jwt,
        }),
    )
    .await;
    assert_eq!(confirmed["result"]["complete"], true, "{confirmed}");
    (recovered, confirmed)
}

async fn open_supervised_engram_for_door() -> (
    support::TestDaemon,
    subc_daemon::SupervisedModule,
    tokio::net::TcpStream,
    (u16, u32),
    subc_daemon::SupervisorHandle,
) {
    let handle = subc_daemon::SupervisorHandle::new();
    let daemon = support::start_daemon_with_storage_and_supervisor(handle.clone()).await;
    let (module, stream, route) = start_supervised_door(&daemon, &handle).await;
    (daemon, module, stream, route, handle)
}

async fn start_supervised_door(
    daemon: &support::TestDaemon,
    handle: &subc_daemon::SupervisorHandle,
) -> (
    subc_daemon::SupervisedModule,
    tokio::net::TcpStream,
    (u16, u32),
) {
    let module = crate::support::test_supervisor(
        daemon.registry.clone(),
        subc_daemon::RestartPolicy::new(0, std::time::Duration::from_millis(50)),
    )
    .with_handle(handle.clone())
    .with_forwarding(daemon.forwarding())
    .with_connection_file_path(&daemon.connection_file_path)
    .spawn(subc_daemon::ModuleSpec {
        module_id: MODULE_ID.into(),
        program: cortexkit_test_support::ckdev_binary(env!("CARGO_BIN_EXE_ck-engram")),
        args: vec![
            "--subc".into(),
            daemon.connection_file_path.display().to_string(),
        ],
        env: vec![(
            "XDG_CONFIG_HOME".into(),
            daemon.temp_dir.join("config").display().to_string(),
        )],
        reserved: true,
        reserved_prefixes: vec![],
        protocol: Default::default(),
        overlap: Default::default(),
    })
    .unwrap();
    support::wait_for_registration(
        &daemon.registry,
        MODULE_ID,
        std::time::Duration::from_secs(60),
    )
    .await;
    let mut stream = support::connect_consumer(&daemon.connection_file_path).await;
    let route = support::route_open(&mut stream, 1).await;
    (module, stream, route)
}

#[test]
fn session_door_offsets_watch_uses_declared_management_delivery_for_module_routes() {
    async fn watch_frame(stream: &mut tokio::net::TcpStream) -> subc_protocol::Frame {
        tokio::time::timeout(
            std::time::Duration::from_secs(30),
            subc_transport::read_frame(stream),
        )
        .await
        .expect("offsets watch route did not answer")
        .unwrap()
        .expect("offsets watch route closed")
    }
    if crate::support::run_as_ckdev_test() {
        return;
    }
    let _kdf_slot = support::kdf();
    let _serial = serial();
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap()
        .block_on(async {
            let (daemon, module, mut operator, operator_route, handle) =
                open_supervised_engram_for_door().await;
            let catalog = control_rpc(&mut operator, 2, json!({"op":"catalog.list"})).await;
            let catalog: Value = serde_json::from_slice(&catalog.body).unwrap();
            let engram = catalog["modules"]
                .as_array()
                .unwrap()
                .iter()
                .find(|module| module["module_id"] == MODULE_ID)
                .unwrap();
            assert_eq!(
                engram["operation_delivery"]["session.offsets_watch"],
                "watch"
            );
            let refused = rpc_error(
                &mut operator,
                operator_route,
                3,
                "session.offsets_watch",
                json!({"sessionRef":hex(&[0x91;16])}),
            )
            .await;
            assert_eq!(refused["code"], "caller_forbidden");

            let (participant, identity) = spawn_participant(&daemon, &handle, "mc", None).await;
            let mut consumer = support::connect_consumer(&daemon.connection_file_path).await;
            let opened = control_rpc(
                &mut consumer,
                1,
                json!({"op":"route.open",
            "target":{"kind":"management_surface","module_id":MODULE_ID},
            "identity":subc_protocol::BindIdentity::new("offsets-watch-test","session-1"),
            "consumer_identity":identity}),
            )
            .await;
            assert_eq!(
                opened.header.ty,
                FrameType::Response,
                "{}",
                String::from_utf8_lossy(&opened.body)
            );
            let opened: Value = serde_json::from_slice(&opened.body).unwrap();
            let channel = opened["route_channel"].as_u64().unwrap() as u16;
            let epoch = opened["route_epoch"].as_u64().unwrap() as u32;
            let request = subc_protocol::Frame::build(
                FrameType::Request,
                subc_protocol::Flags(
                    subc_protocol::Flags::new(false, subc_protocol::Priority::Interactive, false).0
                        | subc_protocol::FLAG_SUBSCRIPTION,
                ),
                channel,
                epoch,
                44,
                serde_json::to_vec(&json!({"method":"session.offsets_watch","params":{
                    "sessionRef":hex(&[0x91;16]),"stream":"reserved:other"
                }}))
                .unwrap(),
            )
            .unwrap();
            subc_transport::write_frame(&mut consumer, &request)
                .await
                .unwrap();
            let notice = watch_frame(&mut consumer).await;
            assert_eq!(
                notice.header.ty,
                FrameType::StreamData,
                "{}",
                String::from_utf8_lossy(&notice.body)
            );
            assert_eq!(
                (
                    notice.header.channel,
                    notice.header.epoch,
                    notice.header.corr
                ),
                (channel, epoch, 44)
            );
            assert_eq!(
                serde_json::from_slice::<Value>(&notice.body).unwrap(),
                json!({"durableOffset":0,"cloudOffset":0})
            );
            let cancel = subc_protocol::Frame::build(
                FrameType::Cancel,
                subc_protocol::Flags::new(false, subc_protocol::Priority::Interactive, false),
                channel,
                epoch,
                44,
                vec![],
            )
            .unwrap();
            subc_transport::write_frame(&mut consumer, &cancel)
                .await
                .unwrap();
            assert_eq!(
                watch_frame(&mut consumer).await.header.ty,
                FrameType::StreamEnd
            );
            let denied = rpc_error(
                &mut consumer,
                (channel, epoch),
                45,
                "backup.status",
                json!({}),
            )
            .await;
            assert_eq!(
                denied["code"], "caller_forbidden",
                "a module watch route must not gain operator methods"
            );
            drop((participant, module));
        });
}

#[tokio::test]
#[ignore = "supervised participant subprocess used by session_door_two_principals_replay_and_cache_from_real_worker"]
async fn session_door_participant_child() {
    use subc_protocol::{
        manifest::ModuleManifest, Flags, Frame, ModuleHelloBody, Priority, PROTOCOL_VERSION,
    };
    use subc_transport::{read_frame, write_frame};
    let nonce = subc_os::launch_nonce::launch_nonce().unwrap().unwrap();
    let id = std::env::var("DOOR_PARTICIPANT_ID").unwrap();
    let path = std::path::PathBuf::from(std::env::var("DOOR_CONNECTION").unwrap());
    let mut connection = support::connect_consumer(&path).await;
    let manifest = ModuleManifest::builder(&id, "0.1.0")
        .protocol_ver(PROTOCOL_VERSION)
        .build();
    let hello = ModuleHelloBody {
        manifest,
        protocol_ver: PROTOCOL_VERSION,
        control_ops: None,
        launch_nonce: Some(nonce.value().into()),
    };
    write_frame(
        &mut connection,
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
        read_frame(&mut connection)
            .await
            .unwrap()
            .unwrap()
            .header
            .ty,
        FrameType::HelloAck
    );
    // A participant asked to own a scope registers it before announcing its
    // identity, so the test can open a route under that scope as soon as the
    // identity file exists.
    if let Ok(scope_ref) = std::env::var("DOOR_SCOPE_REF") {
        let sync = json!({"op":"scope.sync","generation":1,"scopes":[{"ref":scope_ref,"scope_epoch":1,"kind":"head"}]});
        write_frame(
            &mut connection,
            &Frame::build(
                FrameType::Request,
                Flags::new(false, Priority::Passive, false),
                0,
                0,
                2,
                serde_json::to_vec(&sync).unwrap(),
            )
            .unwrap(),
        )
        .await
        .unwrap();
        loop {
            let frame = read_frame(&mut connection).await.unwrap().unwrap();
            if frame.header.corr != 2 {
                continue;
            }
            assert_eq!(
                frame.header.ty,
                FrameType::Response,
                "scope.sync refused: {}",
                String::from_utf8_lossy(&frame.body)
            );
            break;
        }
    }
    std::fs::write(
        path.with_extension(format!("{id}.identity")),
        serde_json::to_vec(&json!({"kind":"module","module_id":id,"launch_nonce":nonce.value()}))
            .unwrap(),
    )
    .unwrap();
    while let Some(frame) = read_frame(&mut connection).await.unwrap() {
        let value: Value = serde_json::from_slice(&frame.body).unwrap_or(Value::Null);
        if frame.header.ty == FrameType::Request && value["op"] == "health.check" {
            let body = json!({"status":"healthy"});
            write_frame(
                &mut connection,
                &Frame::build(
                    FrameType::Response,
                    frame.header.flags,
                    0,
                    0,
                    frame.header.corr,
                    serde_json::to_vec(&body).unwrap(),
                )
                .unwrap(),
            )
            .await
            .unwrap();
        }
    }
}

async fn open_door_participant(
    daemon: &support::TestDaemon,
    handle: &subc_daemon::SupervisorHandle,
    id: &str,
) -> (
    subc_daemon::SupervisedModule,
    tokio::net::TcpStream,
    (u16, u32),
) {
    let (child, identity) = spawn_participant(daemon, handle, id, None).await;
    let mut stream = support::connect_consumer(&daemon.connection_file_path).await;
    let route = open_door_route(&mut stream, Some(identity)).await;
    (child, stream, route)
}

/// Launch a supervised participant module `id` and wait until it has
/// registered. With `scope_ref`, the participant first registers that scope
/// (epoch 1) as its owner. Returns the child and the consumer identity a
/// route opened on its behalf presents.
async fn spawn_participant(
    daemon: &support::TestDaemon,
    handle: &subc_daemon::SupervisorHandle,
    id: &str,
    scope_ref: Option<&str>,
) -> (subc_daemon::SupervisedModule, Value) {
    let mut env = vec![
        (
            "DOOR_CONNECTION".into(),
            daemon.connection_file_path.display().to_string(),
        ),
        ("DOOR_PARTICIPANT_ID".into(), id.into()),
    ];
    if let Some(scope_ref) = scope_ref {
        env.push(("DOOR_SCOPE_REF".into(), scope_ref.into()));
    }
    let child = crate::support::test_supervisor(
        daemon.registry.clone(),
        subc_daemon::RestartPolicy::new(0, std::time::Duration::from_millis(50)),
    )
    .with_handle(handle.clone())
    .with_connection_file_path(&daemon.connection_file_path)
    .spawn(subc_daemon::ModuleSpec {
        module_id: id.into(),
        program: "/bin/sh".into(),
        args: vec![
            "-c".into(),
            format!(
                "exec '{}' --exact v3_session_scenarios::session_door_participant_child --ignored --nocapture",
                std::env::current_exe().unwrap().display()
            ),
        ],
        env,
        reserved: true,
        reserved_prefixes: vec![],
        protocol: Default::default(),
        overlap: Default::default(),
    })
    .unwrap();
    let identity_path = daemon
        .connection_file_path
        .with_extension(format!("{id}.identity"));
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(60);
    while !identity_path.exists() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "participant {id} never registered"
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let identity: Value = serde_json::from_slice(&std::fs::read(identity_path).unwrap()).unwrap();
    (child, identity)
}

async fn open_door_route(
    stream: &mut tokio::net::TcpStream,
    consumer: Option<Value>,
) -> (u16, u32) {
    open_service_route(stream, consumer, "session-door", None).await
}

/// Open a route to engram's internal service `service`, as `consumer` (none
/// for a direct caller) and, with `scope`, under that scope selector.
async fn open_service_route(
    stream: &mut tokio::net::TcpStream,
    consumer: Option<Value>,
    service: &str,
    scope: Option<Value>,
) -> (u16, u32) {
    let mut request = json!({"op":"route.open","target":{"kind":"internal_service","module_id":MODULE_ID,"service_id":service},"identity":subc_protocol::BindIdentity::new("door-test","session-1")});
    if let Some(consumer) = consumer {
        request["consumer_identity"] = consumer;
    }
    if let Some(scope) = scope {
        request["scope"] = scope;
    }
    let frame = control_rpc(stream, 1, request).await;
    assert_eq!(
        frame.header.ty,
        FrameType::Response,
        "{}",
        String::from_utf8_lossy(&frame.body)
    );
    let body: Value = serde_json::from_slice(&frame.body).unwrap();
    (
        body["route_channel"].as_u64().unwrap() as u16,
        body["route_epoch"].as_u64().unwrap() as u32,
    )
}

fn configure_door_cloud(daemon: &support::TestDaemon, url: &str, jwt: &str) {
    let dir = daemon.temp_dir.join("config/cortexkit");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("account.jwt");
    std::fs::write(&path, jwt).unwrap();
    // Device authority is cached by exact endpoint as well as account and
    // device. The scheduler and foreground RPCs must use the same URL spelling.
    std::fs::write(
        dir.join("engram.jsonc"),
        serde_json::to_vec(&json!({"workerUrl":url,"jwtPath":path})).unwrap(),
    )
    .unwrap();
}

/// Decode a `session.read` reply's hex `bytes`.
fn read_bytes(reply: &Value) -> Vec<u8> {
    let encoded = reply["result"]["bytes"].as_str().unwrap();
    (0..encoded.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&encoded[at..at + 2], 16).unwrap())
        .collect()
}

fn cut_item(session: [u8; 16], stream: &str, payload: &[u8]) -> Value {
    use sha2::{Digest, Sha256};
    json!({"sessionRef":hex(&session),"stream":stream,"endOffset":payload.len(),"digest":hex(&Sha256::digest(payload))})
}
async fn await_cut(
    stream: &mut tokio::net::TcpStream,
    route: (u16, u32),
    id: [u8; 16],
    field: &str,
    wanted: &str,
) -> Value {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(180);
    let mut corr = 900;
    loop {
        let reply = rpc(stream, route, corr, "cut.status", json!({"cutId":hex(&id)})).await;
        corr += 1;
        let actual = if field == "state" {
            &reply["result"]["state"]
        } else {
            &reply["result"][field]["state"]
        };
        if actual == wanted {
            return reply["result"].clone();
        }
        assert!(
            actual != "failed" && reply["result"]["state"] != "failed",
            "cut failed instead of {wanted}: {reply}"
        );
        assert!(
            tokio::time::Instant::now() < deadline,
            "cut never reached {field}={wanted}: {reply}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}
async fn stop_supervised_door(
    daemon: &support::TestDaemon,
    module: &subc_daemon::SupervisedModule,
) {
    let pid = module.status().unwrap().pid.unwrap();
    assert!(std::process::Command::new("kill")
        .args(["-KILL", &pid.to_string()])
        .status()
        .unwrap()
        .success());
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(60);
    while daemon.registry.get_module(MODULE_ID).unwrap().is_some() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "source registration did not clear"
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
}

fn cut_wire(keys: &Value, id: [u8; 16], item: Value) -> Vec<u8> {
    use engram_core::agent_sync::{
        self as wire, CommonHeader, CutBody, CutKind, CutRequest, Header, KeyId, ENVELOPE_VERSION,
    };
    let item = engram_core::cut::CutItem {
        session_ref: fixed_hex(item["sessionRef"].as_str().unwrap()),
        stream: item["stream"].as_str().unwrap().into(),
        end_offset: item["endOffset"].as_u64().unwrap(),
        digest: fixed_hex(item["digest"].as_str().unwrap()),
    };
    let signer = SigningKey::from_bytes(&bytes::<32>(keys, "device_seed"));
    let mut nonce = [0; 24];
    getrandom::getrandom(&mut nonce).unwrap();
    let body = CutBody {
        author: bytes(keys, "device_pseudonym"),
        items: vec![item],
    };
    let epoch = keys["bmks"].as_array().unwrap().last().unwrap()[0]
        .as_u64()
        .unwrap() as u32;
    let bmk = bytes::<32>(
        &json!({"bmk":keys["bmks"].as_array().unwrap().last().unwrap()[1]}),
        "bmk",
    );
    let envelope = wire::seal_cut(
        Header::Cut {
            common: CommonHeader {
                envelope_version: ENVELOPE_VERSION,
                account_id: bytes(keys, "account_id"),
                signer: signer.verifying_key().to_bytes(),
                control_head: bytes(keys, "control_head"),
                control_seq: keys["control_seq"].as_u64().unwrap(),
                key_id: KeyId { epoch },
                nonce,
            },
            cut_id: id,
            kind: CutKind::Manifest,
        },
        &body,
        &bmk,
        &signer,
    )
    .unwrap();
    CutRequest {
        digest: engram_core::cut::items_digest(&body.items).unwrap(),
        envelope,
    }
    .encode()
}
async fn existing_participant(
    daemon: &support::TestDaemon,
    id: &str,
) -> (tokio::net::TcpStream, (u16, u32)) {
    let identity: Value = serde_json::from_slice(
        &std::fs::read(
            daemon
                .connection_file_path
                .with_extension(format!("{id}.identity")),
        )
        .unwrap(),
    )
    .unwrap();
    let mut stream = support::connect_consumer(&daemon.connection_file_path).await;
    let route = open_door_route(&mut stream, Some(identity)).await;
    (stream, route)
}

struct CutModuleDiagnostics(Vec<subc_daemon::SupervisedModule>);
impl Drop for CutModuleDiagnostics {
    fn drop(&mut self) {
        if std::thread::panicking() {
            for module in &self.0 {
                eprintln!(
                    "cut module status: {:?}\nstderr: {:?}",
                    module.status(),
                    module.stderr_tail(Some(40), Some(12000))
                );
            }
        }
    }
}
async fn wait_manifest_attempt(proxy: &RecordingProxy, id: [u8; 16]) {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(120);
    loop {
        if proxy.take_requests().iter().any(|r| {
            r.method == "PUT"
                && r.path.ends_with(&format!("/cut/{}", hex(&id)))
                && r.request_body_bytes > ABORT_WIRE_LEN
        }) {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "coverage never reserved its manifest PUT"
        );
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

/// The session's holder reads its own stream back after a completed fold has
/// deleted the oldest WAL seqs from its local store. Bytes in the pruned seqs
/// come from the cloud, bytes in seqs still held come from the local WAL, and
/// a cut-bound read still checks what it serves against the manifest digest.
#[test]
fn session_door_holder_reads_back_after_fold_prunes_its_wal_from_real_worker() {
    if crate::support::run_as_ckdev_test() {
        return;
    }
    let _kdf_slot = support::kdf();
    let _serial = serial();
    let Some(wrangler) = required_runtime() else {
        return;
    };
    let worker = WorkerHarness::start(wrangler, &[]).expect("start real Worker");
    let account = [0xE6; 16];
    let mut client = worker.client_for_account(account).unwrap();
    let jwt = client.account_jwt().to_owned();
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let url = proxy.url();
    tokio::runtime::Builder::new_multi_thread().enable_all().worker_threads(2).build().unwrap().block_on(async {
        let (a,a_module,mut operator,a_route,a_handle) = open_supervised_engram_for_door().await;
        enroll_and_publish_for_recovery(&mut operator,a_route,&a.temp_dir,&url,&jwt).await;
        configure_door_cloud(&a,&url,&jwt);
        let (mc,mut mc_stream,mc_route) = open_door_participant(&a,&a_handle,"mc").await;
        let (ent,mut cut_stream,cut_route) = open_door_participant(&a,&a_handle,"entorhinal").await;
        let session = [0x6a;16]; let id = hex(&session);
        // Eight 1 MiB admissions, one WAL seq each, pass the writer's 4 MiB
        // tail-byte fold trigger. The fold packs them into 3 MiB slabs and keeps
        // only the last, open slab's seqs locally. No two chunks share a byte
        // pattern, so a misplaced range cannot compare equal.
        const CHUNK: usize = 1_048_576;
        let mut payload = Vec::new();
        for chunk in 0..8u64 {
            let bytes: Vec<u8> = (0..CHUNK as u64).map(|at| ((at * 7 + chunk * 13) % 251) as u8).collect();
            let reply = rpc(&mut mc_stream,mc_route,10+chunk,"session.admit",json!({"sessionRef":id,"fromOffset":payload.len(),"bytes":hex(&bytes)})).await;
            payload.extend_from_slice(&bytes);
            assert_eq!(reply["result"]["durableOffset"],payload.len());
        }
        let db = rusqlite::Connection::open(a.temp_dir.join("data/cortexkit/engram/store.db")).unwrap();
        let deadline = tokio::time::Instant::now()+std::time::Duration::from_secs(180);
        let floor = loop {
            let frame = route_request_with(&mut mc_stream,mc_route,30,json!({"method":"session.cover","params":{"sessionRef":id}}),CLOUD_WORK_TIMEOUT).await;
            let value: Value = serde_json::from_slice(&frame.body).unwrap();
            let first: Option<u64> = db.query_row("SELECT MIN(seq) FROM session_wal_records WHERE session_ref=?1",rusqlite::params![session.as_slice()],|r| r.get(0)).unwrap();
            if value["result"]["cloudOffset"].as_u64()==Some(payload.len() as u64) && first.is_some_and(|seq| seq>1) { break first.unwrap(); }
            assert!(tokio::time::Instant::now()<deadline,"no completed fold pruned the holder's WAL: {value}, first held seq {first:?}");
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        };
        assert!(floor<=8,"the open slab's seqs stay local: first held seq {floor}");
        // Seq n holds offsets [(n-1) MiB, n MiB), so the local WAL starts here.
        let held_from = (floor as usize-1)*CHUNK;
        let read = |from: usize, limit: usize, cut: Option<[u8;16]>| {
            let mut params = json!({"sessionRef":id,"fromOffset":from,"limit":limit});
            if let Some(cut) = cut { params["cutId"] = json!(hex(&cut)); }
            params
        };
        // Unbound, from offset 0 to the end, in chunks that cross every seq
        // boundary including the pruned one.
        let mut replay = Vec::new();
        while replay.len()<payload.len() {
            let reply = rpc(&mut mc_stream,mc_route,40,"session.read",read(replay.len(),777777,None)).await;
            assert_eq!(reply["result"]["streamEnd"],payload.len());
            replay.extend(read_bytes(&reply));
        }
        assert!(replay==payload,"an unbound read from offset 0 after pruning returns the exact stream");
        // Partial local hold: a range inside the held seqs, and ranges that
        // straddle the pruned/held boundary, each return exactly their bytes.
        for (from,limit) in [(held_from,1000),(held_from-100,1000),(held_from-CHUNK/2,CHUNK),(0,CHUNK)] {
            let reply = rpc(&mut mc_stream,mc_route,41,"session.read",read(from,limit,None)).await;
            assert!(read_bytes(&reply)==payload[from..from+limit],"unbound read [{from}, +{limit}) after pruning below {held_from}");
            assert_eq!(reply["result"]["endOffset"],from+limit);
        }
        // A cut over the whole stream, sealed after pruning.
        let cut_id = [0x6b;16];
        let item = cut_item(session,"reserved:mc",&payload);
        rpc(&mut cut_stream,cut_route,50,"cut.seal",json!({"cutId":hex(&cut_id),"items":[item.clone()]})).await;
        await_cut(&mut cut_stream,cut_route,cut_id,"state","published").await;
        let mut replay = Vec::new();
        while replay.len()<payload.len() {
            let reply = rpc(&mut mc_stream,mc_route,51,"session.read",read(replay.len(),777777,Some(cut_id))).await;
            assert_eq!(reply["result"]["streamEnd"],payload.len());
            assert_eq!(reply["result"]["digest"],item["digest"],"cut-bound reads carry the sealed stream digest");
            replay.extend(read_bytes(&reply));
        }
        assert!(replay==payload,"a cut-bound read from offset 0 after pruning returns the exact prefix");
        let reply = rpc(&mut mc_stream,mc_route,52,"session.read",read(held_from-100,1000,Some(cut_id))).await;
        assert!(read_bytes(&reply)==payload[held_from-100..held_from+900]);
        // A validly signed manifest naming the wrong digest for the same stream:
        // whatever part of the range is still held locally, the read is refused.
        let wrong_cut = [0x6c;16];
        let mut wrong_item = item.clone(); wrong_item["digest"] = json!("00".repeat(32));
        let a_keys: Value = serde_json::from_slice(&std::fs::read(a.temp_dir.join("data/cortexkit/engram/keystore.json")).unwrap()).unwrap();
        tokio::task::block_in_place(|| {
            client.mint_worker_token(account,&SigningKey::from_bytes(&bytes::<32>(&a_keys,"device_seed")),bytes::<32>(&a_keys,"control_head"),a_keys["account_generation"].as_u64().unwrap() as u32).unwrap();
            let reply = reqwest::blocking::Client::builder().pool_max_idle_per_host(0).build().unwrap()
                .put(format!("{}/a/{}/cut/{}",worker.base_url(),hex(&account),hex(&wrong_cut)))
                .bearer_auth(client.worker_token().unwrap()).body(cut_wire(&a_keys,wrong_cut,wrong_item)).send().unwrap();
            assert_eq!(reply.status(),200);
        });
        for (from,limit) in [(0,1000),(held_from,1000),(held_from-100,1000)] {
            let error = rpc_error(&mut mc_stream,mc_route,53,"session.read",read(from,limit,Some(wrong_cut))).await;
            assert_eq!(error["code"],"unavailable","a cut-bound read must match the manifest digest after pruning: [{from}, +{limit}): {error}");
        }
        drop((mc,ent,a_module));
    });
}

/// Generate deterministic bytes so misplaced fixture ranges cannot compare equal.
fn packed_fixture_bytes(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as u8
        })
        .collect()
}

fn session_fixture_open(
    client: &engram_worker_harness::WorkerClient,
    keys: &Value,
    id: [u8; 16],
) -> Vec<u8> {
    use engram_core::envelope::{self, ObjectContext};
    let response = client.get_object(&hex(&id)).unwrap();
    assert_eq!(response.status, 200, "{}", response.text());
    let header = envelope::parse_header(&response.body).unwrap();
    let epoch_key = keys["bmks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|pair| pair[0].as_u64() == Some(u64::from(header.key_epoch)))
        .unwrap();
    let key: [u8; 32] = std::array::from_fn(|i| epoch_key[1][i].as_u64().unwrap() as u8);
    envelope::open(
        &key,
        &ObjectContext {
            account_id: bytes(keys, "account_id"),
            keyset_id: bytes(keys, "keyset_id"),
            object_id: id,
            object_type: header.object_type,
            key_epoch: header.key_epoch,
            encoding: header.encoding,
        },
        &response.body,
    )
    .unwrap()
}

fn session_fixture_state(
    client: &engram_worker_harness::WorkerClient,
    keys: &Value,
    session: [u8; 16],
) -> (
    engram_core::cloud::token::TokenBody,
    engram_core::commit::SessionCommit,
    Vec<(
        engram_core::commit::ObjRef,
        engram_core::commit::SessionIndex,
    )>,
) {
    use engram_core::commit::{SessionIndex, SessionIndexLevel as Level, SignedSessionCommit};
    let status = client
        .post_v2(
            bytes(keys, "account_id"),
            "session",
            &json!({"operation": "v3.container_read", "session_ref": hex(&session)}),
            V2Credential::WorkerToken,
        )
        .unwrap()
        .json()
        .unwrap();
    assert!(status["container"]["head"]["seq"].as_u64().unwrap() > 0);
    let token = session_token(client, keys, session);
    let reference = token.folded_commit.as_ref().unwrap();
    let commit = SignedSessionCommit::decode_plaintext(&session_fixture_open(
        client,
        keys,
        reference.object_id,
    ))
    .unwrap();
    assert_eq!(commit.commit_hash().unwrap(), reference.commit_hash);
    let mut indexes = Vec::new();
    for reference in commit
        .body
        .closed_super_indexes
        .iter()
        .chain(commit.body.open_super_index.iter())
        .chain(commit.body.open_leaf.iter())
    {
        let index =
            SessionIndex::decode(&session_fixture_open(client, keys, reference.object_id)).unwrap();
        if index.level == Level::Super {
            for child in &index.entries {
                indexes.push((
                    child.obj.clone(),
                    SessionIndex::decode(&session_fixture_open(client, keys, child.obj.object_id))
                        .unwrap(),
                ));
            }
        }
        indexes.push((reference.clone(), index));
    }
    (token, commit.body, indexes)
}

fn session_fixture_sealed_slab_size(size: usize) -> u64 {
    use engram_core::envelope::{self, Encoding, ObjectContext, ObjectType};
    envelope::seal(
        &[0; 32],
        &ObjectContext {
            account_id: [0; 16],
            keyset_id: [0; 16],
            object_id: [0; 16],
            object_type: ObjectType::Slab,
            key_epoch: 0,
            encoding: Encoding::Raw,
        },
        &[0; 24],
        &vec![0; size],
    )
    .unwrap()
    .len() as u64
}

/// Retries may repeat a batch, but must not split a fold into different claim
/// sets or claim objects that the fold never uploads.
fn assert_session_fold_claims_once(batches: &[&Value], puts: &BTreeSet<String>) {
    assert!(!batches.is_empty(), "fold must issue native claims");
    let sets: BTreeSet<BTreeSet<String>> = batches
        .iter()
        .map(|body| {
            body["claims"]
                .as_array()
                .unwrap()
                .iter()
                .map(Value::to_string)
                .collect()
        })
        .collect();
    assert_eq!(sets.len(), 1, "fold claims must form one set: {batches:?}");
    let claimed: BTreeSet<String> = batches[0]["claims"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["object_id"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(
        &claimed, puts,
        "claims must cover exactly the uploaded objects"
    );
}

fn assert_session_fold_transfer(
    requests: &[ProxiedRequest],
    old: &engram_core::commit::SessionCommit,
    state: &engram_core::commit::SessionCommit,
    tails: &[engram_core::commit::ObjRef],
    old_indexes: &[(
        engram_core::commit::ObjRef,
        engram_core::commit::SessionIndex,
    )],
    indexes: &[(
        engram_core::commit::ObjRef,
        engram_core::commit::SessionIndex,
    )],
) {
    use engram_core::commit::SessionIndexChildKind as Kind;
    let slab_refs: Vec<_> = old_indexes
        .iter()
        .chain(indexes)
        .flat_map(|(_, index)| &index.entries)
        .filter(|entry| entry.kind == Kind::Slab)
        .map(|entry| &entry.obj)
        .chain(old.open_slab.iter())
        .chain(state.open_slab.iter())
        .chain(tails.iter())
        .collect();
    let slabs: BTreeSet<_> = slab_refs.iter().map(|r| hex(&r.object_id)).collect();
    let puts: BTreeSet<_> = requests
        .iter()
        .filter(|r| r.method == "PUT")
        .map(|r| r.path.trim_start_matches("/o/").to_owned())
        .collect();
    let new_full: std::collections::BTreeMap<_, _> = indexes
        .iter()
        .flat_map(|(_, i)| &i.entries)
        .filter(|e| e.kind == Kind::Slab && puts.contains(&hex(&e.obj.object_id)))
        .map(|e| (hex(&e.obj.object_id), &e.obj))
        .collect();
    let allowance = new_full
        .values()
        .map(|r| session_fixture_sealed_slab_size(r.raw_len as usize))
        .sum::<u64>()
        + session_fixture_sealed_slab_size(3 * 1024 * 1024);
    let written_indexes: Vec<_> = indexes
        .iter()
        .filter(|(r, _)| puts.contains(&hex(&r.object_id)))
        .collect();
    assert!(written_indexes.len() <= 2);
    let rows = written_indexes
        .iter()
        .map(|(_, i)| i.entries.len() as u64 * 17)
        .sum::<u64>();
    let mut metadata = rows;
    let mut slab_put = 0;
    let mut control = 0;
    let mut chunks = 0;
    let mut claim_batches: Vec<&Value> = Vec::new();
    let mut commit_download = 0;
    let mut index_download = 0;
    for request in requests {
        if request
            .json_body
            .as_ref()
            .is_some_and(|body| body["operation"] == "v3.device_lease_renew")
        {
            continue;
        }
        assert!(
            !request.refused && request.fault.is_none(),
            "unexpected recovery: {request:?}"
        );
        assert!(
            request.response_body_bytes.is_some(),
            "unfinished request: {request:?}"
        );
        let id = request.path.trim_start_matches("/o/");
        if request.method == "PUT" {
            if slabs.contains(id) {
                slab_put += request.request_body_bytes;
            } else {
                metadata += request.request_body_bytes;
            }
        } else if request.method == "GET" && request.path.starts_with("/o/") {
            assert!(
                !slabs.contains(id),
                "fold downloaded slab payload: {request:?}"
            );
            assert!(
                !puts.contains(id),
                "fold read back an object it wrote: {request:?}"
            );
            if old_indexes.iter().any(|(r, _)| hex(&r.object_id) == id) {
                index_download += request.response_body_bytes.unwrap();
            } else {
                commit_download += request.response_body_bytes.unwrap();
            }
        } else if operation(request, "v3.index_chunk") {
            let body = request.json_body.as_ref().unwrap();
            let members = body["members"].as_array().unwrap();
            let index_id = body["index_id"].as_str().unwrap();
            let expected = indexes
                .iter()
                .find(|(r, _)| hex(&r.object_id) == index_id)
                .expect("chunk belongs to a written index");
            let actual: BTreeSet<_> = members
                .iter()
                .map(|id| id.as_str().unwrap().to_owned())
                .collect();
            let expected: BTreeSet<_> = expected
                .1
                .entries
                .iter()
                .map(|e| hex(&e.obj.object_id))
                .collect();
            assert_eq!(
                actual, expected,
                "native membership includes every child exactly"
            );
            chunks += members.len() as u64 * 17;
            control += request.request_body_bytes;
        } else if !request
            .json_body
            .as_ref()
            .is_some_and(|b| b["operation"] == "v3.device_lease_renew")
        {
            control += request.request_body_bytes;
            if let Some(body) = request
                .json_body
                .as_ref()
                .filter(|b| b["operation"] == "v3.session_claim_batch")
            {
                claim_batches.push(body);
            }
        }
    }
    assert_eq!(
        chunks, rows,
        "native membership preserves the same complete child set (legacy rows were 17 bytes)"
    );
    assert_session_fold_claims_once(&claim_batches, &puts);
    assert!(
        slab_put <= allowance,
        "slab upload {slab_put} > sealed allowance {allowance}"
    );
    assert!(metadata <= 196_608, "metadata {metadata}");
    assert!(
        control <= 65_536 + 512 * (new_full.len() + usize::from(state.open_slab.is_some())) as u64,
        "control {control}"
    );
    assert!(
        commit_download <= 65_536,
        "commit download {commit_download}"
    );
    assert!(
        index_download <= 131_072,
        "open index download {index_download}"
    );
    eprintln!("fixed-cap fold: {slab_put} slab PUT, {metadata} metadata, {control} control, zero slab GET");
}

#[test]
fn session_first_copy_large_backlog_claims_only_slabs_real_worker() {
    if crate::support::run_as_ckdev_test() {
        return;
    }
    session_first_copy_backlogs(&[16 * 1024 * 1024]);
}

#[test]
fn session_first_copy_small_backlog_keeps_tails_real_worker() {
    if crate::support::run_as_ckdev_test() {
        return;
    }
    // Check both sides of the threshold so a writer that always uses tails
    // cannot pass the small-backlog compatibility check on its own.
    session_first_copy_backlogs(&[256 * 1024, 4 * 1024 * 1024]);
}

fn session_first_copy_backlogs(sizes: &[usize]) {
    let _kdf_slot = support::kdf();
    let _serial = serial();
    let Some(runtime) = required_runtime() else {
        return;
    };
    let worker = WorkerHarness::start(runtime, &[]).unwrap();
    let account = [0xdc; 16];
    let mut client = worker.client_for_account(account).unwrap();
    let jwt = client.account_jwt().to_owned();
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let url = proxy.url();
    tokio::runtime::Builder::new_multi_thread().enable_all().worker_threads(2).build().unwrap().block_on(async {
        let (daemon, _module, mut stream, route, _log) = open_engram_route_with_storage_logged().await;
        let (_, keys) = enroll_and_publish_for_recovery(&mut stream, route, &daemon.temp_dir, &url, &jwt).await;
        configure_door_cloud(&daemon, &url, &jwt);
        let db = rusqlite::Connection::open(daemon.temp_dir.join("data/cortexkit/engram/store.db")).unwrap();
        for (case, &size) in sizes.iter().enumerate() {
            let id = [0xa0 + case as u8; 16];
            let params = json!({"sessionRef":hex(&id),"workerUrl":url,"accountJwt":jwt});
            rpc(&mut stream, route, 40, "session.register", params.clone()).await;
            let mut take = params.clone(); take["confirm"] = true.into();
            assert_eq!(rpc(&mut stream, route, 41, "session.force_take", take).await["result"]["leaseState"], "active");
            // V3 requires a bind before admission. Pause publication, not the
            // lease, so the first writer cycle sees the entire staged backlog.
            assert_eq!(db.execute("UPDATE lease_state SET pub_ok=?2 WHERE session_ref=?1", rusqlite::params![id.as_slice(), engram_store::LeasePubOk::QuotaBlocked.as_str()]).unwrap(), 1);
            proxy.take_requests();
            let mut expected = Vec::new();
            let mut offset = 0usize;
            while offset < size {
                let raw = packed_fixture_bytes((size-offset).min(700_000), offset as u64+1);
                let label = format!("copy-{}", expected.len()/2);
                let stream_offset = (expected.len()%2)*700_000;
                let encoded = hex(&raw);
                let admitted = rpc(&mut stream, route, 100+expected.len() as u64, "session.admit", json!({"sessionRef":hex(&id),"stream":label,"fromOffset":stream_offset,"walBytes":encoded})).await;
                assert_eq!(admitted["result"]["durableOffset"], stream_offset+raw.len());
                offset += raw.len();
                expected.push(json!({"stream":label,"offset":stream_offset,"walBytes":encoded}));
            }
            let local: (u64,u64) = db.query_row("SELECT count(*),sum(length(bytes)) FROM session_wal_records WHERE session_ref=?1", rusqlite::params![id.as_slice()], |r| Ok((r.get(0)?,r.get(1)?))).unwrap();
            assert_eq!(local.0, expected.len() as u64, "every staged record must be durable locally");
            assert!(local.1 >= size as u64, "stored WAL must contain the full backlog plus record framing");
            let staging = proxy.take_requests();
            assert!(!staging.iter().any(|r| r.method=="PUT" || operation(r,"v3.session_cas") || operation(r,"v3.session_claim_batch")), "publication was not paused: {staging:?}");
            db.execute("UPDATE lease_state SET pub_ok=?2 WHERE session_ref=?1", rusqlite::params![id.as_slice(),engram_store::LeasePubOk::Ok.as_str()]).unwrap();
            let deadline = tokio::time::Instant::now()+std::time::Duration::from_secs(90);
            loop {
                let progress = rpc(&mut stream,route,201,"session.admit",params.clone()).await;
                assert!(progress["result"]["writerUpload"]["error"].is_null(), "{progress}");
                if progress["result"]["classification"]["cloudDurable"]==true { break; }
                assert!(tokio::time::Instant::now()<deadline, "first copy not durable: {progress}");
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
            let requests = proxy.take_requests();
            assert_native(&requests);
            let claims: Vec<engram_core::client_ops::PublishClaim> = requests.iter().filter_map(|r|r.json_body.as_ref()).filter(|b|b["operation"]=="v3.session_claim_batch").flat_map(|b|b["claims"].as_array().unwrap()).map(|c|serde_json::from_value(c.clone()).unwrap()).collect();
            assert!(!claims.is_empty());
            tokio::task::block_in_place(|| {
                client.mint_worker_token(account,&SigningKey::from_bytes(&bytes(&keys,"device_seed")),bytes(&keys,"control_head"),keys["account_generation"].as_u64().unwrap() as u32).unwrap();
                let token = session_token(&client,&keys,id);
                if size>=4*1024*1024 {
                    assert!(token.tails.is_empty(), "large first copy must not publish tails");
                    let (_,state,indexes)=session_fixture_state(&client,&keys,id);
                    assert_eq!(state.folded_seq,expected.len() as u64);
                    assert!(state.open_slab.is_some());
                    let slab_ids: BTreeSet<_> = indexes.iter().flat_map(|(_,index)|&index.entries).filter(|e|e.kind==engram_core::commit::SessionIndexChildKind::Slab).map(|e|e.obj.object_id).chain(state.open_slab.iter().map(|r|r.object_id)).collect();
                    let commit_id=token.folded_commit.as_ref().unwrap().object_id;
                    assert!(claims.iter().any(|c|c.object_id==commit_id),"the signed folded commit is claimed with the data");
                    // Fold indexes and the signed commit share Slab envelope
                    // type with records. Classify their authenticated IDs,
                    // not object_type alone, now that claims lack provenance.
                    let claimed: BTreeSet<_>=claims.iter().filter(|c|c.object_type==engram_core::envelope::ObjectType::Slab as u8 && c.object_id!=commit_id && !indexes.iter().any(|(r,_)|r.object_id==c.object_id)).map(|c|c.object_id).collect();
                    assert!(!claimed.is_empty());
                    assert_eq!(claimed,slab_ids,"record claims must name only final slabs, never superseded tails");
                } else {
                    assert!(!token.tails.is_empty(),"small first copy must keep tails");
                    for tail in token.tails { assert!(claims.iter().any(|c|c.object_id==tail.object_id)); }
                }
            });
            assert_eq!(requests.iter().filter(|r|operation(r,"v3.session_cas")).count(),1,"first copy needs one CAS");
            let mut read_bytes=0;
            for records in expected.chunks(2) {
                let mut read_params=params.clone(); read_params["stream"]=records[0]["stream"].clone();
                let read=rpc(&mut stream,route,202,"session.read",read_params).await;
                let returned=read["result"]["records"].as_array().unwrap();
                assert!(!returned.is_empty()); assert_eq!(returned,records);
                read_bytes+=returned.iter().map(|r|r["walBytes"].as_str().unwrap().len()/2).sum::<usize>();
            }
            assert_eq!(read_bytes,size);
        }
    });
}

#[test]
fn session_full_wal_fold_transfer_is_delta_bounded_real_worker() {
    // Four MiB crosses the production 3 MiB slab budget: a covering fold
    // leaves a closed slab that a small-delta fold must neither fetch nor copy.
    session_full_wal_fold_transfer(&[4]);
}

fn session_full_wal_fold_transfer(baseline_mib: &[u64]) {
    if crate::support::run_as_ckdev_test() {
        return;
    }
    let _kdf_slot = crate::support::kdf();
    let _serial = serial();
    let Some(wrangler) = required_runtime() else {
        return;
    };
    let worker = WorkerHarness::start(wrangler, &[]).unwrap();
    let account = [0xDB; 16];
    let mut client = worker.client_for_account(account).unwrap();
    let jwt = client.account_jwt().to_owned();
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let url = proxy.url();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();
    runtime.block_on(async {
        let (a, _module, mut stream, route, _log) = open_engram_route_with_storage_logged().await;
        let (_code, keys) = enroll_and_publish_for_recovery( &mut stream, route, &a.temp_dir, &url, &jwt).await;
        // The independent renewal timer reads the persisted cloud target, just
        // as a long-lived shipped module does, while the fixture admits its WAL.
        let config_dir = a.temp_dir.join("config/cortexkit");
        std::fs::create_dir_all(&config_dir).unwrap();
        let jwt_path = config_dir.join("account.jwt"); std::fs::write(&jwt_path, &jwt).unwrap();
        std::fs::write(config_dir.join("engram.jsonc"), serde_json::to_vec(&json!({"workerUrl": url, "jwtPath": jwt_path})).unwrap()).unwrap();
        let id = [0x74; 16]; let params = json!({"sessionRef": hex(&id), "workerUrl": url, "accountJwt": jwt});
        rpc(&mut stream, route, 40, "session.register", params.clone()).await;
        let mut take = params.clone(); take["confirm"] = true.into();
        rpc(&mut stream, route, 41, "session.force_take", take.clone()).await;
        let mut offset = 0u64; let mut seq = 0u64;
        for (leg, &mib) in baseline_mib.iter().enumerate() {
            while offset < mib * 1024 * 1024 {
                let raw = packed_fixture_bytes(700_000, seq + 1); seq += 1;
                let mut admit = params.clone(); admit["stream"] = "host".into(); admit["fromOffset"] = offset.into(); admit["walBytes"] = hex(&raw).into();
                let admitted = rpc(&mut stream, route, 100 + seq, "session.admit", admit).await;
                assert!(admitted["result"]["writerUpload"]["error"].is_null(), "{admitted}"); offset += raw.len() as u64;
                assert_eq!(admitted["result"]["durableOffset"], offset);
            }
            tokio::task::block_in_place(|| client.mint_worker_token(account, &SigningKey::from_bytes(&bytes(&keys, "device_seed")), bytes(&keys, "control_head"), keys["account_generation"].as_u64().unwrap() as u32).unwrap());
            // A native handoff forces the final fold immediately; empty
            // admissions no longer advance the retired per-call fold cadence.
            assert_eq!(rpc(&mut stream,route,1000+seq,"session.handoff",params.clone()).await["result"]["leaseState"],"inactive");
            rpc(&mut stream,route,1001+seq,"session.force_take",take.clone()).await;
            let (old_token, old, old_indexes) = tokio::task::block_in_place(|| session_fixture_state(&client, &keys, id));
            assert_eq!(old_token.last_seq, seq);
            assert!(old_token.tails.is_empty());
            assert!(old_indexes.iter().flat_map(|(_, index)| &index.entries).any(|entry| entry.kind == engram_core::commit::SessionIndexChildKind::Slab), "baseline must include a closed slab outside the small delta");
            let mut delta = params.clone(); delta["stream"] = "host".into(); delta["fromOffset"] = offset.into(); delta["walBytes"] = hex(&packed_fixture_bytes(100_000, seq + 999)).into(); seq += 1; offset += 100_000;
            let admitted = rpc(&mut stream, route, 3000 + seq, "session.admit", delta).await;
            assert!(admitted["result"]["writerUpload"]["error"].is_null(), "{admitted}");
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(90);
            loop {
                let progress = rpc(&mut stream, route, 3500 + seq, "session.admit", params.clone()).await;
                assert!(progress["result"]["writerUpload"]["error"].is_null(), "{progress}");
                if progress["result"]["classification"]["cloudDurable"] == true { break; }
                assert_ne!(progress["result"]["writerUpload"]["leaseState"], "local_only", "delta requires an unexpired lease: {progress}");
                assert!(tokio::time::Instant::now() < deadline, "delta checkpoint not durable: {progress}");
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
            // Completed tail upload must not prune the retained open slab or
            // the suffix waiting for a covering fold.
            let db = rusqlite::Connection::open(a.temp_dir.join("data/cortexkit/engram/store.db")).unwrap();
            let count: u64 = db.query_row("SELECT COUNT(*) FROM session_wal_records WHERE session_ref=?1 AND seq>=?2 AND seq<=?3", rusqlite::params![id.as_slice(), old.retention_floor, seq], |r| r.get(0)).unwrap();
            assert_eq!(count, seq - old.retention_floor + 1, "full WAL must retain the open slab and (F,L] after upload");
            let (input_token, _, _) = tokio::task::block_in_place(|| session_fixture_state(&client, &keys, id));
            assert_eq!(input_token.last_seq, seq, "fold input ends at the published tail's L");
            proxy.take_requests();
            let handed = rpc(&mut stream, route, 4000 + seq, "session.handoff", params.clone()).await;
            assert_eq!(handed["result"]["leaseState"], "inactive");
            let mut requests = proxy.take_requests();
            let cas = requests.iter().position(|r| r.json_body.as_ref().is_some_and(|b| b["operation"] == "v3.session_cas")).expect("fold CAS must execute");
            // The successful CAS response confirms publication. Later handoff
            // coverage reads are outside the publisher; all pre-CAS upload
            // readbacks remain inside this measurement and must be refused.
            requests.truncate(cas + 1);
            assert_native(&requests);
            let (token, state, indexes) = tokio::task::block_in_place(|| session_fixture_state(&client, &keys, id));
            assert_eq!(token.last_seq, seq); assert!(token.tails.is_empty());
            assert_session_fold_transfer(&requests, &old, &state, &input_token.tails, &old_indexes, &indexes);
            let covered: u64 = db.query_row("SELECT covered_through FROM writer_fold_watermarks WHERE session_ref=?1", rusqlite::params![id.as_slice()], |r| r.get(0)).unwrap(); assert_eq!(covered, seq);
            if leg + 1 < baseline_mib.len() { rpc(&mut stream, route, 5000 + seq, "session.force_take", take.clone()).await; }
        }
    });
}

#[test]
fn session_door_two_principals_replay_and_cache_from_real_worker() {
    if crate::support::run_as_ckdev_test() {
        return;
    }
    let _kdf_slot = support::kdf();
    let _serial = serial();
    let Some(wrangler) = required_runtime() else {
        return;
    };
    let worker = WorkerHarness::start(wrangler, &[]).expect("start real Worker");
    let account = [0xE2; 16];
    let mut client = worker.client_for_account(account).unwrap();
    let jwt = client.account_jwt().to_owned();
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let url = proxy.url();
    tokio::runtime::Builder::new_multi_thread().enable_all().worker_threads(2).build().unwrap().block_on(async {
        let (a,a_module,mut operator,a_route,a_handle) = open_supervised_engram_for_door().await;
        let (code,a_keys) = enroll_and_publish_for_recovery(&mut operator,a_route,&a.temp_dir,&url,&jwt).await;
        configure_door_cloud(&a,&url,&jwt);
        let (mc,mut mc_stream,mc_route) = open_door_participant(&a,&a_handle,"mc").await;
        let (broca,mut broca_stream,broca_route) = open_door_participant(&a,&a_handle,"broca").await;
        let id = hex(&[0x68;16]); let mut expected_mc = Vec::new(); let mut expected_broca = Vec::new();
        let mut direct = support::connect_consumer(&a.connection_file_path).await;
        let direct_route = open_door_route(&mut direct, None).await;
        let refused = rpc_error(&mut direct,direct_route,2,"session.admit",json!({"sessionRef":id,"fromOffset":0,"bytes":"aa"})).await;
        assert_eq!(refused["code"],"caller_forbidden");
        // Bind first so the reserved-stream operator refusal is tested under
        // current authority, not masked by the native acquisition fence.
        rpc(&mut operator,a_route,2,"session.register",json!({"sessionRef":id,"workerUrl":url,"accountJwt":jwt})).await;
        rpc(&mut operator,a_route,3,"session.force_take",json!({"sessionRef":id,"workerUrl":url,"accountJwt":jwt,"confirm":true})).await;
        let operator_refusal = rpc_error(&mut operator,a_route,3,"session.admit",json!({"sessionRef":id,"stream":"reserved:mc","fromOffset":0,"walBytes":"aa"})).await;
        assert_eq!(operator_refusal["code"],"invalid_request");
        proxy.take_requests();
        let too_large = rpc_error(&mut mc_stream,mc_route,3,"session.admit",json!({"sessionRef":id,"fromOffset":0,"bytes":"aa".repeat(1_048_577)})).await;
        assert_eq!(too_large["code"],"record_too_large");
        assert_eq!(too_large["detail"]["cap"],1_048_576);
        assert!(proxy.take_requests().is_empty(),"oversized admission must precede any network call");
        for turn in 0..3u64 {
            let mut raw = vec![b'a'+turn as u8;2*1024*1024]; raw[9] = b'\n'; let last = raw.len()-1; raw[last] = b'p';
            // Keep the multi-slab fixture while each hex JSON call fits the door.
            for chunk in raw.chunks(1_048_576) {
                let reply = rpc(&mut mc_stream,mc_route,10+turn,"session.admit",json!({"sessionRef":id,"fromOffset":expected_mc.len(),"bytes":hex(chunk),"stream":"reserved:broca"})).await;
                expected_mc.extend_from_slice(chunk); assert_eq!(reply["result"]["durableOffset"],expected_mc.len());
            }
            let raw = format!("artial-line-{turn}\n").into_bytes();
            let reply = rpc(&mut broca_stream,broca_route,20+turn,"session.admit",json!({"sessionRef":id,"fromOffset":expected_broca.len(),"bytes":hex(&raw)})).await;
            expected_broca.extend(raw); assert_eq!(reply["result"]["durableOffset"],expected_broca.len());
        }
        let mismatch = rpc_error(&mut mc_stream,mc_route,30,"session.admit",json!({"sessionRef":id,"fromOffset":0,"bytes":"aa"})).await;
        assert_eq!(mismatch["code"],"offset_mismatch"); assert_eq!(mismatch["detail"]["expectedOffset"],expected_mc.len());
        let deadline = tokio::time::Instant::now()+std::time::Duration::from_secs(120);
        loop {
            let frame = route_request_with(&mut mc_stream,mc_route,31,json!({"method":"session.cover","params":{"sessionRef":id}}),CLOUD_WORK_TIMEOUT).await;
            let value: Value = serde_json::from_slice(&frame.body).unwrap();
            if value["result"]["cloudOffset"].as_u64()==Some(expected_mc.len() as u64) { break; }
            assert!(tokio::time::Instant::now()<deadline,"coverage never reached the principal end: {value}");
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        let cloud = json!({"sessionRef":id,"workerUrl":url,"accountJwt":jwt});
        let handed = rpc(&mut operator,a_route,40,"session.handoff",cloud.clone()).await;
        assert_eq!(handed["result"]["leaseState"],"inactive");
        let slab_paths: BTreeSet<String> = tokio::task::block_in_place(|| {
            client.mint_worker_token(account, &SigningKey::from_bytes(&bytes::<32>(&a_keys,"device_seed")), bytes::<32>(&a_keys,"control_head"), a_keys["account_generation"].as_u64().unwrap() as u32).unwrap();
            let (token, commit, indexes) = session_fixture_state(&client,&a_keys,[0x68;16]);
            let mut slabs: Vec<_> = token.tails.iter().map(|r|r.object_id).collect();
            slabs.extend(commit.open_slab.iter().map(|r|r.object_id));
            for (_,index) in indexes { slabs.extend(index.entries.into_iter().filter(|e|e.kind==engram_core::commit::SessionIndexChildKind::Slab).map(|e|e.obj.object_id)); }
            slabs.into_iter().map(|id|format!("/o/{}",hex(&id))).collect()
        });
        assert_eq!(slab_paths.len(),3,"the token must reference exactly three record-bearing slabs");
        let (b,b_module,mut b_operator,b_route,b_handle) = open_supervised_engram_for_door().await;
        recover_on_fresh_machine(&mut b_operator,b_route,&url,&jwt,account,&code).await;
        configure_door_cloud(&b,&url,&jwt);
        let (b_mc,mut b_mc_stream,b_mc_route) = open_door_participant(&b,&b_handle,"mc").await;
        let (b_broca,mut b_broca_stream,b_broca_route) = open_door_participant(&b,&b_handle,"broca").await;
        proxy.take_requests();
        let mut imported = Vec::new();
        while imported.len()<expected_mc.len() {
            let reply = rpc(&mut b_mc_stream,b_mc_route,50,"session.read",json!({"sessionRef":id,"fromOffset":imported.len(),"limit":777777})).await;
            let encoded = reply["result"]["bytes"].as_str().unwrap();
            imported.extend((0..encoded.len()).step_by(2).map(|at|u8::from_str_radix(&encoded[at..at+2],16).unwrap()));
            assert_eq!(reply["result"]["streamEnd"],expected_mc.len());
        }
        assert_eq!(imported,expected_mc,"chunked reads preserve bytes across mid-line record boundaries");
        let reply = rpc(&mut b_broca_stream,b_broca_route,51,"session.read",json!({"sessionRef":id,"fromOffset":0,"limit":1000})).await;
        assert_eq!(reply["result"]["bytes"],hex(&expected_broca));
        let requests = proxy.take_requests();
        let mut gets = std::collections::BTreeMap::<String,usize>::new();
        for request in requests.iter().filter(|r|r.method=="GET" && r.path.starts_with("/o/")) { *gets.entry(request.path.clone()).or_default()+=1; }
        assert!(slab_paths.iter().all(|path|gets.get(path)==Some(&1)),"all three record-bearing slabs must be fetched once: {gets:?}");
        assert!(gets.values().all(|n|*n==1),"each cached object is fetched once across chunked reads: {gets:?}");
        let cache_dir = b.temp_dir.join("data/cortexkit/engram/session-read-cache");
        assert!(std::fs::read_dir(&cache_dir).unwrap().count()>=3);
        let acquiring = rpc_error(&mut b_mc_stream,b_mc_route,60,"session.admit",json!({"sessionRef":id,"fromOffset":0,"bytes":"ff"})).await;
        assert_eq!(acquiring["code"],"lease_acquiring");
        let deadline = tokio::time::Instant::now()+std::time::Duration::from_secs(60);
        loop {
            let status = rpc(&mut b_operator,b_route,61,"session.status",cloud.clone()).await;
            if status["result"]["sessions"].as_array().unwrap().iter().any(|row|row["sessionRef"]==id && row["leaseState"]=="active") { break; }
            assert!(tokio::time::Instant::now()<deadline,"verification never activated: {status}");
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert_eq!(std::fs::read_dir(&cache_dir).unwrap().count(),0,"verification consumes cached objects into indexed WAL");
        let import_gets: Vec<_> = proxy.take_requests().into_iter().filter(|r|r.method=="GET" && gets.contains_key(&r.path)).collect();
        assert!(import_gets.is_empty(),"verification must reuse read cache instead of fetching slabs twice: {import_gets:?}");
        let continued = rpc(&mut b_mc_stream,b_mc_route,62,"session.admit",json!({"sessionRef":id,"fromOffset":expected_mc.len(),"bytes":"00ff"})).await;
        assert_eq!(continued["result"]["durableOffset"],expected_mc.len()+2);
        drop((b_mc,b_broca,b_module,mc,broca,a_module));
    });
}

#[test]
fn cut_two_device_publish_takeover_move_back_and_stale_end_real_worker() {
    if crate::support::run_as_ckdev_test() {
        return;
    }
    let _kdf_slot = support::kdf();
    let _serial = serial();
    let Some(wrangler) = required_runtime() else {
        return;
    };
    let worker = WorkerHarness::start(wrangler, &[]).unwrap();
    let account = [0xE3; 16];
    let mut client = worker.client_for_account(account).unwrap();
    let jwt = client.account_jwt().to_owned();
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let url = proxy.url();
    tokio::runtime::Builder::new_multi_thread().enable_all().worker_threads(2).build().unwrap().block_on(async {
        let (a,a_module,mut operator,a_route,a_handle)=open_supervised_engram_for_door().await;
        let (code,a_keys)=enroll_and_publish_for_recovery(&mut operator,a_route,&a.temp_dir,&url,&jwt).await;
        configure_door_cloud(&a,&url,&jwt);
        let (a_mc,mut a_stream,a_stream_route)=open_door_participant(&a,&a_handle,"mc").await;
        let (a_ent,mut a_cut,a_cut_route)=open_door_participant(&a,&a_handle,"entorhinal").await;
        let session=[0x71;16];let cut_id=[0x72;16];let mut payload=Vec::new();
        for turn in 0..3u8 {
            let mut record=vec![b'a'+turn;2*1024*1024];record[17]=b'\n';
            // Preserve the full cut prefix using frame-sized admission chunks.
            for chunk in record.chunks(1_048_576) {
                rpc(&mut a_stream,a_stream_route,10+turn as u64,"session.admit",json!({"sessionRef":hex(&session),"fromOffset":payload.len(),"bytes":hex(chunk)})).await;
                payload.extend_from_slice(chunk);
            }
        }
        let seal=json!({"cutId":hex(&cut_id),"items":[cut_item(session,"reserved:mc",&payload)]});
        proxy.take_requests();
        assert_eq!(rpc(&mut a_cut,a_cut_route,20,"cut.seal",seal.clone()).await["result"]["state"],"pending");
        assert!(proxy.take_requests().iter().all(|r| !(r.method=="GET" && r.path.starts_with("/o/"))),"seal must finish index digests without object reads");
        assert_eq!(rpc_error(&mut a_stream,a_stream_route,21,"session.admit",json!({"sessionRef":hex(&session),"fromOffset":payload.len(),"bytes":"ff"})).await["code"],"cut_pending_handoff");
        await_cut(&mut a_cut,a_cut_route,cut_id,"state","published").await;
        assert_eq!(rpc(&mut a_cut,a_cut_route,22,"cut.seal",seal.clone()).await["result"]["state"],"published");
        let mut changed=seal.clone();changed["items"][0]["digest"]=json!("00".repeat(32));
        assert_eq!(rpc_error(&mut a_cut,a_cut_route,23,"cut.seal",changed).await["code"],"id_reused");
        assert_eq!(rpc_error(&mut a_cut,a_cut_route,24,"cut.takeover",json!({"cutId":hex(&cut_id)})).await["code"],"invalid_request");
        let b_proxy=tokio::task::block_in_place(||RecordingProxy::start(worker.base_url()).unwrap());let b_url=b_proxy.url();
        let (b,b_module,mut b_operator,b_route,b_handle)=open_supervised_engram_for_door().await;
        let _diagnostics=CutModuleDiagnostics(vec![a_module.clone(),b_module.clone()]);
        recover_on_fresh_machine(&mut b_operator,b_route,&b_url,&jwt,account,&code).await;
        configure_door_cloud(&b,&b_url,&jwt);
        let (b_mc,mut b_stream,b_stream_route)=open_door_participant(&b,&b_handle,"mc").await;
        let (b_ent,mut b_cut,b_cut_route)=open_door_participant(&b,&b_handle,"entorhinal").await;
        let read=rpc(&mut b_cut,b_cut_route,30,"cut.read",json!({"cutId":hex(&cut_id)})).await;
        assert_eq!(read["result"]["items"],seal["items"]);assert_eq!(read["result"]["author"],hex(&bytes::<16>(&a_keys,"device_pseudonym")));
        assert_eq!(rpc(&mut b_cut,b_cut_route,31,"cut.status",json!({"cutId":hex(&cut_id)})).await["result"]["state"],"published");
        let mut replay=Vec::new();
        while replay.len()<payload.len() {
            let reply=rpc(&mut b_stream,b_stream_route,32,"session.read",json!({"sessionRef":hex(&session),"fromOffset":replay.len(),"limit":777777,"cutId":hex(&cut_id)})).await;
            let encoded=reply["result"]["bytes"].as_str().unwrap();replay.extend((0..encoded.len()).step_by(2).map(|at|u8::from_str_radix(&encoded[at..at+2],16).unwrap()));
            assert_eq!(reply["result"]["streamEnd"],payload.len());
        }
        assert_eq!(replay,payload,"cut-bound cloud reads preserve the exact prefix");
        // Killing the source preserves its unreleased lease and durable cut row.
        // The receiver must make progress without any release from the source.
        drop((operator,a_stream,a_cut));stop_supervised_door(&a,&a_module).await;
        assert_eq!(rpc(&mut b_cut,b_cut_route,40,"cut.takeover",json!({"cutId":hex(&cut_id)})).await["result"]["takeover"],"in_progress");
        await_cut(&mut b_cut,b_cut_route,cut_id,"takeover","taken").await;
        rpc(&mut b_stream,b_stream_route,41,"session.admit",json!({"sessionRef":hex(&session),"fromOffset":payload.len(),"bytes":"00ff"})).await;
        a_module.restart(Some(0)).await.unwrap();
        support::wait_for_registration(&a.registry,MODULE_ID,std::time::Duration::from_secs(60)).await;
        let mut operator=support::connect_consumer(&a.connection_file_path).await;
        let a_route=support::route_open(&mut operator,1).await;
        let identity:Value=serde_json::from_slice(&std::fs::read(a.connection_file_path.with_extension("entorhinal.identity")).unwrap()).unwrap();
        let mut a_cut=support::connect_consumer(&a.connection_file_path).await;let a_cut_route=open_door_route(&mut a_cut, Some(identity)).await;
        proxy.take_requests();
        let handoff=rpc(&mut a_cut,a_cut_route,42,"cut.handoff",json!({"cutId":hex(&cut_id)})).await;
        assert!(matches!(handoff["result"]["state"].as_str(),Some("in_progress"|"taken_over")));
        await_cut(&mut a_cut,a_cut_route,cut_id,"handoff","taken_over").await;
        let identity:Value=serde_json::from_slice(&std::fs::read(a.connection_file_path.with_extension("mc.identity")).unwrap()).unwrap();
        let mut a_stream=support::connect_consumer(&a.connection_file_path).await;let a_stream_route=open_door_route(&mut a_stream, Some(identity)).await;
        assert_eq!(rpc_error(&mut a_stream,a_stream_route,43,"session.admit",json!({"sessionRef":hex(&session),"fromOffset":payload.len(),"bytes":"ff"})).await["code"],"container_handed_off");
        assert_eq!(rpc_error(&mut a_cut,a_cut_route,44,"cut.abort",json!({"cutId":hex(&cut_id)})).await["code"],"cut_handoff_started");
        assert!(proxy.take_requests().iter().all(|r|r.method!="PUT" || r.path.contains("/cut/")),"waking source must not upload container objects after takeover");
        payload.extend([0,255]);let back=[0x73;16];
        rpc(&mut b_cut,b_cut_route,50,"cut.seal",json!({"cutId":hex(&back),"items":[cut_item(session,"reserved:mc",&payload)]})).await;
        await_cut(&mut b_cut,b_cut_route,back,"state","published").await;
        assert_eq!(rpc(&mut b_cut,b_cut_route,51,"cut.handoff",json!({"cutId":hex(&back)})).await["result"]["state"],"in_progress");
        await_cut(&mut b_cut,b_cut_route,back,"handoff","released").await;
        rpc(&mut b_operator,b_route,511,"engram.retention_set",json!({"keepGenerations":1,"workerUrl":b_url,"accountJwt":jwt})).await;
        let b_keys:Value=serde_json::from_slice(&std::fs::read(b.temp_dir.join("data/cortexkit/engram/keystore.json")).unwrap()).unwrap();
        tokio::task::block_in_place(|| {
            client.mint_worker_token(account,&SigningKey::from_bytes(&bytes::<32>(&b_keys,"device_seed")),bytes::<32>(&b_keys,"control_head"),b_keys["account_generation"].as_u64().unwrap() as u32).unwrap();
            let (token,commit,indexes)=session_fixture_state(&client,&b_keys,session);
            let mut slabs:BTreeSet<_>=token.tails.iter().map(|r|r.object_id).collect();
            slabs.extend(commit.open_slab.iter().map(|r|r.object_id));
            for (_,index) in indexes {slabs.extend(index.entries.into_iter().filter(|e|e.kind==engram_core::commit::SessionIndexChildKind::Slab).map(|e|e.obj.object_id));}
            assert!(!slabs.is_empty(),"deletion safety must inspect real record-bearing objects");
            let before:Vec<_>=slabs.iter().map(|id|{let reply=client.get_object(&hex(id)).unwrap();assert_eq!(reply.status,200);(*id,reply.body)}).collect();
            // Run full retention sweeps after upload reservations have expired.
            // Published objects must stay readable because the current session
            // still names them, without uploading the bytes again.
            for days in [22,30,38] {
                v3_test_hook(&client,account,json!({"operation":"clock_offset","offset_ms":days*24*60*60*1000u64}));
                v3_test_hook(&client,account,json!({"operation":"run_alarm","task":"Retention"}));
                for phase in ["Mark","Scan","Delete","Verify"] {
                    v3_test_hook(&client,account,json!({"operation":"run_sweep_phase","phase":phase}));
                }
                for (id,wire) in &before {
                    let after=client.get_object(&hex(id)).unwrap();assert_eq!(after.status,200);assert_eq!(&after.body,wire,"published cut bytes survive retention and reclamation passes");
                }
            }
            v3_test_hook(&client,account,json!({"operation":"clock_offset","offset_ms":0}));
        });
        assert_eq!(rpc(&mut a_cut,a_cut_route,52,"cut.accept",json!({"cutId":hex(&back)})).await["result"]["lifted"],json!([hex(&session)]));
        assert_eq!(rpc(&mut a_cut,a_cut_route,53,"cut.accept",json!({"cutId":hex(&back)})).await["result"]["lifted"],json!([]));
        // Acquisition imports the receiver's new prefix in the background.
        let acquire=rpc_error(&mut a_stream,a_stream_route,54,"session.admit",json!({"sessionRef":hex(&session),"fromOffset":payload.len()-2,"bytes":"aa"})).await;
        assert_eq!(acquire["code"],"lease_acquiring");
        let deadline=tokio::time::Instant::now()+std::time::Duration::from_secs(90);
        loop {
            let status=rpc(&mut operator,a_route,55,"session.status",json!({"sessionRef":hex(&session)})).await;
            if status["result"]["sessions"].as_array().unwrap().iter().any(|r|r["sessionRef"]==hex(&session) && r["leaseState"]=="active") {break}
            assert!(tokio::time::Instant::now()<deadline,"move-back acquisition did not finish: {status}");tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        assert_eq!(rpc(&mut a_stream,a_stream_route,56,"session.admit",json!({"sessionRef":hex(&session),"fromOffset":payload.len(),"bytes":"aa"})).await["result"]["durableOffset"],payload.len()+1);
        // B imports and advances stale_session's reserved:mc stream by one
        // byte, while A retains its earlier three-byte local end. A's later
        // seal must fail verification rather than publish that stale end.
        let stale_session=[0x74;16];let stale_cut=[0x75;16];let old=b"old";
        rpc(&mut a_stream,a_stream_route,60,"session.admit",json!({"sessionRef":hex(&stale_session),"fromOffset":0,"bytes":hex(old)})).await;
        rpc(&mut operator,a_route,61,"session.handoff",json!({"sessionRef":hex(&stale_session),"workerUrl":url,"accountJwt":jwt})).await;
        rpc(&mut b_cut,b_cut_route,62,"cut.read",json!({"cutId":hex(&cut_id)})).await;
        // A plain admission on B must download and verify A's cloud prefix
        // before its next record can continue at the imported stream end.
        assert_eq!(rpc_error(&mut b_stream,b_stream_route,63,"session.admit",json!({"sessionRef":hex(&stale_session),"fromOffset":0,"bytes":"ff"})).await["code"],"lease_acquiring");
        let deadline=tokio::time::Instant::now()+std::time::Duration::from_secs(90);
        loop {
            let status=rpc(&mut b_operator,b_route,64,"session.status",json!({"sessionRef":hex(&stale_session)})).await;
            if status["result"]["sessions"].as_array().unwrap().iter().any(|r|r["sessionRef"]==hex(&stale_session) && r["leaseState"]=="active") {break}
            assert!(tokio::time::Instant::now()<deadline,"stale-end fixture acquisition did not finish: {status}");tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        rpc(&mut b_stream,b_stream_route,65,"session.admit",json!({"sessionRef":hex(&stale_session),"fromOffset":old.len(),"bytes":"ff"})).await;
        rpc(&mut b_operator,b_route,66,"session.handoff",json!({"sessionRef":hex(&stale_session),"workerUrl":b_url,"accountJwt":jwt})).await;
        rpc(&mut a_cut,a_cut_route,67,"cut.seal",json!({"cutId":hex(&stale_cut),"items":[cut_item(stale_session,"reserved:mc",old)]})).await;
        let deadline=tokio::time::Instant::now()+std::time::Duration::from_secs(90);
        loop {
            let status=rpc(&mut a_cut,a_cut_route,68,"cut.status",json!({"cutId":hex(&stale_cut)})).await;
            if status["result"]["state"]=="failed" {assert_eq!(status["result"]["failure"]["code"],"cut_end_stale");break}
            assert!(tokio::time::Instant::now()<deadline,"seal failed to detect stale imported end: {status}");tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        assert_eq!(rpc_error(&mut b_cut,b_cut_route,69,"cut.read",json!({"cutId":hex(&stale_cut)})).await["code"],"not_found");
        // Cut reads verify the author against the identity-log roster at the
        // cut's signed control head, not today's roster. Revoking A later does
        // not change that historical roster or invalidate the sealed cut.
        let current:Value=serde_json::from_slice(&std::fs::read(a.temp_dir.join("data/cortexkit/engram/keystore.json")).unwrap()).unwrap();
        rpc(&mut b_operator,b_route,70,"engram.revoke",json!({"devicePseudonym":hex(&bytes::<16>(&current,"device_pseudonym")),"confirm":true,"workerUrl":b_url,"accountJwt":jwt})).await;
        assert_eq!(rpc(&mut b_cut,b_cut_route,71,"cut.read",json!({"cutId":hex(&cut_id)})).await["result"]["author"],hex(&bytes::<16>(&a_keys,"device_pseudonym")));
        drop((a_module,b_module,a_mc,a_ent,b_mc,b_ent));
    });
}

#[test]
fn cut_abort_delayed_put_and_lost_receipts_restart_real_worker() {
    if crate::support::run_as_ckdev_test() {
        return;
    }
    let _kdf_slot = support::kdf();
    let _serial = serial();
    let Some(wrangler) = required_runtime() else {
        return;
    };
    let worker = WorkerHarness::start(wrangler, &[]).unwrap();
    let account = [0xE4; 16];
    let mut client = worker.client_for_account(account).unwrap();
    let jwt = client.account_jwt().to_owned();
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let url = proxy.url();
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap()
        .block_on(async {
            let (a, a_module, mut operator, a_route, a_handle) =
                open_supervised_engram_for_door().await;
            let (code, _) =
                enroll_and_publish_for_recovery(&mut operator, a_route, &a.temp_dir, &url, &jwt)
                    .await;
            configure_door_cloud(&a, &url, &jwt);
            let (a_mc, _, _) = open_door_participant(&a, &a_handle, "mc").await;
            let (a_ent, mut a_cut, mut a_cut_route) =
                open_door_participant(&a, &a_handle, "entorhinal").await;
            let (b, b_module, mut b_operator, b_route, b_handle) =
                open_supervised_engram_for_door().await;
            let _diagnostics = CutModuleDiagnostics(vec![a_module.clone(), b_module.clone()]);
            recover_on_fresh_machine(
                &mut b_operator,
                b_route,
                &worker.base_url(),
                &jwt,
                account,
                &code,
            )
            .await;
            configure_door_cloud(&b, &worker.base_url(), &jwt);
            let (b_ent, _, _) = open_door_participant(&b, &b_handle, "entorhinal").await;
            for scenario in 0..4u8 {
                let session = [0x80 + scenario; 16];
                let id = [0x90 + scenario; 16];
                let payload = vec![b'p' + scenario; 128 * 1024];
                let (mut stream, stream_route) = existing_participant(&a, "mc").await;
                rpc(
                    &mut stream,
                    stream_route,
                    100 + scenario as u64,
                    "session.admit",
                    json!({"sessionRef":hex(&session),"fromOffset":0,"bytes":hex(&payload)}),
                )
                .await;
                let item = cut_item(session, "reserved:mc", &payload);
                let seal = json!({"cutId":hex(&id),"items":[item.clone()]});
                let suffix = format!("/cut/{}", hex(&id));
                let fault_suffix = suffix.clone();
                proxy.set_fault(Some(Box::new(move |request| {
                    if request.method == "PUT"
                        && request.path.ends_with(&fault_suffix)
                        && request.request_body_bytes > ABORT_WIRE_LEN
                    {
                        Some(if scenario == 2 {
                            ProxyFault::DropResponse
                        } else {
                            ProxyFault::DropRequest
                        })
                    } else if scenario == 1
                        && request.method == "PUT"
                        && request.path.ends_with(&fault_suffix)
                    {
                        Some(ProxyFault::DropResponse)
                    } else {
                        None
                    }
                })));
                assert_eq!(
                    rpc(
                        &mut a_cut,
                        a_cut_route,
                        200 + scenario as u64,
                        "cut.seal",
                        seal.clone()
                    )
                    .await["result"]["state"],
                    "pending"
                );
                wait_manifest_attempt(&proxy, id).await;
                let keys: Value = serde_json::from_slice(
                    &std::fs::read(a.temp_dir.join("data/cortexkit/engram/keystore.json")).unwrap(),
                )
                .unwrap();
                let wire = cut_wire(&keys, id, item.clone());
                if scenario == 3 {
                    let mut conflicting = item.clone();
                    conflicting["digest"] = json!("00".repeat(32));
                    let conflicting_wire = cut_wire(&keys, id, conflicting);
                    tokio::task::block_in_place(|| {
                        client
                            .mint_worker_token(
                                account,
                                &SigningKey::from_bytes(&bytes::<32>(&keys, "device_seed")),
                                bytes::<32>(&keys, "control_head"),
                                keys["account_generation"].as_u64().unwrap() as u32,
                            )
                            .unwrap();
                        let reply = reqwest::blocking::Client::builder()
                            .pool_max_idle_per_host(0)
                            .build()
                            .unwrap()
                            .put(format!(
                                "{}/a/{}/cut/{}",
                                worker.base_url(),
                                hex(&account),
                                hex(&id)
                            ))
                            .bearer_auth(client.worker_token().unwrap())
                            .body(conflicting_wire)
                            .send()
                            .unwrap();
                        assert_eq!(reply.status().as_u16(), 200);
                    });
                }
                let (mut b_cut, b_cut_route) = existing_participant(&b, "entorhinal").await;
                if scenario == 2 {
                    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(90);
                    let mut corr = 280;
                    loop {
                        let frame = route_request_with(
                            &mut b_cut,
                            b_cut_route,
                            corr,
                            json!({"method":"cut.read","params":{"cutId":hex(&id)}}),
                            CLOUD_WORK_TIMEOUT,
                        )
                        .await;
                        corr += 1;
                        if frame.header.ty == FrameType::Response {
                            break;
                        }
                        let refusal: Value = serde_json::from_slice(&frame.body).unwrap();
                        assert_eq!(refusal["code"], "not_found");
                        assert!(
                            tokio::time::Instant::now() < deadline,
                            "manifest did not commit before crash"
                        );
                        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                    }
                }
                if scenario == 1 {
                    assert_eq!(
                        rpc_error(
                            &mut a_cut,
                            a_cut_route,
                            300,
                            "cut.abort",
                            json!({"cutId":hex(&id)})
                        )
                        .await["code"],
                        "unavailable",
                        "lost abort response must preserve pending for restart reconciliation"
                    );
                }
                if matches!(scenario, 1 | 2) {
                    drop(operator);
                    drop(a_cut);
                    stop_supervised_door(&a, &a_module).await;
                    a_module.restart(Some(0)).await.unwrap();
                    support::wait_for_registration(
                        &a.registry,
                        MODULE_ID,
                        std::time::Duration::from_secs(60),
                    )
                    .await;
                    operator = support::connect_consumer(&a.connection_file_path).await;
                    let reconnected = existing_participant(&a, "entorhinal").await;
                    a_cut = reconnected.0;
                    a_cut_route = reconnected.1;
                    if scenario == 1 {
                        proxy.set_fault(None);
                    }
                }
                let abort = rpc(
                    &mut a_cut,
                    a_cut_route,
                    301 + scenario as u64,
                    "cut.abort",
                    json!({"cutId":hex(&id)}),
                )
                .await;
                let expected = match scenario {
                    2 => "published",
                    3 => "failed",
                    _ => "aborted",
                };
                assert_eq!(abort["result"]["handoff"], "aborted");
                assert_eq!(
                    abort["result"]["state"], expected,
                    "abort must reconcile the immutable receipt: {abort}"
                );
                assert_eq!(
                    rpc(
                        &mut a_cut,
                        a_cut_route,
                        310 + scenario as u64,
                        "cut.abort",
                        json!({"cutId":hex(&id)})
                    )
                    .await["result"],
                    abort["result"]
                );
                assert_eq!(
                    rpc(
                        &mut a_cut,
                        a_cut_route,
                        320 + scenario as u64,
                        "cut.seal",
                        seal
                    )
                    .await["result"]["state"],
                    expected
                );
                assert_eq!(
                    rpc(
                        &mut a_cut,
                        a_cut_route,
                        330 + scenario as u64,
                        "cut.status",
                        json!({"cutId":hex(&id)})
                    )
                    .await["result"]["state"],
                    expected
                );
                if scenario == 0 {
                    // `wire` was prepared before cut.abort but not yet sent. Send
                    // it only after the abort receipt is acknowledged: the stored
                    // abort must prevent this manifest from becoming readable.
                    tokio::task::block_in_place(|| {
                        client
                            .mint_worker_token(
                                account,
                                &SigningKey::from_bytes(&bytes::<32>(&keys, "device_seed")),
                                bytes::<32>(&keys, "control_head"),
                                keys["account_generation"].as_u64().unwrap() as u32,
                            )
                            .unwrap();
                        let reply = reqwest::blocking::Client::builder()
                            .pool_max_idle_per_host(0)
                            .build()
                            .unwrap()
                            .put(format!(
                                "{}/a/{}/cut/{}",
                                worker.base_url(),
                                hex(&account),
                                hex(&id)
                            ))
                            .bearer_auth(client.worker_token().unwrap())
                            .body(wire)
                            .send()
                            .unwrap();
                        assert_eq!(reply.status().as_u16(), 409);
                        let refusal: Value =
                            serde_json::from_slice(&reply.bytes().unwrap()).unwrap();
                        assert_eq!(refusal["error"], "id_reused");
                        assert_eq!(refusal["kind"], "abort");
                    });
                    proxy.set_fault(None);
                }
                if scenario < 2 {
                    assert_eq!(
                        rpc_error(
                            &mut b_cut,
                            b_cut_route,
                            340 + scenario as u64,
                            "cut.read",
                            json!({"cutId":hex(&id)})
                        )
                        .await["code"],
                        "not_found"
                    );
                }
                if scenario == 3 {
                    assert_eq!(
                        rpc(
                            &mut a_cut,
                            a_cut_route,
                            350,
                            "cut.status",
                            json!({"cutId":hex(&id)})
                        )
                        .await["result"]["failure"]["code"],
                        "id_reused"
                    );
                }
            }
            drop((a_module, b_module, a_mc, a_ent, b_ent));
        });
}

#[test]
fn cut_reads_use_published_bytes_after_two_device_divergence_real_worker() {
    if crate::support::run_as_ckdev_test() {
        return;
    }
    let _kdf_slot = support::kdf();
    let _serial = serial();
    let Some(wrangler) = required_runtime() else {
        return;
    };
    let worker = WorkerHarness::start(wrangler, &[]).unwrap();
    let account = [0xE5; 16];
    let mut client = worker.client_for_account(account).unwrap();
    let jwt = client.account_jwt().to_owned();
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let url = proxy.url();
    tokio::runtime::Builder::new_multi_thread().enable_all().worker_threads(2).build().unwrap().block_on(async {
        let (a,a_module,mut operator,a_route,a_handle)=open_supervised_engram_for_door().await;
        let (code,_)=enroll_and_publish_for_recovery(&mut operator,a_route,&a.temp_dir,&url,&jwt).await;
        configure_door_cloud(&a,&url,&jwt);
        let (a_mc,mut a_stream,a_stream_route)=open_door_participant(&a,&a_handle,"mc").await;
        let (b,b_module,mut b_operator,b_route,b_handle)=open_supervised_engram_for_door().await;
        let b_url=worker.base_url().to_owned();
        recover_on_fresh_machine(&mut b_operator,b_route,&b_url,&jwt,account,&code).await;
        configure_door_cloud(&b,&b_url,&jwt);
        let (b_mc,mut b_stream,b_stream_route)=open_door_participant(&b,&b_handle,"mc").await;
        let (b_ent,mut b_cut,b_cut_route)=open_door_participant(&b,&b_handle,"entorhinal").await;
        let _diagnostics=CutModuleDiagnostics(vec![a_module.clone(),b_module.clone()]);
        let session=[0x81;16];let cut=[0x82;16];
        rpc(&mut a_stream,a_stream_route,10,"session.admit",json!({"sessionRef":hex(&session),"fromOffset":0,"bytes":hex(b"abc")})).await;
        let deadline=tokio::time::Instant::now()+std::time::Duration::from_secs(90);
        loop {
            let covered=rpc(&mut a_stream,a_stream_route,11,"session.cover",json!({"sessionRef":hex(&session)})).await;
            if covered["result"]["cloudOffset"]==3 {break;}
            assert!(tokio::time::Instant::now()<deadline,"prefix not covered: {covered}");
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        // With no upload running, session.offsets reports what session.cover
        // reports, through the same participant route.
        let covered=rpc(&mut a_stream,a_stream_route,110,"session.cover",json!({"sessionRef":hex(&session)})).await;
        let offsets=rpc(&mut a_stream,a_stream_route,111,"session.offsets",json!({"sessionRef":hex(&session)})).await;
        assert_eq!(offsets["result"],covered["result"]);
        assert_eq!(offsets["result"],json!({"durableOffset":3,"cloudOffset":3}));
        // A keeps an offline suffix while B replaces the writer from the shared prefix.
        proxy.set_refusal(Some(Box::new(|_|true)));
        rpc(&mut a_stream,a_stream_route,12,"session.admit",json!({"sessionRef":hex(&session),"fromOffset":3,"bytes":hex(b"XXXX")})).await;
        let cloud=json!({"sessionRef":hex(&session),"workerUrl":b_url,"accountJwt":jwt,"confirm":true});
        rpc(&mut b_operator,b_route,13,"session.register",cloud.clone()).await;
        assert_eq!(rpc(&mut b_operator,b_route,14,"session.force_take",cloud).await["result"]["leaseState"],"active");
        rpc(&mut b_stream,b_stream_route,15,"session.admit",json!({"sessionRef":hex(&session),"fromOffset":3,"bytes":hex(b"YYYY")})).await;
        rpc(&mut b_cut,b_cut_route,16,"cut.seal",json!({"cutId":hex(&cut),"items":[cut_item(session,"reserved:mc",b"abcYYYY")]})).await;
        await_cut(&mut b_cut,b_cut_route,cut,"state","published").await;
        proxy.set_refusal(None);
        let params=json!({"sessionRef":hex(&session),"fromOffset":3,"limit":4,"cutId":hex(&cut)});
        let read=rpc(&mut a_stream,a_stream_route,17,"session.read",params).await;
        assert_eq!(read["result"]["bytes"],hex(b"YYYY"),"a cut read must not relabel A's divergent offline suffix as B's bytes");
        assert_eq!(read["result"]["digest"],cut_item(session,"reserved:mc",b"abcYYYY")["digest"],"cut-bound reads must carry the sealed stream digest");
        // Release the seal fence, then extend B's live end without extending the cut.
        rpc(&mut b_cut,b_cut_route,18,"cut.abort",json!({"cutId":hex(&cut)})).await;
        rpc(&mut b_stream,b_stream_route,19,"session.admit",json!({"sessionRef":hex(&session),"fromOffset":7,"bytes":hex(b"ZZ")})).await;
        let deadline=tokio::time::Instant::now()+std::time::Duration::from_secs(90);
        loop {
            let covered=rpc(&mut b_stream,b_stream_route,191,"session.cover",json!({"sessionRef":hex(&session)})).await;
            if covered["result"]["cloudOffset"]==9 {break;}
            assert!(tokio::time::Instant::now()<deadline,"live suffix not covered: {covered}");
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        let live=rpc(&mut b_stream,b_stream_route,192,"session.read",json!({"sessionRef":hex(&session),"fromOffset":1,"limit":8})).await;
        assert_eq!(live["result"]["bytes"],hex(b"bcYYYYZZ"));
        assert!(live["result"].get("digest").is_none());
        for (stream,route) in [(&mut a_stream,a_stream_route),(&mut b_stream,b_stream_route)] {
            let read=rpc(stream,route,20,"session.read",json!({"sessionRef":hex(&session),"fromOffset":1,"limit":8,"cutId":hex(&cut)})).await;
            assert_eq!(read["result"]["bytes"],hex(b"bcYYYY"),"cut-bound reads must stop at the manifest end");
            assert_eq!(read["result"]["streamEnd"],7);
            assert_eq!(rpc_error(stream,route,21,"session.read",json!({"sessionRef":hex(&session),"fromOffset":8,"limit":1,"cutId":hex(&cut)})).await["code"],"offset_out_of_range");
        }
        // A valid signature authenticates the claim, not the stream bytes it names.
        let wrong_cut=[0x83;16];
        let b_keys:Value=serde_json::from_slice(&std::fs::read(b.temp_dir.join("data/cortexkit/engram/keystore.json")).unwrap()).unwrap();
        let mut wrong_item=cut_item(session,"reserved:mc",b"abcYYYY");wrong_item["digest"]=json!("00".repeat(32));
        tokio::task::block_in_place(|| {
            client.mint_worker_token(account,&SigningKey::from_bytes(&bytes::<32>(&b_keys,"device_seed")),bytes::<32>(&b_keys,"control_head"),b_keys["account_generation"].as_u64().unwrap() as u32).unwrap();
            let reply=reqwest::blocking::Client::builder().pool_max_idle_per_host(0).build().unwrap()
                .put(format!("{}/a/{}/cut/{}",worker.base_url(),hex(&account),hex(&wrong_cut)))
                .bearer_auth(client.worker_token().unwrap()).body(cut_wire(&b_keys,wrong_cut,wrong_item)).send().unwrap();
            assert_eq!(reply.status(),200);
        });
        for (from,limit) in [(3,4),(7,0)] {
            assert_eq!(rpc_error(&mut a_stream,a_stream_route,22,"session.read",json!({"sessionRef":hex(&session),"fromOffset":from,"limit":limit,"cutId":hex(&wrong_cut)})).await["code"],"unavailable","cloud bytes must match the cut even for an empty range");
        }
        drop((a_module,b_module,a_mc,b_mc,b_ent));
    });
}

use engram_core::{
    cloud::token::SignedToken,
    commit::{DecodedSessionCommit, SignedSessionCommitV2},
    session_index::RunningSha256,
};
use engram_worker_harness::HarnessBindings;

const SESSION: [u8; 16] = [0xa1; 16];

struct RetentionDevice<'a> {
    worker: &'a WorkerHarness,
    _session_proxy: Option<RecordingProxy>,
    daemon: support::TestDaemon,
    _module: subc_daemon::SupervisedModule,
    _operator: tokio::net::TcpStream,
    _operator_route: (u16, u32),
    _mc: subc_daemon::SupervisedModule,
    stream: tokio::net::TcpStream,
    stream_route: (u16, u32),
    _entorhinal: subc_daemon::SupervisedModule,
    cuts: tokio::net::TcpStream,
    cut_route: (u16, u32),
    keys: Value,
    recovery_code: String,
}

impl<'a> RetentionDevice<'a> {
    async fn enroll(worker: &'a WorkerHarness, jwt: &str) -> Self {
        let proxy =
            tokio::task::block_in_place(|| RecordingProxy::start(worker.base_url()).unwrap());
        let mut device = Self::enroll_at(worker, &proxy.url(), jwt).await;
        device._session_proxy = Some(proxy);
        device
    }

    async fn enroll_at(worker: &'a WorkerHarness, url: &str, jwt: &str) -> Self {
        let (daemon, module, mut operator, operator_route, handle) =
            open_supervised_engram_for_door().await;
        let (recovery_code, keys) = enroll_and_publish_for_recovery(
            &mut operator,
            operator_route,
            &daemon.temp_dir,
            url,
            jwt,
        )
        .await;
        configure_door_cloud(&daemon, url, jwt);
        let (mc, stream, stream_route) = open_door_participant(&daemon, &handle, "mc").await;
        let (entorhinal, cuts, cut_route) =
            open_door_participant(&daemon, &handle, "entorhinal").await;
        Self {
            worker,
            _session_proxy: None,
            daemon,
            _module: module,
            _operator: operator,
            _operator_route: operator_route,
            _mc: mc,
            stream,
            stream_route,
            _entorhinal: entorhinal,
            cuts,
            cut_route,
            keys,
            recovery_code,
        }
    }

    async fn recover(worker: &'a WorkerHarness, jwt: &str, account: [u8; 16], code: &str) -> Self {
        let (daemon, module, mut operator, operator_route, handle) =
            open_supervised_engram_for_door().await;
        recover_on_fresh_machine(
            &mut operator,
            operator_route,
            &worker.base_url(),
            jwt,
            account,
            code,
        )
        .await;
        configure_door_cloud(&daemon, &worker.base_url(), jwt);
        let (mc, stream, stream_route) = open_door_participant(&daemon, &handle, "mc").await;
        let (entorhinal, cuts, cut_route) =
            open_door_participant(&daemon, &handle, "entorhinal").await;
        let keys = read_keystore(&daemon.temp_dir);
        Self {
            worker,
            _session_proxy: None,
            daemon,
            _module: module,
            _operator: operator,
            _operator_route: operator_route,
            _mc: mc,
            stream,
            stream_route,
            _entorhinal: entorhinal,
            cuts,
            cut_route,
            keys,
            recovery_code: code.into(),
        }
    }

    async fn call(&mut self, method: &str, params: Value) -> Value {
        self.door_rpc(false, 100, method, params).await["result"].clone()
    }

    fn lease_snapshot(&self) -> Value {
        let read_local = || -> rusqlite::Result<Value> {
            use rusqlite::OptionalExtension;
            let db = rusqlite::Connection::open_with_flags(
                self.daemon.temp_dir.join("data/cortexkit/engram/store.db"),
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
            )?;
            db.busy_timeout(std::time::Duration::from_millis(250))?;
            db.query_row(
                "SELECT state,classification_term,pub_ok,acquire_id,ack_through_seq,renewal_deadline_unix_ms,loss_cause FROM lease_state WHERE session_ref=?1",
                rusqlite::params![SESSION.as_slice()],
                |row| Ok(json!({
                    "state":row.get::<_,String>(0)?,
                    "term":row.get::<_,Option<i64>>(1)?,
                    "pubOk":row.get::<_,String>(2)?,
                    "acquireId":row.get::<_,Option<Vec<u8>>>(3)?.map(|id|hex(&id)),
                    "ackThroughSeq":row.get::<_,i64>(4)?,
                    "renewalDeadlineUnixMs":row.get::<_,Option<i64>>(5)?,
                    "lossCause":row.get::<_,Option<String>>(6)?,
                })),
            ).optional().map(|row|row.unwrap_or(Value::Null))
        };
        let local = read_local().unwrap_or_else(|error| json!({"readError":error.to_string()}));
        let cloud = tokio::task::block_in_place(|| -> Result<Value,String> {
            let keys = read_keystore(&self.daemon.temp_dir);
            let account = bytes::<16>(&keys,"account_id");
            let mut client = self.worker.client_for_account(account)?;
            client.mint_worker_token(account,&SigningKey::from_bytes(&bytes::<32>(&keys,"device_seed")),bytes::<32>(&keys,"control_head"),keys["account_generation"].as_u64().unwrap() as u32)?;
            let response = client.post_v2(account,"session",&json!({"operation":"v3.container_read","session_ref":hex(&SESSION)}),V2Credential::WorkerToken)?;
            let body = response.json()?;
            Ok(json!({"status":response.status,"body":body,"device":hex(&bytes::<16>(&keys,"device_pseudonym"))}))
        }).unwrap_or_else(|error|json!({"readError":error}));
        json!({"local":local,"cloud":cloud})
    }

    async fn door_rpc(&mut self, cuts: bool, corr: u64, method: &str, params: Value) -> Value {
        let started = tokio::time::Instant::now();
        let deadline = started + std::time::Duration::from_secs(60);
        let mut attempts = 0;
        let mut last_refusal = None;
        loop {
            let (stream, route) = if cuts {
                (&mut self.cuts, self.cut_route)
            } else {
                (&mut self.stream, self.stream_route)
            };
            let frame = route_request_with(
                stream,
                route,
                corr,
                json!({"method":method,"params":params}),
                deadline
                    .saturating_duration_since(tokio::time::Instant::now())
                    .min(CLOUD_WORK_TIMEOUT),
            )
            .await;
            let reply: Value = serde_json::from_slice(&frame.body).unwrap();
            if frame.header.ty == FrameType::Response {
                if attempts > 0 {
                    eprintln!("retention-door recovered method={method} attempts={attempts} elapsed_ms={} snapshot={}",started.elapsed().as_millis(),self.lease_snapshot());
                }
                return reply;
            }
            assert_eq!(
                frame.header.ty,
                FrameType::Error,
                "unexpected door frame: {reply}"
            );
            let code = reply["code"].as_str().unwrap_or("");
            let snapshot = self.lease_snapshot();
            let observation = json!({"code":code,"local":snapshot["local"]});
            if last_refusal.as_ref() != Some(&observation) {
                eprintln!("retention-door refused method={method} attempt={attempts} elapsed_ms={} error={reply} snapshot={snapshot}",started.elapsed().as_millis());
                last_refusal = Some(observation);
            }
            // A Retry refusal is not evidence of a lost lease. Observe the
            // existing holder and let the daemon's renewal finish; never force
            // acquisition or admit extra records to make a test recover.
            if code == "lease_not_active" {
                assert!(
                    snapshot["local"]["state"].is_string(),
                    "missing lease evidence: {snapshot}"
                );
                assert_ne!(
                    snapshot["local"]["state"], "local_only",
                    "lease was lost instead of renewing: {snapshot}"
                );
                assert_eq!(
                    snapshot["cloud"]["status"], 200,
                    "cannot verify cloud lease: {snapshot}"
                );
                assert_eq!(
                    snapshot["cloud"]["body"]["container"]["holder_device"],
                    snapshot["cloud"]["device"],
                    "lease belongs to another device: {snapshot}"
                );
                assert!(
                    !snapshot["cloud"]["body"]["container"]["holder_term"].is_null(),
                    "missing native holder term: {snapshot}"
                );
            }
            assert!(
                door_retryable(method, code) && tokio::time::Instant::now() < deadline,
                "{method} failed after {attempts} retries: {reply}; lease={snapshot}"
            );
            attempts += 1;
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    }

    async fn cut_rpc(&mut self, corr: u64, method: &str, params: Value) -> Value {
        self.door_rpc(true, corr, method, params).await
    }

    async fn wait_cut(&mut self, id: [u8; 16], field: &str, wanted: &str) -> Value {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(180);
        loop {
            let reply = self
                .cut_rpc(900, "cut.status", json!({"cutId":hex(&id)}))
                .await;
            let actual = if field == "state" {
                &reply["result"]["state"]
            } else {
                &reply["result"][field]["state"]
            };
            if actual == wanted {
                return reply["result"].clone();
            }
            assert!(
                actual != "failed" && reply["result"]["state"] != "failed",
                "cut failed instead of {wanted}: {reply}"
            );
            assert!(
                tokio::time::Instant::now() < deadline,
                "cut never reached {field}={wanted}: {reply}"
            );
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    }

    async fn admit(&mut self, from: usize, payload: &[u8]) {
        for (n, chunk) in payload.chunks(1_048_576).enumerate() {
            let end = from + n * 1_048_576 + chunk.len();
            let reply = self
                .call(
                    "session.admit",
                    json!({"sessionRef":hex(&SESSION),"fromOffset":end-chunk.len(),"bytes":hex(chunk)}),
                )
                .await;
            assert_eq!(reply["durableOffset"], end);
        }
    }

    async fn cover(&mut self, end: usize) {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(180);
        loop {
            let reply = self
                .call("session.cover", json!({"sessionRef":hex(&SESSION)}))
                .await;
            if reply["cloudOffset"].as_u64() == Some(end as u64) {
                return;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "cloud cover stalled: {reply}"
            );
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    }

    fn client(
        &self,
        worker: &WorkerHarness,
        account: [u8; 16],
    ) -> engram_worker_harness::WorkerClient {
        let keys = read_keystore(&self.daemon.temp_dir);
        let mut client = worker.client_for_account(account).unwrap();
        client
            .mint_worker_token(
                account,
                &SigningKey::from_bytes(&bytes::<32>(&keys, "device_seed")),
                bytes::<32>(&keys, "control_head"),
                keys["account_generation"].as_u64().unwrap() as u32,
            )
            .unwrap();
        client
    }

    fn signed_head(&self, worker: &WorkerHarness, account: [u8; 16]) -> SignedSessionCommitV2 {
        let client = self.client(worker, account);
        let status = client
            .post_v2(
                account,
                "session",
                &json!({"operation":"v3.container_read","session_ref":hex(&SESSION)}),
                V2Credential::WorkerToken,
            )
            .unwrap()
            .json()
            .unwrap();
        let token_id = fixed_hex(
            status["container"]["head"]["token_object_id"]
                .as_str()
                .unwrap(),
        );
        let token =
            SignedToken::decode_plaintext(&session_fixture_open(&client, &self.keys, token_id))
                .unwrap();
        let reference = token
            .body
            .folded_commit
            .as_ref()
            .expect("folded cloud head");
        let wire = session_fixture_open(&client, &self.keys, reference.object_id);
        assert!(wire.starts_with(b"ESC2"), "plane three must publish ESC2");
        let DecodedSessionCommit::V2(signed) =
            DecodedSessionCommit::decode_plaintext(&wire).unwrap()
        else {
            panic!("plane three must publish ESC2")
        };
        let key = SigningKey::from_bytes(&bytes::<32>(&self.keys, "device_seed"));
        assert!(
            signed.verify(&key.verifying_key()),
            "cloud floor must be signed by the holder"
        );
        assert_eq!(signed.commit_hash().unwrap(), reference.commit_hash);
        signed
    }

    async fn trim(&mut self, floor: usize) {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(180);
        loop {
            let reply = self
                .call(
                    "session.trim",
                    json!({"sessionRef":hex(&SESSION),"floor":floor}),
                )
                .await;
            assert_eq!(reply["requestedFloor"], floor);
            if reply["committedFloor"].as_u64() == Some(floor as u64) {
                return;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "trim floor never committed: {reply}"
            );
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    }

    async fn fold(&mut self, worker: &WorkerHarness, _jwt: &str) {
        // Checkpoint and trim already wake a native fold. Wait for the fold
        // itself to complete rather than using empty admissions as a signal.
        let db =
            rusqlite::Connection::open(self.daemon.temp_dir.join("data/cortexkit/engram/store.db"))
                .unwrap();
        let last: u64 = db
            .query_row(
                "SELECT max(seq) FROM session_wal_records WHERE session_ref=?1",
                rusqlite::params![SESSION.as_slice()],
                |r| r.get(0),
            )
            .unwrap();
        let client =
            tokio::task::block_in_place(|| self.client(worker, bytes(&self.keys, "account_id")));
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(180);
        loop {
            let token = tokio::task::block_in_place(|| session_token(&client, &self.keys, SESSION));
            if token.last_seq >= last && token.tails.is_empty() {
                return;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "native fold did not cover seq {last}: {token:?}"
            );
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    }
}

fn door_retryable(method: &str, code: &str) -> bool {
    matches!(
        (method, code),
        (
            "session.checkpoint" | "session.trim" | "cut.release",
            "unavailable"
        ) | (
            "session.trim",
            "trim_cut_reserved" | "trim_checkpoint_uncovered" | "cut_pending_handoff"
        ) | ("session.trim" | "cut.release", "lease_not_active")
            | ("session.admit", "lease_acquiring" | "unavailable")
            | ("session.read" | "session.cover", "unavailable")
            | (
                "cut.seal"
                    | "cut.abort"
                    | "cut.handoff"
                    | "cut.takeover"
                    | "cut.read"
                    | "cut.status",
                "unavailable"
            )
    )
}

fn retention_worker(plane: u64) -> Option<WorkerHarness> {
    let wrangler = required_runtime()?;
    Some(
        WorkerHarness::start_with_bindings(
            wrangler,
            &[],
            HarnessBindings {
                cloud_plane_version: plane,
                ..Default::default()
            },
        )
        .expect("start real Worker at requested plane"),
    )
}

#[test]
fn session_trim_checkpoint_floor_and_cut_digest_real_worker() {
    if support::run_as_ckdev_test() {
        return;
    }
    let _kdf = support::kdf();
    let _serial = serial();
    let Some(worker) = retention_worker(3) else {
        return;
    };
    let account = [0xf1; 16];
    let jwt = worker
        .client_for_account(account)
        .unwrap()
        .account_jwt()
        .to_owned();
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap()
        .block_on(async {
            let mut device = RetentionDevice::enroll(&worker, &jwt).await;
            // The checkpoint declares that this stream rebuilds from the trim
            // floor through the payload end, starting at a record boundary.
            // Its nonempty SHA tail checks resumption between compression blocks;
            // distinct prefix and suffix patterns expose replay from zero.
            let floor = 1_048_576 + 17;
            let payload: Vec<u8> = (0..8 * 1_048_576)
                .map(|at| ((at * 7 + at / floor * 13) % 251) as u8)
                .collect();
            device.admit(0, &payload[..floor]).await;
            device.admit(floor, &payload[floor..]).await;
            device.cover(payload.len()).await;
            let checkpoint = device.call("session.checkpoint", json!({"sessionRef":hex(&SESSION),"start":floor,"end":payload.len()})).await;
            assert_eq!(checkpoint, json!({"start":floor,"end":payload.len()}));
            let requested = device.call("session.trim", json!({"sessionRef":hex(&SESSION),"floor":floor})).await;
            assert_eq!(requested["requestedFloor"], floor);
            device.fold(&worker, &jwt).await;
            device.trim(floor).await;
            let head = tokio::task::block_in_place(|| device.signed_head(&worker, account));
            let signed_stream = head.body.streams.iter().find(|stream| stream.label == "reserved:mc").unwrap();
            assert_eq!(signed_stream.floor, floor as u64);
            let below = rpc_error(&mut device.stream, device.stream_route, 101, "session.read", json!({"sessionRef":hex(&SESSION),"fromOffset":floor-1,"limit":1})).await;
            assert_eq!(below["code"], "below_floor");
            assert_eq!(below["detail"]["floor"], floor);
            let summary = device.call("session.digest", json!({"sessionRef":hex(&SESSION)})).await;
            assert_eq!(summary["end"], payload.len());
            assert_eq!(summary["floor"], floor);
            let chaining = fixed_hex::<32>(summary["midstate"]["chaining"].as_str().unwrap());
            let tail = decode_hex(summary["midstate"]["tail"].as_str().unwrap());
            let mut verifier = RunningSha256::from_parts(chaining, &tail, floor as u64).expect("digest midstate must resume at the committed floor");
            let mut from = floor;
            while from < payload.len() {
                let reply = rpc(&mut device.stream, device.stream_route, 104, "session.read", json!({"sessionRef":hex(&SESSION),"fromOffset":from,"limit":777777})).await;
                let chunk = read_bytes(&reply);
                assert!(!chunk.is_empty(), "retained digest read must make progress");
                from += chunk.len();
                verifier.update(&chunk);
            }
            assert_eq!(summary["digest"], hex(&verifier.finish()), "digest midstate verifies the retained suffix without a cut");
            use sha2::{Digest, Sha256};
            assert_eq!(summary["digest"], hex(&Sha256::digest(&payload)));
            let cut = [0xa2; 16];
            device.cut_rpc(102, "cut.seal", json!({"cutId":hex(&cut),"items":[cut_item(SESSION,"reserved:mc",&payload)]})).await;
            device.wait_cut(cut, "state", "published").await;
            let mut suffix = Vec::new();
            let mut digest = None;
            while floor + suffix.len() < payload.len() {
                let reply = device.door_rpc(false, 103, "session.read", json!({"sessionRef":hex(&SESSION),"fromOffset":floor+suffix.len(),"limit":777777,"cutId":hex(&cut)})).await;
                let result = &reply["result"];
                assert_eq!(result["floor"], floor);
                assert_eq!(result["streamEnd"], payload.len());
                assert_eq!(result["midstate"], summary["midstate"]);
                if digest.is_none() {
                    let chaining = fixed_hex::<32>(result["midstate"]["chaining"].as_str().unwrap());
                    let tail = decode_hex(result["midstate"]["tail"].as_str().unwrap());
                    assert_eq!(chaining, signed_stream.sha_chaining);
                    assert_eq!(tail, signed_stream.sha_tail);
                    digest = Some(RunningSha256::from_parts(chaining, &tail, floor as u64).unwrap());
                }
                let chunk = read_bytes(&reply);
                assert!(!chunk.is_empty(), "floor read must make progress");
                digest.as_mut().unwrap().update(&chunk);
                suffix.extend(chunk);
                use sha2::{Digest, Sha256};
                assert_eq!(result["digest"], hex(&Sha256::digest(&payload)));
            }
            assert_eq!(suffix, payload[floor..], "reading from the committed floor returns exact bytes");
            assert_eq!(digest.unwrap().finish().as_slice(), Sha256::digest(&payload).as_slice(), "midstate plus floor suffix reconstructs the cut digest");
        });
}

fn decode_hex(encoded: &str) -> Vec<u8> {
    (0..encoded.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&encoded[at..at + 2], 16).unwrap())
        .collect()
}

#[test]
fn session_trim_prunes_local_wal_and_index_only_below_floor_real_worker() {
    if support::run_as_ckdev_test() {
        return;
    }
    let _kdf = support::kdf();
    let _serial = serial();
    let Some(worker) = retention_worker(3) else {
        return;
    };
    let account = [0xf2; 16];
    let jwt = worker
        .client_for_account(account)
        .unwrap()
        .account_jwt()
        .to_owned();
    tokio::runtime::Builder::new_multi_thread().enable_all().worker_threads(2).build().unwrap().block_on(async {
        let mut device = RetentionDevice::enroll(&worker, &jwt).await;
        let floor = 4 * 1_048_576;
        let payload = packed_fixture_bytes(8 * 1_048_576, 71);
        use sha2::{Digest, Sha256};
        let prefix_digest = hex(&Sha256::digest(&payload[..floor]));
        device.admit(0, &payload).await;
        device.cover(payload.len()).await;
        let db = rusqlite::Connection::open(device.daemon.temp_dir.join("data/cortexkit/engram/store.db")).unwrap();
        let count = |sql: &str| -> u64 {
            db.query_row(sql, rusqlite::params![SESSION.as_slice(), floor as u64], |r| r.get(0)).unwrap()
        };
        assert!(count("SELECT count(*) FROM session_record_index WHERE session_ref=?1 AND end_offset<=?2") > 0, "prune fixture must start with below-floor index rows");
        device.call("session.checkpoint", json!({"sessionRef":hex(&SESSION),"start":floor,"end":payload.len()})).await;
        device.call("session.trim", json!({"sessionRef":hex(&SESSION),"floor":floor})).await;
        device.fold(&worker, &jwt).await;
        device.trim(floor).await;
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(180);
        loop {
            let below = count("SELECT count(*) FROM session_record_index WHERE session_ref=?1 AND end_offset<=?2");
            if below == 0 { break; }
            assert!(tokio::time::Instant::now() < deadline, "accepted folded floor must prune local index rows: {below} remain");
            device.cover(payload.len()).await;
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        let head = tokio::task::block_in_place(|| device.signed_head(&worker, account));
        assert_eq!(head.body.streams[0].floor, floor as u64);
        assert!(count("SELECT count(*) FROM session_record_index WHERE session_ref=?1 AND start_offset>=?2") > 0, "index rows at and above the floor remain");
        let summary = device.call("session.digest", json!({"sessionRef":hex(&SESSION),"end":floor})).await;
        assert_eq!(summary["end"], floor);
        assert_eq!(summary["floor"], floor);
        assert_eq!(summary["digest"], prefix_digest, "the signed floor preserves the full-prefix digest after its index rows are pruned");
        let cutoff = head.body.history.retention_floor;
        assert!(cutoff > 1, "prune fixture must advance the WAL sequence floor");
        let below_wal: u64 = db.query_row("SELECT count(*) FROM session_wal_records WHERE session_ref=?1 AND seq<?2", rusqlite::params![SESSION.as_slice(), cutoff], |r| r.get(0)).unwrap();
        assert_eq!(below_wal, 0, "below-floor WAL rows are gone");
        let kept_wal: u64 = db.query_row("SELECT count(*) FROM session_wal_records WHERE session_ref=?1 AND seq>=?2", rusqlite::params![SESSION.as_slice(), cutoff], |r| r.get(0)).unwrap();
        assert!(kept_wal > 0, "WAL rows at and above the sequence floor remain");
        let client = tokio::task::block_in_place(|| device.client(&worker, account));
        let status = tokio::task::block_in_place(|| client.post_v2(account,"session",&json!({"operation":"v3.container_read","session_ref":hex(&SESSION)}),V2Credential::WorkerToken).unwrap().json().unwrap());
        let completed: u64 = db.query_row("SELECT completed_token_seq FROM writer_fold_watermarks WHERE session_ref=?1", rusqlite::params![SESSION.as_slice()], |r| r.get(0)).unwrap();
        assert!(status["container"]["head"]["seq"].as_u64().unwrap() >= completed, "pruning follows an accepted native head");
        // Compaction publishes a folded ESC2 commit without an ordinary-fold
        // marker. The native unit regression
        // g3b_native_compaction_sent_uncertainty_unsent_discard_and_restart_fences_real_worker
        // pins that distinction, so last_cas_was_fold is not a pruning fence.
        let token = tokio::task::block_in_place(|| {
            let id = fixed_hex(status["container"]["head"]["token_object_id"].as_str().unwrap());
            let signed = SignedToken::decode_plaintext(&session_fixture_open(&client, &device.keys, id)).unwrap();
            let key = SigningKey::from_bytes(&bytes::<32>(&device.keys,"device_seed"));
            assert!(signed.verify(&key.verifying_key()),"the accepted token must authenticate its folded commit");
            signed.body
        });
        assert!(token.folded_commit.is_some(),"pruning follows an authenticated folded head");
    });
}

#[test]
fn session_trim_cut_reservation_blocks_until_release_real_worker() {
    if support::run_as_ckdev_test() {
        return;
    }
    let _kdf = support::kdf();
    let _serial = serial();
    let Some(worker) = retention_worker(3) else {
        return;
    };
    let account = [0xf4; 16];
    let jwt = worker
        .client_for_account(account)
        .unwrap()
        .account_jwt()
        .to_owned();
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap()
        .block_on(async {
            let mut device = RetentionDevice::enroll_at(&worker, &proxy.url(), &jwt).await;
            let payload = packed_fixture_bytes(8 * 1_048_576, 72);
            let floor = 1_048_576;
            device.admit(0, &payload).await;
            device.cover(payload.len()).await;
            device
                .call(
                    "session.checkpoint",
                    json!({"sessionRef":hex(&SESSION),"start":floor,"end":payload.len()}),
                )
                .await;
            let cut = [0xa3; 16];
            let suffix = format!("/cut/{}", hex(&cut));
            // Keep the manifest upload blocked so aborting the cut
            // deterministically
            // writes the first receipt. Abort receipts must still reach the Worker.
            proxy.set_fault(Some(Box::new(move |request| {
                (request.method == "PUT"
                    && request.path.ends_with(&suffix)
                    && request.request_body_bytes > ABORT_WIRE_LEN)
                    .then_some(ProxyFault::DropRequest)
            })));
            device
                .cut_rpc(
                    120,
                    "cut.seal",
                    json!({"cutId":hex(&cut),"items":[cut_item(SESSION,"reserved:mc",&payload)]}),
                )
                .await;
            wait_manifest_attempt(&proxy, cut).await;
            let head = tokio::task::block_in_place(|| device.signed_head(&worker, account));
            assert!(
                head.body.reservations.iter().any(|r| r.cut_id == cut),
                "pending cut must reserve the signed session history"
            );
            let refused = rpc_error(
                &mut device.stream,
                device.stream_route,
                121,
                "session.trim",
                json!({"sessionRef":hex(&SESSION),"floor":floor}),
            )
            .await;
            assert_eq!(
                refused["code"], "trim_cut_reserved",
                "reservation blocks trim before release"
            );
            let aborted = device
                .cut_rpc(125, "cut.abort", json!({"cutId":hex(&cut)}))
                .await;
            assert_eq!(aborted["result"]["state"], "aborted");
            proxy.set_fault(None);
            let released = device
                .cut_rpc(122, "cut.release", json!({"cutId":hex(&cut)}))
                .await;
            assert_eq!(released["result"]["outcome"], "aborted");
            assert_eq!(
                released["result"]["reservationDropped"], true,
                "release must fold away the signed reservation"
            );
            let head = tokio::task::block_in_place(|| device.signed_head(&worker, account));
            assert!(head.body.reservations.iter().all(|r| r.cut_id != cut));
            device.trim(floor).await;
            let head = tokio::task::block_in_place(|| device.signed_head(&worker, account));
            assert_eq!(
                head.body.streams[0].floor, floor as u64,
                "trim proceeds after cut release"
            );
        });
}

#[test]
fn session_trim_moved_cut_release_unblocks_receiver_real_worker() {
    if support::run_as_ckdev_test() {
        return;
    }
    let _kdf = support::kdf();
    let _serial = serial();
    let Some(worker) = retention_worker(3) else {
        return;
    };
    let account = [0xf7; 16];
    let jwt = worker
        .client_for_account(account)
        .unwrap()
        .account_jwt()
        .to_owned();
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap()
        .block_on(async {
            let mut a = RetentionDevice::enroll(&worker, &jwt).await;
            let payload = packed_fixture_bytes(8 * 1_048_576, 73);
            let floor = 1_048_576;
            a.admit(0, &payload).await;
            a.cover(payload.len()).await;
            a.call(
                "session.checkpoint",
                json!({"sessionRef":hex(&SESSION),"start":floor,"end":payload.len()}),
            )
            .await;
            let cut = [0xa4; 16];
            a.cut_rpc(
                130,
                "cut.seal",
                json!({"cutId":hex(&cut),"items":[cut_item(SESSION,"reserved:mc",&payload)]}),
            )
            .await;
            a.wait_cut(cut, "state", "published").await;
            let refused = rpc_error(
                &mut a.stream,
                a.stream_route,
                131,
                "session.trim",
                json!({"sessionRef":hex(&SESSION),"floor":floor}),
            )
            .await;
            assert_eq!(
                refused["code"], "trim_cut_reserved",
                "reservation blocks trim before release"
            );
            let mut b = RetentionDevice::recover(&worker, &jwt, account, &a.recovery_code).await;
            let _diagnostics = CutModuleDiagnostics(vec![a._module.clone(), b._module.clone()]);
            b.cut_rpc(138, "cut.read", json!({"cutId":hex(&cut)})).await;
            a.cut_rpc(132, "cut.handoff", json!({"cutId":hex(&cut)}))
                .await;
            a.wait_cut(cut, "handoff", "released").await;
            b.cut_rpc(133, "cut.takeover", json!({"cutId":hex(&cut)}))
                .await;
            b.wait_cut(cut, "takeover", "taken").await;
            b.cover(payload.len()).await;
            b.call(
                "session.checkpoint",
                json!({"sessionRef":hex(&SESSION),"start":floor,"end":payload.len()}),
            )
            .await;
            let refused = rpc_error(
                &mut b.stream,
                b.stream_route,
                135,
                "session.trim",
                json!({"sessionRef":hex(&SESSION),"floor":floor}),
            )
            .await;
            assert_eq!(
                refused["code"], "trim_cut_reserved",
                "the receiver inherits the signed reservation"
            );
            let release = b
                .cut_rpc(136, "cut.release", json!({"cutId":hex(&cut)}))
                .await;
            assert_eq!(release["result"]["outcome"], "published");
            assert_eq!(
                release["result"]["reservationDropped"], true,
                "receiver release folds away the reservation"
            );
            b.trim(floor).await;
            let head = tokio::task::block_in_place(|| b.signed_head(&worker, account));
            assert!(head.body.reservations.iter().all(|r| r.cut_id != cut));
            assert_eq!(head.body.streams[0].floor, floor as u64);
            let refused = rpc_error(
                &mut a.stream,
                a.stream_route,
                137,
                "session.trim",
                json!({"sessionRef":hex(&SESSION),"floor":floor}),
            )
            .await;
            assert_eq!(
                refused["code"], "container_handed_off",
                "the source may not trim after handing off its container"
            );
            let refused = rpc_error(
                &mut a.stream,
                a.stream_route,
                139,
                "session.admit",
                json!({"sessionRef":hex(&SESSION),"fromOffset":payload.len(),"bytes":"ff"}),
            )
            .await;
            assert_eq!(
                refused["code"], "container_handed_off",
                "the source may not append after handing off its container"
            );
        });
}

fn operation(request: &ProxiedRequest, name: &str) -> bool {
    request
        .json_body
        .as_ref()
        .is_some_and(|b| b["operation"] == name)
}

fn assert_native(requests: &[ProxiedRequest]) {
    assert!(
        requests.iter().any(|r| operation(r, "v3.session_cas")),
        "no native publication: {requests:?}"
    );
    assert!(
        !requests
            .iter()
            .any(|r| r.json_body.as_ref().is_some_and(|b| matches!(
                b["operation"].as_str(),
                Some(
                    "lease_read"
                        | "lease_acquire"
                        | "lease_renew"
                        | "session_claim_batch"
                        | "session_tail"
                        | "token_head_cas"
                        | "session_roots_attest"
                )
            ))),
        "legacy session traffic: {requests:?}"
    );
}

fn session_token(
    client: &engram_worker_harness::WorkerClient,
    keys: &Value,
    session: [u8; 16],
) -> engram_core::cloud::token::TokenBody {
    session_token_if_published(client, keys, session).expect("published session head")
}

fn session_token_if_published(
    client: &engram_worker_harness::WorkerClient,
    keys: &Value,
    session: [u8; 16],
) -> Option<engram_core::cloud::token::TokenBody> {
    let response = client
        .post_v2(
            bytes(keys, "account_id"),
            "session",
            &json!({"operation":"v3.container_read","session_ref":hex(&session)}),
            V2Credential::WorkerToken,
        )
        .unwrap();
    assert_eq!(response.status, 200, "{}", response.text());
    let status = response.json().unwrap();
    let id = fixed_hex(status["container"]["head"]["token_object_id"].as_str()?);
    let token = SignedToken::decode_plaintext(&session_fixture_open(client, keys, id)).unwrap();
    assert_eq!(
        token.body.token_seq,
        status["container"]["head"]["seq"].as_u64().unwrap()
    );
    Some(token.body)
}

fn v3_test_hook(
    client: &engram_worker_harness::WorkerClient,
    account: [u8; 16],
    body: Value,
) -> Value {
    let reply = client
        .post_v2(account, "test-v3", &body, V2Credential::AccountJwt)
        .unwrap();
    assert_eq!(reply.status, 200, "{body}: {}", reply.text());
    reply.json().unwrap_or(Value::Null)
}

#[test]
fn session_two_streams_fold_past_256_turns_handoff_and_replay_from_real_worker() {
    if support::run_as_ckdev_test() {
        return;
    }
    let _kdf = support::kdf();
    let _serial = serial();
    let Some(runtime) = required_runtime() else {
        return;
    };
    // Checkpoints request retention-aware folds, which require cloud plane 3.
    let worker = WorkerHarness::start_with_bindings(
        runtime,
        &[],
        HarnessBindings {
            cloud_plane_version: 3,
            ..Default::default()
        },
    )
    .unwrap();
    let account = [0xd7; 16];
    let mut client = worker.client_for_account(account).unwrap();
    let jwt = client.account_jwt().to_owned();
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let url = proxy.url();
    tokio::runtime::Builder::new_multi_thread().enable_all().worker_threads(2).build().unwrap().block_on(async {
        let (a,a_module,mut operator,a_route,handle)=open_supervised_engram_for_door().await;
        let (code,a_keys)=enroll_and_publish_for_recovery(&mut operator,a_route,&a.temp_dir,&url,&jwt).await;
        configure_door_cloud(&a,&url,&jwt);
        let (mc,mut mc_stream,mc_route)=open_door_participant(&a,&handle,"mc").await;
        let (broca,mut broca_stream,broca_route)=open_door_participant(&a,&handle,"broca").await;
        let session=[0x73;16];
        let params=json!({"sessionRef":hex(&session),"workerUrl":url,"accountJwt":jwt});
        rpc(&mut operator,a_route,40,"session.register",params.clone()).await;
        let mut take=params.clone();take["confirm"]=true.into();
        assert_eq!(rpc(&mut operator,a_route,41,"session.force_take",take.clone()).await["result"]["leaseState"],"active");
        tokio::task::block_in_place(||client.mint_worker_token(account,&SigningKey::from_bytes(&bytes(&a_keys,"device_seed")),bytes(&a_keys,"control_head"),a_keys["account_generation"].as_u64().unwrap() as u32).unwrap());
        let stalled=std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));let signal=stalled.clone();
        proxy.set_fault(Some(Box::new(move |r| {
            if operation(r,"v3.device_lease_renew") && !signal.swap(true,std::sync::atomic::Ordering::SeqCst) { Some(ProxyFault::DelayResponse(std::time::Duration::from_secs(6))) } else { None }
        })));
        let mut offsets=std::collections::BTreeMap::from([("reserved:mc",0u64),("reserved:broca",0u64)]);
        let mut expected=Vec::new(); let mut last_token=0;
        for turn in 0..270u64 {
            if turn==1 {
                // An empty native container is intentionally idle. The first
                // real record makes it busy before we wait for renewal.
                let deadline=tokio::time::Instant::now()+std::time::Duration::from_secs(60);
                while !stalled.load(std::sync::atomic::Ordering::SeqCst) {
                    assert!(tokio::time::Instant::now()<deadline,"busy device lease renewal never started");
                    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                }
            }
            let label=if turn%3==0 { "reserved:mc" } else { "reserved:broca" };
            let raw=[turn.to_le_bytes().to_vec(),vec![0,255,0]].concat();
            let offset=offsets[label]; let encoded=hex(&raw);
            let (stream,route)=if label=="reserved:mc" { (&mut mc_stream,mc_route) } else { (&mut broca_stream,broca_route) };
            let reply=rpc_with_wait(stream,route,100+turn,"session.admit",json!({"sessionRef":hex(&session),"fromOffset":offset,"bytes":encoded}),std::time::Duration::from_secs(5)).await;
            offsets.insert(label,offset+raw.len() as u64);
            assert_eq!(reply["result"]["durableOffset"],offsets[label]);
            expected.push(json!({"stream":label,"offset":offset,"walBytes":encoded}));
            if turn%64==63 || turn==269 {
                // Explicit native checkpoints force folds without waiting for
                // the device-wide cadence; every record remains a real admit.
                for (stream,route,label) in [(&mut mc_stream,mc_route,"reserved:mc"),(&mut broca_stream,broca_route,"reserved:broca")] {
                    rpc(stream,route,500+turn,"session.checkpoint",json!({"sessionRef":hex(&session),"start":0,"end":offsets[label]})).await;
                }
                let deadline=tokio::time::Instant::now()+std::time::Duration::from_secs(90);
                loop {
                    let token=tokio::task::block_in_place(||session_token_if_published(&client,&a_keys,session));
                    if let Some(token)=&token {
                        if token.last_seq==turn+1 && token.tails.is_empty() && token.token_seq>last_token { last_token=token.token_seq; break; }
                    }
                    assert!(tokio::time::Instant::now()<deadline,"checkpoint did not fold turn {turn}: {token:?}");
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                }
            }
        }
        proxy.set_fault(None);
        let covered=rpc(&mut mc_stream,mc_route,400,"session.cover",json!({"sessionRef":hex(&session)})).await;
        assert_eq!(covered["result"]["cloudOffset"],offsets["reserved:mc"]);
        let mismatch=rpc_error(&mut mc_stream,mc_route,401,"session.admit",json!({"sessionRef":hex(&session),"fromOffset":0,"bytes":"00"})).await;
        assert_eq!(mismatch["code"],"offset_mismatch");assert_eq!(mismatch["detail"]["expectedOffset"],offsets["reserved:mc"]);
        assert_archives(&mut operator,a_route,&params).await;
        assert_eq!(rpc(&mut operator,a_route,402,"session.handoff",params.clone()).await["result"]["leaseState"],"inactive");
        let (b,b_module,mut b_operator,b_route,b_handle)=open_supervised_engram_for_door().await;
        recover_on_fresh_machine(&mut b_operator,b_route,&url,&jwt,account,&code).await;
        configure_door_cloud(&b,&url,&jwt);
        let b_keys=read_keystore(&b.temp_dir);
        assert_ne!(bytes::<16>(&a_keys,"device_pseudonym"),bytes::<16>(&b_keys,"device_pseudonym"));
        rpc(&mut b_operator,b_route,403,"session.register",params.clone()).await;
        assert_eq!(rpc(&mut b_operator,b_route,404,"session.force_take",take).await["result"]["leaseState"],"active");
        let read=rpc(&mut b_operator,b_route,405,"session.read",params.clone()).await;
        assert_eq!(read["result"]["records"],json!(expected),"all stream labels and record boundaries survive handoff");
        let mut filtered=params.clone();filtered["stream"]="reserved:mc".into();
        let read=rpc(&mut b_operator,b_route,406,"session.read",filtered).await;
        assert_eq!(read["result"]["records"],json!(expected.iter().filter(|r|r["stream"]=="reserved:mc").collect::<Vec<_>>()));
        let (b_mc,mut b_stream,b_stream_route)=open_door_participant(&b,&b_handle,"mc").await;
        let continued=rpc(&mut b_stream,b_stream_route,407,"session.admit",json!({"sessionRef":hex(&session),"fromOffset":offsets["reserved:mc"],"bytes":"aa00ff"})).await;
        assert_eq!(continued["result"]["durableOffset"],offsets["reserved:mc"]+3,"takeover must import stream cursors");
        expected.push(json!({"stream":"reserved:mc","offset":offsets["reserved:mc"],"walBytes":"aa00ff"}));
        let local=rpc(&mut b_stream,b_stream_route,408,"session.read",json!({"sessionRef":hex(&session),"fromOffset":offsets["reserved:mc"],"limit":3})).await;
        assert_eq!(local["result"]["bytes"],"aa00ff","the receiver reads its newly admitted suffix locally");
        // Door admission promises local durability, while the operator replay
        // reads only the published token. Confirm coverage before cloud replay.
        let deadline=tokio::time::Instant::now()+std::time::Duration::from_secs(90);
        loop {
            let cover=rpc(&mut b_stream,b_stream_route,409,"session.cover",json!({"sessionRef":hex(&session)})).await;
            if cover["result"]["cloudOffset"]==offsets["reserved:mc"]+3 { break; }
            assert!(tokio::time::Instant::now()<deadline,"receiver suffix never published: {cover}");
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        assert_eq!(rpc(&mut b_operator,b_route,410,"session.read",params.clone()).await["result"]["records"],json!(expected));
        assert_archives(&mut b_operator,b_route,&params).await;
        assert_native(&proxy.take_requests());
        drop((a_module,b_module,mc,broca,b_mc));
    });
}

async fn assert_archives(stream: &mut tokio::net::TcpStream, route: (u16, u32), params: &Value) {
    let mut params = params.clone();
    params["includeCloudArchives"] = true.into();
    let status = rpc(stream, route, 600, "session.status", params).await;
    let archives = &status["result"]["sessions"][0]["cloudArchives"];
    let direct = archives["direct"].as_array().unwrap();
    let indexed = archives["indexed"].as_array().unwrap();
    assert_eq!(
        direct.len(),
        1,
        "only newest archive stays direct: {status}"
    );
    assert!(
        direct
            .iter()
            .chain(indexed)
            .map(|v| v.as_str().unwrap())
            .collect::<BTreeSet<_>>()
            .len()
            >= 4,
        "folds must preserve archive ancestry beyond 256 turns: {status}"
    );
    assert!(
        indexed.iter().any(|id| !direct.contains(id)),
        "older archives remain indexed: {status}"
    );
}

#[test]
#[ignore = "scale proof: delta-bounded transfer after cumulative 64 MiB and 256 MiB WAL histories"]
fn session_full_wal_64_and_256_mib_fold_transfer_is_delta_bounded_real_worker() {
    session_full_wal_fold_transfer(&[64, 256]);
}

#[test]
fn session_claim_entry_maximum_fields_fit_the_512_byte_allowance() {
    let claim = engram_core::client_ops::PublishClaim {
        object_id: [255; 16],
        object_type: u8::MAX,
        wire_len: u64::MAX,
        wire_b3: [255; 32],
    };
    let encoded = serde_json::to_vec(&claim).unwrap();
    assert!(
        encoded.len() <= 512,
        "maximum native claim entry is {} bytes",
        encoded.len()
    );
}

#[test]
fn session_trim_plane_two_refuses_without_cloud_changes_real_worker() {
    if support::run_as_ckdev_test() {
        return;
    }
    let _kdf = support::kdf();
    let _serial = serial();
    let Some(worker) = retention_worker(2) else {
        return;
    };
    let account = [0xf3; 16];
    let jwt = worker
        .client_for_account(account)
        .unwrap()
        .account_jwt()
        .to_owned();
    tokio::runtime::Builder::new_multi_thread().enable_all().worker_threads(2).build().unwrap().block_on(async {
        let mut device=RetentionDevice::enroll(&worker,&jwt).await;
        device.admit(0,&[0x71;128]).await;
        device.cover(128).await;
        let params=json!({"sessionRef":hex(&SESSION),"workerUrl":device._session_proxy.as_ref().unwrap().url(),"accountJwt":jwt});
        let handed=rpc(&mut device._operator,device._operator_route,200,"session.handoff",params.clone()).await;
        assert_eq!(handed["result"]["leaseState"],"inactive");
        let mut take=params;take["confirm"]=true.into();
        assert_eq!(rpc(&mut device._operator,device._operator_route,201,"session.force_take",take).await["result"]["leaseState"],"active");
        let client=tokio::task::block_in_place(||device.client(&worker,account));
        let snapshot=|| {
            let response=reqwest::blocking::Client::builder().pool_max_idle_per_host(0).build().unwrap()
                .get(format!("{}/a/{}/state",worker.base_url(),hex(&account)))
                .bearer_auth(client.worker_token().unwrap()).send().unwrap();
            assert_eq!(response.status(),200);
            let state:Value=serde_json::from_slice(&response.bytes().unwrap()).unwrap();
            let status=client.post_v2(account,"session",&json!({"operation":"v3.container_read","session_ref":hex(&SESSION)}),V2Credential::WorkerToken).unwrap().json().unwrap();
            json!({"used":state["used_bytes"],"pending":state["pending_deletion"],"registers":state["v3"]["registers"],"head":status["container"]["head"],"set":status["container"]["set"],"closure":status["container"]["closure_digest"]})
        };
        let before=tokio::task::block_in_place(snapshot);
        for (method,params) in [
            ("session.checkpoint",json!({"sessionRef":hex(&SESSION),"start":64,"end":128})),
            ("session.trim",json!({"sessionRef":hex(&SESSION),"floor":64})),
        ] {
            let error=rpc_error(&mut device.stream,device.stream_route,110,method,params).await;
            assert_eq!(error["code"],"plane_version_unsupported","plane two must refuse {method} before changing retention state");
        }
        assert_eq!(tokio::task::block_in_place(snapshot),before,"plane refusals must not change the cloud");
        let db=rusqlite::Connection::open(device.daemon.temp_dir.join("data/cortexkit/engram/store.db")).unwrap();
        for table in ["session_checkpoints","session_trim_requests"] {
            let n:u64=db.query_row(&format!("SELECT count(*) FROM {table}"),[],|r|r.get(0)).unwrap();
            assert_eq!(n,0,"plane refusals must not write {table}");
        }
    });
}
