//! How `ck-engram` gets its subc launch nonce, observed on the real binary.
//!
//! The daemon hands each module it spawns a launch nonce on descriptor 3,
//! announced by `SUBC_LAUNCH_NONCE_FD=3:<pipe inode>`. On Unix the daemon no
//! longer sets the `SUBC_LAUNCH_NONCE` environment copy (Windows keeps it), so
//! the module must work from the descriptor alone, and a descriptor
//! that is not the daemon's pipe must stop the module at startup rather than
//! send it back to the environment copy.
//!
//! The supervised tests run the module as a RESERVED module under a real
//! `subc_daemon::Supervisor`: the daemon then admits its HELLO only when it
//! carries the nonce this spawn was given, so registering at all proves the
//! module presented the right value.
//!
//! HELLO is not the only place the nonce travels. When engram calls another
//! module's management surface (the capture-hold bracket around a
//! `quiesce-required` entry, and the restore-unit import) it opens the route
//! with `consumer_identity = {module_id, launch_nonce}`, and the daemon
//! attests the route as engram's reserved identity only when that nonce
//! matches the spawn's. The owner-route tests below drive that call from a
//! real `backup.run` to a stub owner module and check the attestation the
//! owner received.

use crate::support;

use std::{
    process::Stdio,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use serde_json::{json, Value};
use subc_daemon::{
    ModuleSpec, ModuleState, RestartPolicy, SupervisedModule, Supervisor, SupervisorHandle,
};
use subc_os::launch_nonce::{LaunchNonceHandoff, LAUNCH_NONCE_ENV, LAUNCH_NONCE_FD_ENV};
use subc_protocol::{
    manifest::{
        Concurrency, IdentityScope, LaunchNonceSource, ManagementOperation,
        ManagementOperationKind, ModuleManifest, ProviderRole,
    },
    session::{HealthStatus, ModuleControlRequest, ModuleControlResponse},
    BindIdentity, ErrorBody, Flags, Frame, FrameType, ModuleHelloBody, Principal, Priority,
    RouteTarget, PROTOCOL_VERSION,
};
use subc_transport::{read_frame, write_frame};
use tokio::{net::TcpStream, process::Command, task::JoinHandle, time::sleep};

use support::*;

const REGISTRATION_WAIT: Duration = Duration::from_secs(20);

fn engram() -> String {
    cortexkit_test_support::ckdev_binary(env!("CARGO_BIN_EXE_ck-engram"))
        .display()
        .to_string()
}

/// Run the binary once before anything is timed. On macOS the first run of a
/// freshly built binary can take seconds, which would otherwise be charged to
/// the registration deadline (see tests/README.md).
async fn warm_the_binary() {
    let status = Command::new(engram())
        .arg("--version")
        .stdout(Stdio::null())
        .status()
        .await
        .expect("run ck-engram --version");
    assert!(status.success(), "ck-engram --version failed: {status}");
}

/// Spawn `ck-engram` as the reserved module `engram` under a real supervisor,
/// through `/usr/bin/env -u <each of unset>` so the chosen variables are
/// removed from the module's environment after the daemon has set them. The
/// supervisor appends `--subc <connection file>` after these arguments.
fn spawn_supervised(
    daemon: &TestDaemon,
    handle: &SupervisorHandle,
    unset: &[&str],
) -> SupervisedModule {
    let mut args = Vec::new();
    for name in unset {
        args.push("-u".to_string());
        args.push((*name).to_string());
    }
    args.push(engram());
    spawn_supervised_program(daemon, handle, "/usr/bin/env", args)
}

/// The daemon no longer sets `SUBC_LAUNCH_NONCE` on Unix, so this spawn
/// builds the environment copy itself: a shell reads the nonce the daemon
/// wrote to descriptor 3 (the pipe holds exactly the nonce, no newline),
/// closes the descriptor, drops the descriptor variable and execs the
/// module with the nonce in `SUBC_LAUNCH_NONCE`, passing on the arguments
/// the supervisor appends (`--subc <connection file>`). The module then has
/// only the environment copy, carrying this spawn's real nonce.
fn spawn_supervised_with_only_the_env_copy(
    daemon: &TestDaemon,
    handle: &SupervisorHandle,
) -> SupervisedModule {
    let script = format!(
        "n=$(cat <&3) && exec 3<&- && {LAUNCH_NONCE_ENV}=\"$n\" exec /usr/bin/env -u {LAUNCH_NONCE_FD_ENV} \"$0\" \"$@\""
    );
    spawn_supervised_program(
        daemon,
        handle,
        "/bin/sh",
        vec!["-c".to_string(), script, engram()],
    )
}

fn spawn_supervised_program(
    daemon: &TestDaemon,
    handle: &SupervisorHandle,
    program: &str,
    args: Vec<String>,
) -> SupervisedModule {
    let spec = ModuleSpec {
        module_id: MODULE_ID.to_string(),
        program: program.into(),
        args,
        env: vec![(
            "XDG_CONFIG_HOME".to_string(),
            daemon.temp_dir.join("config").display().to_string(),
        )],
        reserved: true,
        reserved_prefixes: Vec::new(),
        protocol: Default::default(),
        overlap: Default::default(),
    };
    Supervisor::new(
        Arc::clone(&daemon.registry),
        RestartPolicy::new(0, Duration::from_millis(50)),
    )
    .with_handle(handle.clone())
    .with_connection_file_path(&daemon.connection_file_path)
    .spawn(spec)
    .expect("supervisor spawns ck-engram")
}

fn registered_nonce_source(daemon: &TestDaemon) -> Option<LaunchNonceSource> {
    // The test daemon uses a newer protocol crate than the module. Compare the
    // declared wire value, not Rust enum identities from different versions.
    serde_json::from_value(
        serde_json::to_value(
            daemon
                .registry
                .get_module(MODULE_ID)
                .unwrap()
                .expect("engram is registered")
                .manifest
                .provenance
                .expect("engram declares provenance")
                .launch_nonce_source,
        )
        .unwrap(),
    )
    .unwrap()
}

/// With the environment copy removed, the module still registers as a
/// reserved module, so the nonce it presented came from the descriptor, and
/// its provenance says so.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reserved_module_registers_with_only_the_descriptor() {
    if crate::support::run_as_ckdev_test() {
        return;
    }
    let _kdf_slot = crate::support::kdf();
    warm_the_binary().await;
    let handle = SupervisorHandle::new();
    let daemon = start_daemon_with_supervisor(handle.clone()).await;
    let module = spawn_supervised(&daemon, &handle, &[LAUNCH_NONCE_ENV]);

    wait_for_registration(&daemon.registry, MODULE_ID, REGISTRATION_WAIT).await;
    assert_eq!(
        registered_nonce_source(&daemon),
        Some(LaunchNonceSource::Fd)
    );
    module.stop().await.expect("stop the module");
}

/// The provenance reports the source actually used: given only the
/// environment copy the module reads it and declares `env`. This keeps the
/// `fd` assertion above from passing on a constant.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_the_descriptor_the_module_uses_the_environment_copy_and_says_so() {
    if crate::support::run_as_ckdev_test() {
        return;
    }
    let _kdf_slot = crate::support::kdf();
    warm_the_binary().await;
    let handle = SupervisorHandle::new();
    let daemon = start_daemon_with_supervisor(handle.clone()).await;
    let module = spawn_supervised_with_only_the_env_copy(&daemon, &handle);

    wait_for_registration(&daemon.registry, MODULE_ID, REGISTRATION_WAIT).await;
    assert_eq!(
        registered_nonce_source(&daemon),
        Some(LaunchNonceSource::Env)
    );
    module.stop().await.expect("stop the module");
}

/// With neither copy the daemon refuses the reserved HELLO, so registering
/// in the tests above is evidence of a matching nonce, not a gate that lets
/// everything through.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reserved_module_without_any_nonce_is_refused() {
    if crate::support::run_as_ckdev_test() {
        return;
    }
    let _kdf_slot = crate::support::kdf();
    warm_the_binary().await;
    let handle = SupervisorHandle::new();
    let daemon = start_daemon_with_supervisor(handle.clone()).await;
    let module = spawn_supervised(&daemon, &handle, &[LAUNCH_NONCE_ENV, LAUNCH_NONCE_FD_ENV]);

    let deadline = Instant::now() + REGISTRATION_WAIT;
    loop {
        let state = module.state().expect("module state");
        if matches!(state, ModuleState::Failed | ModuleState::Stopped) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the module neither exited nor was refused within {REGISTRATION_WAIT:?}: {state}"
        );
        sleep(Duration::from_millis(20)).await;
    }
    assert!(
        daemon.registry.get_module(MODULE_ID).unwrap().is_none(),
        "a reserved HELLO without a nonce must not register"
    );
    let stderr = format!("{:?}", module.stderr_tail(None, None));
    assert!(
        stderr.contains("reserved"),
        "the module should report the daemon's reserved-module refusal: {stderr}"
    );
}

/// A descriptor variable naming a different pipe than the one at descriptor
/// 3 stops the module at startup with the reason. This daemon has no
/// supervisor, so it checks no nonce and would admit any HELLO, and a valid
/// environment copy is set: a module that fell back to that copy would
/// register. The test checks that it exits instead.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_descriptor_naming_the_wrong_pipe_is_a_startup_error() {
    if crate::support::run_as_ckdev_test() {
        return;
    }
    let _kdf_slot = crate::support::kdf();
    warm_the_binary().await;
    let daemon = start_daemon().await;
    let handoff = LaunchNonceHandoff::new("nonce-on-the-pipe").expect("make the nonce pipe");
    let (fd, inode) = handoff
        .fd_env_value()
        .split_once(':')
        .map(|(fd, inode)| (fd.to_string(), inode.parse::<u64>().unwrap()))
        .unwrap();
    let wrong = format!("{fd}:{}", inode.wrapping_add(1));

    let mut command = Command::new(engram());
    command
        .arg("--subc")
        .arg(&daemon.connection_file_path)
        .env("SUBC_MODULE_ID", MODULE_ID)
        .env("XDG_CONFIG_HOME", daemon.temp_dir.join("config"))
        .env(LAUNCH_NONCE_FD_ENV, &wrong)
        .env(LAUNCH_NONCE_ENV, "nonce-in-the-environment")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    handoff.install_last(command.as_std_mut());
    let output = tokio::time::timeout(REGISTRATION_WAIT, command.output())
        .await
        .expect("ck-engram should exit at startup")
        .expect("run ck-engram");

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success(),
        "ck-engram must fail at startup: {stderr}"
    );
    assert!(
        stderr.contains(LAUNCH_NONCE_FD_ENV) && stderr.contains(&format!("inode {inode}")),
        "the startup error must name the mismatched pipe: {stderr}"
    );
    assert!(
        daemon.registry.get_module(MODULE_ID).unwrap().is_none(),
        "a refused descriptor must not fall back to the environment copy and register"
    );
}

/// The module id of the stub owner. A catalog entry declared under this id
/// makes engram address its capture-hold calls to this module.
const OWNER_ID: &str = "stubowner";
const HOLD_METHOD: &str = "stubowner.capture_hold";
const RELEASE_METHOD: &str = "stubowner.capture_release";
const STUB_HOLD_ID: &str = "stub-hold-1";

/// One management request the stub owner served, with the principal the
/// daemon put on the `route.bind` of the route it arrived on. `None` means
/// the bind carried no principal at all.
#[derive(Debug, Clone)]
struct OwnerCall {
    method: String,
    params: Value,
    principal: Option<Principal>,
}

/// A module registered with the daemon over the real wire (not supervised,
/// not reserved) that serves the two capture-hold management operations,
/// grants every hold, and records each call.
struct StubOwner {
    calls: Arc<Mutex<Vec<OwnerCall>>>,
    task: JoinHandle<()>,
}

impl Drop for StubOwner {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl StubOwner {
    fn calls(&self) -> Vec<OwnerCall> {
        self.calls.lock().unwrap().clone()
    }
}

fn stub_manifest() -> ModuleManifest {
    stub_manifest_for(OWNER_ID, &[HOLD_METHOD, RELEASE_METHOD])
}

fn stub_manifest_for(module_id: &str, methods: &[&str]) -> ModuleManifest {
    let operation = |name: &str| ManagementOperation {
        name: name.to_string(),
        kind: ManagementOperationKind::Mutate,
        description: None,
    };
    ModuleManifest::builder(module_id, "0.0.0")
        .protocol_ver(PROTOCOL_VERSION)
        .provides(vec![ProviderRole::ManagementSurface {
            concurrency: Concurrency::ModuleManaged,
            operations: methods.iter().map(|name| operation(name)).collect(),
            config_schema: json!({ "type": "object" }),
            observability: Vec::new(),
            identity_scope: vec![IdentityScope::Project],
        }])
        .build()
}

fn reply(frame: &Frame, channel: u16, epoch: u32, body: &impl serde::Serialize) -> Frame {
    Frame::build_with_version(
        frame.header.ver,
        FrameType::Response,
        frame.header.flags,
        channel,
        epoch,
        frame.header.corr,
        serde_json::to_vec(body).unwrap(),
    )
    .unwrap()
}

async fn start_stub_owner(daemon: &TestDaemon) -> StubOwner {
    start_stub_module(daemon, stub_manifest(), None).await
}

async fn start_stub_module(
    daemon: &TestDaemon,
    manifest: ModuleManifest,
    enumeration: Option<Value>,
) -> StubOwner {
    let mut stream = connect_consumer(&daemon.connection_file_path).await;
    let hello = ModuleHelloBody {
        manifest,
        protocol_ver: PROTOCOL_VERSION,
        control_ops: None,
        launch_nonce: None,
    };
    let frame = Frame::build(
        FrameType::Hello,
        Flags::new(false, Priority::Passive, false),
        0,
        0,
        1,
        serde_json::to_vec(&hello).unwrap(),
    )
    .unwrap();
    write_frame(&mut stream, &frame).await.unwrap();
    let ack = read_frame_timeout_with(&mut stream, REGISTRATION_WAIT).await;
    assert_eq!(
        ack.header.ty,
        FrameType::HelloAck,
        "the stub owner's HELLO was refused: {}",
        String::from_utf8_lossy(&ack.body)
    );

    let calls = Arc::new(Mutex::new(Vec::new()));
    let task = tokio::spawn(serve_stub_owner(stream, Arc::clone(&calls), enumeration));
    StubOwner { calls, task }
}

async fn serve_stub_owner(
    mut stream: TcpStream,
    calls: Arc<Mutex<Vec<OwnerCall>>>,
    enumeration: Option<Value>,
) {
    // The principal of each bound route, by the module-side channel the
    // daemon assigned it; requests on that route arrive on that channel.
    let mut principals = std::collections::HashMap::<u16, Option<Principal>>::new();
    while let Ok(Some(frame)) = read_frame(&mut stream).await {
        let response = match frame.header.ty {
            FrameType::Ping if frame.header.channel == 0 => Frame::build_with_version(
                frame.header.ver,
                FrameType::Pong,
                frame.header.flags,
                0,
                0,
                frame.header.corr,
                Vec::new(),
            )
            .unwrap(),
            FrameType::Request if frame.header.channel == 0 => {
                match serde_json::from_slice::<ModuleControlRequest>(&frame.body).unwrap() {
                    ModuleControlRequest::RouteBind {
                        route_channel,
                        principal,
                        ..
                    } => {
                        principals.insert(route_channel, principal);
                        reply(&frame, 0, 0, &ModuleControlResponse::RouteBindAck {})
                    }
                    ModuleControlRequest::HealthCheck {} => reply(
                        &frame,
                        0,
                        0,
                        &ModuleControlResponse::HealthCheck {
                            status: HealthStatus::Ok,
                            detail: None,
                            metrics: None,
                        },
                    ),
                }
            }
            FrameType::Request => {
                let request: Value = serde_json::from_slice(&frame.body).unwrap();
                let method = request["method"].as_str().unwrap_or_default().to_string();
                let params = request["params"].clone();
                let body = if let Some(enumeration) = &enumeration {
                    enumeration.clone()
                } else if method == HOLD_METHOD {
                    json!({ "held": true, "holdId": STUB_HOLD_ID, "captureId": params["captureId"] })
                } else {
                    json!({ "released": true })
                };
                calls.lock().unwrap().push(OwnerCall {
                    method,
                    params,
                    principal: principals.get(&frame.header.channel).cloned().flatten(),
                });
                // The route's epoch must echo on the reply, or the daemon
                // drops it as belonging to a stale binding of the channel.
                // A real module wraps every management reply in `result`.
                reply(
                    &frame,
                    frame.header.channel,
                    frame.header.epoch,
                    &json!({ "result": body }),
                )
            }
            _ => continue,
        };
        if write_frame(&mut stream, &response).await.is_err() {
            return;
        }
    }
}

/// Open a management route to the stub owner from the test itself, the way
/// `call_owner_method` does, with or without a `consumer_identity`.
async fn open_owner_route(
    daemon: &TestDaemon,
    corr: u64,
    consumer_identity: Option<Value>,
) -> (TcpStream, Frame) {
    let mut stream = connect_consumer(&daemon.connection_file_path).await;
    let mut body = json!({
        "op": "route.open",
        "target": RouteTarget::ManagementSurface { module_id: OWNER_ID.into() },
        "identity": BindIdentity::new(daemon.temp_dir.clone(), "launch-nonce-e2e", "direct"),
    });
    if let Some(consumer_identity) = consumer_identity {
        body["consumer_identity"] = consumer_identity;
    }
    let frame = control_rpc(&mut stream, corr, body).await;
    (stream, frame)
}

/// Enroll engram locally and return a route to its management surface.
async fn enrolled_engram_route(daemon: &TestDaemon) -> (TcpStream, (u16, u32)) {
    let mut consumer = connect_consumer(&daemon.connection_file_path).await;
    let project_root = daemon.temp_dir.join("project");
    std::fs::create_dir_all(&project_root).unwrap();
    let route = route_open(&mut consumer, &project_root, 2).await;
    let frame = route_request(
        &mut consumer,
        route,
        3,
        json!({ "method": "engram.enroll", "params": { "localOnly": true } }),
    )
    .await;
    assert_eq!(
        frame.header.ty,
        FrameType::Response,
        "engram.enroll: {}",
        String::from_utf8_lossy(&frame.body)
    );
    let body: Value = serde_json::from_slice(&frame.body).unwrap();
    let code = body["result"]["recoveryCode"].as_str().unwrap().to_string();
    let frame = route_request(
        &mut consumer,
        route,
        4,
        json!({ "method": "engram.recovery_confirm", "params": { "recoveryCode": code } }),
    )
    .await;
    assert_eq!(
        frame.header.ty,
        FrameType::Response,
        "engram.recovery_confirm: {}",
        String::from_utf8_lossy(&frame.body)
    );
    (consumer, route)
}

/// A one-entry catalog owned by the stub whose entry is `quiesce-required`,
/// so capturing it makes engram ask the stub for a hold first.
fn write_quiesce_required_catalog(daemon: &TestDaemon) -> (std::path::PathBuf, std::path::PathBuf) {
    let source_root = daemon.temp_dir.join("src");
    std::fs::create_dir_all(source_root.join("tree")).unwrap();
    std::fs::write(source_root.join("tree/a.toml"), b"alpha = 1\n").unwrap();
    let descriptor_path = daemon.temp_dir.join("stubowner-catalog.json");
    std::fs::write(
        &descriptor_path,
        json!({
            "schema_version": 1,
            "module_id": OWNER_ID,
            "entries": [{
                "entry_id": "stubowner/tree",
                "class": "portable",
                "mechanism": "filetree",
                "path": "tree",
                "writer_interaction": "quiesce-required",
            }],
        })
        .to_string(),
    )
    .unwrap();
    (descriptor_path, source_root)
}

/// With `SUBC_LAUNCH_NONCE` removed, so the nonce reaches engram only on the
/// descriptor, engram's owner call still carries its reserved identity: a capture of a `quiesce-required` entry reaches the stub owner
/// as `capture_hold` then `capture_release`, and the daemon attested both
/// routes as the reserved module `engram`. The daemon mints that attestation
/// only when the route's `consumer_identity` nonce matches the one it
/// recorded for this spawn, so it proves engram presented the descriptor's
/// nonce on the owner route as well as on HELLO.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_owner_call_is_attested_as_engram_with_only_the_descriptor() {
    if crate::support::run_as_ckdev_test() {
        return;
    }
    let _kdf_slot = crate::support::kdf();
    warm_the_binary().await;
    let handle = SupervisorHandle::new();
    let daemon = start_daemon_with_storage_and_supervisor(handle.clone()).await;
    let owner = start_stub_owner(&daemon).await;
    wait_for_registration(&daemon.registry, OWNER_ID, REGISTRATION_WAIT).await;
    let module = spawn_supervised(&daemon, &handle, &[LAUNCH_NONCE_ENV]);
    wait_for_registration(&daemon.registry, MODULE_ID, REGISTRATION_WAIT).await;
    assert_eq!(
        registered_nonce_source(&daemon),
        Some(LaunchNonceSource::Fd)
    );

    let (mut consumer, route) = enrolled_engram_route(&daemon).await;
    let (descriptor_path, source_root) = write_quiesce_required_catalog(&daemon);
    let frame = route_request(
        &mut consumer,
        route,
        5,
        json!({ "method": "backup.run", "params": {
            "descriptorPath": descriptor_path.to_string_lossy(),
            "sourceRoot": source_root.to_string_lossy(),
            "captureOnly": true,
        }}),
    )
    .await;
    assert_eq!(
        frame.header.ty,
        FrameType::Response,
        "backup.run should capture the entry under the stub's hold: {}",
        String::from_utf8_lossy(&frame.body)
    );

    let calls = owner.calls();
    let methods: Vec<&str> = calls.iter().map(|call| call.method.as_str()).collect();
    assert_eq!(methods, [HOLD_METHOD, RELEASE_METHOD], "{calls:?}");
    assert_eq!(calls[0].params["entryId"], json!("stubowner/tree"));
    assert_eq!(calls[1].params["holdId"], json!(STUB_HOLD_ID));
    let engram = Some(Principal::Reserved {
        module_id: MODULE_ID.to_string(),
    });
    for call in &calls {
        assert_eq!(
            call.principal, engram,
            "the daemon must attest {} as the reserved module engram",
            call.method
        );
    }

    // The daemon does not attest every route as engram. A route opened with
    // no consumer identity reaches the same owner as a direct caller,
    // and one presenting engram's module id with a nonce that is not the
    // spawn's is refused before it reaches the owner.
    let (mut direct, frame) = open_owner_route(&daemon, 1, None).await;
    assert_eq!(frame.header.ty, FrameType::Response);
    let opened: Value = serde_json::from_slice(&frame.body).unwrap();
    let direct_route = (
        opened["route_channel"].as_u64().unwrap() as u16,
        opened["route_epoch"].as_u64().unwrap_or(0) as u32,
    );
    let frame = route_request(
        &mut direct,
        direct_route,
        2,
        json!({ "method": RELEASE_METHOD, "params": { "holdId": "direct" } }),
    )
    .await;
    assert_eq!(frame.header.ty, FrameType::Response);
    assert_eq!(owner.calls()[2].principal, Some(Principal::Direct));

    let (_refused, frame) = open_owner_route(
        &daemon,
        1,
        Some(json!({ "module_id": MODULE_ID, "launch_nonce": "not-the-spawn-nonce" })),
    )
    .await;
    assert_eq!(frame.header.ty, FrameType::Error);
    let error: ErrorBody = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(error.code, "bad_consumer_identity");
    assert_eq!(owner.calls().len(), 3, "a refused route reaches no owner");

    module.stop().await.expect("stop the module");
}

/// The same setup with neither nonce copy never gets as far as an owner
/// call: the daemon refuses engram's reserved HELLO, so engram exits without
/// registering, no consumer can reach its `backup.run`, and the stub owner
/// sees nothing. It fails at registration rather than at the owner route
/// because the nonce is the same credential for both, and HELLO is the first
/// place the daemon checks it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_any_nonce_engram_never_reaches_the_owner() {
    if crate::support::run_as_ckdev_test() {
        return;
    }
    let _kdf_slot = crate::support::kdf();
    warm_the_binary().await;
    let handle = SupervisorHandle::new();
    let daemon = start_daemon_with_storage_and_supervisor(handle.clone()).await;
    let owner = start_stub_owner(&daemon).await;
    wait_for_registration(&daemon.registry, OWNER_ID, REGISTRATION_WAIT).await;
    let module = spawn_supervised(&daemon, &handle, &[LAUNCH_NONCE_ENV, LAUNCH_NONCE_FD_ENV]);

    let deadline = Instant::now() + REGISTRATION_WAIT;
    loop {
        let state = module.state().expect("module state");
        if matches!(state, ModuleState::Failed | ModuleState::Stopped) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "the module neither exited nor was refused within {REGISTRATION_WAIT:?}: {state}"
        );
        sleep(Duration::from_millis(20)).await;
    }
    assert!(
        daemon.registry.get_module(MODULE_ID).unwrap().is_none(),
        "a reserved HELLO without a nonce must not register"
    );
    let stderr = format!("{:?}", module.stderr_tail(None, None));
    assert!(
        stderr.contains("reserved"),
        "the module should report the daemon's reserved-module refusal: {stderr}"
    );
    assert!(owner.calls().is_empty(), "{:?}", owner.calls());
}

/// Engram learns which repos to back up by calling the Entorhinal module's
/// `enumerate` over the daemon's management routing, like any module-to-module
/// call. The daemon stamps the caller's identity (`reserved:engram`) from the
/// launch nonce, so Entorhinal sees a verified module, not a claimed name.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn repo_enumeration_is_fresh_and_attested_as_reserved_engram() {
    if crate::support::run_as_ckdev_test() {
        return;
    }
    let _kdf_slot = crate::support::kdf();
    warm_the_binary().await;
    let handle = SupervisorHandle::new();
    let daemon = start_daemon_with_storage_and_supervisor(handle.clone()).await;
    let owner = start_stub_owner(&daemon).await;
    wait_for_registration(&daemon.registry, OWNER_ID, REGISTRATION_WAIT).await;
    let root = daemon.temp_dir.join("checkout");
    std::fs::create_dir_all(root.join("docs")).unwrap();
    std::fs::write(root.join("docs/note"), b"repo payload").unwrap();
    std::fs::write(root.join(".engram"), "docs\n").unwrap();
    assert!(std::process::Command::new("git")
        .args(["init", "--quiet"])
        .arg(&root)
        .status()
        .unwrap()
        .success());
    assert!(std::process::Command::new("git")
        .arg("-C")
        .arg(&root)
        .args(["add", "--", ".engram"])
        .status()
        .unwrap()
        .success());
    let enumeration = json!({"generation": 1, "incarnation": "stub", "projects": [
        {"projectId":"repo", "name":"Repo", "workspaceId":null, "implicit":false, "roots":[root], "rootRecords":[{"root":root, "identity":"bound"}]}
    ], "workspaces":[]});
    let entorhinal = start_stub_module(
        &daemon,
        stub_manifest_for("entorhinal", &["enumerate"]),
        Some(enumeration),
    )
    .await;
    wait_for_registration(&daemon.registry, "entorhinal", REGISTRATION_WAIT).await;
    let module = spawn_supervised(&daemon, &handle, &[LAUNCH_NONCE_ENV]);
    wait_for_registration(&daemon.registry, MODULE_ID, REGISTRATION_WAIT).await;
    let (mut consumer, route) = enrolled_engram_route(&daemon).await;
    let (descriptor, source) = write_quiesce_required_catalog(&daemon);
    for corr in [5, 6] {
        let frame = route_request(
            &mut consumer,
            route,
            corr,
            json!({"method":"backup.run", "params":{
                "descriptorPath": descriptor, "sourceRoot": source, "captureOnly":true
            }}),
        )
        .await;
        assert_eq!(
            frame.header.ty,
            FrameType::Response,
            "repo capture should succeed: {}",
            String::from_utf8_lossy(&frame.body)
        );
        let body: Value = serde_json::from_slice(&frame.body).unwrap();
        assert_eq!(
            body["result"]["entries"], 2,
            "registered repo payload must join the module capture: {body}"
        );
    }
    let calls = entorhinal.calls();
    assert_eq!(
        calls.len(),
        2,
        "each capture must enumerate current repo roots"
    );
    for call in calls {
        assert_eq!(call.method, "enumerate");
        assert_eq!(
            call.params,
            json!({}),
            "repo enumeration must send exactly empty params"
        );
        assert_eq!(
            call.principal,
            Some(Principal::Reserved {
                module_id: MODULE_ID.into()
            }),
            "repo enumeration must arrive as reserved engram"
        );
    }
    assert_eq!(owner.calls().len(), 4);
    module.stop().await.expect("stop the module");
}
