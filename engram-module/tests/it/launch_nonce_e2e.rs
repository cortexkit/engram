//! Registration-channel admission and outgoing self claims on the real binary.
//!
//! The daemon gives a supervised module a private registration connection.
//! Engram must use it for HELLO and minting self claims, never a launch nonce.
//! The tests also keep legacy caller routes to distinguish that incoming
//! compatibility from engram's own outgoing authority.
//!
//! Outgoing calls use a self claim minted on that registration connection.
//! The owner-route tests drive real `backup.run` calls to stub providers and
//! check that the daemon attests both the reserved identity and `claim: own`.

use crate::support;

use std::{
    process::Stdio,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use serde_json::{json, Value};
use subc_daemon::{ModuleSpec, ModuleState, RestartPolicy, SupervisedModule, SupervisorHandle};
use subc_os::{
    launch_nonce::{LAUNCH_NONCE_ENV, LAUNCH_NONCE_FD_ENV},
    registration_channel::{self, DAEMON_PID_ENV, REGISTRATION_FD_ENV},
};
use subc_protocol::{
    manifest::{
        CapabilityDeclarations, Concurrency, IdentityScope, LaunchNonceSource, ManagementOperation,
        ManagementOperationKind, ModuleManifest, ProviderRole,
    },
    peer::{CallerAttestation, CallerClaim, RouteBindPeer, CALLER_ATTESTATION_CAPABILITY},
    session::{HealthStatus, ModuleControlRequest, ModuleControlResponse},
    BindIdentity, ErrorBody, Flags, Frame, FrameType, ModuleHelloBody, Principal, Priority,
    RouteTarget, PROTOCOL_VERSION,
};
use subc_transport::{read_frame, write_frame};
use tokio::{net::TcpStream, process::Command, task::JoinHandle, time::sleep};

use support::*;

#[path = "project_run.rs"]
mod project_run;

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
        env: vec![
            (
                "XDG_CONFIG_HOME".to_string(),
                daemon.temp_dir.join("config").display().to_string(),
            ),
            support::data_home_env(&daemon.temp_dir),
            support::dev_cloud_env(&daemon.temp_dir.join("config")),
        ],
        reserved: true,
        reserved_prefixes: Vec::new(),
        protocol: Default::default(),
        overlap: Default::default(),
        script: None,
        carry_containment: false,
    };
    crate::support::test_supervisor(
        Arc::clone(&daemon.registry),
        RestartPolicy::new(0, Duration::from_millis(50)),
    )
    .with_handle(handle.clone())
    .with_connection_file_path(&daemon.connection_file_path)
    .spawn(spec)
    .expect("supervisor spawns ck-engram")
}

fn registered_nonce_source(daemon: &TestDaemon) -> Option<LaunchNonceSource> {
    // Check the provenance through its wire representation, as callers see it
    // in the daemon's manifest.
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

/// Removing both legacy nonce variables does not affect registration through
/// the private channel, and provenance must not claim a nonce was read.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reserved_module_registers_without_any_launch_nonce() {
    if crate::support::run_as_ckdev_test() {
        return;
    }
    let _kdf_slot = crate::support::kdf();
    warm_the_binary().await;
    let handle = SupervisorHandle::new();
    let daemon = start_daemon_with_supervisor(handle.clone()).await;
    let module = spawn_supervised(&daemon, &handle, &[LAUNCH_NONCE_ENV, LAUNCH_NONCE_FD_ENV]);

    wait_for_registration(&daemon.registry, MODULE_ID, REGISTRATION_WAIT).await;
    assert_eq!(
        daemon
            .registry
            .get_module(MODULE_ID)
            .unwrap()
            .unwrap()
            .manifest
            .registration_channel,
        Some(true)
    );
    assert_eq!(registered_nonce_source(&daemon), None);
    module.stop().await.expect("stop the module");
}

/// Even with the supervisor's valid nonce still available, a missing private
/// registration channel is a startup error rather than a legacy fallback.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reserved_module_without_registration_channel_is_refused() {
    if crate::support::run_as_ckdev_test() {
        return;
    }
    let _kdf_slot = crate::support::kdf();
    warm_the_binary().await;
    let handle = SupervisorHandle::new();
    let daemon = start_daemon_with_supervisor(handle.clone()).await;
    let module = spawn_supervised(&daemon, &handle, &[REGISTRATION_FD_ENV]);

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
        "a missing registration channel must not fall back to a nonce"
    );
    let stderr = format!("{:?}", module.stderr_tail(None, None));
    assert!(
        stderr.contains("missing subc registration channel"),
        "the module should report the missing registration channel: {stderr}"
    );
}

/// A mismatched registration descriptor is refused even when a launch nonce
/// is available. It must not open a replacement TCP registration connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_registration_descriptor_with_the_wrong_inode_is_a_startup_error() {
    if crate::support::run_as_ckdev_test() {
        return;
    }
    warm_the_binary().await;
    let daemon = start_daemon().await;
    let (_parent, child, value) = registration_channel::registration_socketpair().unwrap();
    let (fd, inode) = value.split_once(':').unwrap();
    let wrong = format!("{fd}:{}", inode.parse::<u64>().unwrap().wrapping_add(1));
    let mut command = Command::new(engram());
    command
        .arg("--subc")
        .arg(&daemon.connection_file_path)
        .env("SUBC_MODULE_ID", MODULE_ID)
        .envs([support::data_home_env(&daemon.temp_dir)])
        .env(DAEMON_PID_ENV, std::process::id().to_string())
        .env(REGISTRATION_FD_ENV, wrong)
        .env(LAUNCH_NONCE_ENV, "nonce-in-the-environment")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let mut slots = registration_channel::ChildDescriptorSlots::default();
    slots.channel(child).unwrap();
    slots.install(command.as_std_mut());
    let output = tokio::time::timeout(REGISTRATION_WAIT, command.output())
        .await
        .expect("ck-engram should exit at startup")
        .expect("run ck-engram");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "must fail at startup: {stderr}");
    assert!(
        stderr.contains("missing subc registration channel"),
        "must name the registration channel: {stderr}"
    );
    assert!(daemon.registry.get_module(MODULE_ID).unwrap().is_none());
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
    caller: Option<CallerAttestation>,
}

/// A module registered with the daemon over the real wire (not supervised,
/// not reserved) that serves the two capture-hold management operations,
/// grants every hold, and records each call.
pub(super) struct StubOwner {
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
        .capabilities(Some(CapabilityDeclarations {
            provides: vec![CALLER_ATTESTATION_CAPABILITY.into()],
            requires: Vec::new(),
            must_never_reach: Vec::new(),
        }))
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
    start_stub_module(&daemon.connection_file_path, stub_manifest(), None).await
}

async fn start_stub_module(
    connection_file: &std::path::Path,
    manifest: ModuleManifest,
    enumeration: Option<Value>,
) -> StubOwner {
    let mut stream = connect_consumer(connection_file).await;
    let hello = ModuleHelloBody {
        manifest,
        protocol_ver: PROTOCOL_VERSION,
        control_ops: None,
        launch_nonce: None,
        module_capabilities: None,
        resume_token: None,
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

pub(super) async fn start_stub_entorhinal(
    connection: &std::path::Path,
    enumeration: Value,
) -> StubOwner {
    start_stub_module(
        connection,
        stub_manifest_for("entorhinal", &["enumerate"]),
        Some(enumeration),
    )
    .await
}

async fn serve_stub_owner(
    mut stream: TcpStream,
    calls: Arc<Mutex<Vec<OwnerCall>>>,
    enumeration: Option<Value>,
) {
    // The principal of each bound route, by the module-side channel the
    // daemon assigned it; requests on that route arrive on that channel.
    let mut principals = std::collections::HashMap::<u16, Option<Principal>>::new();
    let mut callers = std::collections::HashMap::<u16, Option<CallerAttestation>>::new();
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
                        let peer: RouteBindPeer = serde_json::from_slice(&frame.body).unwrap();
                        callers.insert(route_channel, peer.caller);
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
                            summary: None,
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
                    caller: callers.get(&frame.header.channel).cloned().flatten(),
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

/// Open a legacy management route to the stub owner from the test itself,
/// with or without a `consumer_identity`.
async fn open_owner_route(
    daemon: &TestDaemon,
    corr: u64,
    consumer_identity: Option<Value>,
) -> (TcpStream, Frame) {
    let mut stream = connect_consumer(&daemon.connection_file_path).await;
    let mut body = json!({
        "op": "route.open",
        "target": RouteTarget::ManagementSurface { module_id: OWNER_ID.into() },
        "identity": BindIdentity::new("launch-nonce-e2e", "direct"),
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
    let route = route_open(&mut consumer, 2).await;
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
    assert_eq!(body["result"]["complete"], true);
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

/// Without either nonce variable, a capture requested after registration
/// reaches the owner with engram's self-claim attestation.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_owner_call_is_attested_as_engram_with_a_self_claim() {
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
    wait_for_registration(&daemon.registry, MODULE_ID, REGISTRATION_WAIT).await;
    assert_eq!(registered_nonce_source(&daemon), None);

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
            call.caller.as_ref().map(|caller| &caller.claim),
            Some(&CallerClaim::Own),
            "{} must use a self-claim connection: {call:?}",
            call.method
        );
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

/// Without the private registration channel engram refuses startup despite a
/// valid nonce, so no backup can reach the owner through a fallback identity.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_registration_channel_engram_never_reaches_the_owner() {
    if crate::support::run_as_ckdev_test() {
        return;
    }
    let _kdf_slot = crate::support::kdf();
    warm_the_binary().await;
    let handle = SupervisorHandle::new();
    let daemon = start_daemon_with_storage_and_supervisor(handle.clone()).await;
    let owner = start_stub_owner(&daemon).await;
    wait_for_registration(&daemon.registry, OWNER_ID, REGISTRATION_WAIT).await;
    let module = spawn_supervised(&daemon, &handle, &[REGISTRATION_FD_ENV]);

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
        "a missing registration channel must not fall back to a nonce"
    );
    let stderr = format!("{:?}", module.stderr_tail(None, None));
    assert!(
        stderr.contains("missing subc registration channel"),
        "the module should report the missing registration channel: {stderr}"
    );
    assert!(owner.calls().is_empty(), "{:?}", owner.calls());
}

/// Engram learns which repos to back up by calling `enumerate` on Agents and
/// Projects over the daemon's management routing on a self-claim connection.
/// Each backup runs after the registration frame loop starts and must fetch
/// fresh roots with `claim: own`, not a legacy identity.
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
        &daemon.connection_file_path,
        stub_manifest_for("entorhinal", &["enumerate"]),
        Some(enumeration),
    )
    .await;
    wait_for_registration(&daemon.registry, "entorhinal", REGISTRATION_WAIT).await;
    let module = spawn_supervised(&daemon, &handle, &[LAUNCH_NONCE_ENV, LAUNCH_NONCE_FD_ENV]);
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
        assert_eq!(
            call.caller.as_ref().map(|caller| &caller.claim),
            Some(&CallerClaim::Own),
            "repo enumeration must use a self-claim connection: {call:?}"
        );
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn listed_plain_project_folder_round_trips_to_original_and_target_root() {
    if support::run_as_ckdev_test() {
        return;
    }
    let _kdf_slot = support::kdf();
    let handle = SupervisorHandle::new();
    let daemon = start_daemon_with_storage_and_supervisor(handle.clone()).await;
    let root = std::fs::canonicalize(&daemon.temp_dir)
        .unwrap()
        .join("plain-project");
    std::fs::create_dir_all(root.join("nested")).unwrap();
    std::fs::write(root.join("nested/note"), b"whole folder backup").unwrap();
    // The nightly backup takes a folder outside Git only through its list.
    std::fs::write(root.join(".engram"), "nested/\n").unwrap();
    std::fs::write(root.join("unlisted"), b"not selected").unwrap();
    let _entorhinal = start_stub_module(
        &daemon.connection_file_path,
        stub_manifest_for("entorhinal", &["enumerate"]),
        Some(json!({"projects": [{"projectId": "plain", "rootRecords": [{"root": root, "identity": "bound"}]}]})),
    ).await;
    let module = spawn_supervised(&daemon, &handle, &[]);
    wait_for_registration(&daemon.registry, MODULE_ID, REGISTRATION_WAIT).await;
    let (mut consumer, route) = enrolled_engram_route(&daemon).await;
    let capture = project_test_rpc(
        &mut consumer,
        route,
        5,
        "backup.run",
        json!({"captureOnly": true}),
    )
    .await;
    assert_eq!(capture["entries"], 2, "{capture}");

    std::fs::remove_dir_all(&root).unwrap();
    project_test_rpc(
        &mut consumer,
        route,
        6,
        "restore.run",
        json!({"generation": capture["generation"], "captureOnly": true}),
    )
    .await;
    assert_eq!(
        std::fs::read(root.join("nested/note")).unwrap(),
        b"whole folder backup"
    );
    assert_eq!(std::fs::read(root.join(".engram")).unwrap(), b"nested/\n");
    assert!(!root.join("unlisted").try_exists().unwrap());
    let target = daemon.temp_dir.join("alternate");
    project_test_rpc(
        &mut consumer,
        route,
        7,
        "restore.run",
        json!({"generation": capture["generation"], "captureOnly": true, "targetRoot": target}),
    )
    .await;
    let entry = format!(
        "repo/{}/tree/{}",
        path_hex(&root),
        path_hex(std::path::Path::new("nested"))
    );
    let key = engram_core::restore::restore_entry_key(&entry).unwrap();
    assert_eq!(
        std::fs::read(target.join(key).join("note")).unwrap(),
        b"whole folder backup"
    );
    let list = format!(
        "repo/{}/file/{}",
        path_hex(&root),
        path_hex(std::path::Path::new(".engram"))
    );
    let key = engram_core::restore::restore_entry_key(&list).unwrap();
    assert_eq!(std::fs::read(target.join(key)).unwrap(), b"nested/\n");
    module.stop().await.expect("stop the module");
}

fn path_hex(path: &std::path::Path) -> String {
    path.to_str()
        .unwrap()
        .bytes()
        .map(|b| format!("{b:02x}"))
        .collect()
}

async fn project_test_rpc(
    stream: &mut TcpStream,
    route: (u16, u32),
    corr: u64,
    method: &str,
    params: Value,
) -> Value {
    let frame = route_request_with(
        stream,
        route,
        corr,
        json!({"method": method, "params": params}),
        Duration::from_secs(60),
    )
    .await;
    let reply: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(frame.header.ty, FrameType::Response, "{method}: {reply}");
    reply["result"].clone()
}
