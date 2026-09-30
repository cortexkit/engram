//! How `ck-engram` gets its subc launch nonce, observed on the real binary.
//!
//! The daemon hands each module it spawns a launch nonce on descriptor 3,
//! announced by `SUBC_LAUNCH_NONCE_FD=3:<pipe inode>`, and for now also in the
//! `SUBC_LAUNCH_NONCE` environment variable. The environment copy is going
//! away, so the module must work from the descriptor alone, and a descriptor
//! that is not the daemon's pipe must stop the module at startup rather than
//! send it back to the environment copy.
//!
//! The supervised tests run the module as a RESERVED module under a real
//! `subc_daemon::Supervisor`: the daemon then admits its HELLO only when it
//! carries the nonce this spawn was given, so registering at all proves the
//! module presented the right value.

mod support;

use std::{
    process::Stdio,
    sync::Arc,
    time::{Duration, Instant},
};

use subc_daemon::{
    ModuleSpec, ModuleState, RestartPolicy, SupervisedModule, Supervisor, SupervisorHandle,
};
use subc_os::launch_nonce::{LaunchNonceHandoff, LAUNCH_NONCE_ENV, LAUNCH_NONCE_FD_ENV};
use subc_protocol::manifest::LaunchNonceSource;
use tokio::{process::Command, time::sleep};

use support::*;

const REGISTRATION_WAIT: Duration = Duration::from_secs(20);

const ENGRAM: &str = env!("CARGO_BIN_EXE_ck-engram");

/// Run the binary once before anything is timed. On macOS the first run of a
/// freshly built binary can take seconds, which would otherwise be charged to
/// the registration deadline (see tests/README.md).
async fn warm_the_binary() {
    let status = Command::new(ENGRAM)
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
    args.push(ENGRAM.to_string());
    let spec = ModuleSpec {
        module_id: MODULE_ID.to_string(),
        program: "/usr/bin/env".into(),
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
    daemon
        .registry
        .get_module(MODULE_ID)
        .unwrap()
        .expect("engram is registered")
        .manifest
        .provenance
        .expect("engram declares provenance")
        .launch_nonce_source
}

/// With the environment copy removed, the module still registers as a
/// reserved module, so the nonce it presented came from the descriptor, and
/// its provenance says so.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reserved_module_registers_with_only_the_descriptor() {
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

/// The provenance reports the source actually used: with the descriptor
/// variable removed the module reads the environment copy and declares
/// `env`. This keeps the `fd` assertion above from passing on a constant.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_the_descriptor_the_module_uses_the_environment_copy_and_says_so() {
    warm_the_binary().await;
    let handle = SupervisorHandle::new();
    let daemon = start_daemon_with_supervisor(handle.clone()).await;
    let module = spawn_supervised(&daemon, &handle, &[LAUNCH_NONCE_FD_ENV]);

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
    warm_the_binary().await;
    let daemon = start_daemon().await;
    let handoff = LaunchNonceHandoff::new("nonce-on-the-pipe").expect("make the nonce pipe");
    let (fd, inode) = handoff
        .fd_env_value()
        .split_once(':')
        .map(|(fd, inode)| (fd.to_string(), inode.parse::<u64>().unwrap()))
        .unwrap();
    let wrong = format!("{fd}:{}", inode.wrapping_add(1));

    let mut command = Command::new(ENGRAM);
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
