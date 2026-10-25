//! Windows launch-nonce startup paths, observed on the real `ck-engram` binary.
//! SUBC supports an environment copy when no pipe is named, and permits it
//! after failed pipe delivery only with an explicit `env` fallback marker.

use std::{process::Stdio, time::Duration};

use subc_os::launch_nonce::{
    LAUNCH_NONCE_ENV, LAUNCH_NONCE_FD_ENV, LAUNCH_NONCE_PIPE_ENV, LAUNCH_NONCE_PIPE_FALLBACK_ENV,
};
use tokio::process::Command;

use crate::support::{self, start_daemon, wait_for_registration, TestDaemon, MODULE_ID};

const STARTUP_WAIT: Duration = Duration::from_secs(20);

fn command(daemon: &TestDaemon) -> Command {
    let mut command = Command::new(cortexkit_test_support::ckdev_binary(env!(
        "CARGO_BIN_EXE_ck-engram"
    )));
    command
        .arg("--subc")
        .arg(&daemon.connection_file_path)
        .env("SUBC_MODULE_ID", MODULE_ID)
        .env("XDG_CONFIG_HOME", daemon.temp_dir.join("config"))
        .env(LAUNCH_NONCE_ENV, "windows-environment-nonce")
        .env_remove(LAUNCH_NONCE_FD_ENV)
        .env_remove(LAUNCH_NONCE_PIPE_ENV)
        .env_remove(LAUNCH_NONCE_PIPE_FALLBACK_ENV)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    command
}

async fn assert_environment_registration(daemon: &TestDaemon, mut command: Command) {
    let mut child = command.spawn().expect("start ck-engram");
    wait_for_registration(&daemon.registry, MODULE_ID, STARTUP_WAIT).await;
    let module = daemon
        .registry
        .get_module(MODULE_ID)
        .unwrap()
        .expect("engram registered");
    let source = module
        .manifest
        .provenance
        .expect("engram declares provenance")
        .launch_nonce_source;
    assert_eq!(serde_json::to_value(source).unwrap(), "env");
    child.kill().await.expect("stop ck-engram");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_environment_only_launch_nonce_is_reported_as_env() {
    if support::run_as_ckdev_test() {
        return;
    }
    let _kdf_slot = support::kdf();
    let daemon = start_daemon().await;
    assert_environment_registration(&daemon, command(&daemon)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_launch_nonce_pipe_uses_the_environment_only_with_permission() {
    if support::run_as_ckdev_test() {
        return;
    }
    let _kdf_slot = support::kdf();
    let daemon = start_daemon().await;
    let mut command = command(&daemon);
    command
        .env(LAUNCH_NONCE_PIPE_ENV, missing_pipe(&daemon))
        .env(LAUNCH_NONCE_PIPE_FALLBACK_ENV, "env");
    assert_environment_registration(&daemon, command).await;
}

fn missing_pipe(daemon: &TestDaemon) -> String {
    format!(
        r"\\.\pipe\engram-absent-{}",
        daemon.temp_dir.file_name().unwrap().to_string_lossy()
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_launch_nonce_pipe_without_permission_is_a_startup_error() {
    if support::run_as_ckdev_test() {
        return;
    }
    let _kdf_slot = support::kdf();
    let daemon = start_daemon().await;
    let output = tokio::time::timeout(
        STARTUP_WAIT,
        command(&daemon)
            .env(LAUNCH_NONCE_PIPE_ENV, missing_pipe(&daemon))
            .output(),
    )
    .await
    .expect("ck-engram should exit at startup")
    .expect("run ck-engram");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "must fail at startup: {stderr}");
    assert!(
        stderr.contains(LAUNCH_NONCE_PIPE_ENV),
        "the startup error must identify the failed pipe: {stderr}"
    );
    assert!(
        daemon.registry.get_module(MODULE_ID).unwrap().is_none(),
        "failed pipe delivery must not register using the environment copy"
    );
}
