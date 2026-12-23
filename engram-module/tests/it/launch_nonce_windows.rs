//! Windows uses the supervisor's private registration pipe, never a nonce
//! environment fallback, including when the pipe is missing or unavailable.

use std::{process::Stdio, time::Duration};

use subc_os::{
    launch_nonce::LAUNCH_NONCE_ENV,
    registration_channel::{DAEMON_PID_ENV, REGISTRATION_FD_ENV, REGISTRATION_PIPE_ENV},
};
use tokio::process::Command;

use crate::support::{self, start_daemon, wait_for_registration, MODULE_ID};

const STARTUP_WAIT: Duration = Duration::from_secs(20);

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_supervised_module_registers_through_the_private_pipe() {
    if support::run_as_ckdev_test() {
        return;
    }
    let daemon = start_daemon().await;
    let _module = support::spawn_supervised_engram(&daemon);
    wait_for_registration(&daemon.registry, MODULE_ID, STARTUP_WAIT).await;
    let manifest = daemon
        .registry
        .get_module(MODULE_ID)
        .unwrap()
        .unwrap()
        .manifest;
    assert_eq!(manifest.registration_channel, Some(true));
    assert!(manifest.provenance.unwrap().launch_nonce_source.is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_nonce_never_substitutes_for_a_missing_or_unavailable_registration_pipe() {
    if support::run_as_ckdev_test() {
        return;
    }
    let daemon = start_daemon().await;
    for pipe in [
        None,
        Some(format!(r"\\.\pipe\engram-absent-{}", std::process::id())),
    ] {
        let mut command = Command::new(cortexkit_test_support::ckdev_binary(env!(
            "CARGO_BIN_EXE_ck-engram"
        )));
        command
            .arg("--subc")
            .arg(&daemon.connection_file_path)
            .env("SUBC_MODULE_ID", MODULE_ID)
            .envs([support::data_home_env(&daemon.temp_dir)])
            .env(DAEMON_PID_ENV, std::process::id().to_string())
            .env(LAUNCH_NONCE_ENV, "legacy-nonce")
            .env_remove(REGISTRATION_FD_ENV)
            .env_remove(REGISTRATION_PIPE_ENV)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        if let Some(pipe) = pipe {
            command.env(REGISTRATION_PIPE_ENV, pipe);
        }
        let output = tokio::time::timeout(STARTUP_WAIT, command.output())
            .await
            .expect("ck-engram should exit at startup")
            .expect("run ck-engram");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "must fail at startup: {stderr}");
        assert!(
            stderr.contains("missing subc registration channel"),
            "must name the missing registration channel: {stderr}"
        );
        assert!(daemon.registry.get_module(MODULE_ID).unwrap().is_none());
    }
}
