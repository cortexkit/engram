use super::*;
use engram_worker_harness::{runtime_availability, RuntimeAvailability, WorkerHarness};
use std::{
    fs,
    path::{Path, PathBuf},
};
use subc_daemon::{bootstrap::BootstrapConfig, daemon_config::ConfiguredModule};

const DESKTOP: &str = "ckdev-project-desktop";

struct Daemon {
    base: PathBuf,
    task: JoinHandle<()>,
}

impl Drop for Daemon {
    fn drop(&mut self) {
        self.task.abort();
        let _ = fs::remove_dir_all(&self.base);
    }
}

fn start_daemon(worker_url: &str) -> Daemon {
    let base = support::unique_temp_dir("project-run");
    fs::create_dir_all(&base).unwrap();
    let base = fs::canonicalize(base).unwrap();
    let config_home = base.join("config");
    support::use_dev_cloud(&config_home, worker_url);
    let engram = ConfiguredModule {
        module_id: "engram".into(),
        program: engram().into(),
        script: None,
        args: vec![],
        env: vec![
            ("XDG_CONFIG_HOME".into(), config_home.display().to_string()),
            support::data_home_env(&base),
            support::dev_cloud_env(&config_home),
        ],
        log: None,
        enabled: true,
        registration_channel: true,
        reserved: true,
        reserved_prefixes: vec![],
        protocol: Default::default(),
        overlap: Default::default(),
        carry_containment: false,
        health: Default::default(),
        drain_timeout_ms: Some(2_000),
        register_timeout: REGISTRATION_WAIT,
        route_bind_relay_timeout_ms: None,
        restart: RestartPolicy::new(0, Duration::from_millis(50)),
    };
    let mut config = BootstrapConfig::new(base.join("subc.json"), 0)
        .with_test_operator_app_harness_from_env()
        .with_storage_config(Some(subc_daemon::daemon_config::StorageConfig::Sqlite {
            data_home: base.join("data"),
        }))
        .with_configured_modules([engram]);
    #[cfg(target_os = "macos")]
    {
        config = config.with_privacy_trampoline(cortexkit_test_support::ckdev_binary(env!(
            "CARGO_BIN_EXE_ckdev-privacy-trampoline"
        )));
    }
    let script = base.join("operator.script");
    fs::write(&script, "approve\n".repeat(16)).unwrap();
    config.operator_script = Some(script);
    config.operator_events = Some(base.join("operator.events"));
    let task = tokio::spawn(async move {
        subc_daemon::bootstrap::run_with_config(config)
            .await
            .unwrap();
    });
    Daemon { base, task }
}

async fn desktop_route(connection: &Path) -> (TcpStream, (u16, u32)) {
    let mut stream = connect_consumer(connection).await;
    let deadline = Instant::now() + REGISTRATION_WAIT;
    for corr in 1.. {
        let frame = control_rpc(
            &mut stream,
            corr,
            json!({
                "op": "route.open",
                "target": {"kind": "management_surface", "module_id": "engram"},
                "identity": BindIdentity::new(DESKTOP, "project-run-test"),
            }),
        )
        .await;
        let body: Value = serde_json::from_slice(&frame.body).unwrap();
        if frame.header.ty == FrameType::Response {
            return (
                stream,
                (
                    body["route_channel"].as_u64().unwrap() as u16,
                    body["route_epoch"].as_u64().unwrap() as u32,
                ),
            );
        }
        assert!(
            Instant::now() < deadline,
            "cannot open desktop route: {body}"
        );
        sleep(Duration::from_millis(20)).await;
    }
    unreachable!()
}

#[test]
fn project_run_publishes_one_complete_generation_and_replays_its_key() {
    if support::run_as_ckdev_test_with_env([("SUBC_TEST_OPERATOR_APP_HARNESS", DESKTOP)]) {
        return;
    }
    let _kdf_slot = support::kdf();
    let wrangler = match runtime_availability() {
        RuntimeAvailability::Available(path) => path,
        RuntimeAvailability::Missing(reason)
            if !engram_worker_harness::worker_runtime_required() =>
        {
            eprintln!("SKIP project_run: {reason}");
            return;
        }
        RuntimeAvailability::Missing(reason) => panic!("real Worker required: {reason}"),
    };
    let worker = WorkerHarness::start(wrangler, &[]).unwrap();
    let client = worker.client_for_account([0xe3; 16]).unwrap();
    tokio::runtime::Builder::new_multi_thread().enable_all().worker_threads(2).build().unwrap().block_on(async {
        let daemon = start_daemon(&worker.base_url());
        let connection = daemon.base.join("subc.json");
        let deadline = Instant::now() + REGISTRATION_WAIT;
        while !connection.is_file() {
            assert!(!daemon.task.is_finished() && Instant::now() < deadline, "daemon did not start");
            sleep(Duration::from_millis(20)).await;
        }
        let info = subc_transport::connection_file::read(&connection).unwrap();
        support::record_daemon_start(info.endpoints[0].port, &daemon.base);
        let _vault = support::stub_vault::StubVault::start(&connection).await;
        let one = daemon.base.join("a-selected");
        let two = daemon.base.join("b-selected");
        let other = daemon.base.join("c-other");
        let unbound = daemon.base.join("d-unbound");
        let unlisted = daemon.base.join("e-unlisted");
        for root in [&one, &two, &other, &unbound, &unlisted] {
            fs::create_dir(root).unwrap();
            fs::write(root.join("note"), b"initial").unwrap();
        }
        assert!(std::process::Command::new("git").env_clear().args(["init", "--quiet"]).arg(&unlisted).status().unwrap().success());
        fs::write(one.join(".engram"), "note\nobsolete\n").unwrap();
        fs::write(one.join("private"), "never opted in").unwrap();
        fs::write(other.join(".engram"), "note\n").unwrap();
        fs::write(one.join("obsolete"), "remove from listing after first backup").unwrap();
        let projects = json!({"projects": [
            {"projectId": "selected", "rootRecords": [
                {"root": one, "identity": "bound"}, {"root": two, "identity": "bound"},
                {"root": unbound, "identity": "unbound"}
            ]},
            {"projectId": "other", "rootRecords": [{"root": other, "identity": "bound"}]},
            {"projectId": "unlisted", "rootRecords": [{"root": unlisted, "identity": "bound"}]}
        ]});
        let entorhinal = start_stub_module(&connection, stub_manifest_for("entorhinal", &["enumerate"]), Some(projects)).await;
        let (mut stream, route) = desktop_route(&connection).await;
        // A management route can open while boot recovery still holds the
        // write slot. Only retry that preflight refusal, not an enrollment
        // that might already have started.
        let deadline = Instant::now() + REGISTRATION_WAIT;
        let mut corr = 100;
        let enrolled = loop {
            let frame = route_request_with(&mut stream, route, corr, json!({
                "method": "engram.enroll", "params": {
                    "workerUrl": worker.base_url(), "accountJwt": client.account_jwt(),
                    "quotaBytes": 64_u64 * 1024 * 1024 * 1024,
                },
            }), Duration::from_secs(60)).await;
            let body: Value = serde_json::from_slice(&frame.body).unwrap();
            if frame.header.ty == FrameType::Response {
                break body["result"].clone();
            }
            assert!(support::still_starting(&body) && Instant::now() < deadline,
                "engram.enroll: {body}");
            corr += 1;
            sleep(Duration::from_millis(20)).await;
        };
        assert_eq!(enrolled["complete"], true);
        let source = daemon.base.join("module-source");
        fs::create_dir_all(source.join("tree")).unwrap();
        fs::write(source.join("tree/note"), b"initial module").unwrap();
        let descriptor = daemon.base.join("module.json");
        fs::write(&descriptor, r#"{"schema_version":1,"module_id":"example","entries":[{"entry_id":"example/tree","class":"portable","mechanism":"filetree","path":"tree"}]}"#).unwrap();
        let prior = project_test_rpc(&mut stream, route, 11, "backup.run", json!({
            "descriptorPath": descriptor, "sourceRoot": source,
            "workerUrl": worker.base_url(), "accountJwt": client.account_jwt(),
        })).await;
        assert_eq!(prior["published"], true, "{prior}");
        // Both plain folders that opt in include their list. The nightly
        // backup still leaves out `two`, a plain folder without a list.
        assert_eq!(prior["entries"], 6, "{prior}");

        fs::write(one.join(".engram"), "note\n").unwrap();
        fs::write(one.join("note"), b"changed first").unwrap();
        fs::write(two.join("note"), b"changed second").unwrap();
        fs::write(other.join("note"), b"must not be re-read").unwrap();
        fs::write(source.join("tree/note"), b"must not be re-read").unwrap();
        std::os::unix::fs::symlink(other.join("note"), two.join("skip-link")).unwrap();
        let operator_events = || fs::read(daemon.base.join("operator.events")).unwrap_or_default();
        let before = operator_events();
        let params = json!({"projectId": "selected", "requestKey": "first-project-run"});
        let reply = project_test_rpc(&mut stream, route, 12, "backup.project_run", params.clone()).await;
        assert_eq!(operator_events(), before, "project capture must not prompt for confirmation");
        assert_eq!(reply["generation"], prior["generation"].as_u64().unwrap() + 1);
        assert_eq!(reply["folders"][0], json!({"path": one, "files": 2, "bytes": 18, "skipped": []}));
        assert_eq!(reply["folders"].as_array().unwrap().len(), 2);
        assert_eq!(reply["folders"][1]["files"], 1);
        assert_eq!(reply["folders"][1]["bytes"], 14);
        assert_eq!(reply["folders"][1]["skipped"][0]["path"], json!(two));
        assert!(reply["folders"][1]["skipped"][0]["reason"].as_str().unwrap().contains("skip-link"));
        let computers = project_test_rpc(&mut stream, route, 13, "backup.computers", json!({})).await;
        assert_eq!(reply["computer"]["id"], computers["items"][0]["computer"]);
        assert_eq!(reply["computer"]["name"], computers["items"][0]["name"]);

        let target = daemon.base.join("restore");
        project_test_rpc(&mut stream, route, 14, "restore.run", json!({"generation": reply["generation"], "targetRoot": target})).await;
        let restore_dir = |id: &str| target.join(engram_core::restore::restore_entry_key(id).unwrap());
        let first = restore_dir(&format!("repo/{}/file/6e6f7465", path_hex(&one)));
        let second = restore_dir(&format!("repo/{}/tree/2e", path_hex(&two)));
        let unrelated = restore_dir(&format!("repo/{}/file/6e6f7465", path_hex(&other)));
        assert_eq!(fs::read(first).unwrap(), b"changed first");
        assert_eq!(fs::read(second.join("note")).unwrap(), b"changed second");
        assert_eq!(fs::read(unrelated).unwrap(), b"initial");
        assert_eq!(fs::read(restore_dir("example/tree").join("note")).unwrap(), b"initial module");
        assert!(!restore_dir(&format!("repo/{}/file/6f62736f6c657465", path_hex(&one))).exists());
        assert!(!restore_dir(&format!("repo/{}/file/70726976617465", path_hex(&one))).exists());
        let list_id = format!("repo/{}/file/2e656e6772616d", path_hex(&one));
        assert_eq!(fs::read(restore_dir(&list_id)).unwrap(), b"note\n");
        let original = json!({"generation": reply["generation"], "entry": list_id});
        fs::write(one.join(".engram"), "# local list\n").unwrap();
        let refused = route_request(&mut stream, route, 20, json!({"method": "restore.run", "params": original})).await;
        assert_eq!(refused.header.ty, FrameType::Error);
        let error: Value = serde_json::from_slice(&refused.body).unwrap();
        assert_eq!(error["code"], "would_overwrite", "{error}");
        assert_eq!(fs::read(one.join(".engram")).unwrap(), b"# local list\n");
        fs::remove_file(one.join(".engram")).unwrap();
        project_test_rpc(&mut stream, route, 21, "restore.run", original.clone()).await;
        assert_eq!(fs::read(one.join(".engram")).unwrap(), b"note\n");
        fs::remove_file(one.join(".engram")).unwrap();
        fs::create_dir(one.join(".git")).unwrap();
        let refused = route_request(&mut stream, route, 22, json!({"method": "restore.run", "params": original})).await;
        assert_eq!(refused.header.ty, FrameType::Error);
        let error: Value = serde_json::from_slice(&refused.body).unwrap();
        assert_eq!(error["code"], "repo_target_refused", "{error}");
        assert!(!one.join(".engram").exists());

        let enumerations = entorhinal.calls().len();
        let replay = project_test_rpc(&mut stream, route, 15, "backup.project_run", params).await;
        assert_eq!(replay, reply);
        assert_eq!(entorhinal.calls().len(), enumerations, "replay must not capture again");
        for (corr, params, code) in [
            (16, json!({"projectId": "other", "requestKey": "first-project-run"}), "request_key_reused"),
            (17, json!({"projectId": "missing", "requestKey": "missing"}), "project_not_here"),
            (18, json!({"projectId": "unlisted", "requestKey": "unlisted"}), "nothing_listed"),
        ] {
            let frame = route_request(&mut stream, route, corr, json!({"method": "backup.project_run", "params": params})).await;
            assert_eq!(frame.header.ty, FrameType::Error);
            let body: Value = serde_json::from_slice(&frame.body).unwrap();
            assert_eq!(body["code"], code, "{body}");
        }
        let stopped = control_rpc(&mut stream, 19, json!({"op":"supervisor.set_enabled", "module_id":"engram", "enabled":false})).await;
        assert_eq!(stopped.header.ty, FrameType::Response);
    });
}
