use super::cloud_v2::{required_runtime, rpc, rpc_error, serial};
use crate::{launch_nonce_e2e::start_stub_entorhinal, support};
use engram_worker_harness::{
    proxy::{ProxyFault, RecordingProxy},
    WorkerHarness,
};
use serde_json::{json, Value};
use std::{
    fs,
    path::{Path, PathBuf},
    time::Duration,
};
use subc_daemon::{bootstrap::BootstrapConfig, daemon_config::ConfiguredModule};
use subc_protocol::{BindIdentity, FrameType};
use tokio::{
    net::TcpStream,
    time::{sleep, Instant},
};

pub(super) const HARNESS: &str = "engram-test-project-files";
const WAIT: Duration = Duration::from_secs(30);

pub(super) struct Daemon {
    pub(super) home: PathBuf,
    pub(super) connection: PathBuf,
    pub(super) vault: support::stub_vault::StubVault,
    task: tokio::task::JoinHandle<Result<(), subc_daemon::bootstrap::BootstrapError>>,
}

impl Daemon {
    async fn start(worker: &str) -> Self {
        Self::start_with(worker, &"approve\n".repeat(16), |_| {}).await
    }

    /// Start with this script for the daemon's questions, after `prepare` put
    /// files into the new home.
    pub(super) async fn start_with(
        worker: &str,
        script: &str,
        prepare: impl FnOnce(&Path),
    ) -> Self {
        let home = support::unique_temp_dir("pf");
        prepare(&home);
        let config_home = home.join("config");
        support::use_dev_cloud(&config_home, worker);
        let connection = home.join("subc.json");
        let module = ConfiguredModule {
            module_id: "engram".into(),
            program: cortexkit_test_support::ckdev_binary(env!("CARGO_BIN_EXE_ck-engram")),
            script: None,
            args: vec![],
            env: vec![
                ("XDG_CONFIG_HOME".into(), config_home.display().to_string()),
                support::data_home_env(&home),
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
            drain_timeout_ms: Some(2000),
            register_timeout: WAIT,
            route_bind_relay_timeout_ms: None,
            restart: subc_daemon::RestartPolicy::new(0, Duration::from_millis(50)),
        };
        let mut config = BootstrapConfig::new(connection.clone(), 0)
            .with_machine_id_path(home.join("machine-id"))
            .with_test_operator_app_harness_from_env()
            .with_storage_config(Some(subc_daemon::daemon_config::StorageConfig::Sqlite {
                data_home: home.join("data"),
            }))
            .with_capture_logs_dir(home.join("module-logs"))
            .with_configured_modules([module]);
        #[cfg(target_os = "macos")]
        {
            config = config.with_privacy_trampoline(cortexkit_test_support::ckdev_binary(env!(
                "CARGO_BIN_EXE_ckdev-privacy-trampoline"
            )));
        }
        let answers = home.join("operator.script");
        fs::write(&answers, script).unwrap();
        config.operator_script = Some(answers);
        config.operator_events = Some(home.join("operator.events"));
        let task = tokio::spawn(subc_daemon::bootstrap::run_with_config(config));
        let deadline = Instant::now() + WAIT;
        while !connection.is_file() {
            assert!(
                !task.is_finished() && Instant::now() < deadline,
                "daemon did not start"
            );
            sleep(Duration::from_millis(20)).await;
        }
        let info = subc_transport::connection_file::read(&connection).unwrap();
        support::record_daemon_start(info.endpoints[0].port, &home);
        let vault = support::stub_vault::StubVault::start(&connection).await;
        Self {
            home,
            connection,
            vault,
            task,
        }
    }

    pub(super) async fn desktop(&self) -> (TcpStream, (u16, u32)) {
        let mut stream = support::connect_consumer(&self.connection).await;
        let deadline = Instant::now() + WAIT;
        for corr in 1.. {
            let reply = support::control_rpc(
                &mut stream,
                corr,
                json!({
                    "op":"route.open","target":{"kind":"management_surface","module_id":"engram"},
                    "identity":BindIdentity::new(HARNESS,"session-1"),
                }),
            )
            .await;
            let body: Value = serde_json::from_slice(&reply.body).unwrap();
            if reply.header.ty == FrameType::Response {
                let route = (
                    body["route_channel"].as_u64().unwrap() as u16,
                    body["route_epoch"].as_u64().unwrap() as u32,
                );
                for probe in 1000.. {
                    let reply = support::route_request(
                        &mut stream,
                        route,
                        probe,
                        json!({"method":"project_files.sources", "params":{"projectId":"p"}}),
                    )
                    .await;
                    let body: Value = serde_json::from_slice(&reply.body).unwrap();
                    if reply.header.ty == FrameType::Response {
                        return (stream, route);
                    }
                    assert!(
                        body["code"] == "busy" && Instant::now() < deadline,
                        "desktop did not finish boot: {body}"
                    );
                    sleep(Duration::from_millis(20)).await;
                }
            }
            assert!(
                support::still_starting(&body) && Instant::now() < deadline,
                "desktop route: {body}"
            );
            sleep(Duration::from_millis(20)).await;
        }
        unreachable!()
    }

    pub(super) async fn stop(&self) {
        self.set_enabled(false).await;
    }

    pub(super) async fn set_enabled(&self, enabled: bool) {
        let mut stream = support::connect_consumer(&self.connection).await;
        let reply = support::control_rpc(
            &mut stream,
            1,
            json!({"op":"supervisor.set_enabled","module_id":"engram","enabled":enabled}),
        )
        .await;
        assert_eq!(reply.header.ty, FrameType::Response);
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        self.task.abort();
        let _ = fs::remove_dir_all(&self.home);
    }
}

fn git(path: &Path, args: &[&str]) {
    assert!(std::process::Command::new("git")
        .env_clear()
        .arg("-C")
        .arg(path)
        .args(args)
        .status()
        .unwrap()
        .success());
}

pub(super) fn enumeration(root: &Path) -> Value {
    json!({"projects":[{"projectId":"p","rootRecords":[{"root":root,"identity":"bound"}]}]})
}

#[test]
fn project_files_bring_reads_an_offline_computer_and_refuses_a_lost_pin() {
    if support::run_as_ckdev_test_with_env([("SUBC_TEST_OPERATOR_APP_HARNESS", HARNESS)]) {
        return;
    }
    bring_files_from_offline_computer(true);
}

#[test]
fn project_files_bring_restores_a_plain_folders_list() {
    if support::run_as_ckdev_test_with_env([("SUBC_TEST_OPERATOR_APP_HARNESS", HARNESS)]) {
        return;
    }
    bring_files_from_offline_computer(false);
}

fn bring_files_from_offline_computer(in_git: bool) {
    let _serial = serial();
    let _kdf = support::kdf();
    let runtime = required_runtime().expect("file bring needs a real Worker");
    let worker = WorkerHarness::start(runtime, &[]).unwrap();
    let account = [0xCA; 16];
    let client = worker.client_for_account(account).unwrap();
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap().block_on(async {
        let a = Daemon::start(&proxy.url()).await;
        let source = a.home.join("a");
        fs::create_dir_all(source.join("docs")).unwrap();
        fs::write(source.join("docs/note.txt"), b"from the offline computer").unwrap();
        // Files that rest are packed apart from files that just changed, so in the
        // order of their names these alternate between two packs.
        for (name, days) in [("a", 3), ("b", 0), ("c", 3)] {
            let path = source.join("docs").join(name);
            fs::write(&path, name).unwrap();
            let changed = std::time::SystemTime::now() - Duration::from_secs(days * 86_400);
            fs::File::options().write(true).open(path).unwrap().set_modified(changed).unwrap();
        }
        fs::write(source.join("one.txt"), b"single included file").unwrap();
        fs::write(source.join("private"), b"unlisted file").unwrap();
        fs::write(source.join(".engram"), "docs\none.txt\n").unwrap();
        if in_git {
            git(&source, &["init", "--quiet"]);
            git(&source, &["add", "--", ".engram"]);
        }
        let _owner_a = start_stub_entorhinal(&a.connection, enumeration(&source)).await;
        let (mut sa, ra) = a.desktop().await;
        let enrolled = rpc(&mut sa, ra, 1, "engram.enroll", json!({
            "workerUrl":proxy.url(),"accountJwt":client.account_jwt(),"quotaBytes":1_u64<<30,
        })).await;
        support::assert_vault_enrolled(&enrolled);
        let catalog = a.home.join("catalog.json");
        fs::write(&catalog, r#"{"schema_version":1,"module_id":"configs","entries":[{"entry_id":"configs/tree","class":"portable","mechanism":"filetree","path":"tree"}]}"#).unwrap();
        let fallback = a.home.join("fixture");
        fs::create_dir_all(fallback.join("tree")).unwrap();
        fs::write(fallback.join("tree/not-from-repo"), "not a repo file").unwrap();
        let saved = rpc(&mut sa, ra, 2, "backup.run", json!({"descriptorPath":catalog,"sourceRoot":fallback,
            "workerUrl":proxy.url(),"accountJwt":client.account_jwt(),
        })).await;
        assert_eq!(saved["result"]["published"], true);
        let generation = saved["result"]["generation"].as_u64().unwrap();
        let computers = rpc(&mut sa, ra, 3, "backup.computers", json!({})).await;
        let computer = &computers["result"]["items"][0];
        assert_eq!(computer["thisComputer"], true);
        let machine = computer["machine"].as_str().expect("the name record carries HELLO_ACK's machine id");
        assert_eq!(machine.len(), 32);
        assert!(machine.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));

        let b = Daemon::start(&proxy.url()).await;
        let target = b.home.join("b");
        fs::create_dir(&target).unwrap();
        let _owner_b = start_stub_entorhinal(&b.connection, enumeration(&target)).await;
        let (mut sb, rb) = b.desktop().await;
        let requested = rpc(&mut sb, rb, 4, "engram.enroll_request", json!({"accountId":engram_worker_harness::hex(&account)})).await;
        let challenge = rpc(&mut sa, ra, 5, "engram.enroll_challenge", json!({"requestBlob":requested["result"]["requestBlob"]})).await;
        let approval = rpc(&mut sa, ra, 6, "engram.enroll_approve", json!({"challengeId":challenge["result"]["challengeId"],"confirm":true})).await;
        let complete = rpc(&mut sb, rb, 7, "engram.enroll_complete", json!({
            "approveBlob":approval["result"]["approveBlob"],"challengeBlob":challenge["result"]["challengeBlob"],
        })).await;
        assert_eq!(complete["result"]["enrolled"], true);
        a.stop().await;

        let query = json!({"projectId":"p","from":{"computer":computer["computer"],"path":source},"targetRoot":target});
        let mut unrelated = query.clone();
        unrelated["projectId"] = json!("other");
        let refused = rpc_error(&mut sb, rb, 19, "project_files.preview", unrelated).await;
        assert_eq!(refused["code"], "target_not_project_folder");
        proxy.take_requests();
        let preview = rpc(&mut sb, rb, 8, "project_files.preview", query.clone()).await;
        assert_eq!(preview["result"]["generation"], generation);
        let mut new_files = vec!["docs/a", "docs/b", "docs/c", "docs/note.txt", "one.txt"];
        if !in_git {
            new_files.insert(0, ".engram");
        }
        assert_eq!(preview["result"]["newFiles"], json!(new_files));
        assert!(fs::read_dir(&target).unwrap().next().is_none());
        assert!(!proxy.take_requests().iter().any(|request| request.path.ends_with("/restore")));

        proxy.set_fault(Some(Box::new(|request| {
            (request.path.ends_with("/restore") && request.method == "POST")
                .then_some(ProxyFault::Status(404))
        })));
        let mut bring = query.clone();
        bring["generation"] = json!(generation);
        bring["requestKey"] = json!("project-test-key");
        let refused = rpc_error(&mut sb, rb, 9, "project_files.bring", bring.clone()).await;
        assert_eq!(refused["code"], "generation_unavailable");
        assert!(fs::read_dir(&target).unwrap().next().is_none());
        proxy.set_fault(None);

        let prompts = || support::prompt_events(&b.home.join("operator.events")).len();
        let before = prompts();
        proxy.take_requests();
        let out = rpc(&mut sb, rb, 10, "project_files.bring", bring.clone()).await;
        assert_eq!(prompts(), before + 1);
        assert_eq!(out["result"]["newFilesCount"], new_files.len());
        let mut objects: Vec<_> = proxy.take_requests().into_iter()
            .filter(|request| request.method == "GET" && request.path.starts_with("/o/"))
            .map(|request| request.path)
            .collect();
        objects.sort();
        let all = objects.clone();
        objects.dedup();
        assert_eq!(all, objects, "an object was downloaded twice");
        // The two packs of the folder and the one of the single file.
        assert!(objects.len() >= 3, "{objects:?}");
        assert_eq!(fs::read(target.join("docs/c")).unwrap(), b"c");
        assert_eq!(fs::read(target.join("docs/note.txt")).unwrap(), b"from the offline computer");
        assert_eq!(fs::read(target.join("one.txt")).unwrap(), b"single included file");
        if in_git {
            assert!(!target.join(".engram").exists());
        } else {
            assert_eq!(fs::read(target.join(".engram")).unwrap(), b"docs\none.txt\n");
        }
        assert!(!target.join("private").exists());
        fs::remove_file(target.join("one.txt")).unwrap();
        assert_eq!(rpc(&mut sb, rb, 11, "project_files.bring", bring.clone()).await, out);
        assert_eq!(prompts(), before + 1, "replaying a completed key does not prompt again");
        assert!(!target.join("one.txt").exists());
        bring["generation"] = json!(generation + 1);
        let refused = rpc_error(&mut sb, rb, 12, "project_files.bring", bring).await;
        assert_eq!(refused["code"], "request_key_reused");
        let sources = rpc(&mut sb, rb, 13, "project_files.sources", json!({"projectId":"p"})).await;
        let last = &sources["result"][0];
        assert_eq!(last["from"]["computer"], computer["computer"]);
        assert_eq!(last["from"]["machine"], machine);
        assert_eq!(last["lastBring"]["newFiles"], new_files.len());
        b.stop().await;
    });
}
