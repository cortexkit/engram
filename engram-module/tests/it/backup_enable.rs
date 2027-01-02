//! Turn on backup through a trusted app using the local Worker and provider doubles.

#[path = "../support/backup_account.rs"]
pub(crate) mod backup_account;

use std::{
    path::{Path, PathBuf},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use engram_worker_harness::{
    runtime_availability, worker_runtime_required, RuntimeAvailability, V2Credential, WorkerHarness,
};
use serde_json::{json, Value};
use subc_daemon::{bootstrap::BootstrapConfig, daemon_config::ConfiguredModule, RestartPolicy};
use subc_protocol::{
    manifest::{
        CapabilityDeclarations, Concurrency, IdentityScope, ManagementOperation,
        ManagementOperationKind, ModuleManifest, ProviderRole,
    },
    session::{HealthStatus, ModuleControlRequest, ModuleControlResponse},
    BindIdentity, Flags, Frame, FrameType, ModuleHelloBody, Priority, PROTOCOL_VERSION,
};
use tokio::{net::TcpStream, time::sleep};

use crate::support::{
    self,
    stub_vault::{BackupTokens, StubVault},
};

const DESKTOP: &str = "ckdev-backup-enable-desktop";
const WAIT: Duration = Duration::from_secs(60);

struct Daemon {
    base: PathBuf,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Daemon {
    fn drop(&mut self) {
        self.task.abort();
        let _ = std::fs::remove_dir_all(&self.base);
    }
}

async fn start_daemon(worker_url: &str, account_url: &str) -> Daemon {
    let base = support::unique_temp_dir("backup-enable");
    // Keep the shared temporary path: canonicalizing it again adds the
    // Windows verbatim prefix to every path passed to the child process.
    let config_home = base.join("config");
    support::use_dev_cloud(&config_home, worker_url);
    let engram = ConfiguredModule {
        module_id: "engram".into(),
        program: cortexkit_test_support::ckdev_binary(env!("CARGO_BIN_EXE_ck-engram")),
        script: None,
        args: vec![],
        env: vec![
            ("XDG_CONFIG_HOME".into(), config_home.display().to_string()),
            support::data_home_env(&base),
            support::dev_cloud_env(&config_home),
            ("ENGRAM_DEV_ACCOUNT_URL".into(), account_url.into()),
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
        restart: RestartPolicy::new(0, Duration::from_millis(50)),
    };
    let connection = base.join("subc.json");
    let config = BootstrapConfig::new(connection.clone(), 0)
        .with_machine_id_path(base.join("machine-id"))
        .with_test_operator_app_harness_from_env()
        .with_storage_config(Some(subc_daemon::daemon_config::StorageConfig::Sqlite {
            data_home: base.join("data"),
        }))
        .with_configured_modules([engram]);
    #[cfg(target_os = "macos")]
    let config = config.with_privacy_trampoline(cortexkit_test_support::ckdev_binary(env!(
        "CARGO_BIN_EXE_ckdev-privacy-trampoline"
    )));
    let task = tokio::spawn(async move {
        subc_daemon::bootstrap::run_with_config(config)
            .await
            .unwrap();
    });
    let daemon = Daemon { base, task };
    let deadline = Instant::now() + WAIT;
    while !connection.is_file() {
        assert!(
            !daemon.task.is_finished() && Instant::now() < deadline,
            "test daemon did not start"
        );
        sleep(Duration::from_millis(20)).await;
    }
    let info = subc_transport::connection_file::read(&connection).unwrap();
    support::record_daemon_start(info.endpoints[0].port, &daemon.base);
    daemon
}

async fn desktop_route(connection: &Path) -> (TcpStream, (u16, u32)) {
    app_route(connection, DESKTOP).await
}

async fn app_route(connection: &Path, app: &str) -> (TcpStream, (u16, u32)) {
    let mut stream = support::connect_consumer(connection).await;
    let deadline = Instant::now() + WAIT;
    for corr in 1.. {
        let frame = support::control_rpc(
            &mut stream,
            corr,
            json!({
                "op":"route.open","target":{"kind":"management_surface","module_id":"engram"},
                "identity":BindIdentity::new(app,"backup-enable-test"),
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
        assert!(Instant::now() < deadline, "cannot open app route: {body}");
        sleep(Duration::from_millis(20)).await;
    }
    unreachable!()
}

async fn call(
    stream: &mut TcpStream,
    route: (u16, u32),
    corr: u64,
    method: &str,
    params: Value,
) -> (FrameType, Value) {
    let frame = support::route_request_with(
        stream,
        route,
        corr,
        json!({"method":method,"params":params}),
        WAIT,
    )
    .await;
    (
        frame.header.ty,
        serde_json::from_slice(&frame.body).unwrap(),
    )
}

pub(super) async fn project_catalog(
    connection: &Path,
    projects: Value,
) -> tokio::task::JoinHandle<()> {
    let mut stream = support::connect_consumer(connection).await;
    let manifest = ModuleManifest::builder("entorhinal", "0.0.0")
        .protocol_ver(PROTOCOL_VERSION)
        .capabilities(Some(CapabilityDeclarations {
            provides: vec![subc_protocol::peer::CALLER_ATTESTATION_CAPABILITY.into()],
            requires: Vec::new(),
            must_never_reach: Vec::new(),
        }))
        .provides(vec![ProviderRole::ManagementSurface {
            concurrency: Concurrency::ModuleManaged,
            operations: vec![ManagementOperation {
                name: "enumerate".into(),
                kind: ManagementOperationKind::Query,
                description: None,
            }],
            config_schema: json!({"type":"object"}),
            observability: Vec::new(),
            identity_scope: vec![IdentityScope::Project],
        }])
        .build();
    let hello = ModuleHelloBody {
        manifest,
        protocol_ver: PROTOCOL_VERSION,
        control_ops: None,
        launch_nonce: None,
        module_capabilities: None,
        resume_token: None,
    };
    let flags = Flags::new(false, Priority::Passive, false);
    let hello = Frame::build(
        FrameType::Hello,
        flags,
        0,
        0,
        1,
        serde_json::to_vec(&hello).unwrap(),
    )
    .unwrap();
    subc_transport::write_frame(&mut stream, &hello)
        .await
        .unwrap();
    assert_eq!(
        support::read_frame_timeout_with(&mut stream, WAIT)
            .await
            .header
            .ty,
        FrameType::HelloAck
    );
    tokio::spawn(async move {
        while let Ok(Some(frame)) = subc_transport::read_frame(&mut stream).await {
            let (ty, body) = match frame.header.ty {
                FrameType::Ping => (FrameType::Pong, Vec::new()),
                FrameType::Request if frame.header.channel == 0 => {
                    let reply = match serde_json::from_slice::<ModuleControlRequest>(&frame.body)
                        .unwrap()
                    {
                        ModuleControlRequest::RouteBind { .. } => {
                            ModuleControlResponse::RouteBindAck {}
                        }
                        ModuleControlRequest::HealthCheck {} => {
                            ModuleControlResponse::HealthCheck {
                                status: HealthStatus::Ok,
                                detail: None,
                                metrics: None,
                                summary: None,
                            }
                        }
                    };
                    (FrameType::Response, serde_json::to_vec(&reply).unwrap())
                }
                FrameType::Request => {
                    let request: Value = serde_json::from_slice(&frame.body).unwrap();
                    assert_eq!(request["method"], "enumerate");
                    (
                        FrameType::Response,
                        serde_json::to_vec(&json!({"result":projects})).unwrap(),
                    )
                }
                _ => continue,
            };
            let reply = Frame::build_with_version(
                frame.header.ver,
                ty,
                frame.header.flags,
                frame.header.channel,
                frame.header.epoch,
                frame.header.corr,
                body,
            )
            .unwrap();
            if subc_transport::write_frame(&mut stream, &reply)
                .await
                .is_err()
            {
                break;
            }
        }
    })
}

async fn watch_prerequisite_then_recovery_key_added(connection: &Path, vault: &StubVault) {
    vault.state().no_recovery_key = true;
    let (mut stream, (channel, epoch)) = desktop_route(connection).await;
    let flags =
        Flags(Flags::new(false, Priority::Interactive, false).0 | subc_protocol::FLAG_SUBSCRIPTION);
    let started = Instant::now();
    let mut corr = 89;
    loop {
        corr += 1;
        let request = Frame::build(
            FrameType::Request,
            flags,
            channel,
            epoch,
            corr,
            serde_json::to_vec(&json!({"method":"backup.overview_watch","params":{}})).unwrap(),
        )
        .unwrap();
        subc_transport::write_frame(&mut stream, &request)
            .await
            .unwrap();
        let frame = support::read_frame_timeout_with(&mut stream, WAIT).await;
        let body: Value = serde_json::from_slice(&frame.body).unwrap();
        assert_eq!(frame.header.corr, corr);
        if frame.header.ty == FrameType::StreamData {
            break;
        }
        assert!(
            frame.header.ty == FrameType::Error
                && body["code"] == "busy"
                && started.elapsed() < WAIT,
            "could not open overview watch: {body}"
        );
        sleep(Duration::from_millis(50)).await;
    }
    for (state, deadline) in [
        ("needs_recovery_key", WAIT),
        ("off", Duration::from_secs(17)),
    ] {
        let start = Instant::now();
        loop {
            let frame = support::read_frame_timeout_with(
                &mut stream,
                deadline.saturating_sub(start.elapsed()),
            )
            .await;
            let body: Value = serde_json::from_slice(&frame.body).unwrap();
            assert_eq!(frame.header.ty, FrameType::StreamData, "{body}");
            assert_eq!(frame.header.corr, corr);
            if body["setup"]["state"] == state {
                break;
            }
            assert!(
                start.elapsed() < deadline,
                "overview watch stayed at {body}"
            );
        }
        if state == "needs_recovery_key" {
            vault.state().no_recovery_key = false;
        }
    }
    drop(stream);
}

fn setup_item(params: &Value) -> Value {
    use base64::Engine;
    let value = params["value"].as_str().unwrap();
    let wire = base64::engine::general_purpose::STANDARD
        .decode(value)
        .unwrap();
    serde_json::from_slice(&wire).unwrap()
}

fn publication_keystore_evidence(line: &str) -> Option<String> {
    let log = cortexkit_log::parse_line(line).ok()?;
    if log.logger != "engram" || log.level != cortexkit_log::ParsedLevel::Warn {
        return None;
    }
    let (elapsed, detail) = log
        .body
        .strip_prefix("a backup did not finish kind=full code=publish_keystore_failed elapsed_ms=")?
        .split_once(" detail=")?;
    elapsed.parse::<u64>().ok()?;
    let decoded;
    let detail = if detail.starts_with('"') {
        decoded = serde_json::from_str::<String>(detail).ok()?;
        decoded.as_str()
    } else {
        detail
    };

    // The backup.overview reply gives only a failure code. The module warning
    // carries the local error, but its text can contain private paths.
    let (stage, class, os_error) = if let Some(io) = detail.strip_prefix("Io(") {
        let barrier = io
            .strip_prefix("Custom { kind: ")
            .and_then(|io| io.split_once(", error: DurabilityUnconfirmed { path: "));
        if let Some((_, path_and_source)) = barrier {
            let mut path = serde_json::Deserializer::from_str(path_and_source)
                .into_iter::<serde::de::IgnoredAny>();
            let source = path
                .next()
                .and_then(Result::ok)
                .and_then(|_| path_and_source[path.byte_offset()..].strip_prefix(", source: "));
            (
                "keystore_parent_barrier",
                "durability_unconfirmed",
                source.and_then(raw_os_error),
            )
        } else {
            ("publication_keystore", "io", raw_os_error(io))
        }
    } else {
        let (stage, class) = match detail.split(['(', ' ']).next()? {
            "BadMode" | "NotPrivate" => ("keystore_read", "not_private"),
            "Malformed" => ("keystore_read", "malformed"),
            "NotEnrolled" => ("keystore_read", "not_enrolled"),
            "Conflict" | "ControlRootRollback" => ("publication_keystore", "conflict"),
            _ => ("publication_keystore", "other"),
        };
        (stage, class, None)
    };
    let mut evidence = format!("first backup evidence: stage={stage} class={class}");
    if let Some(code) = os_error {
        evidence.push_str(&format!(" os_error={code}"));
    }
    Some(evidence)
}

fn raw_os_error(error: &str) -> Option<i32> {
    let (code, _) = error.strip_prefix("Os { code: ")?.split_once(", kind: ")?;
    code.parse().ok()
}

fn first_backup_evidence(base: &Path) -> String {
    let evidence = (|| {
        let mut paths: Vec<_> = std::fs::read_dir(support::log_dir(base))
            .ok()?
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .collect();
        paths.sort_unstable();
        paths.into_iter().rev().find_map(|path| {
            let text = std::fs::read_to_string(path).ok()?;
            text.lines().rev().find_map(publication_keystore_evidence)
        })
    })();
    evidence
        .unwrap_or_else(|| "first backup evidence: publication keystore warning unavailable".into())
}

#[test]
fn first_backup_keystore_evidence_only_exposes_allowlisted_fields() {
    let warning = |code: &str, detail: &str| {
        let detail = serde_json::to_string(detail).unwrap();
        format!("2026-01-01T00:00:00.000Z WARN  engram: a backup did not finish kind=full code={code} elapsed_ms=17 detail={detail}")
    };
    let evidence = |detail: &str| {
        publication_keystore_evidence(&warning("publish_keystore_failed", detail)).unwrap()
    };
    let io = std::io::Error::from_raw_os_error(32);
    assert_eq!(
        evidence(&format!("Io({io:?})")),
        "first backup evidence: stage=publication_keystore class=io os_error=32"
    );
    let barrier = std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        engram_core::durability::DurabilityUnconfirmed {
            path: r"C:\private\personal\keystore.json".into(),
            source: std::io::Error::from_raw_os_error(5),
        },
    );
    assert_eq!(
        evidence(&format!("Io({barrier:?})")),
        "first backup evidence: stage=keystore_parent_barrier class=durability_unconfirmed os_error=5"
    );
    assert_eq!(
        evidence(r#"NotPrivate("secret Os { code: 123, kind: Other }")"#),
        "first backup evidence: stage=keystore_read class=not_private"
    );
    assert!(publication_keystore_evidence(&warning("keystore_failed", "NotEnrolled")).is_none());
}

#[test]
fn backup_enable_publishes_the_first_backup_on_the_real_local_worker() {
    if support::run_as_ckdev_test_with_env([("SUBC_TEST_OPERATOR_APP_HARNESS", DESKTOP)]) {
        return;
    }
    let _kdf_slot = support::kdf();
    let _worker_slot = super::cloud_v2::serial();
    let wrangler = match runtime_availability() {
        RuntimeAvailability::Available(path) => path,
        RuntimeAvailability::Missing(reason) if !worker_runtime_required() => {
            eprintln!("SKIP backup enable: {reason}");
            return;
        }
        RuntimeAvailability::Missing(reason) => panic!("real Worker required: {reason}"),
    };
    let worker = WorkerHarness::start_with_credit(wrangler, &[]).unwrap();
    let vectors: Value = serde_json::from_slice(include_bytes!(
        "../fixtures/account-backup-enable-v1/samples.json"
    ))
    .unwrap();
    let tokens = |kind: &str| {
        serde_json::from_str::<Value>(
            vectors["exchanges"][kind]["token"]["reply"]["body"]
                .as_str()
                .unwrap(),
        )
        .unwrap()["jwt"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let asked_over_capability = ["backup-enable-asked-over/v1"];
    for (marker, expect_credit_refusal, app, vault_capabilities) in [
        (0x21, true, DESKTOP, asked_over_capability.as_slice()),
        (0x22, false, "ck", &asked_over_capability),
        (0x23, true, "ck", &[]),
    ] {
        let id = [marker; 16];
        let account = engram_core::ulid::encode(id);
        let credit = if expect_credit_refusal {
            json!({"mode":"prepaid","state":"out_of_credit","since_ms":now,"delete_after_ms":now+86400000,"version":1})
        } else {
            json!({"mode":"prepaid","state":"ok","since_ms":null,"delete_after_ms":null,"version":1})
        };
        let worker_client = worker.client_for_account(id).unwrap();
        let rules = worker_client.post_v2(id, "test-usage", &json!({"op":"stub","path":"/__stub/rules","body":{"account":account,"credit":credit}}), V2Credential::AccountJwt).unwrap();
        assert_eq!(rules.status, 200, "{rules:?}");
        runtime.block_on(async {
        let read = tokens("read");
        let enable = tokens("enable");
        let next_token = vectors["cases"]["none"]["request"]["headers"]["Authorization"].as_str().unwrap().strip_prefix("Bearer ").unwrap().to_owned();
        assert_ne!(enable, next_token);
        let account_service = backup_account::AccountService::start(account.clone(), read.clone(), vec![enable.clone(), next_token.clone()]).await;
        let daemon = start_daemon(&worker.base_url(), &account_service.url).await;
        let connection = daemon.base.join("subc.json");
        let vault = StubVault::start_with(&connection, vault_capabilities).await;
        vault.state().backup_tokens = Some(BackupTokens {
            account, read, enable, expires_at_ms: SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as u64 + 300_000,
        });
        let root = daemon.base.join("backup-source");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join(".engram"), "notes.txt\n").unwrap();
        std::fs::write(root.join("notes.txt"), b"Immediately backed up after setup.").unwrap();
        let projects = json!({"projects":[{"projectId":"backup-source","rootRecords":[{"root":root,"identity":"bound"}]}]});
        let project_catalog = project_catalog(&connection, projects).await;
        if !expect_credit_refusal {
            watch_prerequisite_then_recovery_key_added(&connection, &vault).await;
            // The recovery key changes while the person confirms. The copy sealed
            // with the old key must not be uploaded, so the daemon seals a new
            // one and asks the person again.
            vault.state().rotate_on_backup_confirmation = Some((next_token, serde_json::to_vec(&json!({"result": {
                "key_b64url":engram_core::jwt::b64url_encode(&[0x42; 32]), "recovery_key_id":"01010101010101010101010101010101",
            }})).unwrap()));
        }

        let (mut stream, route) = app_route(&connection, app).await;
        let mut corr = 100;
        let (ty, off) = call(&mut stream, route, corr, "backup.overview", json!({})).await;
        assert_eq!(ty, FrameType::Response, "{off}");
        assert_eq!(off["result"]["setup"]["state"], "off");
        let deadline = Instant::now() + WAIT;
        loop {
            corr += 1;
            let (ty, body) = call(&mut stream, route, corr, "engram.backup_enable", json!({"requestKey":"first-backup","quotaBytes":1_000_000_000_u64})).await;
            if ty == FrameType::Response {
                assert_eq!(body["result"]["setup"]["state"], "setting_up", "{body}");
                break;
            }
            assert!(matches!(body["code"].as_str(), Some("busy" | "already_running")) && Instant::now() < deadline, "{body}");
            sleep(Duration::from_millis(50)).await;
        }
        loop {
            corr += 1;
            let (ty, body) = call(&mut stream, route, corr, "backup.overview", json!({})).await;
            assert_eq!(ty, FrameType::Response, "{body}");
            assert_ne!(body["result"]["setup"]["state"], "failed", "{body}");
            if expect_credit_refusal && body["result"]["setup"]["state"] == "needs_credit" {
                break;
            }
            if !expect_credit_refusal && body["result"]["lastBackupAt"].is_u64() {
                assert_eq!(body["result"]["setup"]["state"], "on", "{body}");
                break;
            }
            assert!(Instant::now() < deadline, "the automatic first backup did not publish\n{}", first_backup_evidence(&daemon.base));
            sleep(Duration::from_millis(100)).await;
        }
        if !expect_credit_refusal {
            // Saved once the cloud has the name. The other computers show it.
            let sent = daemon
                .base
                .join("data/cortexkit/engram/device-name.json");
            while !sent.exists() {
                assert!(Instant::now() < deadline, "the computer's name was not sent");
                sleep(Duration::from_millis(100)).await;
            }
        }
        let vault = vault.state();
        assert_eq!(vault.items.contains_key("keys"), !expect_credit_refusal);
        assert!(!vault.items.contains_key("backup-setup"));
        let confirmations = if expect_credit_refusal { 1 } else { 2 };
        assert_eq!(vault.calls.iter().filter(|call| call.method == "credential.account_token" && call.params["audience"] == "cortexkit-account:backup-enable" && call.own_claim).count(), confirmations);
        assert_eq!(account_service.exchanges(), confirmations);
        // The vault hears of the route only if a program in a terminal asked,
        // because there the question has to appear, and only if it reads it.
        let asked_over: Vec<_> = vault.calls.iter()
            .filter(|call| call.method == "credential.account_token")
            .filter_map(|call| call.params.get("asked_over"))
            .collect();
        if expect_credit_refusal {
            assert!(asked_over.is_empty(), "{asked_over:?}");
        } else {
            assert_eq!(asked_over.len(), 2);
            assert_eq!(asked_over[0], asked_over[1]);
            assert!(asked_over[0]["route_channel"].as_u64().is_some_and(|channel| channel > 0), "{asked_over:?}");
            assert!(asked_over[0]["route_epoch"].is_u64(), "{asked_over:?}");
        }
        // After a restart, only the noted end of the permission says how long the
        // first record may still land. So it is in the vault before anything is
        // sent, and the last step before sending is to read the recovery key again.
        let confirmed = vault.calls.iter().rposition(|call| call.params["audience"] == "cortexkit-account:backup-enable").unwrap();
        let after = &vault.calls[confirmed..];
        let noted = after.iter().position(|call| {
            call.method == "module_secret.put"
                && call.params["name"] == "backup-setup"
                && setup_item(&call.params)["attestation_expires_at_ms"].is_u64()
        });
        let key_read = after.iter().position(|call| call.method == "recovery.derived_key");
        assert!(noted.is_some() && noted < key_read, "end noted at {noted:?}, key read at {key_read:?}");
        project_catalog.abort();
    });
    }
}
