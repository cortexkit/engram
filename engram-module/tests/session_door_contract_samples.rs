//! Capture plain session-door requests and replies through the real daemon.

#[allow(unused_imports)]
mod support;

use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    time::Duration,
};

use serde_json::{json, Value};
use subc_daemon::{bootstrap::BootstrapConfig, daemon_config::ConfiguredModule};
use subc_protocol::{BindIdentity, Flags, Frame, FrameType, Priority, PROTOCOL_VERSION};
use subc_transport::{read_frame, write_frame};
use tokio::{net::TcpStream, time::Instant};

const WAIT: Duration = Duration::from_secs(30);
const SESSION: &str = "0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c";

#[derive(Default)]
struct Samples(BTreeMap<String, Value>);

impl Samples {
    fn save(&mut self, name: &str, request: Value, reply: Value) {
        assert!(self
            .0
            .insert(
                format!("{name}.json"),
                json!({"request":request, "reply":reply})
            )
            .is_none());
    }

    fn check(self) {
        if let Some(path) = std::env::var_os("ENGRAM_SESSION_DOOR_SAMPLE_OUTPUT") {
            fs::write(path, serde_json::to_string_pretty(&self.0).unwrap()).unwrap();
            return;
        }
        let directory = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../contract-samples/engram-session-door-v1");
        let checked_in: BTreeMap<_, Value> = fs::read_dir(directory)
            .unwrap()
            .map(|entry| entry.unwrap())
            .filter(|entry| entry.path().extension().is_some_and(|ext| ext == "json"))
            .map(|entry| {
                (
                    entry.file_name().into_string().unwrap(),
                    serde_json::from_slice(&fs::read(entry.path()).unwrap()).unwrap(),
                )
            })
            .collect();
        assert_eq!(
            self.0.keys().collect::<Vec<_>>(),
            checked_in.keys().collect::<Vec<_>>()
        );
        for (name, sample) in self.0 {
            assert_eq!(sample, checked_in[&name], "contract sample {name}");
        }
    }
}

struct Route(TcpStream, (u16, u32));

impl Route {
    async fn call(&mut self, method: &str, params: Value, refusal: Option<&str>) -> Value {
        let request = json!({"method":method, "params":params});
        let frame = support::route_request_with(&mut self.0, self.1, 100, request, WAIT).await;
        let body: Value = serde_json::from_slice(&frame.body).unwrap();
        if let Some(code) = refusal {
            assert_eq!(frame.header.ty, FrameType::Error, "{method}: {body}");
            assert_eq!(body["code"], code, "{method}: {body}");
        } else {
            assert_eq!(frame.header.ty, FrameType::Response, "{method}: {body}");
        }
        body
    }

    async fn sample(
        &mut self,
        samples: &mut Samples,
        name: &str,
        method: &str,
        params: Value,
        refusal: Option<&str>,
    ) {
        let reply = self.call(method, params.clone(), refusal).await;
        samples.save(name, json!({"method":method, "params":params}), reply);
    }
}

fn configured_module(
    module: &str,
    program: PathBuf,
    args: Vec<String>,
    env: Vec<(String, String)>,
    registration_channel: bool,
) -> ConfiguredModule {
    ConfiguredModule {
        module_id: module.into(),
        program,
        script: None,
        args,
        env,
        log: None,
        enabled: true,
        registration_channel,
        reserved: true,
        reserved_prefixes: vec![],
        protocol: Default::default(),
        overlap: Default::default(),
        carry_containment: false,
        health: Default::default(),
        drain_timeout_ms: Some(2_000),
        register_timeout: WAIT,
        route_bind_relay_timeout_ms: None,
        restart: subc_daemon::RestartPolicy::new(0, Duration::from_millis(50)),
    }
}

#[tokio::test]
#[ignore = "subprocess that registers the attested sample caller"]
async fn session_sample_participant() {
    let Some(module) = std::env::var_os("SESSION_SAMPLE_MODULE") else {
        return;
    };
    let module = module.into_string().unwrap();
    let nonce = subc_os::launch_nonce::launch_nonce().unwrap().unwrap();
    let path = PathBuf::from(std::env::var_os("SESSION_SAMPLE_DAEMON").unwrap());
    let mut conn = support::connect_consumer(&path).await;
    let hello = subc_protocol::ModuleHelloBody {
        manifest: subc_protocol::manifest::ModuleManifest::builder(&module, "0.1.0")
            .protocol_ver(PROTOCOL_VERSION)
            .build(),
        protocol_ver: PROTOCOL_VERSION,
        control_ops: None,
        launch_nonce: Some(nonce.value().into()),
        module_capabilities: None,
        resume_token: None,
    };
    write_frame(
        &mut conn,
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
        read_frame(&mut conn).await.unwrap().unwrap().header.ty,
        FrameType::HelloAck
    );
    let identity = PathBuf::from(std::env::var_os("SESSION_SAMPLE_IDENTITY").unwrap());
    let pending = identity.with_extension("pending");
    fs::write(
        &pending,
        serde_json::to_vec(
            &json!({"kind":"module", "module_id":module, "launch_nonce":nonce.value()}),
        )
        .unwrap(),
    )
    .unwrap();
    fs::rename(pending, identity).unwrap();
    while let Ok(Some(frame)) = read_frame(&mut conn).await {
        let Ok(value) = serde_json::from_slice::<Value>(&frame.body) else {
            continue;
        };
        if frame.header.ty == FrameType::Request && value["op"] == "health.check" {
            let response = Frame::build(
                FrameType::Response,
                frame.header.flags,
                0,
                0,
                frame.header.corr,
                br#"{"status":"healthy"}"#.to_vec(),
            )
            .unwrap();
            write_frame(&mut conn, &response).await.unwrap();
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn session_door_contract_samples_match_production_replies() {
    let temp_dir = support::unique_temp_dir("engram-session-door-samples");
    fs::create_dir_all(&temp_dir).unwrap();
    let connection_file = temp_dir.join("subc-conn.json");
    let identity_file = temp_dir.join("basal.identity");
    let engram = configured_module(
        "engram",
        cortexkit_test_support::ckdev_binary(env!("CARGO_BIN_EXE_ck-engram")),
        vec![],
        vec![
            (
                "XDG_CONFIG_HOME".into(),
                temp_dir.join("config").display().to_string(),
            ),
            support::dev_cloud_env(&temp_dir.join("config")),
        ],
        true,
    );
    let participant = configured_module(
        "basal",
        std::env::current_exe().unwrap(),
        vec![
            "--exact".into(),
            "session_sample_participant".into(),
            "--ignored".into(),
            "--".into(),
        ],
        vec![
            ("SESSION_SAMPLE_MODULE".into(), "basal".into()),
            (
                "SESSION_SAMPLE_DAEMON".into(),
                connection_file.display().to_string(),
            ),
            (
                "SESSION_SAMPLE_IDENTITY".into(),
                identity_file.display().to_string(),
            ),
        ],
        false,
    );
    let mut config = BootstrapConfig::new(connection_file.clone(), 0)
        .with_test_operator_app_harness_from_env()
        .with_storage_config(Some(subc_daemon::daemon_config::StorageConfig::Sqlite {
            data_home: temp_dir.join("data"),
        }))
        .with_capture_logs_dir(temp_dir.join("logs"))
        .with_configured_modules([engram, participant]);
    #[cfg(target_os = "macos")]
    {
        config = config.with_privacy_trampoline(cortexkit_test_support::ckdev_binary(env!(
            "CARGO_BIN_EXE_ckdev-privacy-trampoline"
        )));
    }
    let script = temp_dir.join("operator.script");
    fs::write(&script, "approve\n".repeat(32)).unwrap();
    config.operator_script = Some(script);
    config.operator_events = Some(temp_dir.join("operator.events"));
    let task = tokio::spawn(subc_daemon::bootstrap::run_with_config(config));
    let deadline = Instant::now() + WAIT;
    while !connection_file.is_file() || !identity_file.is_file() {
        assert!(!task.is_finished(), "daemon exited during bootstrap");
        assert!(
            Instant::now() < deadline,
            "daemon or participant did not start: {}",
            temp_dir.display()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let connection = subc_transport::connection_file::read(&connection_file).unwrap();
    support::record_daemon_start(connection.endpoints[0].port, &temp_dir);
    let _vault = support::stub_vault::StubVault::start(&connection_file).await;
    let identity: Value = serde_json::from_slice(&fs::read(identity_file).unwrap()).unwrap();
    let mut stream = support::connect_consumer(&connection_file).await;
    let mut corr = 1;
    let body = loop {
        let frame = support::control_rpc(&mut stream, corr, json!({
            "op":"route.open", "target":{"kind":"internal_service", "module_id":"engram", "service_id":"session-door"},
            "consumer_identity":identity, "identity":BindIdentity::new("engram-session-samples", "session-1"),
        })).await;
        let body: Value = serde_json::from_slice(&frame.body).unwrap();
        if (body["code"] == "module_warming"
            || (body["code"] == "busy"
                && body["message"]
                    .as_str()
                    .is_some_and(|message| message.starts_with("boot recovery is running"))))
            && Instant::now() < deadline
        {
            corr += 1;
            tokio::time::sleep(Duration::from_millis(20)).await;
            continue;
        }
        assert_eq!(
            frame.header.ty,
            FrameType::Response,
            "route.open: {body}\n{}",
            fs::read_to_string(temp_dir.join("logs/engram.stderr.log")).unwrap_or_default()
        );
        break body;
    };
    let mut route = Route(
        stream,
        (
            body["route_channel"].as_u64().unwrap() as u16,
            body["route_epoch"].as_u64().unwrap() as u32,
        ),
    );
    let mut samples = Samples::default();
    route
        .call(
            "session.admit",
            json!({"sessionRef":SESSION, "fromOffset":0, "bytes":"616263"}),
            None,
        )
        .await;
    route
        .call(
            "session.admit",
            json!({"sessionRef":SESSION, "fromOffset":3, "bytes":"64656667"}),
            None,
        )
        .await;
    for (name, method, params, refusal) in [
        (
            "read-mid-stream",
            "session.read",
            json!({"sessionRef":SESSION,"fromOffset":2,"limit":3}),
            None,
        ),
        (
            "read-end",
            "session.read",
            json!({"sessionRef":SESSION,"fromOffset":7,"limit":3}),
            None,
        ),
        (
            "read-out-of-range",
            "session.read",
            json!({"sessionRef":SESSION,"fromOffset":8,"limit":3}),
            Some("offset_out_of_range"),
        ),
        (
            "read-too-large",
            "session.read",
            json!({"sessionRef":SESSION,"fromOffset":0,"limit":1048577}),
            Some("record_too_large"),
        ),
        (
            "read-invalid-session",
            "session.read",
            json!({"sessionRef":"invalid","fromOffset":0,"limit":3}),
            Some("invalid_request"),
        ),
        (
            "digest-durable-end",
            "session.digest",
            json!({"sessionRef":SESSION}),
            None,
        ),
        (
            "digest-earlier-end",
            "session.digest",
            json!({"sessionRef":SESSION,"end":3}),
            None,
        ),
        (
            "digest-empty",
            "session.digest",
            json!({"sessionRef":SESSION,"end":0}),
            None,
        ),
        (
            "digest-out-of-range",
            "session.digest",
            json!({"sessionRef":SESSION,"end":8}),
            Some("offset_out_of_range"),
        ),
        (
            "digest-unindexed",
            "session.digest",
            json!({"sessionRef":SESSION,"end":2}),
            Some("digest_unindexed"),
        ),
        (
            "checkpoint-no-cloud",
            "session.checkpoint",
            json!({"sessionRef":SESSION,"start":3,"end":7}),
            Some("cloud_backup_off"),
        ),
        (
            "trim-no-cloud",
            "session.trim",
            json!({"sessionRef":SESSION,"floor":3}),
            Some("cloud_backup_off"),
        ),
    ] {
        route
            .sample(&mut samples, name, method, params, refusal)
            .await;
    }
    route
        .sample(
            &mut samples,
            "discard-local-floor",
            "session.discard",
            json!({"sessionRef":SESSION}),
            None,
        )
        .await;
    route
        .sample(
            &mut samples,
            "read-below-floor",
            "session.read",
            json!({"sessionRef":SESSION,"fromOffset":3,"limit":3}),
            Some("below_floor"),
        )
        .await;
    route
        .sample(
            &mut samples,
            "digest-below-floor",
            "session.digest",
            json!({"sessionRef":SESSION,"end":3}),
            Some("below_floor"),
        )
        .await;
    samples.check();
    drop(route);
    for module in ["engram", "basal"] {
        let mut control = support::connect_consumer(&connection_file).await;
        let frame = support::control_rpc(
            &mut control,
            1,
            json!({"op":"supervisor.set_enabled", "module_id":module, "enabled":false}),
        )
        .await;
        assert_eq!(frame.header.ty, FrameType::Response);
    }
    task.abort();
    let _ = fs::remove_dir_all(&temp_dir);
}
