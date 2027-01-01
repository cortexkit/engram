//! Capture session-door requests and replies through the real daemon.

#[allow(unused_imports)]
mod support;

use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    time::Duration,
};

use cortexkit_store_types::{Isolation, StorageBackend, StorageDescriptor};
use engram_core::{
    cut::CutItem,
    session_index::{encode_record_frame, RunningSha256},
};
use engram_store::{
    hub_cuts::{HubImportItem, HubManifestInstall, HubTakeoverFailure, HubTakeoverRequest},
    CutOutcome, EngramStore, SessionRecordAppend,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subc_daemon::{bootstrap::BootstrapConfig, daemon_config::ConfiguredModule};
use subc_protocol::{BindIdentity, Flags, Frame, FrameType, Priority, PROTOCOL_VERSION};
use subc_transport::{read_frame, write_frame};
use tokio::{net::TcpStream, time::Instant};

const WAIT: Duration = Duration::from_secs(30);
const SESSION: &str = "0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c";
const STREAM: &str = "reserved:basal";
const CUT_PAYLOAD: &[u8] = b"abcdefg";
const CUT_END: u64 = CUT_PAYLOAD.len() as u64;

const SOURCE_PAGE: u8 = 0x11;
const SOURCE_MISMATCH: u8 = 0x12;
const SOURCE_MISSING: u8 = 0x13;
const RECEIVER_PENDING: u8 = 0x14;
const RECEIVER_CLOSED: u8 = 0x15;
const RECEIVER_RELEASED: u8 = 0x18;
const RECEIVER_ABORTED: u8 = 0x19;
const SOURCE_ABORTED: u8 = 0x1a;
const SOURCE_OWNED_HANDOFF: u8 = 0x1b;

fn cut_id(fixture: u8) -> [u8; 16] {
    [fixture; 16]
}

fn cut_session(fixture: u8) -> [u8; 16] {
    [fixture + 0x10; 16]
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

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

fn seed_cut_reads(data_home: &Path) {
    let home = data_home.join("cortexkit/engram");
    engram_core::private_fs::create_dir_all(&home).unwrap();
    let path = home.join("store.db");
    let store = EngramStore::open(&StorageDescriptor {
        module_id: "engram".into(),
        storage_namespace: "default".into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: path.to_str().unwrap().into(),
        },
    })
    .unwrap();
    let db = rusqlite::Connection::open(path).unwrap();
    let source = [0x31; 16];
    let receiver = [0x32; 16];
    let digest = Sha256::digest(CUT_PAYLOAD).into();

    for fixture in [
        SOURCE_PAGE,
        SOURCE_MISMATCH,
        SOURCE_MISSING,
        SOURCE_ABORTED,
        SOURCE_OWNED_HANDOFF,
    ] {
        let session = cut_session(fixture);
        let id = cut_id(fixture);
        let append = store
            .append_session_record(session, STREAM, Some(0), CUT_END, |offset| {
                encode_record_frame(STREAM, offset, CUT_PAYLOAD).map_err(|error| error.to_string())
            })
            .unwrap();
        let SessionRecordAppend::Appended { seq, .. } = append else {
            panic!("could not seed source record: {append:?}");
        };
        let owner =
            (fixture == SOURCE_OWNED_HANDOFF).then(|| engram_store::hub_cuts::owner::CutOwner {
                agent_id: "agent_0000000000000042".into(),
                claim_epoch: 1,
            });
        let seal = store
            .seal_owned_hub_session_cut(
                id,
                &[CutItem {
                    session_ref: session,
                    stream: STREAM.into(),
                    end_offset: CUT_END,
                    digest,
                }],
                source,
                receiver,
                owner.as_ref(),
            )
            .unwrap();
        assert!(matches!(seal.outcome, CutOutcome::Row(_)), "{seal:?}");
        if fixture == SOURCE_ABORTED {
            let abort = store.abort_hub_source(id, false).unwrap();
            assert!(matches!(abort, CutOutcome::Row(_)), "{abort:?}");
            continue;
        }
        // The read uses the frozen index and WAL, not the uploaded objects.
        // Complete the fixture's upload without contacting a hub.
        assert_eq!(
            db.execute(
                "UPDATE session_hub_upload_jobs SET objects=object_count WHERE cut_id=?1",
                [id],
            )
            .unwrap(),
            1
        );
        assert!(store
            .finish_hub_source_upload(id, [0x33; 32], &[0; 80])
            .unwrap());
        if fixture == SOURCE_OWNED_HANDOFF {
            let handoff = store.start_hub_source_handoff(id, false).unwrap();
            assert!(matches!(handoff, CutOutcome::Row(_)));
        }

        // Keep the frozen item and index intact. Only damage the payload in
        // this offline store, so the daemon verifies it against the index.
        let seq = i64::try_from(seq).unwrap();
        let changed = match fixture {
            SOURCE_MISMATCH => db.execute(
                &format!(
                    "UPDATE {records} SET bytes=?3 WHERE session_ref=?1 AND seq=?2",
                    records = engram_store::test_history_tables().records
                ),
                rusqlite::params![
                    session,
                    seq,
                    encode_record_frame(STREAM, 0, b"xbcdefg").unwrap()
                ],
            ),
            SOURCE_MISSING => db.execute(
                &format!(
                    "DELETE FROM {records} WHERE session_ref=?1 AND seq=?2",
                    records = engram_store::test_history_tables().records
                ),
                rusqlite::params![session, seq],
            ),
            _ => continue,
        };
        assert_eq!(changed.unwrap(), 1);
    }

    for fixture in [
        RECEIVER_PENDING,
        RECEIVER_CLOSED,
        RECEIVER_RELEASED,
        RECEIVER_ABORTED,
    ] {
        let id = cut_id(fixture);
        store
            .start_hub_takeover(
                id,
                &HubTakeoverRequest {
                    author: source,
                    manifest_sha256: [0x33; 32],
                    sealed_key: vec![0; 80],
                },
                receiver,
            )
            .unwrap();
        let failure = match fixture {
            RECEIVER_PENDING => "receiver_disk_full",
            RECEIVER_CLOSED => "cut_object_missing",
            RECEIVER_RELEASED => {
                assert!(matches!(
                    store.install_hub_manifest(id, &[], None).unwrap(),
                    HubManifestInstall::Ready
                ));
                store.accept_hub_takeover(id).unwrap();
                store.release_hub_takeover(id).unwrap();
                continue;
            }
            RECEIVER_ABORTED => {
                store.abort_hub_takeover(id).unwrap();
                continue;
            }
            _ => unreachable!(),
        };
        assert!(matches!(
            store
                .install_hub_manifest(
                    id,
                    &[HubImportItem {
                        index: 0,
                        session_ref: cut_session(fixture),
                        stream: STREAM,
                        end_offset: CUT_END,
                        digest,
                        floor: 0,
                        chaining: RunningSha256::new().chaining_value(),
                        tail: &[],
                        records: &[(1, CUT_END)],
                        seq_head: 1,
                    }],
                    None,
                )
                .unwrap(),
            HubManifestInstall::Ready
        ));
        store
            .fail_hub_takeover(
                id,
                &HubTakeoverFailure {
                    index: Some(0),
                    code: failure.into(),
                    detail: None,
                },
            )
            .unwrap();
    }
}

async fn record_cut_reads(route: &mut Route, samples: &mut Samples) {
    for (cut, session, refusal) in [
        (SOURCE_PAGE, SOURCE_PAGE, None),
        (
            SOURCE_MISMATCH,
            SOURCE_MISMATCH,
            Some("cut_digest_mismatch"),
        ),
        (SOURCE_MISSING, SOURCE_MISSING, Some("cut_range_not_local")),
        (
            RECEIVER_PENDING,
            RECEIVER_PENDING,
            Some("cut_import_pending"),
        ),
        (
            RECEIVER_CLOSED,
            RECEIVER_CLOSED,
            Some("cut_takeover_closed"),
        ),
        (0x16, SOURCE_PAGE, Some("cut_not_published")),
        (SOURCE_PAGE, 0x17, Some("cut_item_missing")),
    ] {
        let params = json!({
            "cutId": hex(&cut_id(cut)), "sessionRef": hex(&cut_session(session)),
            "fromOffset": 2, "limit": 3,
        });
        let reply = route.call("session.read", params.clone(), refusal).await;
        let name = if let Some(code) = refusal {
            assert_eq!(reply, json!({"code":code,"message":code}));
            format!("read-{}", code.replace('_', "-"))
        } else {
            assert_eq!(
                reply["result"],
                json!({
                    "bytes":"636465", "fromOffset":2, "endOffset":5, "streamEnd":CUT_END,
                    "digest":hex(&Sha256::digest(CUT_PAYLOAD)), "floor":0,
                    "midstate":{"chaining":hex(&RunningSha256::new().chaining_value()),"tail":""},
                }),
            );
            "read-cut-page".to_owned()
        };
        samples.save(
            &name,
            json!({"method":"session.read", "params":params}),
            reply,
        );
    }
    for (cut, name) in [
        (RECEIVER_RELEASED, "read-cut-closed-released"),
        (RECEIVER_ABORTED, "read-cut-closed-aborted"),
        (SOURCE_ABORTED, "read-cut-closed-source-aborted"),
    ] {
        let params = json!({
            "cutId": hex(&cut_id(cut)), "sessionRef": hex(&cut_session(cut)),
            "fromOffset": 2, "limit": 3,
        });
        route
            .sample(
                samples,
                name,
                "session.read",
                params,
                Some("cut_takeover_closed"),
            )
            .await;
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
    let scratch = Path::new(env!("CARGO_MANIFEST_DIR")).join("../target/scratch");
    fs::create_dir_all(&scratch).unwrap();
    let temp = tempfile::Builder::new()
        .prefix("engram-session-door-samples-")
        .tempdir_in(std::path::absolute(&scratch).unwrap())
        .unwrap();
    // The daemon writes its connection file only into an owner-only folder. On Windows,
    // a new folder has the rights of the one around it.
    let temp_dir = &temp.path().join("run");
    cortexkit_lease::create_private_dir(temp_dir).unwrap();
    let data_home = temp_dir.join("data");
    seed_cut_reads(&data_home);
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
            support::data_home_env(temp_dir),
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
            data_home,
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
    let mut task = tokio::spawn(subc_daemon::bootstrap::run_with_config(config));
    let deadline = Instant::now() + WAIT;
    while !connection_file.is_file() || !identity_file.is_file() {
        if task.is_finished() {
            panic!("daemon exited during bootstrap: {:?}", (&mut task).await);
        }
        assert!(
            Instant::now() < deadline,
            "daemon or participant did not start: {}",
            temp_dir.display()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let connection = subc_transport::connection_file::read(&connection_file).unwrap();
    support::record_daemon_start(connection.endpoints[0].port, temp_dir);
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
        if support::still_starting(&body) && Instant::now() < deadline {
            corr += 1;
            tokio::time::sleep(Duration::from_millis(20)).await;
            continue;
        }
        assert_eq!(
            frame.header.ty,
            FrameType::Response,
            "route.open: {body}\n{}",
            support::module_output(temp_dir, &temp_dir.join("logs"))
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
    record_cut_reads(&mut route, &mut samples).await;
    route.sample(
        &mut samples,
        "admit-cut-owner-check",
        "session.admit",
        json!({"sessionRef":hex(&cut_session(SOURCE_OWNED_HANDOFF)),"fromOffset":CUT_END,"bytes":"21"}),
        Some("lease_acquiring"),
    ).await;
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
    let _ = task.await;
}
