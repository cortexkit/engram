use super::{
    fs, json, test_support, EngramState, Path, Value, WorkerHarness, MACHINE, NAME, PEER_NAME,
    PROJECT, VAULT_RECOVERY_KEY, WAIT,
};
use crate::{cloud, control_flags, enrollment::device_name::TEST_NAME, hex16};
use std::{os::unix::fs::DirBuilderExt, path::PathBuf, time::Duration};
use subc_protocol::{
    manifest::{
        Concurrency, ManagementOperation, ManagementOperationKind, ModuleManifest, ProviderRole,
    },
    session::{HealthStatus, ModuleControlRequest, ModuleControlResponse},
    Frame, FrameType, ModuleHelloBody, PROTOCOL_VERSION,
};
use subc_transport::{authenticate_client, connection_file, read_frame, write_frame};
use tokio::{
    net::TcpStream,
    task::JoinHandle,
    time::{sleep, timeout, Instant},
};

pub(super) const SOURCE_PROJECT: &str = "example-source";
const ACCOUNT: [u8; 16] = [0x71; 16];

pub(super) struct Files {
    pub(super) home: PathBuf,
    pub(super) source: PathBuf,
    pub(super) target: PathBuf,
}

impl Files {
    pub(super) fn set_up() -> Self {
        // The confirmation summary includes both full paths and has a fixed
        // length limit. A system temporary directory can itself be quite long.
        let mut suffix = [0; 8];
        getrandom::getrandom(&mut suffix).unwrap();
        let home = Path::new("/tmp").join(format!("pf-{}", crate::hex_bytes(&suffix)));
        fs::DirBuilder::new().mode(0o700).create(&home).unwrap();
        let home = fs::canonicalize(home).unwrap();
        let source = home.join("source");
        let target = home.join("target");
        let unlisted = home.join("unlisted");
        fs::create_dir_all(source.join("docs")).unwrap();
        fs::create_dir(&target).unwrap();
        fs::create_dir(&unlisted).unwrap();
        assert!(std::process::Command::new("git")
            .env_clear()
            .args(["init", "--quiet"])
            .arg(unlisted)
            .status()
            .unwrap()
            .success());
        fs::write(source.join(".engram"), "docs\n").unwrap();
        for file in [
            "conflict",
            "deleted-locally",
            "kept",
            "removed",
            "unchanged",
            "updated",
        ] {
            fs::write(source.join("docs").join(file), "original").unwrap();
        }
        std::os::unix::fs::symlink("unchanged", source.join("docs/skip-link")).unwrap();
        Self {
            home,
            source,
            target,
        }
    }

    pub(super) fn enumerate(&self) -> Value {
        json!({"projects": [
            {"projectId":SOURCE_PROJECT,"rootRecords":[{"root":self.source,"identity":"bound"}]},
            {"projectId":PROJECT,"rootRecords":[{"root":self.target,"identity":"bound"}]},
            {"projectId":"unlisted","rootRecords":[{"root":self.home.join("unlisted"),"identity":"bound"}]},
        ]})
    }

    pub(super) fn edit(&self) {
        fs::remove_file(self.source.join("docs/removed")).unwrap();
        for file in ["conflict", "new-a", "new-b", "updated"] {
            fs::write(self.source.join("docs").join(file), "incoming").unwrap();
        }
        for file in ["conflict", "kept"] {
            fs::write(self.target.join("docs").join(file), "local").unwrap();
        }
    }
}

impl Drop for Files {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.home);
    }
}

pub(super) fn enroll(state: &EngramState, home: &Path, worker: &WorkerHarness) -> (String, String) {
    let url = worker.base_url();
    state.settings.test_worker_url(&url);
    let client = worker.client_for_account(ACCOUNT).unwrap();
    let jwt = client.account_jwt();
    let quota = 1 << 30;
    let enrolled = crate::enrollment::recovery_seal::with_test_reply(VAULT_RECOVERY_KEY, || {
        state.enroll(&json!({"accountJwt":jwt,"quotaBytes":quota}))
    })
    .unwrap();
    assert_eq!(enrolled["complete"], true);
    let ks = state.enrollment().unwrap();
    let cloud = cloud::CloudTarget::new(url.clone(), jwt.into(), None);
    cloud
        .put_wrapper(&ks.wrapper_locator, &ks.wrapper_wire)
        .unwrap();
    cloud::publish_genesis_blocking(
        &cloud,
        ACCOUNT,
        ks.device_seed,
        ks.genesis_wire.clone(),
        quota,
    )
    .unwrap();

    // Join a second computer with a synthetic name and no machine ID.
    let (_, peer) = test_support::ceremony_test_state_at(home.join("peer"));
    peer.settings.test_worker_url(&url);
    let request = peer
        .enroll_request(&json!({"accountId":hex16(&ACCOUNT)}))
        .unwrap();
    let challenge = state
        .enroll_challenge(&json!({"requestBlob":request["requestBlob"]}))
        .unwrap();
    let approval = state
        .enroll_approve(
            &json!({"confirm":true,"challengeId":challenge["challengeId"],"workerUrl":url}),
        )
        .unwrap();
    let prior_name = TEST_NAME.replace(Some(PEER_NAME));
    let complete = peer.enroll_complete(&json!({"approveBlob":approval["approveBlob"],"challengeBlob":challenge["challengeBlob"],"workerUrl":url}));
    TEST_NAME.set(prior_name);
    let complete = complete.unwrap();
    assert_eq!(complete["enrolled"], true);
    let ks = state.enrollment().unwrap();
    let cloud = cloud::CloudTarget::new(url, String::new(), None);
    crate::ensure_worker_token_resyncing(&cloud, &ks, state.keystore.as_ref()).unwrap();
    let ks = state.enrollment().unwrap();
    let epoch = ks.verified_key_epoch.unwrap();
    let sealed = engram_core::device_name::seal_with_machine(
        ks.bmk_ref_for_epoch(epoch).unwrap(),
        &ks.keyset_id,
        &ks.account_id,
        ks.device_pseudonym,
        epoch,
        NAME,
        Some(MACHINE),
    )
    .unwrap();
    cloud.put_device_name(&ACCOUNT, &sealed).unwrap();
    (
        hex16(&ks.device_pseudonym),
        complete["devicePseudonym"].as_str().unwrap().into(),
    )
}

pub(super) struct Enumeration {
    daemon: JoinHandle<Result<(), subc_daemon::bootstrap::BootstrapError>>,
    owner: JoinHandle<()>,
}

impl Enumeration {
    pub(super) async fn start(connection: &Path, reply: Value) -> Self {
        let home = connection.parent().unwrap();
        let config = subc_daemon::bootstrap::BootstrapConfig::new(connection.to_owned(), 0)
            .with_machine_id_path(home.join("test-machine-id"));
        let daemon = tokio::spawn(subc_daemon::bootstrap::run_with_config(config));
        let deadline = Instant::now() + WAIT;
        while !connection.is_file() {
            assert!(
                !daemon.is_finished() && Instant::now() < deadline,
                "folder enumeration daemon did not start"
            );
            sleep(Duration::from_millis(20)).await;
        }
        let info = connection_file::read(connection).unwrap();
        let endpoint = &info.endpoints[0];
        let mut stream = timeout(
            WAIT,
            TcpStream::connect((endpoint.host.as_str(), endpoint.port)),
        )
        .await
        .unwrap()
        .unwrap();
        authenticate_client(&mut stream, &info, WAIT).await.unwrap();
        let manifest = ModuleManifest::builder("entorhinal", "0.0.0")
            .protocol_ver(PROTOCOL_VERSION)
            .provides(vec![ProviderRole::ManagementSurface {
                concurrency: Concurrency::ModuleManaged,
                operations: vec![ManagementOperation {
                    name: "enumerate".into(),
                    kind: ManagementOperationKind::Query,
                    description: None,
                }],
                config_schema: json!({"type":"object"}),
                observability: Vec::new(),
                identity_scope: Vec::new(),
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
        let hello = Frame::build(
            FrameType::Hello,
            control_flags(),
            0,
            0,
            1,
            serde_json::to_vec(&hello).unwrap(),
        )
        .unwrap();
        write_frame(&mut stream, &hello).await.unwrap();
        let ack = timeout(WAIT, read_frame(&mut stream))
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert_eq!(
            ack.header.ty,
            FrameType::HelloAck,
            "{}",
            String::from_utf8_lossy(&ack.body)
        );
        let owner = tokio::spawn(serve_enumeration(stream, reply));
        Self { daemon, owner }
    }
}

impl Drop for Enumeration {
    fn drop(&mut self) {
        self.owner.abort();
        self.daemon.abort();
    }
}

async fn serve_enumeration(mut stream: TcpStream, reply: Value) {
    while let Ok(Some(frame)) = read_frame(&mut stream).await {
        let (ty, body) = match frame.header.ty {
            FrameType::Ping => (FrameType::Pong, Vec::new()),
            FrameType::Request if frame.header.channel == 0 => {
                let reply = match serde_json::from_slice::<ModuleControlRequest>(&frame.body)
                    .unwrap()
                {
                    ModuleControlRequest::RouteBind { .. } => {
                        ModuleControlResponse::RouteBindAck {}
                    }
                    ModuleControlRequest::HealthCheck {} => ModuleControlResponse::HealthCheck {
                        status: HealthStatus::Ok,
                        detail: None,
                        metrics: None,
                        summary: None,
                    },
                };
                (FrameType::Response, serde_json::to_vec(&reply).unwrap())
            }
            FrameType::Request => {
                let request: Value = serde_json::from_slice(&frame.body).unwrap();
                assert_eq!(request["method"], "enumerate");
                (
                    FrameType::Response,
                    serde_json::to_vec(&json!({"result":reply})).unwrap(),
                )
            }
            _ => continue,
        };
        let response = Frame::build_with_version(
            frame.header.ver,
            ty,
            control_flags(),
            frame.header.channel,
            frame.header.epoch,
            frame.header.corr,
            body,
        )
        .unwrap();
        if write_frame(&mut stream, &response).await.is_err() {
            break;
        }
    }
}
