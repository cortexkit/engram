use super::*;
use crate::enrollment::account_change::tests::{apply, install, recording, NEW, OLD};
use ed25519_dalek::{Signer, SigningKey};
use engram_core::{jwt::b64url_encode, ulid};
use engram_worker_harness::{
    proxy::RecordingProxy, RuntimeAvailability, V2Credential, WorkerHarness,
};
use serde_json::Value;
use std::sync::Mutex;
use subc_protocol::{Frame, FrameType};
use subc_transport::{authenticate_server, read_frame, write_frame};
use tokio::task::JoinHandle;

const FIRST_KEY: [u8; 16] = [41; 16];
const NEW_KEY: [u8; 16] = [42; 16];

#[derive(Clone, Copy)]
pub(crate) enum Answer {
    Token([u8; 16], [u8; 16]),
    Refusal(&'static str),
    Silent,
}

impl Answer {
    fn wire(self, audience: &str) -> Option<Value> {
        match self {
            Self::Token(account, key) => {
                let iat = crate::backup_app::now_ms() / 1000;
                // Use the recorded token's shape with the local harness's signer
                // and the live clock, since the recordings have already expired.
                let recorded: Value = serde_json::from_str(include_str!(
                    "../../../../engram-worker/tests/fixtures/backup_account_tokens.json"
                ))
                .unwrap();
                let recorded = recorded["backup_tokens"]["good"]["jwt"].as_str().unwrap();
                let mut claims: Value = serde_json::from_slice(
                    &engram_core::jwt::b64url_decode(recorded.split('.').nth(1).unwrap()).unwrap(),
                )
                .unwrap();
                claims["account"] = json!(ulid::encode(account));
                claims["device"] = json!(ulid::encode(key));
                claims["iat"] = json!(iat);
                claims["exp"] = json!(iat + 900);
                let signer = SigningKey::from_bytes(&[0xa5; 32]);
                let header =
                    json!({"alg":"EdDSA","kid":"engram-real-worker-e2e","typ":"ck-worker+jwt"});
                let input = format!(
                    "{}.{}",
                    b64url_encode(header.to_string().as_bytes()),
                    b64url_encode(claims.to_string().as_bytes())
                );
                let token = format!(
                    "{input}.{}",
                    b64url_encode(&signer.sign(input.as_bytes()).to_bytes())
                );
                Some(
                    json!({"result":{"jwt":token,"account":ulid::encode(account),"audience":audience,"expires_at_ms":(iat + 900) * 1000}}),
                )
            }
            Self::Refusal(code) => Some(json!({"result":{"error":{"code":code}}})),
            Self::Silent => None,
        }
    }
}

pub(crate) struct Vault {
    task: JoinHandle<()>,
    state: Arc<Mutex<(Answer, usize)>>,
}

impl Vault {
    pub(crate) async fn start(dir: &Path) -> (Self, std::path::PathBuf) {
        use subc_transport::{ConnectionInfo, Endpoint, SCHEMA_VERSION};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let info = Arc::new(ConnectionInfo {
            schema: SCHEMA_VERSION,
            wire_version: Some(crate::PROTOCOL_VERSION),
            endpoints: vec![Endpoint {
                host: "127.0.0.1".into(),
                port: listener.local_addr().unwrap().port(),
            }],
            daemon_id: [7; 16],
            key: vec![0x5a; 32],
            pid: std::process::id(),
            daemon_ver: "1.0.0".into(),
        });
        let run = dir.join("run");
        engram_core::private_fs::create_dir_all(&run).unwrap();
        let connection = run.join("connection.json");
        subc_transport::write_atomic(&connection, &info).unwrap();
        let state = Arc::new(Mutex::new((Answer::Token(OLD, FIRST_KEY), 0)));
        let shared = Arc::clone(&state);
        let task = tokio::spawn(async move {
            let mut routes = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    Ok((socket, _)) = listener.accept() => {
                        routes.spawn(Self::serve(socket, Arc::clone(&info), Arc::clone(&shared)));
                    }
                    reply = routes.join_next(), if !routes.is_empty() => {
                        reply.unwrap().unwrap();
                    }
                }
            }
        });
        (Self { task, state }, connection)
    }

    async fn serve(
        mut socket: tokio::net::TcpStream,
        info: Arc<subc_transport::ConnectionInfo>,
        state: Arc<Mutex<(Answer, usize)>>,
    ) {
        authenticate_server(
            &mut socket,
            &info.key,
            &info.daemon_id,
            &info.daemon_ver,
            VAULT_DEADLINE,
        )
        .await
        .unwrap();
        while let Ok(Some(frame)) = read_frame(&mut socket).await {
            if frame.header.ty != FrameType::Request {
                continue;
            }
            let body: Value = serde_json::from_slice(&frame.body).unwrap();
            let reply = match body["op"].as_str() {
                Some("server.describe") => Some(
                    json!({"op":"server.describe","protocol_ver":crate::PROTOCOL_VERSION,"subc_ops":["route.open"],"capabilities":[]}),
                ),
                Some("route.open") => {
                    Some(json!({"op":"route.open","route_channel":1,"route_epoch":1}))
                }
                // Setup asks for the recovery key, too. This vault has none.
                _ if frame.header.channel != 0 && body["method"] != "credential.account_token" => {
                    Some(json!({"result":{"error":{"code":"no_recovery_key"}}}))
                }
                _ if frame.header.channel != 0 => {
                    let audience = body["params"]["audience"].as_str().unwrap();
                    assert!(["cortexkit-engram:backup", "cortexkit-account:backup-read"]
                        .contains(&audience));
                    assert_eq!(
                        body,
                        json!({"method":"credential.account_token","params":{"audience":audience}})
                    );
                    let mut state = state.lock().unwrap();
                    state.1 += 1;
                    state.0.wire(audience)
                }
                _ => continue,
            };
            let Some(reply) = reply else { continue };
            let response = Frame::build(
                FrameType::Response,
                frame.header.flags,
                frame.header.channel,
                frame.header.epoch,
                frame.header.corr,
                serde_json::to_vec(&reply).unwrap(),
            )
            .unwrap();
            if write_frame(&mut socket, &response).await.is_err() {
                break;
            }
        }
    }

    pub(crate) fn answer(&self, answer: Answer) {
        self.state.lock().unwrap().0 = answer;
    }

    fn calls(&self) -> usize {
        self.state.lock().unwrap().1
    }
}

impl Drop for Vault {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct Backup {
    state: Arc<EngramState>,
    vault: Vault,
    proxy: RecordingProxy,
    worker: Arc<WorkerHarness>,
    dir: tempfile::TempDir,
    retry: JoinHandle<()>,
}

impl Backup {
    async fn start() -> Option<Self> {
        let runtime = match engram_worker_harness::runtime_availability() {
            RuntimeAvailability::Available(path) => path,
            RuntimeAvailability::Missing(reason) => {
                assert!(
                    !engram_worker_harness::worker_runtime_required(),
                    "{reason}"
                );
                return None;
            }
        };
        let dir = tempfile::tempdir().unwrap();
        let (vault, connection) = Vault::start(dir.path()).await;
        let data = dir.path().join("engram");
        let (state, worker, proxy) = tokio::task::spawn_blocking(move || {
            let (_, mut state) = crate::test_support::ceremony_test_state_at(data);
            install(&state, OLD);
            let worker = WorkerHarness::start(runtime, &[]).unwrap();
            let client = worker.client_for_account(OLD).unwrap();
            let ks = state.enrollment().unwrap();
            let bootstrap = crate::cloud::CloudTarget::new(
                worker.base_url(),
                client.account_jwt().into(),
                None,
            );
            bootstrap
                .put_wrapper(&ks.wrapper_locator, &ks.wrapper_wire)
                .unwrap();
            crate::cloud::publish_genesis_blocking(
                &bootstrap,
                OLD,
                ks.device_seed,
                ks.genesis_wire.clone(),
                1_000_000_000,
            )
            .unwrap();
            let proxy = RecordingProxy::start(worker.base_url()).unwrap();
            state.settings.test_cloud_url(&proxy.url());
            state.connection_file_path = connection;
            (Arc::new(state), Arc::new(worker), proxy)
        })
        .await
        .unwrap();
        let retry = tokio::spawn(run(Arc::clone(&state)));
        let backup = Self {
            state,
            vault,
            proxy,
            worker,
            dir,
            retry,
        };
        backup.counts(FIRST_KEY, true).await;
        Some(backup)
    }

    async fn counts(&self, key: [u8; 16], counts: bool) {
        self.stub("rules", json!({"computerCounts":{"keyId":ulid::encode(key),"reply":{"ok":true,"counts":counts,"deletion_asked":false}}})).await;
    }

    async fn stub(&self, name: &str, mut input: Value) -> Value {
        let worker = Arc::clone(&self.worker);
        let name = name.to_string();
        input["account"] = json!(ulid::encode(OLD));
        tokio::task::spawn_blocking(move || {
            let client = worker.client_for_account(OLD).unwrap();
            let reply = client
                .post_v2(
                    OLD,
                    "test-usage",
                    &json!({"op":"stub","path":format!("/__stub/{name}"),"body":input}),
                    V2Credential::AccountJwt,
                )
                .unwrap();
            assert_eq!(reply.status, 200, "{}", reply.text());
            reply.json().unwrap()
        })
        .await
        .unwrap()
    }

    fn mints(&self) -> Vec<(bool, Option<u16>)> {
        self.proxy
            .snapshot_requests()
            .iter()
            .filter_map(|request| {
                if request.has_backup_account_token {
                    assert!(request.path.ends_with("/auth"), "{}", request.path);
                }
                request
                    .path
                    .ends_with("/auth")
                    .then_some((request.has_backup_account_token, request.upstream_status))
            })
            .collect()
    }

    async fn ordinary_mint(&self) -> Result<(), CloudError> {
        self.daemon(|state| {
            let ks = state.keystore.as_ref().unwrap().load().unwrap().unwrap();
            // Construct a target made just before the hold so this also tests
            // that a stale target cannot sneak in an ordinary sign-in.
            state
                .backup_worker(&Value::Null)
                .unwrap()
                .ensure_worker_token(&ks)
                .map(|_| ())
        })
        .await
    }

    async fn daemon<T: Send + 'static>(
        &self,
        work: impl FnOnce(&EngramState) -> T + Send + 'static,
    ) -> T {
        let state = Arc::clone(&self.state);
        tokio::task::spawn_blocking(move || work(&state))
            .await
            .unwrap()
    }

    async fn wait_until(&self, description: &str, condition: impl Fn() -> bool) {
        // Keep elapsed backup time separate from the wall time allowed for the
        // local Worker and the vault to answer in tests with a paused clock.
        let deadline = std::time::Instant::now() + Duration::from_secs(8);
        while !condition() {
            assert!(
                std::time::Instant::now() < deadline,
                "the daemon did not {description}; mints: {:?}",
                self.mints()
            );
            tokio::task::yield_now().await;
        }
    }
}

impl Drop for Backup {
    fn drop(&mut self) {
        self.retry.abort();
    }
}

#[tokio::test]
async fn start_sends_one_account_token_and_later_mints_use_the_key_saved_by_the_worker() {
    let Some(backup) = Backup::start().await else {
        return;
    };
    backup.ordinary_mint().await.unwrap();
    backup.ordinary_mint().await.unwrap();
    assert_eq!(backup.vault.calls(), 1);
    assert_eq!(backup.mints(), [(true, Some(200)), (false, Some(200))]);
    assert_eq!(
        backup.stub("received", json!({})).await["computerChecks"],
        json!([ulid::encode(FIRST_KEY), ulid::encode(FIRST_KEY)])
    );
}

#[tokio::test]
async fn a_lease_renewal_goes_on_while_another_sign_in_has_the_turn_to_bring_the_token() {
    let Some(backup) = Backup::start().await else {
        return;
    };
    backup
        .daemon(|state| {
            let _turn = state.membership.lock_admission_mint(false);
            let ks = state.keystore.as_ref().unwrap().load().unwrap().unwrap();
            state
                .backup_worker(&Value::Null)
                .unwrap()
                .session_renewal_target(&ks, Default::default())
                .map(|_| ())
        })
        .await
        .unwrap();
    assert_eq!(backup.vault.calls(), 0);
    backup.ordinary_mint().await.unwrap();
    assert_eq!(backup.vault.calls(), 1);
    assert_eq!(backup.mints(), [(false, Some(200)), (true, Some(200))]);
}

#[tokio::test]
async fn a_vault_signed_in_to_another_account_cannot_stop_a_computer_that_still_belongs() {
    let Some(backup) = Backup::start().await else {
        return;
    };
    apply(&backup.state, recording("in_an_account"));
    backup.vault.answer(Answer::Token(NEW, NEW_KEY));
    backup.ordinary_mint().await.unwrap();
    assert_eq!(backup.vault.calls(), 1);
    assert_eq!(backup.mints(), [(false, Some(200))]);
    assert!(backup.state.backup_account_problem().is_none());
}

#[tokio::test]
async fn the_account_token_is_not_sent_to_a_request_override_or_forwarded_on_a_redirect() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let Some(backup) = Backup::start().await else {
        return;
    };
    let upstream = backup.worker.base_url();
    let other = tokio::task::spawn_blocking(move || RecordingProxy::start(upstream).unwrap())
        .await
        .unwrap();
    let address = other.url();
    backup
        .daemon(move |state| {
            let ks = state.keystore.as_ref().unwrap().load().unwrap().unwrap();
            state
                .backup_worker(&json!({"workerUrl":address}))
                .unwrap()
                .ensure_worker_token(&ks)
                .unwrap();
        })
        .await;
    assert_eq!(backup.vault.calls(), 0);
    let requests = other.take_requests();
    assert_eq!(requests.len(), 1);
    assert!(!requests[0].has_backup_account_token);

    let redirect = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    backup
        .state
        .settings
        .test_cloud_url(&format!("http://{}", redirect.local_addr().unwrap()));
    let destination = format!("{}/a/{}/auth", other.url(), crate::hex16(&OLD));
    let reply = tokio::spawn(async move {
        let (mut socket, _) = redirect.accept().await.unwrap();
        let mut bytes = Vec::new();
        let end = loop {
            let mut chunk = [0; 1024];
            let read = socket.read(&mut chunk).await.unwrap();
            assert_ne!(read, 0);
            bytes.extend_from_slice(&chunk[..read]);
            if let Some(end) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                break end;
            }
        };
        assert!(bytes[..end]
            .split(|byte| *byte == b'\n')
            .any(|line| line.starts_with(b"x-engram-account-token:")));
        let body_len: usize = std::str::from_utf8(&bytes[..end])
            .unwrap()
            .split("\r\n")
            .find_map(|line| line.strip_prefix("content-length: "))
            .unwrap()
            .parse()
            .unwrap();
        let mut rest = vec![0; (end + 4 + body_len).saturating_sub(bytes.len())];
        socket.read_exact(&mut rest).await.unwrap();
        socket.write_all(format!("HTTP/1.1 307 Temporary Redirect\r\nLocation: {destination}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
    });
    assert!(matches!(
        backup.ordinary_mint().await,
        Err(CloudError::Rejected(307, _))
    ));
    reply.await.unwrap();
    assert_eq!(backup.vault.calls(), 1);
    assert!(other.take_requests().is_empty());
}

#[tokio::test]
async fn temporary_vault_refusals_and_a_silent_vault_do_not_stop_mints_and_are_retried_only_at_the_next_mint(
) {
    let Some(backup) = Backup::start().await else {
        return;
    };
    for (i, answer) in [
        Answer::Refusal("auth_required"),
        Answer::Refusal("transient"),
        Answer::Refusal("vault_locked"),
        Answer::Silent,
    ]
    .into_iter()
    .enumerate()
    {
        backup.vault.answer(answer);
        let start = std::time::Instant::now();
        backup.ordinary_mint().await.unwrap();
        assert!(start.elapsed() < Duration::from_secs(6));
        assert_eq!(backup.vault.calls(), i + 1);
        assert_eq!(backup.mints(), vec![(false, Some(200)); i + 1]);
    }
    backup.vault.answer(Answer::Token(OLD, FIRST_KEY));
    backup.ordinary_mint().await.unwrap();
    backup.ordinary_mint().await.unwrap();
    assert_eq!(backup.vault.calls(), 5);
    assert_eq!(backup.mints()[4..], [(true, Some(200)), (false, Some(200))]);
}

#[tokio::test]
async fn an_old_vault_and_an_old_backup_program_both_work_without_a_header() {
    let Some(backup) = Backup::start().await else {
        return;
    };
    backup.vault.answer(Answer::Refusal("not_found"));
    backup.ordinary_mint().await.unwrap();
    backup.ordinary_mint().await.unwrap();
    backup
        .daemon(|state| {
            let ks = state.keystore.as_ref().unwrap().load().unwrap().unwrap();
            crate::cloud::CloudTarget::new(state.cloud_address().unwrap(), String::new(), None)
                .ensure_worker_token(&ks)
                .unwrap();
        })
        .await;
    assert_eq!(backup.vault.calls(), 1);
    assert_eq!(backup.mints(), [(false, Some(200)); 3]);
    assert_eq!(
        backup.stub("received", json!({})).await["computerChecks"],
        json!([])
    );
}

#[tokio::test]
async fn service_refusal_stops_uploads_and_leases_but_not_local_chats_until_the_five_minute_retry()
{
    let Some(backup) = Backup::start().await else {
        return;
    };
    backup.ordinary_mint().await.unwrap();
    backup.counts(FIRST_KEY, false).await;
    tokio::time::pause();
    let refused_at = tokio::time::Instant::now();
    let stop = backup.state.upload_stop(OLD);
    backup
        .daemon(|state| {
            let ks = state.keystore.as_ref().unwrap().load().unwrap().unwrap();
            let target = state.backup_worker(&Value::Null).unwrap();
            let _run = crate::RunGuard::acquire(state, crate::RunKind::Publish).unwrap();
            let _running = state.begin_upload();
            let admitted = state
                .session_admit(&json!({"sessionRef":crate::hex16(&[55; 16]),"walBytes":"abcd"}))
                .unwrap();
            assert_eq!(admitted["durableOffset"], 2);
            assert_eq!(admitted["classification"]["cloudDurable"], false);
            assert!(matches!(
                target.session_renewal_target(&ks, Default::default()),
                Err(CloudError::SteppedAside)
            ));
            assert!(!state.membership.is_removed(ks.device_pseudonym));
            assert!(state.enrollment_for_writing().unwrap().is_none());
        })
        .await;
    assert!(stop.since().is_some());
    backup
        .wait_until("report the departure in health", || {
            backup.state.health_report().2["backupProblem"]["code"] == "account_changed"
        })
        .await;
    backup.daemon(|state| {
        let page = state.backup_overview(&Value::Null).unwrap();
        assert_eq!(page["code"], "account_changed");
        assert_eq!(page["state"], "failing");
        assert_eq!(page["sentence"], "This computer isn't in the account of its backups any more, so it stopped backing up. The backups made before stay in that account.");
        let status = state.status(&Value::Null);
        assert_eq!(status["backupProblem"]["sentence"], page["sentence"]);
        assert!(status["cloudStateError"].is_null());
        assert_eq!(status["cloudPurged"], false);
    }).await;
    let (_, retry_at) = backup.state.membership.admission_retry().unwrap();
    assert!(retry_at >= refused_at + Duration::from_secs(300));
    tokio::time::advance(retry_at - tokio::time::Instant::now() - Duration::from_secs(1)).await;
    assert!(matches!(
        backup.ordinary_mint().await,
        Err(CloudError::SteppedAside)
    ));
    assert_eq!(backup.mints(), [(true, Some(200)), (false, Some(403))]);
    assert_eq!(backup.vault.calls(), 1);
    backup.counts(FIRST_KEY, true).await;
    // The timer wheel can round the wake up to the next tick.
    tokio::time::advance(Duration::from_secs(1) + Duration::from_millis(5)).await;
    backup
        .wait_until("lift the upload hold after the retry", || {
            backup.state.membership.admission_retry().is_none()
        })
        .await;
    assert_eq!(
        backup.mints(),
        [(true, Some(200)), (false, Some(403)), (true, Some(200))]
    );
    assert!(backup.state.upload_stop(OLD).since().is_none());
    let (source, descriptor) = crate::test_support::backup_test_source(backup.dir.path());
    tokio::time::resume();
    let uploaded = backup
        .daemon(move |state| {
            state
                .backup_run_management(&json!({"descriptorPath":descriptor,"sourceRoot":source}))
                .unwrap()
        })
        .await;
    assert_eq!(uploaded["published"], true);
    assert!(backup.mints()[3..].iter().all(|(sent, _)| !sent));
}

#[tokio::test]
async fn a_fresh_token_after_refusal_replaces_the_account_key_of_a_computer_that_rejoined() {
    let Some(backup) = Backup::start().await else {
        return;
    };
    backup.ordinary_mint().await.unwrap();
    backup.counts(FIRST_KEY, false).await;
    tokio::time::pause();
    assert!(matches!(
        backup.ordinary_mint().await,
        Err(CloudError::SteppedAside)
    ));
    backup.counts(NEW_KEY, true).await;
    backup.vault.answer(Answer::Token(OLD, NEW_KEY));
    apply(&backup.state, recording("in_an_account"));
    // Not even an earlier word that it was removed from the backup offers a way back
    // while the account itself hasn't taken the computer in.
    let removed = CloudError::Rejected(403, r#"{"code":"device_not_enrolled"}"#.into());
    let (_, _, device) = backup.state.account_to_check().unwrap();
    backup.state.membership.observe(device, Some(&removed));
    let page = backup
        .daemon(|state| state.backup_overview(&Value::Null).unwrap())
        .await;
    assert_eq!(page["state"], "failing");
    assert_eq!(page["code"], "account_not_confirmed");
    assert_eq!(page["setup"], json!({"state":"on"}));
    assert_eq!(
        backup.state.health_report().2["backupProblem"]["code"],
        "account_not_confirmed"
    );
    assert!(backup.state.enrollment_for_writing().unwrap().is_none());
    assert!(backup.state.upload_stop(OLD).since().is_some());
    let (_, retry_at) = backup.state.membership.admission_retry().unwrap();
    tokio::time::advance(retry_at - tokio::time::Instant::now() + Duration::from_millis(5)).await;
    backup
        .wait_until("learn the rejoined computer's key", || {
            backup.state.membership.admission_retry().is_none()
        })
        .await;
    backup.ordinary_mint().await.unwrap();
    assert_eq!(
        backup.mints(),
        [
            (true, Some(200)),
            (false, Some(403)),
            (true, Some(200)),
            (false, Some(200))
        ]
    );
    assert_eq!(
        backup.stub("received", json!({})).await["computerChecks"],
        json!([
            ulid::encode(FIRST_KEY),
            ulid::encode(FIRST_KEY),
            ulid::encode(NEW_KEY),
            ulid::encode(NEW_KEY)
        ])
    );
}

#[tokio::test]
async fn connected_devices_takes_precedence_and_return_arms_one_new_token_read() {
    let Some(backup) = Backup::start().await else {
        return;
    };
    backup.ordinary_mint().await.unwrap();
    apply(&backup.state, recording("in_another_account"));
    assert!(matches!(
        backup.ordinary_mint().await,
        Err(CloudError::SteppedAside)
    ));
    apply(&backup.state, recording("in_an_account"));
    backup.ordinary_mint().await.unwrap();
    backup.ordinary_mint().await.unwrap();
    assert_eq!(
        backup.mints(),
        [(true, Some(200)), (true, Some(200)), (false, Some(200))]
    );

    backup.counts(FIRST_KEY, false).await;
    assert!(matches!(
        backup.ordinary_mint().await,
        Err(CloudError::SteppedAside)
    ));
    apply(&backup.state, recording("left_or_removed"));
    let page = backup
        .daemon(|state| state.backup_overview(&Value::Null).unwrap())
        .await;
    assert_eq!(
        page["sentence"],
        crate::enrollment::account_change::IN_NO_ACCOUNT
    );
    assert_eq!(page["setup"]["state"], "needs_account");
    apply(&backup.state, recording("in_another_account"));
    let page = backup
        .daemon(|state| state.backup_overview(&Value::Null).unwrap())
        .await;
    assert_eq!(
        page["sentence"],
        crate::enrollment::account_change::IN_ANOTHER_ACCOUNT
    );
}

#[tokio::test]
async fn putting_a_service_only_departure_aside_requires_a_new_refusal_from_the_service() {
    let Some(backup) = Backup::start().await else {
        return;
    };
    backup.ordinary_mint().await.unwrap();
    backup.counts(FIRST_KEY, false).await;
    assert!(matches!(
        backup.ordinary_mint().await,
        Err(CloudError::SteppedAside)
    ));
    backup.counts(FIRST_KEY, true).await;
    backup
        .daemon(|state| {
            assert_eq!(
                state.set_old_setup_aside_for(Some(NEW)).unwrap_err().0,
                "account_exists"
            );
            assert!(state.enrollment_checked().unwrap().is_some());
        })
        .await;
    backup.counts(FIRST_KEY, false).await;
    assert!(matches!(
        backup.ordinary_mint().await,
        Err(CloudError::SteppedAside)
    ));
    backup
        .proxy
        .set_refusal(Some(Box::new(|request| request.path.ends_with("/auth"))));
    backup
        .daemon(|state| {
            assert!(state.accepts_setup_account(NEW));
            assert!(!state.accepts_setup_account(OLD));
            assert_eq!(
                state.set_old_setup_aside_for(Some(OLD)).unwrap_err().0,
                "setup_account_changed"
            );
            assert_eq!(
                state.set_old_setup_aside_for(Some(NEW)).unwrap_err().0,
                "account_membership_unavailable",
                "a service that can't answer hasn't confirmed anything"
            );
            assert!(state.enrollment_checked().unwrap().is_some());
        })
        .await;
    backup.proxy.set_refusal(None);
    backup
        .daemon(|state| {
            state.set_old_setup_aside_for(Some(NEW)).unwrap();
            assert!(state.enrollment_checked().unwrap().is_none());
            assert!(state
                .keystore
                .as_ref()
                .unwrap()
                .earlier_keys()
                .unwrap()
                .iter()
                .any(|entry| entry.account_id == OLD));
        })
        .await;
    assert_eq!(
        backup.mints(),
        [
            (true, Some(200)),
            (false, Some(403)),
            (true, Some(200)),
            (false, Some(403)),
            (true, None),
            (true, Some(403))
        ]
    );
}
