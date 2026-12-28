use super::{call, cloud_v2, provider, support, SupervisorHandle, CALLER_NONCE};
use engram_core::{
    backup_source::{self, BackupSource, SEALED_LEN},
    commit::{verify_manifest_root_object, CommitRef},
    envelope::{self, Encoding, ObjectContext, ObjectType},
    staging::BACKUP_SOURCE_FILE,
};
use serde_json::{json, Value};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};
use subc_protocol::{manifest::ManagementOperationKind::Query, FrameType};
use tokio::net::TcpStream;

const MACHINE: &str = "00112233445566778899aabbccddeeff";
const PEER: &str = "ee11cc33aa558877669944bb22dd00ff";
const FIRST: &str = "abababababababababababababababab";
const NEXT: &str = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";

enum Reply {
    Answer(Value),
    Hang,
    BlockSourceWrite(PathBuf, Option<&'static str>),
}

fn answer(machine: &str, fingerprint: Option<&str>, peer: &str) -> Value {
    let mut here = json!({"machine_id": machine});
    if let Some(fingerprint) = fingerprint {
        here["fingerprint"] = json!(fingerprint);
    }
    json!({"self": here, "computers": [{"machine_id": peer, "fingerprint": NEXT}]})
}

struct Fixture {
    daemon: support::TestDaemon,
    module: support::ModuleProcess,
    provider: Option<provider::Provider>,
    connection: TcpStream,
    route: (u16, u32),
    corr: u64,
    calls: Arc<AtomicUsize>,
    reply: Arc<Mutex<Reply>>,
    data: PathBuf,
    params: Value,
}

impl Fixture {
    async fn new(machine: Option<&str>) -> Self {
        let supervisor = SupervisorHandle::default();
        supervisor.set_spawn_nonce("callosum", CALLER_NONCE.into());
        supervisor.set_reserved_nonce("callosum", CALLER_NONCE.into());
        let daemon = match machine {
            Some(machine) => support::start_daemon_for_backup_join(supervisor, machine).await,
            None => support::start_daemon_with_storage_and_supervisor(supervisor).await,
        };
        let calls = Arc::new(AtomicUsize::new(0));
        let reply = Arc::new(Mutex::new(Reply::Answer(answer(
            MACHINE,
            Some(FIRST),
            PEER,
        ))));
        let provider = provider::serve(
            &daemon.connection_file_path,
            "callosum",
            Some(CALLER_NONCE),
            &[],
            &[("callosum.computers_read", Query)],
            vec![],
            {
                let calls = calls.clone();
                let reply = reply.clone();
                move |request| {
                    assert_eq!(
                        request,
                        json!({"method":"callosum.computers_read", "params":{}})
                    );
                    calls.fetch_add(1, Ordering::SeqCst);
                    let response = match &*reply.lock().unwrap() {
                        Reply::Answer(value) => Some(value.clone()),
                        Reply::Hang => None,
                        Reply::BlockSourceWrite(root, fingerprint) => {
                            // The new directory already exists; block its source write
                            // without interfering with manifest or journal object names.
                            let dirs: Vec<_> = fs::read_dir(root)
                                .unwrap()
                                .map(|entry| entry.unwrap().path())
                                .filter(|dir| !dir.join("journal.bin").exists())
                                .collect();
                            assert_eq!(dirs.len(), 1);
                            fs::create_dir(dirs[0].join(BACKUP_SOURCE_FILE)).unwrap();
                            Some(answer(MACHINE, *fingerprint, PEER))
                        }
                    };
                    async move {
                        match response {
                            Some(value) => (FrameType::Response, value),
                            None => std::future::pending().await,
                        }
                    }
                }
            },
        )
        .await;
        let data = daemon.temp_dir.join("data/cortexkit/engram");
        let source = daemon.temp_dir.join("capture");
        fs::create_dir_all(source.join("tree")).unwrap();
        fs::write(source.join("tree/notes.txt"), b"content of this backup").unwrap();
        let descriptor = source.join("catalog.json");
        fs::write(&descriptor, r#"{"schema_version":1,"module_id":"configs","entries":[{"entry_id":"configs/tree","class":"portable","mechanism":"filetree","path":"tree"}]}"#).unwrap();
        let (daemon, module, mut connection, route) = support::open_route_on(daemon).await;
        let enrolled = cloud_v2::rpc(
            &mut connection,
            route,
            10,
            "engram.enroll",
            json!({"localOnly": true}),
        )
        .await;
        support::assert_vault_enrolled(&enrolled);
        Self {
            daemon,
            module,
            provider: Some(provider),
            connection,
            route,
            corr: 10,
            calls,
            reply,
            data,
            params: json!({"captureOnly":true, "descriptorPath":descriptor, "sourceRoot":source}),
        }
    }

    fn count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    fn set_reply(&self, reply: Reply) {
        *self.reply.lock().unwrap() = reply;
    }

    async fn call(&mut self, method: &str, params: Value) -> (FrameType, Value) {
        self.corr += 1;
        call(&mut self.connection, self.route, self.corr, method, params).await
    }

    async fn capture(&mut self) -> Value {
        let (ty, response) = self.call("backup.run", self.params.clone()).await;
        assert_eq!(ty, FrameType::Response, "{response}");
        assert_eq!(response["result"]["published"], false);
        response["result"].clone()
    }

    fn db(&self) -> rusqlite::Connection {
        rusqlite::Connection::open(self.data.join("store.db")).unwrap()
    }

    fn staged(&self, generation: &Value) -> Staged {
        let sequence = generation["generation"].as_i64().unwrap();
        let (pub_id, object_id, commit_hash, key_epoch): (String, Vec<u8>, Vec<u8>, u32) = self
            .db()
            .query_row(
                "SELECT lower(hex(pub_id)), manifest_object_id, commit_hash, key_epoch \
                 FROM generations WHERE device_seq = ?1",
                [sequence],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .unwrap();
        Staged {
            dir: self.data.join("staging").join(pub_id),
            reference: CommitRef {
                object_id: object_id.try_into().unwrap(),
                commit_hash: commit_hash.try_into().unwrap(),
                key_epoch,
                encoding_id: 1,
            },
        }
    }
}

struct Staged {
    dir: PathBuf,
    reference: CommitRef,
}

impl Staged {
    fn source_path(&self) -> PathBuf {
        self.dir.join(BACKUP_SOURCE_FILE)
    }

    fn authenticate_source(&self, data: &Path) -> BackupSource {
        let keys: Value =
            serde_json::from_slice(&support::keystore_bytes(&data.join("keystore.json"))).unwrap();
        let ctx = ObjectContext {
            account_id: serde_json::from_value(keys["account_id"].clone()).unwrap(),
            keyset_id: serde_json::from_value(keys["keyset_id"].clone()).unwrap(),
            object_id: self.reference.object_id,
            key_epoch: self.reference.key_epoch,
            object_type: ObjectType::Manifest,
            encoding: Encoding::Zstd,
        };
        let bmk: [u8; 32] = serde_json::from_value(keys["bmks"][0][1].clone()).unwrap();
        let seed = serde_json::from_value(keys["device_seed"].clone()).unwrap();
        let signer = ed25519_dalek::SigningKey::from_bytes(&seed).verifying_key();
        let wire = fs::read(self.dir.join(engram_worker_harness::hex(&ctx.object_id))).unwrap();
        let plaintext = envelope::open(&bmk, &ctx, &wire).unwrap();
        let manifest = verify_manifest_root_object(
            ctx.object_id,
            &plaintext,
            &self.reference,
            None,
            &[signer],
        )
        .unwrap();
        let sealed: [u8; SEALED_LEN] = fs::read(self.source_path()).unwrap().try_into().unwrap();
        backup_source::open(
            &bmk,
            ctx.account_id,
            ctx.keyset_id,
            &manifest,
            Some(&backup_source::encode_transport(&sealed)),
        )
        .expect("the staged source authenticates against the staged root")
    }
}

fn assert_source(staged: &Staged, data: &Path, fingerprint: Option<&str>) {
    let source = staged.authenticate_source(data);
    assert_eq!(
        source.machine_id,
        engram_core::wire_hex::decode(MACHINE).unwrap()
    );
    assert_eq!(
        source.account_fingerprint,
        fingerprint.and_then(engram_core::wire_hex::decode)
    );
}

#[tokio::test]
async fn local_captures_take_one_fresh_self_claim_and_keep_only_sealed_bytes() {
    if support::run_as_ckdev_test() {
        return;
    }
    let _kdf = support::kdf();
    let mut f = Fixture::new(Some(MACHINE)).await;
    let first = f.capture().await;
    let staged = f.staged(&first);
    assert_eq!(f.count(), 1);
    assert_source(&staged, &f.data, Some(FIRST));

    let mut wire_bytes = 0;
    let mut wire_count = 0;
    for file in fs::read_dir(&staged.dir).unwrap() {
        let file = file.unwrap();
        let bytes = fs::read(file.path()).unwrap();
        for secret in [MACHINE, FIRST] {
            let raw = engram_core::wire_hex::decode::<16>(secret).unwrap();
            assert!(!bytes.windows(raw.len()).any(|window| window == raw));
            assert!(!bytes
                .windows(secret.len())
                .any(|window| window == secret.as_bytes()));
        }
        if engram_core::wire_hex::decode::<16>(file.file_name().to_str().unwrap()).is_some() {
            wire_count += 1;
            wire_bytes += bytes.len();
        }
    }
    assert_eq!(first["stagedBytes"], wire_bytes);
    assert_eq!(first["uploadObjects"], wire_count);
    let sealed = fs::read(staged.source_path()).unwrap();

    f.set_reply(Reply::Answer(answer(MACHINE, Some(NEXT), PEER)));
    (f.module, f.connection, f.route) =
        support::crash_and_restart_engram_route(&f.daemon, f.module).await;
    let (ty, _) = f.call("backup.status", json!({})).await;
    assert_eq!(ty, FrameType::Response);
    let restore =
        json!({"generation":first["generation"], "targetRoot":f.daemon.temp_dir.join("restored")});
    let (ty, response) = f.call("restore.run", restore).await;
    assert_eq!(ty, FrameType::Response, "{response}");
    let (ty, _) = f
        .call("backup.publish", json!({"generation":first["generation"]}))
        .await;
    assert_eq!(ty, FrameType::Error, "no cloud is configured");
    assert_eq!(
        f.count(),
        1,
        "restart, status, restore and reselection do not recapture"
    );
    assert_eq!(fs::read(staged.source_path()).unwrap(), sealed);

    let second = f.capture().await;
    let next = f.staged(&second);
    assert_ne!(staged.dir, next.dir);
    assert_source(&next, &f.data, Some(NEXT));
    assert_eq!(f.count(), 2);

    for response in [
        answer(PEER, Some(FIRST), MACHINE),
        answer(PEER, Some(FIRST), PEER),
        answer(MACHINE, None, PEER),
        answer(MACHINE, Some("ABABABABABABABABABABABABABABABAB"), PEER),
        json!({"result":answer(MACHINE, Some(FIRST), PEER)}),
    ] {
        f.set_reply(Reply::Answer(response));
        let previous = f.count();
        let captured = f.capture().await;
        assert_eq!(f.count(), previous + 1);
        assert_source(&f.staged(&captured), &f.data, None);
    }

    f.set_reply(Reply::Hang);
    let previous = f.count();
    let started = Instant::now();
    let captured = f.capture().await;
    // Allow time for non-network capture work, but not the Connected Devices
    // client's ten-second request timeout.
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!(f.count(), previous + 1);
    assert_source(&f.staged(&captured), &f.data, None);

    drop(f.provider.take());
    let offline = f.capture().await;
    assert_source(&f.staged(&offline), &f.data, None);
    assert_source(&staged, &f.data, Some(FIRST));
}

#[tokio::test]
async fn capture_without_a_registration_machine_does_not_ask_or_seal() {
    if support::run_as_ckdev_test() {
        return;
    }
    let _kdf = support::kdf();
    let mut f = Fixture::new(None).await;
    let captured = f.capture().await;
    assert_eq!(f.count(), 0);
    assert!(!f.staged(&captured).source_path().exists());
}

#[tokio::test]
async fn failed_source_write_aborts_capture_before_the_ledger_row() {
    if support::run_as_ckdev_test() {
        return;
    }
    let _kdf = support::kdf();
    let mut f = Fixture::new(Some(MACHINE)).await;
    let staging = f.data.join("staging");
    for fingerprint in [None, Some(FIRST)] {
        f.set_reply(Reply::BlockSourceWrite(staging.clone(), fingerprint));
        let (ty, response) = f.call("backup.run", f.params.clone()).await;
        assert_eq!(ty, FrameType::Error, "{response}");
        assert_eq!(response["code"], "capture_failed");
        assert!(response["message"]
            .as_str()
            .unwrap()
            .contains("writing staged backup source"));
        let generations: i64 = f
            .db()
            .query_row("SELECT count(*) FROM generations", [], |row| row.get(0))
            .unwrap();
        assert_eq!(generations, 0);
        assert_eq!(fs::read_dir(&staging).unwrap().count(), 0);
    }
    assert_eq!(f.count(), 2);
}

#[tokio::test]
async fn stale_base_recapture_stages_its_own_source_even_while_cloud_is_unreachable() {
    if support::run_as_ckdev_test() {
        return;
    }
    let _kdf = support::kdf();
    let mut f = Fixture::new(Some(MACHINE)).await;
    let landed = f.capture().await;
    let replaced = f.capture().await;
    let replaced_stage = f.staged(&replaced);
    assert_source(&replaced_stage, &f.data, Some(FIRST));
    assert_eq!(f.count(), 2);

    // Simulate reconciliation finding that the earlier upload landed after
    // both roots were staged. The newer root's sealed plan expects no cloud head.
    f.db()
        .execute(
            "UPDATE generations SET published = 1, published_at = created_at WHERE device_seq = ?1",
            [landed["generation"].as_i64().unwrap()],
        )
        .unwrap();
    f.set_reply(Reply::Answer(answer(MACHINE, Some(NEXT), PEER)));
    let mut params = f.params.clone();
    params["captureOnly"] = json!(false);
    params["generation"] = replaced["generation"].clone();
    let offline = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", offline.local_addr().unwrap());
    drop(offline);
    params["workerUrl"] = json!(url);
    let (ty, response) = f.call("backup.publish", params).await;
    assert_eq!(ty, FrameType::Error, "{response}");
    assert_eq!(response["code"], "publish_cloud_health_failed");
    assert_eq!(f.count(), 3);
    assert!(!replaced_stage.dir.exists());
    let sequence: i64 = f
        .db()
        .query_row(
            "SELECT device_seq FROM generations WHERE published = 0",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert!(sequence > replaced["generation"].as_i64().unwrap());
    let fresh = f.staged(&json!({"generation":sequence}));
    assert_ne!(fresh.dir, replaced_stage.dir);
    assert_source(&fresh, &f.data, Some(NEXT));
}
