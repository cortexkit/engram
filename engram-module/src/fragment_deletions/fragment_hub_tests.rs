use super::*;
use crate::hub_objects::tests::nats::Federation;
use async_nats::jetstream::stream::{Config, DiscardPolicy};
use base64::{engine::general_purpose::STANDARD, Engine};
use cortexkit_bus_naming::federation::{engram_deletions_bucket, module_deliver_prefix, HubKind};
use cortexkit_store_types::{Isolation, StorageBackend, StorageDescriptor};
use cortexkit_test_support::ScratchDir;
use nkeys::KeyPair;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicUsize, Ordering};
use subc_client_rs::SubcConsumer;
use subc_protocol::{Frame, FrameType, PROTOCOL_VERSION};
use subc_transport::{
    authenticate_server, generate_daemon_id, generate_key, read_frame, write_atomic, write_frame,
    ConnectionInfo, Endpoint, SCHEMA_VERSION,
};
use tokio::{net::TcpListener, task::JoinHandle};

const A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn temporary_store(dir: &ScratchDir, name: &str) -> EngramStore {
    EngramStore::open(&StorageDescriptor {
        module_id: name.into(),
        storage_namespace: "engram".into(),
        isolation: Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: dir.path().join(format!("{name}.db")).display().to_string(),
        },
    })
    .unwrap()
}

async fn create_bucket(federation: &Federation) {
    let spec = engram_deletions_bucket(HubKind::SelfHosted).backing_stream;
    federation
        .admin
        .create_stream(Config {
            name: spec.stream.name,
            subjects: spec.stream.subjects,
            discard: DiscardPolicy::New,
            discard_new_per_subject: spec.discard_new_per_subject,
            max_messages_per_subject: 1,
            allow_direct: spec.allow_direct,
            deny_delete: spec.deny_delete,
            max_bytes: 64 * 1024 * 1024,
            ..Default::default()
        })
        .await
        .unwrap();
}

struct Computer {
    hub: Arc<HubClient>,
    lane: Arc<Runtime>,
    _root: ScratchDir,
    daemon: JoinHandle<()>,
}

impl Drop for Computer {
    fn drop(&mut self) {
        self.daemon.abort();
    }
}

impl Computer {
    async fn connect(federation: &Federation, id: &str, hub_pin: &str) -> Self {
        let own = BoxId::parse(id).unwrap();
        // The bus client caches credentials by module within a process. Real
        // computers do not share a process, so give each simulated one its own
        // cache key and reply inbox without changing its bucket grants.
        static NEXT_MODULE: AtomicUsize = AtomicUsize::new(0);
        let module = format!(
            "engram-fixture-{}",
            NEXT_MODULE.fetch_add(1, Ordering::Relaxed)
        );
        let inbox = module_deliver_prefix(&own, &module).unwrap();
        let (url, creds) = federation.fragment_credentials(&own, inbox.clone());
        let root = ScratchDir::new("fragment-hub-client");
        let run = root.path().join("run");
        cortexkit_lease::create_private_dir(&run).unwrap();
        let conn = run.join("connection.json");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let info = ConnectionInfo {
            schema: SCHEMA_VERSION,
            endpoints: vec![Endpoint {
                host: "127.0.0.1".into(),
                port: listener.local_addr().unwrap().port(),
            }],
            daemon_id: generate_daemon_id().unwrap(),
            key: generate_key().unwrap(),
            pid: std::process::id(),
            daemon_ver: "1.0.0".into(),
            wire_version: Some(PROTOCOL_VERSION),
        };
        write_atomic(&conn, &info).unwrap();
        let jwt = creds.lines().nth(1).unwrap().to_string();
        let signer = KeyPair::from_seed(creds.lines().nth(5).unwrap()).unwrap();
        let credential = json!({"jwt":jwt,"credential_public":signer.public_key(),
            "exp":crate::backup_app::now_ms()/1000 + 900,"acct":format!("fed_{id}"),"domain":"hub",
            "box_id":id,"inbox_prefix":inbox,
            "server_url":url,"hub":{"id":hub_pin,"generation":"1"}});
        let daemon = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            authenticate_server(
                &mut socket,
                &info.key,
                &info.daemon_id,
                &info.daemon_ver,
                Duration::from_secs(5),
            )
            .await
            .unwrap();
            while let Ok(Some(frame)) = read_frame(&mut socket).await {
                let data: Value = serde_json::from_slice(&frame.body).unwrap();
                let reply = match (data["op"].as_str(), data["method"].as_str()) {
                    (Some("server.describe"), _) => {
                        json!({"op":"server.describe","protocol_ver":PROTOCOL_VERSION,
                        "subc_ops":["route.open"],"capabilities":[],"connected_clients":1})
                    }
                    (Some("route.open"), _) => {
                        json!({"op":"route.open","route_channel":1,"route_epoch":1})
                    }
                    (_, Some("ckbus.hub_credential")) => json!({"result":credential}),
                    (_, Some("ckbus.nonce_sign")) => {
                        let nonce = STANDARD
                            .decode(data["params"]["nonce_b64"].as_str().unwrap())
                            .unwrap();
                        json!({"result":{"signature_b64":STANDARD.encode(signer.sign(&nonce).unwrap())}})
                    }
                    _ => panic!("unexpected fake-daemon request {data}"),
                };
                let reply = Frame::build(
                    FrameType::Response,
                    frame.header.flags,
                    frame.header.channel,
                    frame.header.epoch,
                    frame.header.corr,
                    serde_json::to_vec(&reply).unwrap(),
                )
                .unwrap();
                if write_frame(&mut socket, &reply).await.is_err() {
                    break;
                }
            }
        });
        let consumer = Arc::new(
            SubcConsumer::connect(&conn, Default::default())
                .await
                .unwrap(),
        );
        let mut options = cortexkit_bus_client::BusClientOptions::new(&module).unwrap();
        options.startup_grace = Duration::from_secs(3);
        let hub = HubClient::connect(consumer, options).await.unwrap();
        assert_eq!(hub.box_id().as_ref(), Some(&own));
        Self {
            hub: Arc::new(hub),
            lane: Arc::new(Runtime::default()),
            _root: root,
            daemon,
        }
    }

    async fn start(&self, store: &EngramStore) -> JoinHandle<Option<()>> {
        let mut ready = self.lane.ready.subscribe();
        let (store, lane, hub) = (store.clone(), Arc::clone(&self.lane), Arc::clone(&self.hub));
        let task = tokio::spawn(async move { live_watch(&store, &lane, hub).await });
        tokio::time::timeout(Duration::from_secs(8), ready.wait_for(Option::is_some))
            .await
            .unwrap()
            .unwrap();
        task
    }

    async fn test_check(&self, store: &EngramStore, key: Key) -> Decision {
        self.use_test_connection(&self.lane);
        self.lane.check(store, Path::new("unused"), &[key]).await[0]
    }

    fn use_test_connection(&self, runtime: &Runtime) {
        let ready = self.lane.ready.borrow().clone().unwrap();
        let own = self.hub.box_id().unwrap();
        let boxes = [BoxId::parse(A).unwrap(), BoxId::parse(B).unwrap()]
            .into_iter()
            .collect();
        let test = self
            .hub
            .jetstream()
            .map_or(TestHub::Unknown, |js| TestHub::Direct {
                js: Arc::new(js),
                birth: ready.bucket_birth,
                own,
                boxes,
            });
        runtime.set_test_hub(test);
    }

    async fn assert_seeded_for_read(&self, federation: &Federation, key: Key) {
        let admin = federation
            .admin
            .get_stream_no_info(ENGRAM_DELETIONS_STREAM)
            .await
            .unwrap();
        for id in [A, B] {
            let subject = format!("$KV.{ENGRAM_DELETIONS_BUCKET}.s.{id}");
            assert!(
                admin
                    .get_last_raw_message_by_subject(&subject)
                    .await
                    .is_ok(),
                "seed mark {subject} not recorded on the hub"
            );
        }
        let js = self.hub.jetstream().unwrap();
        let (_, birth, intact) = bucket(&js).await.expect("read bucket status");
        assert!(intact, "the two seed writes leave no revision gap");
        assert_eq!(
            birth,
            self.lane.ready.borrow().as_ref().unwrap().bucket_birth
        );
        let leader = js
            .get_stream_no_info(ENGRAM_DELETIONS_STREAM)
            .await
            .unwrap();
        for box_id in [A, B] {
            let subject = format!("$KV.{ENGRAM_DELETIONS_BUCKET}.s.{box_id}");
            let entry = leader
                .get_last_raw_message_by_subject(&subject)
                .await
                .unwrap_or_else(|error| {
                    panic!("seed mark {subject} absent via module grant: {error:?}")
                });
            assert!(is_seed_marker(&entry), "unexpected seed format: {entry:?}");
        }
        let subject = format!("$KV.{ENGRAM_DELETIONS_BUCKET}.{}", delete_name(key));
        let missing = leader
            .get_last_raw_message_by_subject(&subject)
            .await
            .unwrap_err();
        assert_eq!(
            missing.kind(),
            LastRawMessageErrorKind::NoMessageFound,
            "{missing:?}"
        );
    }
}

async fn wait_for(mut condition: impl FnMut() -> bool) {
    tokio::time::timeout(Duration::from_secs(8), async {
        while !condition() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn fragment_hub_tests_offline_peer_and_watch_disconnect_catch_up_after_restart() {
    let mut hub = Federation::launch().await;
    create_bucket(&hub).await;
    let stores = ScratchDir::new("fragment-peer-restart");
    let (a, b) = (temporary_store(&stores, "a"), temporary_store(&stores, "b"));
    let (first, second) = (
        Computer::connect(&hub, A, &"11".repeat(32)).await,
        Computer::connect(&hub, B, &"11".repeat(32)).await,
    );
    let scope = [3; 16];
    let key = engram_store::fragments::deletion_key("harness", scope, "one");
    let (one, two) = (first.start(&a).await, second.start(&b).await);
    second.assert_seeded_for_read(&hub, key).await;
    assert_eq!(second.test_check(&b, key).await, Decision::Allowed);

    // Both watches lose their leaf. A restart of the writer owes the delete
    // before it re-advertises that it has seeded; B comes back later.
    hub.kill_leaf();
    tokio::time::timeout(Duration::from_secs(10), one)
        .await
        .unwrap()
        .unwrap();
    tokio::time::timeout(Duration::from_secs(10), two)
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        second.test_check(&b, key).await,
        Decision::Unknown
    ));
    a.delete_fragment_lifetime("harness", scope, "one").unwrap();
    drop(a);
    let a = temporary_store(&stores, "a");
    assert_eq!(a.fragment_deletion_keys(true, None).unwrap(), [key]);
    hub.start_leaf().await;
    let first = Computer::connect(&hub, A, &"11".repeat(32)).await;
    let one = first.start(&a).await;
    assert!(a.fragment_deletion_keys(true, None).unwrap().is_empty());
    let second = Computer::connect(&hub, B, &"11".repeat(32)).await;
    let two = second.start(&b).await;
    assert!(matches!(
        second.test_check(&b, key).await,
        Decision::Deleted
    ));
    assert!(b.knows_fragment_deletion(key).unwrap());
    one.abort();
    two.abort();
}

#[tokio::test]
async fn fragment_hub_tests_replacement_needs_every_seed_and_reset_reseeds() {
    let old = Federation::launch().await;
    create_bucket(&old).await;
    let stores = ScratchDir::new("fragment-hub-replacement");
    let (a, b) = (temporary_store(&stores, "a"), temporary_store(&stores, "b"));
    let first = Computer::connect(&old, A, &"11".repeat(32)).await;
    let key = engram_store::fragments::deletion_key("harness", [4; 16], "one");
    a.delete_fragment_lifetime("harness", [4; 16], "one")
        .unwrap();
    let one = first.start(&a).await;
    one.abort();
    assert!(a.fragment_deletion_keys(true, None).unwrap().is_empty());
    drop(first);
    drop(old);

    let new = Federation::launch().await;
    create_bucket(&new).await;
    let second = Computer::connect(&new, B, &"22".repeat(32)).await;
    let two = second.start(&b).await;
    assert!(matches!(
        second.test_check(&b, key).await,
        Decision::Unknown
    ));
    let first = Computer::connect(&new, A, &"22".repeat(32)).await;
    let one = first.start(&a).await;
    assert_eq!(
        a.fragment_seeded_hub().unwrap().as_deref(),
        Some("22".repeat(32).as_str())
    );
    wait_for(|| b.knows_fragment_deletion(key).unwrap()).await;
    assert!(matches!(
        second.test_check(&b, key).await,
        Decision::Deleted
    ));
    new.admin
        .delete_stream(
            engram_deletions_bucket(HubKind::SelfHosted)
                .backing_stream
                .stream
                .name,
        )
        .await
        .unwrap();
    create_bucket(&new).await;
    let unknown = [9; 32];
    assert!(matches!(
        second.test_check(&b, unknown).await,
        Decision::Unknown
    ));
    // A replacement may be noticed by a watch or by its connection ending.
    tokio::time::timeout(Duration::from_secs(12), one)
        .await
        .unwrap()
        .unwrap();
    tokio::time::timeout(Duration::from_secs(12), two)
        .await
        .unwrap()
        .unwrap();
    let first = Computer::connect(&new, A, &"22".repeat(32)).await;
    let one = first.start(&a).await;
    let jet = first.hub.jetstream().unwrap();
    assert!(bucket(&jet)
        .await
        .unwrap()
        .0
        .entry(delete_name(key))
        .await
        .unwrap()
        .is_some());
    one.abort();
}

#[tokio::test]
async fn fragment_hub_tests_a_remote_deletion_stops_the_next_door_page() {
    use crate::session_door::{
        fragment_fixture::{call, seed_move, MODULE, MOVE, SESSION},
        tests::local_fixture,
        Binding,
    };
    let hub = Federation::launch().await;
    create_bucket(&hub).await;
    let stores = ScratchDir::new("fragment-deletion-between-pages");
    let a = temporary_store(&stores, "a");
    let (dir, state) = local_fixture();
    let state = Arc::new(state);
    let b = state.store.as_ref().unwrap();
    state.session_routes.lock().unwrap().insert(
        1,
        Binding {
            epoch: 1,
            scoped: false,
            principal: Some(subc_protocol::Principal::Reserved {
                module_id: MODULE.into(),
            }),
        },
    );
    let (first, second) = (
        Computer::connect(&hub, A, &"11".repeat(32)).await,
        Computer::connect(&hub, B, &"11".repeat(32)).await,
    );
    let (one, two) = (first.start(&a).await, second.start(b).await);
    second.use_test_connection(&state.fragment_deletions);
    let session = crate::hex16(&SESSION);
    let part = crate::hex16(&MOVE);
    assert_eq!(
        call(
            &state,
            1,
            "session.fragment_bind",
            json!({"sessionRef":session,"lifetime":"chat","header":{},"alive_since_ms":100})
        )
        .await["result"]["accepted"],
        true
    );
    seed_move(&rusqlite::Connection::open(dir.0.join("store.db")).unwrap());
    let read = |start| {
        call(
            &state,
            1,
            "session.fragment_read",
            json!({"sessionRef":session,"part":part,"start":start,"limit":3}),
        )
    };
    let key = engram_store::fragments::deletion_key(MODULE, SESSION, "chat");
    second.assert_seeded_for_read(&hub, key).await;
    let page = read(0).await;
    assert_eq!(page["result"]["bytes"], "616263", "{page}");
    // A receiver can ask before its watch has processed the new key. The
    // page check must learn the deletion directly from the hub in that case.
    two.abort();
    assert!(two.await.unwrap_err().is_cancelled());
    a.delete_fragment_lifetime(MODULE, SESSION, "chat").unwrap();
    first.lane.has_work();
    let leader = hub
        .admin
        .get_stream_no_info(ENGRAM_DELETIONS_STREAM)
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(8), async {
        while leader_entry(&leader, delete_name(key))
            .await
            .flatten()
            .is_none()
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
    assert!(!b.knows_fragment_deletion(key).unwrap());
    assert_eq!(read(3).await["code"], "fragment_gone");
    assert!(b.knows_fragment_deletion(key).unwrap());
    one.abort();
}

#[tokio::test]
async fn fragment_hub_tests_snapshot_reconnect_has_zero_writes() {
    let federation = Federation::launch().await;
    create_bucket(&federation).await;
    let stores = ScratchDir::new("fragment-seed-counts");
    let (a, b) = (temporary_store(&stores, "a"), temporary_store(&stores, "b"));
    let scope = [2; 16];
    let key = engram_store::fragments::deletion_key("harness", scope, "one");
    let keys = std::iter::once(key)
        .chain((0_u16..256).map(|id| {
            let mut key = [0; 32];
            key[..2].copy_from_slice(&id.to_le_bytes());
            key
        }))
        .collect::<Vec<_>>();
    assert_eq!(a.remember_fragment_deletions(&keys).unwrap(), 257);
    let hub_id = "11".repeat(32);
    let first = Computer::connect(&federation, A, &hub_id).await;
    let one = first.start(&a).await;
    assert_eq!(first.lane.seed_counts.lock().unwrap().attempts, 258);
    let second = Computer::connect(&federation, B, &hub_id).await;
    let two = second.start(&b).await;
    {
        let seed = second.lane.seed_counts.lock().unwrap();
        assert_eq!(
            (
                seed.attempts,
                seed.imported,
                seed.import_batches,
                seed.cleared
            ),
            (1, 257, 3, 0)
        );
    }
    one.abort();
    two.abort();
    assert!(one.await.unwrap_err().is_cancelled());
    assert!(two.await.unwrap_err().is_cancelled());

    let opened = rusqlite::Connection::open(stores.path().join("b.db")).unwrap();
    let db_version = || {
        opened
            .query_row("PRAGMA data_version", [], |row| row.get::<_, i64>(0))
            .unwrap()
    };
    let before = db_version();
    let revision = || async {
        federation
            .admin
            .get_stream(ENGRAM_DELETIONS_STREAM)
            .await
            .unwrap()
            .cached_info()
            .state
            .last_sequence
    };
    assert_eq!(revision().await, 259);
    let second = Computer::connect(&federation, B, &hub_id).await;
    let two = second.start(&b).await;
    {
        let seed = second.lane.seed_counts.lock().unwrap();
        assert_eq!(
            (seed.attempts, seed.imported, seed.cleared, seed.hub_saved),
            (0, 0, 0, false)
        );
    }
    assert_eq!(db_version(), before);
    assert_eq!(revision().await, 259);
    two.abort();
    assert!(two.await.unwrap_err().is_cancelled());

    // A repeat may still have been queued while the computer was offline.
    // The existing snapshot acknowledges it without a second hub publish.
    b.delete_fragment_lifetime("harness", scope, "one").unwrap();
    let second = Computer::connect(&federation, B, &hub_id).await;
    let two = second.start(&b).await;
    {
        let seed = second.lane.seed_counts.lock().unwrap();
        assert_eq!(
            (seed.attempts, seed.imported, seed.cleared, seed.hub_saved),
            (0, 0, 1, false)
        );
    }
    assert!(b.fragment_deletion_keys(true, None).unwrap().is_empty());
    assert_eq!(revision().await, 259);
    eprintln!("257 keys: initial writer 258 publishes, first peer 1 publish/257 key inserts in 3 transactions, unchanged reconnect 0 publishes/0 local writes, queued repeat 0 publishes/1 owed clear");
    two.abort();
}
