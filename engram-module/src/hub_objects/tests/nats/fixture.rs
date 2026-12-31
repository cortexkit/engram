use std::{
    ffi::OsString,
    fs,
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};

use async_nats::{jetstream, Client, ConnectOptions, Event};
use cortexkit_bus_naming::federation::{hub_module_grant, module_deliver_prefix, BoxId, HubFile};
use cortexkit_test_support::ScratchDir;
use futures_util::StreamExt;
use serde_json::{json, Value};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::mpsc,
};

use super::{jwt::Operator, PACK};
use crate::hub_objects::nats::NatsHubObjects;

const VERSION: &str = "nats-server: v2.15.3";

pub(crate) struct Federation {
    leaf: Option<Server>,
    _hub: Server,
    executable: OsString,
    leaf_config: String,
    operator: Operator,
    leaf_addr: String,
    responder: Option<Responder>,
    pub(crate) admin: jetstream::Context,
}

impl Federation {
    /// A hub that answers release requests.
    pub(crate) async fn launch() -> Self {
        Self::launch_with_leaf_max_payload(1024 * 1024).await
    }

    pub(crate) async fn launch_with_leaf_max_payload(max_payload: usize) -> Self {
        let mut federation = Self::launch_without_responder(max_payload).await;
        federation.start_responder().await;
        federation
    }

    /// A hub where nothing answers a release until `start_responder`.
    pub(crate) async fn launch_without_responder(max_payload: usize) -> Self {
        engram_module::install_tls_provider();
        let executable =
            std::env::var_os("ENGRAM_NATS_SERVER").unwrap_or_else(|| "nats-server".into());
        let version = Command::new(&executable)
            .arg("-v")
            .output()
            .expect("nats-server 2.15.3 is required; set ENGRAM_NATS_SERVER to its path");
        assert!(
            version.status.success(),
            "nats-server -v failed: {version:?}"
        );
        assert_eq!(String::from_utf8(version.stdout).unwrap().trim(), VERSION);

        let operator = Operator::new();
        assert_pinned_grant();
        // A fixed file-store limit: left unset, nats-server reserves 75% of
        // free disk, and the 4 GiB cut stream then fails to create on a CI
        // runner whose disk is mostly build output ("insufficient storage
        // resources available"). The tests write only a few megabytes.
        let hub = Server::spawn(
            &executable,
            &format!(
                r#"
                {}
                listen: "127.0.0.1:-1"
                jetstream {{ domain: hub, max_file_store: 8GB }}
                leafnodes {{ listen: "127.0.0.1:-1" }}
                "#,
                operator.config,
            ),
        )
        .await;
        // The ports file does not list leaf listeners. The hub logs the bound
        // address before writing that file, so no reserved test port is needed.
        let hub_log = fs::read_to_string(hub.log_path()).unwrap();
        let leaf_authority = hub_log
            .lines()
            .find_map(|line| line.split_once("Listening for leafnode connections on "))
            .map(|(_, address)| address)
            .expect("hub leaf address");
        let remote_creds = hub.root.path().join("federation.creds");
        fs::write(&remote_creds, operator.user(json!({}))).unwrap();
        let leaf_config = format!(
            r#"
            {}
            listen: "127.0.0.1:-1"
            max_payload: {max_payload}
            leafnodes {{ remotes: [ {{ url: "nats-leaf://{leaf_authority}", account: "{}", credentials: {} }} ] }}
            "#,
            operator.config,
            operator.account_id(),
            json!(remote_creds),
        );
        let admin = ConnectOptions::with_credentials(&operator.user(json!({})))
            .unwrap()
            .connect(&hub.addr)
            .await
            .unwrap();
        let mut federation = Self {
            leaf: None,
            _hub: hub,
            executable,
            leaf_config,
            operator,
            leaf_addr: String::new(),
            responder: None,
            admin: jetstream::with_domain(admin, "hub"),
        };
        federation.start_leaf().await;
        federation
    }

    pub(crate) async fn start_leaf(&mut self) {
        assert!(self.leaf.is_none());
        let leaf = Server::spawn(&self.executable, &self.leaf_config).await;
        self.leaf_addr.clone_from(&leaf.addr);
        self.leaf = Some(leaf);
        if self.responder.is_some() {
            self.wait_for_responder().await;
        }
    }

    pub(crate) async fn start_responder(&mut self) {
        let client = self.admin.client();
        let requests = client.subscribe("hubcuts.release.>").await.unwrap();
        client.flush().await.unwrap();
        let drop_next_answer = Arc::new(AtomicBool::new(false));
        self.responder = Some(Responder {
            task: tokio::spawn(answer_releases(
                self.admin.clone(),
                requests,
                Arc::clone(&drop_next_answer),
            )),
            drop_next_answer,
        });
        self.wait_for_responder().await;
    }

    /// Let the hub remove the next file without telling the computer that
    /// asked.
    pub(crate) fn drop_next_release_answer(&self) {
        let responder = self.responder.as_ref().unwrap();
        responder.drop_next_answer.store(true, Ordering::Relaxed);
    }

    /// The responder's interest must reach the leaf before a computer asks.
    async fn wait_for_responder(&self) {
        let client = ConnectOptions::with_credentials(&self.operator.user(json!({})))
            .unwrap()
            .connect(&self.leaf_addr)
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(10), async {
            // An unanswered probe and a malformed subject change nothing.
            while !matches!(
                tokio::time::timeout(
                    Duration::from_millis(250),
                    client.request("hubcuts.release.probe", "".into())
                )
                .await,
                Ok(Ok(_))
            ) {
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("the release responder did not become reachable through the leaf");
    }

    pub(crate) fn kill_leaf(&mut self) {
        let mut leaf = self.leaf.take().unwrap();
        leaf.child.kill().unwrap();
        assert!(!leaf.child.wait().unwrap().success());
    }

    pub(crate) async fn engram(
        &self,
        box_id: [u8; 16],
    ) -> (Client, mpsc::UnboundedReceiver<Event>) {
        self.engram_at(box_id, &self.leaf_addr).await
    }

    /// The product's hub connection, as this computer.
    pub(crate) async fn hub(&self, box_id: [u8; 16]) -> NatsHubObjects {
        NatsHubObjects::direct(self.engram(box_id).await.0, box_id)
    }

    pub(crate) fn fragment_credentials(&self, box_id: &BoxId, inbox: String) -> (String, String) {
        (
            self.leaf_addr.clone(),
            self.engram_creds_for_inbox(box_id, Some(inbox)),
        )
    }

    /// Connect engram to the leaf through a local proxy that paces
    /// engram-to-leaf bytes at `bits_per_second`, like a slow uplink between a
    /// computer and its hub. Replies from the leaf are not limited.
    pub(crate) async fn engram_over_uplink(
        &self,
        box_id: [u8; 16],
        bits_per_second: u64,
    ) -> Client {
        let upstream = self.leaf_addr.trim_start_matches("nats://").to_owned();
        let proxy = limited_uplink(upstream, bits_per_second).await;
        self.engram_at(box_id, &proxy).await.0
    }

    fn engram_creds(&self, box_id: &BoxId) -> String {
        self.engram_creds_for_inbox(box_id, None)
    }

    fn engram_creds_for_inbox(&self, box_id: &BoxId, inbox: Option<String>) -> String {
        let grant = hub_module_grant(box_id, "engram").unwrap();
        let subscribe = inbox.map_or_else(
            || grant.subscribe.clone(),
            |prefix| vec![format!("{prefix}.>")],
        );
        let denies_for = |operation| {
            grant
                .denies
                .iter()
                .filter(|deny| deny.operation.as_str() == operation)
                .map(|deny| &deny.subject)
                .collect::<Vec<_>>()
        };
        self.operator.user(json!({
            "pub": {"allow": grant.publish, "deny": denies_for("publish")},
            "sub": {"allow": subscribe, "deny": denies_for("subscribe")},
        }))
    }

    async fn engram_at(
        &self,
        box_id: [u8; 16],
        addr: &str,
    ) -> (Client, mpsc::UnboundedReceiver<Event>) {
        let box_id = BoxId::parse(&crate::hex16(&box_id)).unwrap();
        let (tx, rx) = mpsc::unbounded_channel();
        let engram = ConnectOptions::with_credentials(&self.engram_creds(&box_id))
            .unwrap()
            .custom_inbox_prefix(module_deliver_prefix(&box_id, "engram").unwrap())
            .request_timeout(Some(Duration::from_secs(2)))
            .event_callback(move |event| {
                let tx = tx.clone();
                async move {
                    let _ = tx.send(event);
                }
            })
            .connect(addr)
            .await
            .unwrap();
        // A JetStream response proves that the leaf account can reach the hub.
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                if matches!(
                    tokio::time::timeout(
                        Duration::from_millis(100),
                        engram.request("$JS.hub.API.STREAM.INFO.OBJ_cuts", "".into())
                    )
                    .await,
                    Ok(Ok(_))
                ) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        })
        .await
        .expect("federation leaf did not route the granted JetStream request");
        (engram, rx)
    }
}

fn assert_pinned_grant() {
    let fixture = crate::hub_test_vectors::json(PACK, "hub-module-grants.json");
    let box_id = BoxId::parse(fixture["box_id"].as_str().unwrap()).unwrap();
    let grant = hub_module_grant(&box_id, "engram").unwrap();
    let denies: Vec<_> = grant
        .denies
        .iter()
        .map(|deny| json!({"operation": deny.operation.as_str(), "subject": deny.subject}))
        .collect();
    // The pinned vector predates the deletion bucket and the removal of the
    // stream-wide consumer delete grant, which could delete others' watches.
    // Compare the other permissions without granting that subject back.
    let removed = "$JS.hub.API.CONSUMER.DELETE.OBJ_cuts.>";
    let old = &fixture["grants"]["engram"];
    let old_publish: Vec<_> = old["publish"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|value| value.as_str() != Some(removed))
        .collect();
    assert!(!grant.publish.iter().any(|subject| subject == removed));
    let unchanged = |subject: &String| !subject.to_ascii_lowercase().contains("engram-deletions");
    assert_eq!(
        json!({"publish":old_publish,"subscribe":old["subscribe"],"denies":old["denies"]}),
        json!({"publish": grant.publish.iter().filter(|s| unchanged(s)).collect::<Vec<_>>(),
               "subscribe": grant.subscribe.iter().filter(|s| unchanged(s)).collect::<Vec<_>>(), "denies": denies})
    );
}

struct Responder {
    task: tokio::task::JoinHandle<()>,
    drop_next_answer: Arc<AtomicBool>,
}

impl Drop for Responder {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Stands in for the hub's message bus, which alone may remove files.
async fn answer_releases(
    admin: jetstream::Context,
    mut requests: async_nats::Subscriber,
    drop_next_answer: Arc<AtomicBool>,
) {
    while let Some(request) = requests.next().await {
        let answer = match HubFile::parse_release(&request.subject) {
            Err(error) => {
                json!({"error":{"code":"invalid_release","message":error.to_string()}})
            }
            Ok((file, _)) if remove(&admin, &file).await => json!({"released":true}),
            Ok(_) => json!({"error":{"code":"release_failed","message":"not removed"}}),
        };
        let valid = answer["error"]["code"] != "invalid_release";
        if valid && drop_next_answer.swap(false, Ordering::Relaxed) {
            continue;
        }
        if let Some(reply) = request.reply {
            let answer = answer.to_string().into();
            let _ = admin.client().publish(reply, answer).await;
        }
    }
}

async fn remove(admin: &jetstream::Context, file: &HubFile) -> bool {
    let stream = admin.get_stream_no_info("OBJ_cuts").await.unwrap();
    for subject in [file.content_subject(), file.description_subject()] {
        let purge = stream.purge().filter(subject);
        if !matches!(purge.await, Ok(purged) if purged.success) {
            return false;
        }
    }
    true
}

/// Forward every connection to `upstream`, sleeping after each piece sent
/// upstream for as long as that piece would take at `bits_per_second`.
async fn limited_uplink(upstream: String, bits_per_second: u64) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((client, _)) = listener.accept().await {
            let upstream = upstream.clone();
            tokio::spawn(async move {
                let Ok(server) = tokio::net::TcpStream::connect(&upstream).await else {
                    return;
                };
                let (mut client_read, mut client_write) = client.into_split();
                let (mut server_read, mut server_write) = server.into_split();
                tokio::spawn(async move {
                    let _ = tokio::io::copy(&mut server_read, &mut client_write).await;
                });
                let mut piece = vec![0; 16 * 1024];
                loop {
                    let len = match client_read.read(&mut piece).await {
                        Ok(0) | Err(_) => return,
                        Ok(len) => len,
                    };
                    if server_write.write_all(&piece[..len]).await.is_err() {
                        return;
                    }
                    let bits = (len * 8) as f64;
                    tokio::time::sleep(Duration::from_secs_f64(bits / bits_per_second as f64))
                        .await;
                }
            });
        }
    });
    format!("nats://{addr}")
}

struct Server {
    child: Child,
    root: ScratchDir,
    addr: String,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if std::thread::panicking() {
            eprintln!(
                "{}",
                fs::read_to_string(self.log_path()).unwrap_or_default()
            );
        }
    }
}

impl Server {
    fn log_path(&self) -> PathBuf {
        self.root.path().join("server.log")
    }

    async fn spawn(executable: &OsString, config: &str) -> Self {
        let root = ScratchDir::new("engram-nats-objects");
        let config_path = root.path().join("server.conf");
        fs::write(&config_path, config).unwrap();
        let child = Command::new(executable)
            .arg("-c")
            .arg(&config_path)
            .arg("-sd")
            .arg(root.path().join("jetstream"))
            .arg("--ports_file_dir")
            .arg(root.path())
            .arg("-l")
            .arg(root.path().join("server.log"))
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn the pinned nats-server");
        let mut server = Self {
            child,
            root,
            addr: String::new(),
        };
        server.addr = tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                for entry in fs::read_dir(server.root.path()).unwrap() {
                    let path = entry.unwrap().path();
                    if path
                        .extension()
                        .is_some_and(|extension| extension == "ports")
                    {
                        if let Ok(ports) = serde_json::from_slice::<Value>(&fs::read(path).unwrap())
                        {
                            if let Some(addr) = ports["nats"][0].as_str() {
                                return addr.to_owned();
                            }
                        }
                    }
                }
                if let Some(status) = server.child.try_wait().unwrap() {
                    let stderr =
                        std::io::read_to_string(server.child.stderr.take().unwrap()).unwrap();
                    panic!("nats-server exited ({status}): {stderr}");
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("NATS did not publish its test listen address");
        server
    }
}
