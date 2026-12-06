use std::{
    ffi::OsString,
    fs,
    path::PathBuf,
    process::{Child, Command, Stdio},
    time::Duration,
};

use async_nats::{jetstream, Client, ConnectOptions, Event};
use cortexkit_bus_naming::federation::{hub_module_grant, module_deliver_prefix, BoxId};
use cortexkit_test_support::ScratchDir;
use serde_json::{json, Value};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::mpsc,
};

use super::{jwt::Operator, PACK};

const VERSION: &str = "nats-server: v2.15.3";

pub(crate) struct Federation {
    leaf: Option<Server>,
    _hub: Server,
    executable: OsString,
    leaf_config: String,
    engram_creds: String,
    inbox_prefix: String,
    leaf_addr: String,
    pub(crate) admin: jetstream::Context,
}

impl Federation {
    pub(crate) async fn launch() -> Self {
        Self::launch_with_leaf_max_payload(1024 * 1024).await
    }

    pub(crate) async fn launch_with_leaf_max_payload(max_payload: usize) -> Self {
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
        let fixture = crate::hub_test_vectors::json(PACK, "hub-module-grants.json");
        let box_id = BoxId::parse(fixture["box_id"].as_str().unwrap()).unwrap();
        let grant = hub_module_grant(&box_id, "engram").unwrap();
        let denies: Vec<_> = grant
            .denies
            .iter()
            .map(|deny| json!({"operation": deny.operation.as_str(), "subject": deny.subject}))
            .collect();
        assert_eq!(
            fixture["grants"]["engram"],
            json!({"publish": grant.publish, "subscribe": grant.subscribe, "denies": denies})
        );
        let denies_for = |operation| {
            grant
                .denies
                .iter()
                .filter(|deny| deny.operation.as_str() == operation)
                .map(|deny| &deny.subject)
                .collect::<Vec<_>>()
        };
        let engram_creds = operator.user(json!({
            "pub": {"allow": grant.publish, "deny": denies_for("publish")},
            "sub": {"allow": grant.subscribe, "deny": denies_for("subscribe")},
        }));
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
            engram_creds,
            inbox_prefix: module_deliver_prefix(&box_id, "engram").unwrap(),
            leaf_addr: String::new(),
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
    }

    pub(crate) fn kill_leaf(&mut self) {
        let mut leaf = self.leaf.take().unwrap();
        leaf.child.kill().unwrap();
        assert!(!leaf.child.wait().unwrap().success());
    }

    pub(crate) async fn engram(&self) -> (Client, mpsc::UnboundedReceiver<Event>) {
        self.engram_at(&self.leaf_addr).await
    }

    /// Connect engram to the leaf through a local proxy that paces
    /// engram-to-leaf bytes at `bits_per_second`, like a slow uplink between a
    /// computer and its hub. Replies from the leaf are not limited.
    pub(crate) async fn engram_over_uplink(&self, bits_per_second: u64) -> Client {
        let upstream = self.leaf_addr.trim_start_matches("nats://").to_owned();
        let proxy = limited_uplink(upstream, bits_per_second).await;
        self.engram_at(&proxy).await.0
    }

    async fn engram_at(&self, addr: &str) -> (Client, mpsc::UnboundedReceiver<Event>) {
        let (tx, rx) = mpsc::unbounded_channel();
        let engram = ConnectOptions::with_credentials(&self.engram_creds)
            .unwrap()
            .custom_inbox_prefix(&self.inbox_prefix)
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
