//! Three computers of one person, each with its own daemon, vault and Engram.
//! They share a real local Worker. Connected Devices between them and Approvals
//! are scripted, so a test can turn a computer off or let it answer like an
//! older version.

use super::*;
use crate::support::{ModuleProcess, TestDaemon};
use engram_core::enrollment::refresh;
use std::{ops::AsyncFnOnce, sync::atomic::AtomicUsize};

const C: &str = "55555555555555555555555555555555";
pub(super) const ACCOUNT: [u8; 16] = [0x6b; 16];

/// How a computer answers the others through Connected Devices.
#[derive(Clone, Copy, PartialEq)]
pub(super) enum Peer {
    On,
    Off,
    /// It knows how to let a computer join, but not how to hand over keys.
    Old,
}

pub(super) struct Computer {
    pub id: &'static str,
    pub name: &'static str,
    pub daemon: TestDaemon,
    module: Option<ModuleProcess>,
    direct: (TcpStream, (u16, u32)),
    app: (TcpStream, (u16, u32)),
    corr: u64,
    pub cards: Arc<Mutex<Cards>>,
    pub peer: Arc<Mutex<Peer>>,
    /// How many requests to join went out from here.
    asked: Arc<AtomicUsize>,
    files: std::path::PathBuf,
    _providers: Vec<provider::Provider>,
    projects: tokio::task::JoinHandle<()>,
}

impl Drop for Computer {
    fn drop(&mut self) {
        self.projects.abort();
    }
}

/// What Connected Devices on one computer says about another. The person
/// compared codes for Laptop on Desk and for Mini on Laptop. Laptop then
/// introduced Desk and Mini to each other.
fn paired_row(here: &str, id: &str, name: &str) -> Value {
    let introduced = here != B && id != B;
    let mut row = computer(id, name, !introduced, true);
    if introduced {
        row["introduced_by"] = json!({"fingerprint": fingerprint(B), "name": "Laptop"});
    }
    row
}

/// The scope under which `from` calls another computer.
fn scope(from: &str) -> String {
    format!("from-{}", &from[..4])
}

impl Computer {
    async fn start(
        id: &'static str,
        daemon: TestDaemon,
        all: &[(
            &'static str,
            &'static str,
            Arc<Mutex<Peer>>,
            std::path::PathBuf,
        )],
    ) -> Self {
        let (_, name, peer, _) = all.iter().find(|row| row.0 == id).unwrap().clone();
        let others: Vec<_> = all.iter().filter(|row| row.0 != id).cloned().collect();
        let mut scopes: Vec<_> = others
            .iter()
            .map(|(other, ..)| stamp(&scope(other), "computer", other))
            .collect();
        scopes.push(stamp("app", "app", others[0].0));
        let connection = daemon.connection_file_path.clone();
        let mut providers = vec![
            provider::serve(
                &connection,
                "callosum",
                Some(CALLER_NONCE),
                &["scope-federated/v1"],
                &[("callosum.computers_read", Query)],
                scopes,
                {
                    let others = others.clone();
                    move |_| {
                        let rows: Vec<_> = others
                            .iter()
                            .map(|(other, name, peer, _)| {
                                let mut row = paired_row(id, other, name);
                                row["connected"] = json!(*peer.lock().unwrap() != Peer::Off);
                                row
                            })
                            .collect();
                        std::future::ready((
                            FrameType::Response,
                            json!({"self": computer(id, name, true, true), "computers": rows}),
                        ))
                    }
                },
            )
            .await,
        ];
        let cards = Arc::new(Mutex::new(Cards::default()));
        providers.push(
            provider::serve(
                &connection,
                "cingulate",
                None,
                &["card-requester-engram/v1"],
                &[
                    ("consent.request", Mutate),
                    ("consent.get", Query),
                    ("consent.answers", Query),
                    ("consent.ack", Mutate),
                    ("consent.withdraw", Mutate),
                ],
                Vec::new(),
                {
                    let cards = cards.clone();
                    move |body| std::future::ready(cards.lock().unwrap().handle(body))
                },
            )
            .await,
        );
        let asked = Arc::new(AtomicUsize::new(0));
        for (other, _, peer, path) in others {
            let asked = asked.clone();
            let relay = move |request: Value| {
                let (path, peer) = (path.clone(), *peer.lock().unwrap());
                if request["params"].get("requestBlob").is_some() {
                    asked.fetch_add(1, Ordering::SeqCst);
                }
                async move {
                    if peer == Peer::Off {
                        return provider::refuse("fed_peer_away");
                    }
                    if peer == Peer::Old && request["params"].get("refreshBlob").is_some() {
                        return provider::refuse("invalid_request");
                    }
                    let Ok((mut stream, route)) = peer_route(&path, &scope(id)).await else {
                        return provider::refuse("fed_peer_away");
                    };
                    call(
                        &mut stream,
                        route,
                        2,
                        request["method"].as_str().unwrap(),
                        request["params"].clone(),
                    )
                    .await
                }
            };
            providers.push(
                provider::serve(
                    &connection,
                    &format!("fed:{}:engram", fingerprint(other)),
                    None,
                    &[],
                    &[(REQUEST, Mutate), (STATUS, Query)],
                    Vec::new(),
                    relay,
                )
                .await,
            );
        }
        let files = daemon.temp_dir.join("workspace");
        std::fs::create_dir_all(&files).unwrap();
        std::fs::write(files.join(".engram"), "notes.txt\n").unwrap();
        std::fs::write(
            files.join("notes.txt"),
            format!("The first notes of {name}."),
        )
        .unwrap();
        let projects = project_catalog(
            &connection,
            json!({"projects":[{"projectId":"workspace","rootRecords":[{"root":files,"identity":"bound"}]}]}),
        )
        .await;
        let (daemon, module, stream, route) = support::open_route_on(daemon).await;
        let app = peer_route(&connection, "app").await.unwrap();
        Self {
            id,
            name,
            daemon,
            module: Some(module),
            direct: (stream, route),
            app,
            corr: 100,
            cards,
            peer,
            asked,
            files,
            _providers: providers,
            projects,
        }
    }

    /// The person signs in to this account.
    pub fn sign_in(&self, account: [u8; 16]) {
        let mut vault = self.daemon.vault.state();
        vault.backup_tokens.as_mut().unwrap().account = engram_core::ulid::encode(account);
    }

    pub fn set(&self, peer: Peer) {
        *self.peer.lock().unwrap() = peer;
    }

    /// Kill Engram without a warning and start it again.
    pub async fn restart(&mut self) {
        let (module, stream, route) =
            support::crash_and_restart_engram_route(&self.daemon, self.module.take().unwrap())
                .await;
        self.module = Some(module);
        self.direct = (stream, route);
        self.app = peer_route(&self.daemon.connection_file_path, "app")
            .await
            .unwrap();
    }

    pub async fn call(&mut self, method: &str, params: Value) -> Value {
        self.corr += 1;
        cloud_v2::rpc(&mut self.direct.0, self.direct.1, self.corr, method, params).await["result"]
            .take()
    }

    /// The reply or the refusal.
    pub async fn try_call(&mut self, method: &str, params: Value) -> (FrameType, Value) {
        self.corr += 1;
        call(&mut self.direct.0, self.direct.1, self.corr, method, params).await
    }

    pub async fn refused(&mut self, method: &str, params: Value) -> Value {
        self.corr += 1;
        cloud_v2::rpc_error(&mut self.direct.0, self.direct.1, self.corr, method, params).await
    }

    pub async fn app(&mut self, method: &str, params: Value) -> (FrameType, Value) {
        self.corr += 1;
        call(&mut self.app.0, self.app.1, self.corr, method, params).await
    }

    pub async fn overview_until(&mut self, wanted: impl Fn(&Value) -> bool) -> Value {
        wait_overview(&mut self.app.0, self.app.1, &mut self.corr, wanted).await
    }

    async fn overview_until_for(
        &mut self,
        phase: impl std::fmt::Display,
        wanted: impl Fn(&Value) -> bool,
    ) -> Value {
        wait_overview_for(&mut self.app.0, self.app.1, &mut self.corr, phase, wanted).await
    }

    pub async fn write_and_back_up(&mut self, text: &str) -> Value {
        std::fs::write(self.files.join("notes.txt"), text).unwrap();
        self.call("backup.run", json!({})).await
    }

    pub fn keystore(&self) -> Value {
        cloud_v2::read_keystore(&self.daemon.temp_dir)
    }

    /// Wait until this computer has noted something in its state file.
    async fn keystore_until(&self, wanted: impl Fn(&Value) -> bool) -> Value {
        let deadline = Instant::now() + WAIT;
        loop {
            let keystore = self.keystore();
            if wanted(&keystore) {
                return keystore;
            }
            assert!(Instant::now() < deadline, "it stays {keystore}");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    /// The computers in the account, as far as this one knows.
    fn listed(&self) -> Vec<Value> {
        let keystore = self.keystore();
        let devices = keystore["roster_devices"].as_array().unwrap();
        devices.iter().map(|device| device[1].clone()).collect()
    }

    pub fn pseudonym(&self) -> [u8; 16] {
        cloud_v2::bytes(&self.keystore(), "device_pseudonym")
    }

    /// The vault's backup keys, as Engram stored them.
    pub fn vault_keys(&self) -> Option<Value> {
        let state = self.daemon.vault.state();
        let item = state.items.get("keys")?;
        Some(serde_json::from_slice(&item.value).unwrap())
    }

    pub fn epochs(&self) -> Vec<u64> {
        self.vault_keys().unwrap()["bmks"]
            .as_array()
            .unwrap()
            .iter()
            .map(|key| key[0].as_u64().unwrap())
            .collect()
    }

    /// Restore one of `device`'s backups here and read the notes in it.
    pub async fn restored_notes(&mut self, device: [u8; 16], generation: u64) -> String {
        let target = self.daemon.temp_dir.join(format!("restored-{}", self.corr));
        self.call(
            "restore.run",
            json!({"device": hex(&device), "generation": generation, "targetRoot": target, "confirm": true}),
        )
        .await;
        // The notes and the list that selected them are restored separately.
        let mut files: Vec<_> = std::fs::read_dir(&target)
            .unwrap()
            .map(|entry| std::fs::read_to_string(entry.unwrap().path()).unwrap())
            .collect();
        assert_eq!(files.len(), 2, "{files:?}");
        let list = files
            .iter()
            .position(|file| file == "notes.txt\n")
            .expect("restored project list");
        files.swap_remove(list);
        files.pop().unwrap()
    }
}

pub(super) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Start the three computers. Only the first has backup on.
pub(super) async fn start(url: &str, jwt: &str) -> [Computer; 3] {
    let mut daemons = Vec::new();
    let mut all = Vec::new();
    for (id, name) in [(A, "Desk"), (B, "Laptop"), (C, "Mini")] {
        let supervisor = SupervisorHandle::default();
        supervisor.set_spawn_nonce("callosum", CALLER_NONCE.into());
        supervisor.set_reserved_nonce("callosum", CALLER_NONCE.into());
        let mut daemon = support::start_daemon_for_backup_join(supervisor, id).await;
        daemon.use_dev_cloud(url);
        daemon.use_dev_account("http://127.0.0.1:9");
        daemon.vault.state().backup_tokens = Some(support::stub_vault::BackupTokens {
            account: engram_core::ulid::encode(ACCOUNT),
            read: jwt.into(),
            enable: jwt.into(),
            expires_at_ms: now_ms() + 3_600_000,
        });
        all.push((
            id,
            name,
            Arc::new(Mutex::new(Peer::On)),
            daemon.connection_file_path.clone(),
        ));
        daemons.push((id, daemon));
    }
    let mut computers = Vec::new();
    for (id, daemon) in daemons {
        computers.push(Computer::start(id, daemon, &all).await);
    }
    let mut computers: [Computer; 3] = computers.try_into().ok().unwrap();
    let enrolled = computers[0]
        .call(
            "engram.enroll",
            json!({"accountJwt":jwt,"quotaBytes":64_u64 * 1024 * 1024 * 1024}),
        )
        .await;
    support::assert_vault_enrolled(&json!({"result": enrolled}));
    // The first backup creates the account in the cloud, which needs the sign-in.
    let first = computers[0]
        .call("backup.run", json!({"accountJwt":jwt}))
        .await;
    assert_eq!(first["published"], true, "{first}");
    computers
}

/// `joiner` uses the backups of `approver`, whose person allows it.
pub(super) async fn join(joiner: &mut Computer, approver: &mut Computer, key: &str) {
    approver.cards.lock().unwrap().asker = Some((joiner.id.into(), joiner.name.into()));
    let (ty, started) = joiner
        .app(
            "engram.backup_join",
            json!({"requestKey":key, "computer":approver.id}),
        )
        .await;
    assert_eq!(ty, FrameType::Response, "join refused: {started}");
    joiner
        .overview_until_for("join: waiting for the approval card", |view| {
            view["setup"]["state"] == "waiting_for_person"
        })
        .await;
    approver.cards.lock().unwrap().answer("allow");
    joiner
        .overview_until_for(
            "join: waiting for the first backup after approval",
            |view| view["setup"]["state"] == "on" && view["state"] == "up_to_date",
        )
        .await;
}

/// Run `test` with the three computers and the sign-in token of their account.
fn with_family(test: impl AsyncFnOnce(&mut [Computer; 3], String)) {
    let _kdf = support::kdf();
    let _worker = cloud_v2::serial();
    let Some(wrangler) = cloud_v2::required_runtime() else {
        return;
    };
    let worker = WorkerHarness::start(wrangler, &[]).expect("start local Worker");
    // This client brings its own runtime, so it can't live inside another one.
    let jwt = worker
        .client_for_account(ACCOUNT)
        .unwrap()
        .account_jwt()
        .to_owned();
    let url = worker.base_url();
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(4)
        .build()
        .unwrap()
        .block_on(async {
            // A computer that the callback does not use can still receive peer
            // probes. Keep all of their daemons alive until the callback ends.
            let mut computers = start(&url, &jwt).await;
            test(&mut computers, jwt).await;
        });
}

#[test]
fn a_computer_that_stayed_gets_the_changed_keys_by_itself_on_the_real_local_worker() {
    if support::run_as_ckdev_test() {
        return;
    }
    with_family(async |[a, b, c], _| {
        join(b, a, "laptop").await;
        let ordinary = a.cards.lock().unwrap().facts.take();
        assert_eq!(ordinary[1]["label"], "What it can read");
        join(c, a, "mini").await;
        assert_eq!(
            a.cards.lock().unwrap().facts[1],
            json!({"label": "Paired through", "value": "Laptop"})
        );
        let filed = a.cards.lock().unwrap().filed;
        let laptop = b.pseudonym();
        let second = b.write_and_back_up("Laptop, second").await;
        assert_eq!(second["published"], true, "{second}");

        // Desk runs an older Engram when its person removes Mini.
        a.set(Peer::Old);
        let mini = c.pseudonym();
        let c_key: [u8; 32] = decode_hex(&c.vault_keys().unwrap()["device_seed"]);
        let removed = a
            .call(
                "engram.revoke",
                json!({"devicePseudonym": hex(&mini), "confirm": true}),
            )
            .await;
        assert_eq!(removed["rotation"], "landed", "{removed}");
        assert_eq!(a.epochs(), [0, 1]);

        // Laptop finds out with its next backup.
        let refused = b.refused("backup.run", json!({})).await;
        assert_eq!(refused["code"], "keys_out_of_date", "{refused}");
        let update = b
            .overview_until(|view| {
                view["sentence"]
                    == "This computer needs the new backup keys. Update CortexKit on Desk."
            })
            .await;
        assert_eq!(update["code"], "keys_out_of_date");
        assert_eq!(update["setup"]["state"], "on", "no button");
        a.set(Peer::Off);
        b.overview_until(|view| {
            view["sentence"]
                == "This computer needs the new backup keys. It goes on by itself when Desk is on."
        })
        .await;
        assert_eq!(b.epochs(), [0]);

        // Desk is updated and on again, and nobody does anything on Laptop.
        a.set(Peer::On);
        b.restart().await;
        b.overview_until(|view| view["state"] == "up_to_date").await;
        assert_eq!(b.epochs(), [0, 1]);
        assert_eq!(b.pseudonym(), laptop, "the same computer as before");
        let third = b.write_and_back_up("Laptop, third").await;
        assert_eq!(third["published"], true, "{third}");
        assert_eq!(
            third["generation"].as_u64().unwrap(),
            second["generation"].as_u64().unwrap() + 1,
            "it continues its own series"
        );
        assert_eq!(b.restored_notes(laptop, 2).await, "Laptop, second");
        assert_eq!(a.cards.lock().unwrap().filed, filed, "no card for the keys");

        // Mini proves that it holds its old key, and gets nothing for it.
        assert_eq!(c.epochs(), [0]);
        let head: [u8; 32] = cloud_v2::bytes(&a.keystore(), "control_head");
        let key = ed25519_dalek::SigningKey::from_bytes(&c_key);
        let blob =
            engram_core::jwt::b64url_encode(&refresh::sign_request(ACCOUNT, &key, head, [9; 32]));
        let (mut stream, route) = peer_route(&a.daemon.connection_file_path, &scope(C))
            .await
            .unwrap();
        let (ty, reply) = call(
            &mut stream,
            route,
            2,
            REQUEST,
            json!({"request":"keys", "refreshBlob":blob}),
        )
        .await;
        assert_eq!(ty, FrameType::Error, "{reply}");
        assert_eq!(reply["code"], "not_in_backup");
        c.refused("backup.run", json!({})).await;
        c.overview_until(|view| view["sentence"] == "This computer was removed from your backups.")
            .await;
    });
}

/// The person of `a` removes `b`, and `b` finds out with its next backup.
async fn remove(a: &mut Computer, b: &mut Computer) {
    let removed = a
        .call(
            "engram.revoke",
            json!({"devicePseudonym": hex(&b.pseudonym()), "confirm": true}),
        )
        .await;
    assert_eq!(removed["rotation"], "landed", "{removed}");
    b.refused("backup.run", json!({})).await;
}

#[test]
fn a_removed_computer_gets_back_with_the_button_on_the_real_local_worker() {
    if support::run_as_ckdev_test() {
        return;
    }
    with_family(async |[a, b, _], _| {
        join(b, a, "laptop").await;
        let second = b.write_and_back_up("Laptop, second").await;
        let old = b.pseudonym();
        let old_state = b.keystore();
        remove(a, b).await;
        let shown = b
            .overview_until(|view| view["setup"]["computers"][0]["state"] == "ready")
            .await;
        assert_eq!(shown["state"], "failing");
        assert_eq!(
            shown["sentence"],
            "This computer was removed from your backups."
        );
        assert_eq!(shown["setup"]["state"], "removed");
        assert_eq!(shown["setup"]["computers"][0]["name"], "Desk");
        let restore = json!({
            "device": hex(&old), "generation": second["generation"], "confirm": true,
            "targetRoot": b.daemon.temp_dir.join("refused"),
        });
        assert_eq!(
            b.refused("restore.run", restore).await["code"],
            "not_in_backup"
        );

        // Somebody signed in with another account on Laptop. That account has
        // nothing to do with these backups, so Desk isn't even asked.
        b.sign_in([0x6c; 16]);
        let asked = b.asked.load(Ordering::SeqCst);
        let press = json!({"requestKey":"other-account", "computer":A});
        let (ty, _) = b.app("engram.backup_join", press).await;
        assert_eq!(ty, FrameType::Response);
        let ended = b
            .overview_until(|view| view["setup"]["reason"] == "internal")
            .await;
        assert_eq!(ended["setup"]["state"], "removed");
        assert_eq!(b.asked.load(Ordering::SeqCst), asked);
        assert_eq!(b.keystore(), old_state);
        b.sign_in(ACCOUNT);

        // A no leaves everything as it was.
        a.cards.lock().unwrap().asker = Some((b.id.into(), b.name.into()));
        let press = json!({"requestKey":"declined", "computer":A});
        assert_eq!(
            b.app("engram.backup_join", press).await.0,
            FrameType::Response
        );
        b.overview_until(|view| view["setup"]["state"] == "waiting_for_person")
            .await;
        a.cards.lock().unwrap().answer("deny");
        let declined = b
            .overview_until(|view| view["setup"]["reason"] == "declined")
            .await;
        assert_eq!(declined["setup"]["state"], "removed");
        assert_eq!(b.keystore(), old_state);
        assert_eq!(b.epochs(), [0]);

        join(b, a, "back").await;
        let new = b.pseudonym();
        assert_ne!(new, old);
        assert_eq!(b.epochs(), [0, 1], "the keys that changed with the removal");
        let next = b.write_and_back_up("Laptop, back again").await;
        assert_eq!(next["published"], true, "{next}");
        let next = next["generation"].as_u64().unwrap();
        assert_eq!(next, 2, "a new series, whose first backup came by itself");
        assert_eq!(b.restored_notes(new, next).await, "Laptop, back again");
        let before = second["generation"].as_u64().unwrap();
        assert_eq!(b.restored_notes(old, before).await, "Laptop, second");
        assert_eq!(a.restored_notes(new, next).await, "Laptop, back again");

        // The setup page of a restarted computer has nothing left to offer.
        b.restart().await;
        let shown = b.overview_until(|view| view["state"] == "up_to_date").await;
        assert_eq!(shown["setup"], json!({"state":"on"}));
        assert_eq!(b.pseudonym(), new);
    });
}

/// Three cards in an hour that nobody allows are the limit. The next request
/// waits, and the page says until when.
#[test]
fn a_computer_that_asked_too_often_waits_and_says_so_on_the_real_local_worker() {
    if support::run_as_ckdev_test() {
        return;
    }
    with_family(async |[a, b, _], _| {
        // This one is allowed, so it doesn't count.
        join(b, a, "laptop").await;
        remove(a, b).await;
        let shown = b
            .overview_until_for("after removal: discovering Desk", |view| {
                view["setup"]["computers"][0]["state"] == "ready"
            })
            .await;
        // Mini is online but has no backup. It answers the status probe and
        // is omitted, rather than appearing as an unavailable source.
        let computers = shown["setup"]["computers"].as_array().unwrap();
        assert_eq!(computers.len(), 1, "{computers:?}");
        assert_eq!(computers[0]["name"], "Desk");
        for key in ["first", "second", "third"] {
            // The app names no computer. Right after a no, the call has to find
            // Desk by itself.
            let press = json!({"requestKey": key});
            let (ty, started) = b.app("engram.backup_join", press).await;
            assert_eq!(ty, FrameType::Response, "{key}: {started}");
            b.overview_until_for(
                format_args!("{key}: waiting for the approval card"),
                |view| view["setup"]["state"] == "waiting_for_person",
            )
            .await;
            a.cards.lock().unwrap().answer("deny");
            b.overview_until_for(format_args!("{key}: waiting for the denial"), |view| {
                view["setup"]["reason"] == "declined" && view["setup"]["requestKey"] == key
            })
            .await;
        }

        let pressed = now_ms();
        let press = json!({"requestKey": "fourth"});
        assert_eq!(
            b.app("engram.backup_join", press).await.0,
            FrameType::Response
        );
        let too_often = |view: &Value| view["setup"]["reason"] == "asked_too_often";
        let waiting = b
            .overview_until_for("fourth: waiting for rate limiting", too_often)
            .await["setup"]
            .clone();
        assert_eq!(waiting["state"], "setting_up");
        let retry_at = waiting["retryAtMs"].as_u64().unwrap();
        assert!((pressed..=now_ms() + 3_600_000).contains(&retry_at));
        let asked = b.asked.load(Ordering::SeqCst);
        tokio::time::sleep(Duration::from_secs(12)).await;
        b.restart().await;
        let after = b
            .overview_until_for("fourth: waiting for rate limiting after restart", too_often)
            .await["setup"]
            .clone();
        assert_eq!(after["retryAtMs"], retry_at);
        assert_eq!(b.asked.load(Ordering::SeqCst), asked, "nobody was asked");

        let (ty, cancelled) = b
            .app(
                "engram.backup_enable_cancel",
                json!({"requestKey": "fourth"}),
            )
            .await;
        assert_eq!(
            ty,
            FrameType::Response,
            "fourth: cancel refused: {}",
            cancelled["code"],
        );
        assert_eq!(
            cancelled["result"]["setup"]["reason"],
            "cancelled",
            "fourth: cancel response: {}",
            overview_status(&cancelled["result"]),
        );
        let ended = b
            .overview_until_for(
                "fourth: waiting for cancellation in overview after restart",
                |view| view["setup"]["reason"] == "cancelled",
            )
            .await;
        assert_eq!(ended["setup"]["state"], "removed");
        assert!(ended["setup"].get("retryAtMs").is_none(), "{ended}");
    });
}

#[test]
fn a_computer_that_lost_its_keys_gets_back_with_the_button_on_the_real_local_worker() {
    if support::run_as_ckdev_test() {
        return;
    }
    with_family(async |[a, b, _], _| {
        join(b, a, "laptop").await;
        b.write_and_back_up("Laptop, second").await;
        let old = b.pseudonym();

        // A vault that is locked says nothing about the keys.
        let locked = support::stub_vault::Scripted::Response(
            serde_json::to_vec(
                &json!({"result":{"error":{"class":"transient","code":"vault_locked"}}}),
            )
            .unwrap(),
        );
        b.daemon.vault.state().script = Some(locked);
        b.restart().await;
        let shown = b
            .overview_until(|view| view["code"] == "keys_unavailable")
            .await;
        assert!(shown.get("setup").is_none(), "{shown}");
        b.daemon.vault.state().items.clear();
        b.daemon.vault.state().script = None;

        // An empty vault has to say so for a minute.
        let shown = b
            .overview_until(|view| view["setup"]["state"] == "keys_lost")
            .await;
        assert_eq!(shown["sentence"], "This computer lost its backup keys.");
        assert!(shown["setup"].get("alone").is_none(), "{shown}");
        assert_eq!(b.pseudonym(), old, "nothing has changed yet");

        join(b, a, "back").await;
        let new = b.pseudonym();
        assert_ne!(new, old);
        assert_eq!(b.epochs(), [0]);
        assert_eq!(b.restored_notes(old, 2).await, "Laptop, second");

        // Another computer could still use the old entry, after a copied disk. So
        // it stays until this computer has found it unused on 30 days.
        let mut noted = b
            .keystore_until(|keystore| keystore["replaced_entry_quiet"].is_object())
            .await;
        let quiet = &mut noted["replaced_entry_quiet"];
        assert_eq!(quiet["newest"][0], 2, "{quiet}");
        a.write_and_back_up("Desk, meanwhile").await;
        assert!(a.listed().contains(&json!(old)), "too early");
        // Today's look is the thirtieth, by the cloud's clock.
        let day = 24 * 60 * 60 * 1_000;
        let first = quiet["since_ms"].as_u64().unwrap();
        quiet["since_ms"] = json!(first - 30 * day);
        quiet["days"] = json!([29, first / day - 1]);
        let path = b
            .daemon
            .temp_dir
            .join("data/cortexkit/engram/keystore.json");
        std::fs::write(path, serde_json::to_vec_pretty(&noted).unwrap()).unwrap();
        b.restart().await;
        b.keystore_until(|keystore| keystore["replaced_device_key"].is_null())
            .await;

        // Desk sees one computer less and has nothing to finish.
        let backup = a.write_and_back_up("Desk, after that").await;
        assert_eq!(backup["published"], true, "{backup}");
        assert_eq!(a.epochs(), [0], "the keys stay");
        let listed = a.listed();
        assert!(listed.contains(&json!(new)), "{listed:?}");
        assert!(!listed.contains(&json!(old)), "{listed:?}");
        let shown = a.overview_until(|view| view["state"] == "up_to_date").await;
        assert_eq!(shown["setup"], json!({"state":"on"}));
    });
}

pub(super) fn decode_hex(value: &Value) -> [u8; 32] {
    engram_core::wire_hex::decode(value.as_str().unwrap()).unwrap()
}

/// Removing a computer changes the keys, so a backup that was waiting can't be
/// uploaded any more. While backups are paused, nothing replaces it by itself.
#[test]
fn a_project_backup_replaces_a_waiting_backup_with_old_keys_on_the_real_local_worker() {
    if support::run_as_ckdev_test() {
        return;
    }
    with_family(async |[a, b, _], _| {
        join(b, a, "laptop").await;
        let waiting = a.call("backup.run", json!({"captureOnly": true})).await;
        a.call("backup.pause", json!({"requestKey":"holiday"}))
            .await;
        remove(a, b).await;

        let request = json!({"projectId":"workspace", "requestKey":"one"});
        let (ty, reply) = a.app("backup.project_run", request).await;
        assert_eq!(ty, FrameType::Response, "{reply}");
        let waiting = waiting["generation"].as_u64().unwrap();
        assert_eq!(
            reply["result"]["generation"],
            waiting + 2,
            "a new full backup comes before the project's"
        );
        let history = a.call("backup.history", json!({"limit": 3})).await;
        let rows: Vec<_> = history["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| (row["trigger"].clone(), row["outcome"].clone()))
            .collect();
        assert_eq!(
            rows,
            [
                (json!("manual"), json!("published")),
                (json!("manual"), json!("published")),
                (json!("retry"), json!("failed")),
            ]
        );
        let shown = a.overview_until(|view| view["state"] == "paused").await;
        assert!(shown["paused"].is_object(), "still paused: {shown}");
    });
}

/// A new place in the backup is still the same computer: the person's pause
/// holds, and the files that a restore replaced are still deleted in a week.
#[test]
fn a_computer_that_gets_back_in_keeps_its_pause_and_expiring_copies_on_the_real_local_worker() {
    if support::run_as_ckdev_test() {
        return;
    }
    with_family(async |[a, b, _], _| {
        join(b, a, "laptop").await;
        let second = b.write_and_back_up("Laptop, second").await;
        let restore = json!({
            "device": hex(&b.pseudonym()), "generation": second["generation"], "confirm": true,
            "targetRoot": b.daemon.temp_dir.join("documents"), "overwrite": true,
        });
        b.call("restore.run", restore.clone()).await;
        for entry in std::fs::read_dir(b.daemon.temp_dir.join("documents")).unwrap() {
            std::fs::write(entry.unwrap().path(), "my own edits").unwrap();
        }
        b.call("restore.run", restore).await;
        b.call("backup.pause", json!({"requestKey":"holiday"}))
            .await;
        let kept = b.call("backup.status", json!({})).await["preRestoreCopies"].take();
        assert!(kept[0]["expiresUnix"].is_u64(), "{kept}");

        remove(a, b).await;
        b.overview_until(|view| view["setup"]["computers"][0]["state"] == "ready")
            .await;
        a.cards.lock().unwrap().asker = Some((b.id.into(), b.name.into()));
        let press = json!({"requestKey":"back", "computer":A});
        b.app("engram.backup_join", press).await;
        b.overview_until(|view| view["setup"]["state"] == "waiting_for_person")
            .await;
        a.cards.lock().unwrap().answer("allow");
        let shown = b
            .overview_until(|view| view["setup"]["state"] == "on" && view["state"] == "paused")
            .await;
        assert!(shown["paused"].is_object(), "{shown}");
        let status = b.call("backup.status", json!({})).await;
        assert_eq!(status["preRestoreCopies"], kept);
    });
}
