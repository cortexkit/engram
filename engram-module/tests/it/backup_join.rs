//! Two Engram processes share a real Worker; the paired transport and Approvals
//! are scripted providers. Real local daemons attest which paired computer or
//! app is calling Engram.

mod account_gone;
mod capture_source;
mod family;
mod provider;
// Uses the stand-in for Agents and Projects, which needs Unix.
#[cfg(unix)]
mod twins;

use super::{backup_enable::project_catalog, cloud_v2, support};
use engram_worker_harness::WorkerHarness;
use serde_json::{json, Value};
use std::{
    path::Path,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use subc_daemon::SupervisorHandle;
use subc_protocol::{
    manifest::ManagementOperationKind::{Mutate, Query},
    scope::{ScopeAttributes, ScopeKind, ScopeRecord},
    BindIdentity, FrameType,
};
use tokio::net::TcpStream;

const WAIT: Duration = Duration::from_secs(90);
const A: &str = "11111111111111111111111111111111";
const B: &str = "22222222222222222222222222222222";
const UNVERIFIED: &str = "33333333333333333333333333333333";
const OTHER_ACCOUNT: &str = "44444444444444444444444444444444";
const CALLER_NONCE: &str = "backup-join-test-caller-nonce";
const REQUEST: &str = "engram.join_request";
const STATUS: &str = "engram.join_status";

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

/// The fingerprint of a computer's pairing key. Connected Devices addresses the
/// computer by it, never by the machine id.
fn fingerprint(id: &str) -> String {
    format!("f0{}", &id[2..])
}

fn stamp(name: &str, class: &str, id: &str) -> ScopeRecord {
    let attributes: ScopeAttributes = serde_json::from_value(json!({"federated": {
        "peer_class":class, "peer_box_id":id, "peer_fingerprint":fingerprint(id), "pairing_id":format!("{id}:pair"),
        "peer_name": name, "origin_principal": {"kind":"reserved", "module_id":"engram"},
    }})).unwrap();
    ScopeRecord::new(name, 1, ScopeKind::Federated).with_attributes(attributes)
}

async fn peer_route(connection: &Path, scope: &str) -> Result<(TcpStream, (u16, u32)), String> {
    let mut stream = support::connect_consumer(connection).await;
    let frame = support::control_rpc(&mut stream, 1, json!({
        "op":"route.open",
        "target":{"kind":"management_surface","module_id":"engram"},
        "identity":BindIdentity::new("backup-join-paired", "relay"),
        "consumer_identity":{"module_id":"callosum","launch_nonce":CALLER_NONCE},
        "scope":{"owner":{"kind":"reserved","module_id":"callosum"},"ref":scope,"scope_epoch":1},
    })).await;
    let body: Value = serde_json::from_slice(&frame.body).unwrap();
    if frame.header.ty != FrameType::Response {
        return Err(body.to_string());
    }
    Ok((
        stream,
        (
            body["route_channel"].as_u64().unwrap() as u16,
            body["route_epoch"].as_u64().unwrap() as u32,
        ),
    ))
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
        support::CLOUD_WORK_TIMEOUT,
    )
    .await;
    (
        frame.header.ty,
        serde_json::from_slice(&frame.body).unwrap(),
    )
}

fn computer(id: &str, name: &str, verified: bool, same: bool) -> Value {
    json!({"machine_id":id,"fingerprint":fingerprint(id),"name":name,"verified_by_person":verified,"same_account":same,"connected":true})
}

async fn callosum(
    path: &Path,
    here: Value,
    computers: Value,
    scopes: Vec<ScopeRecord>,
) -> provider::Provider {
    provider::serve(
        path,
        "callosum",
        Some(CALLER_NONCE),
        &["scope-federated/v1"],
        &[("callosum.computers_read", Query)],
        scopes,
        move |request| {
            let reply = json!({"self": here, "computers": computers});
            async move {
                assert_eq!(request["method"], "callosum.computers_read");
                (FrameType::Response, reply)
            }
        },
    )
    .await
}

#[derive(Default)]
struct Cards {
    pending: Option<Value>,
    answers: Vec<Value>,
    acked: usize,
    filed: u64,
    /// The id and the name of the computer that a card has to name.
    asker: Option<(String, String)>,
    /// What the last card said about the computer.
    facts: Value,
}

impl Cards {
    fn answer(&mut self, choice: &str) {
        let mut card = self
            .pending
            .take()
            .expect("the person can only answer a pending card");
        card["state"] = json!("answered");
        card["answered_choice_id"] = json!(choice);
        card["answered_at_ms"] = json!(now_ms());
        if choice == "allow" {
            card["presence"] = json!("verified");
        }
        self.answers.push(card);
    }

    fn handle(&mut self, wire: Value) -> (FrameType, Value) {
        let params = &wire["params"];
        match wire["method"].as_str().unwrap() {
            "consent.request" => {
                assert_eq!(params["scope"], json!({"operation":"backup.join"}));
                let (id, name) = self
                    .asker
                    .clone()
                    .unwrap_or_else(|| (B.into(), "Laptop".into()));
                assert_eq!(params["target"]["label"], name);
                assert_eq!(params["require_presence"], true);
                assert_eq!(params["binding"]["computer"], id);
                assert!(
                    self.pending.is_none(),
                    "a replay must not file a second card"
                );
                self.filed += 1;
                self.facts = params["facts"].clone();
                let id = format!("el_{}", self.filed);
                self.pending = Some(
                    json!({"elicitation_id":id, "state":"pending", "binding":params["binding"],
                    "expires_at_ms":now_ms() + params["expires_in_ms"].as_u64().unwrap()}),
                );
                provider::answer(json!({"elicitation_id":id}))
            }
            "consent.answers" => {
                let since = params["since"].as_u64().unwrap() as usize;
                provider::answer(
                    json!({"records":self.answers[since.max(self.acked)..], "cursor":self.answers.len()}),
                )
            }
            "consent.ack" => {
                self.acked = params["cursor"].as_u64().unwrap() as usize;
                provider::answer(json!({"ok":true}))
            }
            "consent.get" => {
                // The person can answer between the feed read and this lookup.
                let card = self
                    .pending
                    .iter()
                    .chain(&self.answers)
                    .find(|card| card["elicitation_id"] == params["elicitation_id"])
                    .expect("lookup must name a filed card");
                provider::answer(card.clone())
            }
            "consent.withdraw" => {
                let mut card = self.pending.take().unwrap();
                card["state"] = json!("withdrawn");
                provider::answer(card)
            }
            _ => panic!("unknown Approvals operation"),
        }
    }
}

#[test]
fn card_lookup_finds_an_answer_even_with_another_card_pending() {
    let mut cards = Cards {
        pending: Some(json!({"elicitation_id":"el_1"})),
        ..Default::default()
    };
    cards.answer("allow");
    cards.pending = Some(json!({"elicitation_id":"el_2","state":"pending"}));
    let reply = cards.handle(json!({"method":"consent.get","params":{"elicitation_id":"el_1"}}));
    assert_eq!(reply, provider::answer(cards.answers[0].clone()));
}

async fn wait_overview(
    stream: &mut TcpStream,
    route: (u16, u32),
    corr: &mut u64,
    wanted: impl Fn(&Value) -> bool,
) -> Value {
    wait_overview_for(stream, route, corr, "backup setup", wanted).await
}

// Keep state transitions without copying device names, identifiers or other
// data from the overview into the panic message.
fn overview_status(view: &Value) -> Value {
    let setup = &view["setup"];
    json!({
        "state": view["state"],
        "code": view["code"],
        "setupState": setup["state"],
        "reason": setup["reason"],
        "hasRetryAt": setup.get("retryAtMs").is_some(),
        "waitingBackupsCount": setup["waitingBackups"]["count"],
    })
}

async fn wait_overview_for(
    stream: &mut TcpStream,
    route: (u16, u32),
    corr: &mut u64,
    phase: impl std::fmt::Display,
    wanted: impl Fn(&Value) -> bool,
) -> Value {
    let start = Instant::now();
    let mut recent = std::collections::VecDeque::with_capacity(8);
    loop {
        *corr += 1;
        let (ty, reply) = call(stream, route, *corr, "backup.overview", json!({})).await;
        assert_eq!(
            ty,
            FrameType::Response,
            "{phase}: overview refused: {}",
            reply["code"],
        );
        let view = &reply["result"];
        if wanted(view) {
            return view.clone();
        }
        let status = overview_status(view);
        if recent.back() != Some(&status) {
            if recent.len() == 8 {
                recent.pop_front();
            }
            recent.push_back(status);
        }
        assert!(
            start.elapsed() < WAIT,
            "{phase}: timed out after {:?}; recent overview states: {recent:?}",
            start.elapsed(),
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[test]
fn backup_join_publishes_a_second_computers_first_backup_on_the_real_local_worker() {
    if support::run_as_ckdev_test() {
        return;
    }
    let _kdf = support::kdf();
    let _worker = cloud_v2::serial();
    let Some(wrangler) = cloud_v2::required_runtime() else {
        return;
    };
    let worker = WorkerHarness::start(wrangler, &[]).expect("start local Worker");
    let account = [0x6a; 16];
    let client = worker.client_for_account(account).unwrap();
    let url = worker.base_url();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();
    runtime.block_on(async {
        let supervisor_a = SupervisorHandle::default();
        supervisor_a.set_spawn_nonce("callosum", CALLER_NONCE.into());
        supervisor_a.set_reserved_nonce("callosum", CALLER_NONCE.into());
        let supervisor_b = SupervisorHandle::default();
        supervisor_b.set_spawn_nonce("callosum", CALLER_NONCE.into());
        supervisor_b.set_reserved_nonce("callosum", CALLER_NONCE.into());
        let mut a = support::start_daemon_for_backup_join(supervisor_a, A).await;
        let mut b = support::start_daemon_for_backup_join(supervisor_b, B).await;
        for daemon in [&mut a, &mut b] {
            daemon.use_dev_cloud(&url);
            daemon.use_dev_account("http://127.0.0.1:9");
        }
        b.vault.state().backup_tokens = Some(support::stub_vault::BackupTokens {
            account: engram_core::ulid::encode(account), read: client.account_jwt().into(),
            enable: client.account_jwt().into(), expires_at_ms: now_ms() + 600_000,
        });
        let _callosum_a = callosum(&a.connection_file_path, computer(A, "Desk", true, true),
            json!([computer(B, "Laptop", true, true), computer(UNVERIFIED, "Unknown", false, true),
                computer(OTHER_ACCOUNT, "Other account", true, false)]),
            vec![stamp("computer", "computer", B), stamp("phone", "phone", B), stamp("app", "app", B),
                stamp("unverified", "computer", UNVERIFIED), stamp("other_account", "computer", OTHER_ACCOUNT)]).await;
        let _callosum_b = callosum(&b.connection_file_path, computer(B, "Laptop", true, true),
            json!([computer(A, "Desk", true, true)]), vec![stamp("app", "app", A)]).await;
        let cards = Arc::new(Mutex::new(Cards::default()));
        let _cingulate = provider::serve(&a.connection_file_path, "cingulate", None, &["card-requester-engram/v1"],
            &[("consent.request", Mutate), ("consent.get", Query), ("consent.answers", Query),
                ("consent.ack", Mutate), ("consent.withdraw", Mutate)], Vec::new(), {
                let cards = cards.clone();
                move |body| std::future::ready(cards.lock().unwrap().handle(body))
            }).await;
        let source = a.temp_dir.join("capture");
        std::fs::create_dir_all(source.join("tree")).unwrap();
        std::fs::write(source.join("tree/notes.txt"), b"The approver's first backup.").unwrap();
        let descriptor = source.join("catalog.json");
        std::fs::write(&descriptor, r#"{"schema_version":1,"module_id":"configs","entries":[{"entry_id":"configs/tree","class":"portable","mechanism":"filetree","path":"tree"}]}"#).unwrap();
        let (a, a_module, mut direct_a, direct_route_a) = support::open_route_on(a).await;
        let mut a_module = Some(a_module);
        let enrolled = cloud_v2::rpc(&mut direct_a, direct_route_a, 10, "engram.enroll",
            json!({"accountJwt":client.account_jwt(),"quotaBytes":96_u64 * 1024 * 1024 * 1024})).await;
        support::assert_vault_enrolled(&enrolled);
        let first = cloud_v2::rpc(&mut direct_a, direct_route_a, 11, "backup.run",
            json!({"descriptorPath":descriptor,"sourceRoot":source,"accountJwt":client.account_jwt()})).await;
        assert_eq!(first["result"]["published"], true);

        for (caller, code) in [("app", "caller_forbidden"), ("unverified", "not_paired"), ("other_account", "not_paired")] {
            let (mut stream, route) = peer_route(&a.connection_file_path, caller).await.unwrap();
            let (ty, reply) = call(&mut stream, route, 2, STATUS, json!({})).await;
            assert_eq!(ty, FrameType::Error, "{caller} unexpectedly admitted");
            assert_eq!(reply["code"], code);
        }
        assert!(peer_route(&a.connection_file_path, "phone").await.is_err(), "phone bound a peer-computer route");

        let lost = Arc::new(AtomicBool::new(false));
        let _federated = provider::serve(&b.connection_file_path, &format!("fed:{}:engram", fingerprint(A)), None, &[],
            &[(REQUEST, Mutate), (STATUS, Query)], Vec::new(), {
                let path = a.connection_file_path.clone();
                let lost = lost.clone();
                move |request| {
                    let path = path.clone();
                    let lost = lost.clone();
                    async move {
                        let method = request["method"].as_str().unwrap();
                        let Ok((mut stream, route)) = peer_route(&path, "computer").await else { return provider::refuse("fed_peer_away"); };
                        let reply = call(&mut stream, route, 2, method, request["params"].clone()).await;
                        if method == REQUEST && reply.0 == FrameType::Response && !lost.swap(true, Ordering::SeqCst) {
                            return provider::refuse("unavailable");
                        }
                        reply
                    }
                }
            }).await;

        let b_root = b.temp_dir.join("workspace");
        std::fs::create_dir_all(&b_root).unwrap();
        std::fs::write(b_root.join(".engram"), "notes.txt\n").unwrap();
        std::fs::write(b_root.join("notes.txt"), b"The joining computer's first backup.").unwrap();
        let project_catalog = project_catalog(&b.connection_file_path,
            json!({"projects":[{"projectId":"workspace","rootRecords":[{"root":b_root,"identity":"bound"}]}]})).await;
        let (b, _module_b, _direct_b, _) = support::open_route_on(b).await;
        let (mut app, route) = peer_route(&b.connection_file_path, "app").await.unwrap();
        let mut corr = 100;
        for (key, choice) in [("first-attempt", "deny"), ("second-attempt", "allow")] {
            corr += 1;
            let (ty, started) = call(&mut app, route, corr, "engram.backup_join",
                json!({"requestKey":key, "computer":A})).await;
            assert_eq!(ty, FrameType::Response, "join refused: {started}");
            assert_eq!(started["result"]["setup"]["state"], "setting_up");
            let waiting = wait_overview(&mut app, route, &mut corr, |view| view["setup"]["state"] == "waiting_for_person").await;
            assert_eq!(waiting["setup"]["waitingFor"]["name"], "Desk");
            assert!(waiting["setup"]["confirmByMs"].is_u64());
            if choice == "deny" {
                assert!(lost.load(Ordering::SeqCst));
                assert_eq!(cards.lock().unwrap().filed, 1);
                let (restarted, _, _) = support::crash_and_restart_engram_route(&a, a_module.take().unwrap()).await;
                a_module = Some(restarted);
                let expected_card = waiting["setup"]["confirmByMs"].clone();
                let (mut joined, joined_route) = peer_route(&a.connection_file_path, "computer").await.unwrap();
                let id = cards.lock().unwrap().pending.as_ref().unwrap()["binding"]["request"].clone();
                // Right after the restart the module may still answer `busy`; a
                // joining computer keeps asking then, so this does as well.
                let asked = Instant::now();
                let mut corr = 2;
                let (ty, persisted) = loop {
                    let (ty, reply) = call(&mut joined, joined_route, corr, STATUS, json!({"request":id})).await;
                    if ty != FrameType::Error || reply["code"] != "busy" || asked.elapsed() >= WAIT {
                        break (ty, reply);
                    }
                    corr += 1;
                    tokio::time::sleep(Duration::from_millis(100)).await;
                };
                assert_eq!(ty, FrameType::Response, "{persisted}");
                assert_eq!(persisted["result"], json!({"state":"waiting_for_person", "expiresAtMs":expected_card}));
            }
            cards.lock().unwrap().answer(choice);
            if choice == "deny" {
                wait_overview(&mut app, route, &mut corr, |view| view["setup"]["reason"] == "declined").await;
                assert!(!b.vault.state().items.contains_key("keys"));
            } else {
                let on = wait_overview(&mut app, route, &mut corr, |view| view["lastBackupAt"].is_u64()).await;
                assert_eq!(on["setup"]["state"], "on");
            }
        }
        drop(a_module);
        assert_eq!(cards.lock().unwrap().filed, 2);
        assert!(b.vault.state().items.contains_key("keys"));
        project_catalog.abort();
    });
}
