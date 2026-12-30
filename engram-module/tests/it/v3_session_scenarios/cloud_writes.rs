use super::*;
use std::collections::BTreeMap;
use std::time::Duration;

struct Computer {
    proxy: RecordingProxy,
    _daemon: support::TestDaemon,
    _module: subc_daemon::SupervisedModule,
    _participant: subc_daemon::SupervisedModule,
    operator: tokio::net::TcpStream,
    operator_route: (u16, u32),
    door: tokio::net::TcpStream,
    door_route: (u16, u32),
    keys: Value,
    object_chat: BTreeMap<String, String>,
}

impl Computer {
    async fn start(worker: &WorkerHarness, jwt: &str, enrollment: Option<Value>) -> Self {
        let proxy =
            tokio::task::block_in_place(|| RecordingProxy::start(worker.base_url()).unwrap());
        let url = proxy.url();
        let (daemon, module, mut operator, operator_route, handle) = if let Some(keys) = &enrollment
        {
            let handle = subc_daemon::SupervisorHandle::new();
            let daemon = support::start_daemon_with_storage_and_supervisor(handle.clone()).await;
            daemon.use_dev_cloud(&url);
            let path = daemon.temp_dir.join("data/cortexkit/engram/keystore.json");
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            let file = engram_core::private_fs::open_options()
                .create_new(true)
                .open(path)
                .unwrap();
            serde_json::to_writer(file, keys).unwrap();
            let (module, operator, route) = start_supervised_door(&daemon, &handle).await;
            (daemon, module, operator, route, handle)
        } else {
            open_supervised_engram_for_door(Some(&url)).await
        };
        let keys = if let Some(keys) = enrollment {
            keys
        } else {
            enroll_and_publish_for_recovery(
                &mut operator,
                operator_route,
                &daemon.temp_dir,
                &url,
                jwt,
            )
            .await
            .1
        };
        let (participant, door, door_route) = open_door_participant(&daemon, &handle, "mc").await;
        Self {
            proxy,
            _daemon: daemon,
            _module: module,
            _participant: participant,
            operator,
            operator_route,
            door,
            door_route,
            keys,
            object_chat: BTreeMap::new(),
        }
    }

    fn params(&self, chat: &Chat, jwt: &str) -> Value {
        json!({"sessionRef":chat.id,"workerUrl":self.proxy.url(),"accountJwt":jwt})
    }

    async fn register(&mut self, chat: &Chat, jwt: &str) {
        let params = self.params(chat, jwt);
        rpc(
            &mut self.operator,
            self.operator_route,
            31,
            "session.register",
            params,
        )
        .await;
    }

    async fn save(&mut self, chat: &mut Chat, window: u8) {
        let payload = vec![window; 256];
        let request = json!({"method":"session.admit","params":{
            "sessionRef":chat.id,"fromOffset":chat.bytes.len(),"bytes":hex(&payload)}});
        let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
        let admitted = loop {
            let frame = route_request_with(
                &mut self.door,
                self.door_route,
                33,
                request.clone(),
                CLOUD_WORK_TIMEOUT,
            )
            .await;
            let reply: Value = serde_json::from_slice(&frame.body).unwrap();
            if frame.header.ty == FrameType::Response {
                break reply;
            }
            assert!(
                door_retryable("session.admit", reply["code"].as_str().unwrap_or(""))
                    && tokio::time::Instant::now() < deadline,
                "admit {}: {reply}",
                chat.id
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        };
        chat.bytes.extend(&payload);
        assert_eq!(admitted["result"]["durableOffset"], chat.bytes.len());
    }

    async fn covered(&mut self, chat: &Chat) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
        loop {
            let reply = rpc(
                &mut self.door,
                self.door_route,
                34,
                "session.cover",
                json!({"sessionRef":chat.id}),
            )
            .await;
            if reply["result"]["cloudOffset"] == chat.bytes.len() {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "cloud cover stalled: {reply}"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    async fn verify(&mut self, chat: &Chat, jwt: &str) {
        let params = self.params(chat, jwt);
        let reply = rpc(
            &mut self.operator,
            self.operator_route,
            35,
            "session.read",
            params,
        )
        .await;
        let replayed: String = reply["result"]["records"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["walBytes"].as_str().unwrap())
            .collect();
        assert_eq!(
            replayed,
            hex(&chat.bytes),
            "verify published replay for {}",
            chat.id
        );
    }
}

struct Chat {
    id: String,
    bytes: Vec<u8>,
}

fn invocations(worker: &WorkerHarness) -> [u64; 3] {
    let mut total = [0; 3];
    for line in worker
        .logs()
        .lines()
        .filter(|l| l.contains("\"engram_do_rows\"") && l.contains("\"route\":\"session\""))
    {
        let entry: Value = serde_json::from_str(&line[line.find('{').unwrap()..]).unwrap();
        total[0] += 1;
        total[1] += entry["reads"].as_u64().unwrap();
        total[2] += entry["writes"].as_u64().unwrap();
    }
    total
}

// [calls, route reads, route writes, non-2xx, accepted uploaded wire bytes].
type Counts = [u64; 5];

fn group(computers: &mut [Computer]) -> BTreeMap<String, Counts> {
    let mut counts = BTreeMap::<String, Counts>::new();
    for (device, computer) in computers.iter_mut().enumerate() {
        for request in computer.proxy.take_requests() {
            let body = request.json_body.as_ref().unwrap_or(&Value::Null);
            let operation = body["operation"].as_str().unwrap_or("unknown");
            let chat = body["session_ref"].as_str().unwrap_or("shared");
            if operation == "v3.session_claim_batch" {
                for claim in body["claims"].as_array().unwrap() {
                    let id = claim["object_id"].as_str().unwrap();
                    computer.object_chat.insert(id.to_owned(), chat.to_owned());
                }
            }
            let key = if request.path.ends_with("/session") {
                format!("{device}/{chat}/{operation}")
            } else if request.path.starts_with("/o/") && request.method == "PUT" {
                let id = request.path.trim_start_matches("/o/");
                let chat = computer
                    .object_chat
                    .get(id)
                    .map_or("unknown", String::as_str);
                format!("{device}/{chat}/PUT")
            } else if request.path.starts_with("/o/") && request.method == "GET" {
                format!("{device}/shared/GET")
            } else {
                continue;
            };
            let status = request
                .upstream_status
                .expect("measured request must receive a response");
            let (reads, writes, _) = if request.path.ends_with("/session") {
                request
                    .upstream_sql
                    .expect("a session response must have SQL counters")
            } else {
                (0, 0, 0)
            };
            let counter = counts.entry(key).or_default();
            counter[0] += 1;
            counter[1] += reads;
            counter[2] += writes;
            counter[3] += u64::from(!(200..300).contains(&status));
            if request.method == "PUT" && (200..300).contains(&status) {
                counter[4] += request.request_body_bytes;
            }
        }
    }
    counts
}

fn window(
    worker: &WorkerHarness,
    computers: &mut [Computer],
    label: &str,
    previous: &mut [u64; 3],
) {
    let detail = group(computers);
    let now = invocations(worker);
    let physical = std::array::from_fn::<_, 3, _>(|i| now[i] - previous[i]);
    *previous = now;
    let mut operations = BTreeMap::<String, Counts>::new();
    for (name, counts) in &detail {
        let operation = name.rsplit('/').next().unwrap();
        for (total, count) in operations
            .entry(operation.to_owned())
            .or_default()
            .iter_mut()
            .zip(counts)
        {
            *total += count;
        }
    }
    eprintln!(
        "CHAT_WINDOW {label} physical={physical:?} operations={}",
        json!(operations)
    );
    if std::env::var_os("ENGRAM_MEASURE_CHATS_DETAIL").is_some() {
        eprintln!("CHAT_DETAIL {label} {}", json!(detail));
    }
}

fn second_enrollment(worker: &WorkerHarness, account: [u8; 16], first: &Value) -> Value {
    use engram_core::control::{self, RecordBody};

    // Both clients use the same test account keys but authenticate as distinct roster devices.
    // A real roster append authorizes the second device before its local keystore is staged.
    let active = SigningKey::from_bytes(&bytes(first, "device_seed"));
    let seed = [0x9b; 32];
    let public = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
    let device = engram_core::cloud::sync::device_pseudonym(&public);
    let head = bytes(first, "control_head");
    let seq = first["control_seq"].as_u64().unwrap() + 1;
    let time = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    let record = control::sign_record(
        head,
        seq,
        &active,
        RecordBody::RosterAdd {
            new_pubkey: public,
            device_pseudonym: device,
            ts: time.as_micros() as u64,
        },
    );
    let next = control::record_hash(&record);
    let mut client = worker.client_for_account(account).unwrap();
    let generation = first["account_generation"].as_u64().unwrap() as u32;
    client
        .mint_worker_token(account, &active, head, generation)
        .unwrap();
    let first_device = bytes::<16>(first, "device_pseudonym");
    let added = client
        .post_v2(
            account,
            "roster",
            &json!({"operation":"control_head_cas",
        "expected_head":head,"new_head":next,"seq":seq,"record":control::record_to_bytes(&record),
        "devices":[first_device,device]}),
            V2Credential::WorkerToken,
        )
        .unwrap();
    assert_eq!(added.status, 200, "{}", added.text());
    client
        .mint_worker_token(account, &SigningKey::from_bytes(&seed), next, generation)
        .unwrap();
    let mut keys = first.clone();
    keys["control_head"] = json!(next);
    keys["control_seq"] = json!(seq);
    keys["device_seed"] = json!(seed);
    keys["device_pseudonym"] = json!(device);
    keys["roster_devices"]
        .as_array_mut()
        .unwrap()
        .push(json!([public, device]));
    keys
}

async fn replay(worker: &WorkerHarness, n: u8, devices: u8, windows: u8) {
    let account = [0x93, n, devices, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    let jwt = tokio::task::block_in_place(|| {
        worker
            .client_for_account(account)
            .unwrap()
            .account_jwt()
            .to_owned()
    });
    let a = Computer::start(worker, &jwt, None).await;
    let mut fleet = vec![a];
    if devices == 2 {
        let enrollment =
            tokio::task::block_in_place(|| second_enrollment(worker, account, &fleet[0].keys));
        let b = Computer::start(worker, &jwt, Some(enrollment)).await;
        assert_ne!(
            fleet[0].keys["device_pseudonym"],
            b.keys["device_pseudonym"]
        );
        fleet.push(b);
    }
    let mut chats: Vec<_> = (0..n)
        .map(|id| Chat {
            id: hex(&[id + 1; 16]),
            bytes: Vec::new(),
        })
        .collect();
    let label = format!("{n}x{devices}");
    let mut physical = invocations(worker);
    for computer in &fleet {
        computer.proxy.take_requests();
    }
    for (i, chat) in chats.iter().enumerate() {
        fleet[i % devices as usize].register(chat, &jwt).await;
    }
    window(worker, &mut fleet, &format!("{label}/open"), &mut physical);

    for step in 0..windows {
        if n == 1 || step % 2 == 0 {
            for (i, chat) in chats.iter_mut().enumerate() {
                fleet[i % devices as usize].save(chat, step).await;
            }
            for (i, chat) in chats.iter().enumerate() {
                fleet[i % devices as usize].covered(chat).await;
            }
        } else {
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        window(
            worker,
            &mut fleet,
            &format!("{label}/{step}"),
            &mut physical,
        );
    }
    for (i, chat) in chats.iter().enumerate() {
        fleet[i % devices as usize].verify(chat, &jwt).await;
    }
    eprintln!(
        "CHAT_VERIFIED {label} chats={n} bytes={}",
        chats.iter().map(|c| c.bytes.len()).sum::<usize>()
    );
    window(
        worker,
        &mut fleet,
        &format!("{label}/verify"),
        &mut physical,
    );
    if n == 1 {
        measure_fold(worker, account, &mut fleet[0], &chats[0]).await;
        window(
            worker,
            &mut fleet,
            &format!("{label}/fold-and-retries"),
            &mut physical,
        );
    }
}

async fn measure_fold(
    worker: &WorkerHarness,
    account: [u8; 16],
    computer: &mut Computer,
    chat: &Chat,
) {
    let mut client = tokio::task::block_in_place(|| {
        let mut client = worker.client_for_account(account).unwrap();
        client
            .mint_worker_token(
                account,
                &SigningKey::from_bytes(&bytes(&computer.keys, "device_seed")),
                bytes(&computer.keys, "control_head"),
                computer.keys["account_generation"].as_u64().unwrap() as u32,
            )
            .unwrap();
        client
    });
    let trace = |client: &mut engram_worker_harness::WorkerClient, action: &str| {
        let r = client
            .post_v2(
                account,
                "test-v3",
                &json!({"operation":"sweep_fixture","data":{"action":action}}),
                V2Credential::WorkerToken,
            )
            .unwrap();
        assert_eq!(r.status, 200, "{}", r.text());
        r.json().unwrap_or(Value::Null)
    };
    tokio::task::block_in_place(|| trace(&mut client, "trace_clear"));
    rpc(
        &mut computer.door,
        computer.door_route,
        36,
        "session.checkpoint",
        json!({"sessionRef":chat.id,"start":0,"end":chat.bytes.len()}),
    )
    .await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    let requests = loop {
        let requests = computer.proxy.snapshot_requests();
        if requests
            .iter()
            .any(|r| operation(r, "v3.session_cas") && r.upstream_status == Some(200))
        {
            break requests;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "checkpoint did not finish folding"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    tokio::task::block_in_place(|| {
        for (name, op) in [
            ("fold-claim", "v3.session_claim_batch"),
            ("fold-CAS", "v3.session_cas"),
        ] {
            let r = requests
                .iter()
                .find(|r| operation(r, op) && r.upstream_status == Some(200))
                .unwrap();
            let body = r.json_body.as_ref().unwrap();
            if op == "v3.session_cas" {
                assert!(
                    !body["fold_marker"].is_null(),
                    "the checkpoint must commit a fold"
                );
            }
            let (reads, writes, id) = r.upstream_sql.unwrap();
            let retry = client
                .post_v2(account, "session", body, V2Credential::WorkerToken)
                .unwrap();
            let retry_id: u64 = retry
                .header("x-engram-v3-trace-id")
                .unwrap()
                .parse()
                .unwrap();
            let measured = retry.row_counters().unwrap();
            eprintln!("CHAT_FOLD {name} id={id} W={writes} R={reads} retry_id={retry_id} status={} retry_W={} retry_R={}", retry.status, measured.rows_written, measured.rows_read);
        }
        let writes = trace(&mut client, "trace");
        eprintln!("CHAT_FOLD_WRITES {}", writes["writes"]);
    });
}

#[test]
#[ignore = "synthetic hour across multiple fleets; run with --ignored --nocapture"]
fn cloud_writes_client_replay() {
    let _kdf = support::kdf();
    let _serial = serial();
    let h = WorkerHarness::start_with_bindings(
        required_runtime().expect("workerd required"),
        &[],
        HarnessBindings {
            cloud_plane_version: 3,
            ..Default::default()
        },
    )
    .unwrap();
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap()
        .block_on(async {
            let selected = std::env::var("ENGRAM_MEASURE_CHATS_CASE").ok();
            let mut ran = false;
            for (n, devices) in [(12, 1), (20, 1), (12, 2), (20, 2), (1, 1)] {
                let scenario = format!("{n}x{devices}");
                if selected
                    .as_ref()
                    .is_none_or(|cases| cases.split(',').any(|case| case == scenario))
                {
                    replay(&h, n, devices, 12).await;
                    ran = true;
                }
            }
            assert!(ran, "unrecognised ENGRAM_MEASURE_CHATS_CASE: {selected:?}");
        });
}
