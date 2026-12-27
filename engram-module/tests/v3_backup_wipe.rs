//! `engram.backup_wipe` against local workerd: the clean start of the v3
//! cloud plane, from an account created before v3 to its first publish.
#![forbid(unsafe_code)]
#[path = "support/mod.rs"]
mod support;

use engram_worker_harness::{
    proxy::{ProxiedRequest, ProxyFault, RecordingProxy},
    WorkerHarness,
};
use serde_json::{json, Value};
use subc_protocol::FrameType;

async fn call(
    stream: &mut tokio::net::TcpStream,
    route: (u16, u32),
    method: &str,
    params: Value,
    success: bool,
) -> Value {
    let frame = support::route_request_with(
        stream,
        route,
        50,
        json!({"method":method,"params":params}),
        support::CLOUD_WORK_TIMEOUT,
    )
    .await;
    assert_eq!(
        frame.header.ty,
        if success {
            FrameType::Response
        } else {
            FrameType::Error
        },
        "{method}: {}",
        String::from_utf8_lossy(&frame.body)
    );
    serde_json::from_slice(&frame.body).unwrap()
}

/// Run the Worker's late-upload drain at its deadline, as its alarm would once
/// the pre-wipe receipts expired, until the account is v3-ready again.
fn drain_backup_wipe(worker: &WorkerHarness, account: [u8; 16], ready_at_ms: u64) {
    tokio::task::block_in_place(|| {
        let client = worker.client_for_account(account).unwrap();
        for _ in 0..16 {
            let response = client
                .post_v2_with_header(
                    account,
                    "test-v3?quiet_wipe=1",
                    &json!({"operation":"wipe_fixture","data":{"action":"drain"}}),
                    engram_worker_harness::V2Credential::AccountJwt,
                    "x-engram-test-now-ms",
                    &ready_at_ms.to_string(),
                )
                .unwrap();
            assert_eq!(response.status, 200, "{}", response.text());
            if response.json().unwrap_or(Value::Null)["drained"] == true {
                return;
            }
        }
        panic!("backup wipe drain did not finish");
    });
}

#[test]
fn backup_wipe_crash_after_cloud_completion_resumes_without_erasing_following_backup() {
    if support::run_as_ckdev_test() {
        return;
    }
    let _kdf = support::kdf();
    let mut worker = WorkerHarness::start(
        engram_worker_harness::runtime_or_skip().expect("workerd required"),
        &[],
    )
    .unwrap();
    let account = [0xb8; 16];
    let jwt = worker
        .client_for_account(account)
        .unwrap()
        .account_jwt()
        .to_string();
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let (daemon, module, mut stream, route) = support::open_engram_route_with_storage().await;
        let enrolled = call(&mut stream, route, "engram.enroll", json!({"accountJwt":jwt,"quotaBytes":100_000_000}), true).await;
        crate::support::assert_vault_enrolled(&enrolled);
        let source = daemon.temp_dir.join("following-source");
        std::fs::create_dir_all(source.join("tree")).unwrap();
        std::fs::write(source.join("tree/keep.bin"), vec![0x6b;120_000]).unwrap();
        let descriptor = daemon.temp_dir.join("following-catalog.json");
        std::fs::write(&descriptor, r#"{"schema_version":1,"module_id":"configs","entries":[{"entry_id":"configs/tree","class":"portable","mechanism":"filetree","path":"tree"}]}"#).unwrap();
        let backup_params = json!({"descriptorPath":descriptor,"sourceRoot":source,"workerUrl":proxy.url(),"accountJwt":jwt});
        let initial = call(&mut stream, route, "backup.run", backup_params.clone(), true).await;
        assert_eq!(initial["result"]["published"], true, "{initial}");
        let wipe_params = json!({"workerUrl":proxy.url(),"accountJwt":jwt});
        let mut posted = false;
        let syncing = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let reached_sync = std::sync::Arc::clone(&syncing);
        // Hold the chain synchronization that follows local clearing. A
        // resumed op also resynchronizes its token before that, while its
        // journal still records the earlier phase.
        let journal_store = daemon.temp_dir.join("data/cortexkit/engram/store.db");
        let local_cleared = move || {
            rusqlite::Connection::open(&journal_store)
                .and_then(|db| db.query_row("SELECT phase FROM backup_wipe_journal WHERE id=1", [], |row| row.get::<_, String>(0)))
                .is_ok_and(|phase| phase == "local_cleared")
        };
        proxy.set_fault(Some(Box::new(move |request| {
            if request.method == "POST" && request.path.ends_with("/lifecycle") { posted = true; }
            if posted && request.path.contains("/sync-challenge") && local_cleared() {
                reached_sync.store(true, std::sync::atomic::Ordering::SeqCst);
                Some(ProxyFault::DelayResponse(std::time::Duration::from_secs(5)))
            } else { None }
        })));
        let mut fresh_params = wipe_params.clone();
        fresh_params["fresh"] = json!(true);
        proxy.take_requests();
        // The first backup's upload receipts are still valid, so the cloud
        // finishes the wipe pages and then holds v3 closed until they expire.
        // The op reports that time instead of waiting for it.
        let draining = call(&mut stream, route, "engram.backup_wipe", fresh_params, true).await;
        assert_eq!(draining["result"]["status"], "draining", "{draining}");
        assert_eq!(draining["result"]["complete"], false, "{draining}");
        drain_backup_wipe(&worker, account, draining["result"]["readyAtMs"].as_u64().unwrap());
        let pending_params = wipe_params.clone();
        let pending = tokio::spawn(async move { call(&mut stream, route, "engram.backup_wipe", pending_params, true).await });
        let store_path = daemon.temp_dir.join("data/cortexkit/engram/store.db");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        loop {
            if syncing.load(std::sync::atomic::Ordering::SeqCst) { break; }
            assert!(std::time::Instant::now() < deadline, "the wipe never reached post-completion chain synchronization");
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        tokio::task::block_in_place(|| {
            let registers = worker.account_rows(account, "SELECT v3_ready,backup_wiping FROM v2_registers WHERE id=1").unwrap();
            assert_eq!(registers[0].iter().map(|v| v.as_deref()).collect::<Vec<_>>(), vec![Some("1"),Some("0")]);
        });
        pending.abort();
        let (_module, mut stream, route) = support::crash_and_restart_engram_route(&daemon, module).await;
        proxy.set_fault(None);
        assert_eq!(proxy.take_requests().iter().filter(|r| r.method == "POST" && r.path.ends_with("/lifecycle")).count(), 1);
        // A backup taken after the cloud has completed, but before the caller
        // retries its lost management reply, waits for that retry: the wipe
        // journal is unfinished, so the capture stages and nothing uploads.
        // Neither side of the retry may wipe the staged backup.
        let waiting = call(&mut stream, route, "backup.run", backup_params.clone(), false).await;
        assert!(waiting.to_string().contains("backup_wipe_pending"), "{waiting}");
        assert_eq!(proxy.take_requests().iter().filter(|r| r.path.ends_with("/publish") || r.path.starts_with("/o/")).count(), 0, "nothing uploads while the wipe journal is unfinished");
        let prompts_before_resume = support::prompt_events(&daemon.operator_events).len();
        let resumed = call(&mut stream, route, "engram.backup_wipe", wipe_params.clone(), true).await;
        assert_eq!(proxy.take_requests().iter().filter(|r| r.method == "POST" && r.path.ends_with("/lifecycle")).count(), 0, "a retry must append no second act");
        assert_eq!(resumed["result"]["complete"], true, "{resumed}");
        assert_eq!(resumed["result"]["resumed"], true, "{resumed}");
        assert_eq!(support::prompt_events(&daemon.operator_events).len(), prompts_before_resume, "resuming the recorded wipe asks the person nothing");
        let again = call(&mut stream, route, "engram.backup_wipe", wipe_params.clone(), true).await;
        assert_eq!(again["result"], resumed["result"], "completed reruns return the recorded result");
        assert_eq!(proxy.take_requests().iter().filter(|r| r.method == "POST" && r.path.ends_with("/lifecycle")).count(), 0, "a retry must append no second act");
        // The staged backup publishes once the wipe is complete.
        let published = call(&mut stream, route, "backup.publish", backup_params.clone(), true).await;
        assert_eq!(published["result"]["published"], true, "{published}");
        tokio::task::block_in_place(|| {
            let rows = worker.account_rows(account, "SELECT COUNT(*) FROM v3_generations").unwrap();
            assert_eq!(rows[0][0].as_deref(), Some("1"), "the following cloud backup must survive");
        });
        let db = rusqlite::Connection::open(&store_path).unwrap();
        assert_eq!(store_value(&db, "SELECT COUNT(*) FROM generations"), 1, "the following local backup must survive");
        let fresh = call(&mut stream, route, "engram.backup_wipe", json!({"workerUrl":proxy.url(),"accountJwt":jwt,"fresh":true}), true).await;
        // The following backup's receipts are live, so this new wipe drains.
        assert_eq!(fresh["result"]["status"], "draining", "{fresh}");
        assert_eq!(proxy.take_requests().iter().filter(|r| r.method == "POST" && r.path.ends_with("/lifecycle")).count(), 1, "only an explicit fresh request appends another act");
        assert!(support::prompt_events(&daemon.operator_events).last().unwrap().to_string().contains("start a new wipe"));
    });
}

#[test]
fn ready_account_without_journal_refuses_new_wipe_and_joins_running_wipe() {
    if support::run_as_ckdev_test() {
        return;
    }
    let _kdf = support::kdf();
    let worker = WorkerHarness::start(
        engram_worker_harness::runtime_or_skip().expect("workerd required"),
        &[],
    )
    .unwrap();
    let account = [0xb9; 16];
    let client = worker.client_for_account(account).unwrap();
    let jwt = client.account_jwt().to_string();
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let (daemon, module, mut stream, route) = support::open_engram_route_with_storage().await;
        let enrolled = call(&mut stream, route, "engram.enroll", json!({"accountJwt":jwt,"quotaBytes":100_000_000}), true).await;
        crate::support::assert_vault_enrolled(&enrolled);
        let ks: Value = serde_json::from_slice(&crate::support::keystore_bytes(&daemon.temp_dir.join("data/cortexkit/engram/keystore.json"))).unwrap();
        let bytes = |name: &str| ks[name].as_array().unwrap().iter().map(|v| v.as_u64().unwrap() as u8).collect::<Vec<_>>();
        tokio::task::block_in_place(|| {
            let response = client.post_v2(account, "lifecycle", &json!({"operation":"genesis_create","account_generation":1,"quota_bytes":100_000_000,"control_head":ks["control_head"],"control_record":ks["genesis_wire"],"device":ks["device_pseudonym"]}), engram_worker_harness::V2Credential::AccountJwt).unwrap();
            assert_eq!(response.status, 200, "{}", response.text());
        });
        let params = json!({"workerUrl":proxy.url(),"accountJwt":jwt});
        proxy.take_requests();
        let refused = call(&mut stream, route, "engram.backup_wipe", params.clone(), false).await;
        assert!(refused.to_string().contains("backup_wipe_fresh_required"), "{refused}");
        assert_eq!(proxy.take_requests().iter().filter(|r| r.method == "POST" && r.path.ends_with("/lifecycle")).count(), 0, "a ready account on another device must not infer a new wipe");
        let key = ed25519_dalek::SigningKey::from_bytes(&bytes("device_seed").try_into().unwrap());
        let record = engram_core::control::sign_record(bytes("control_head").try_into().unwrap(), ks["control_seq"].as_u64().unwrap()+1, &key, engram_core::control::RecordBody::Lifecycle(engram_core::control::LifecycleAct::BackupWipe));
        let wire = engram_core::control::record_to_bytes(&record);
        let fixture = |data: Value| {
            let response = client.post_v2(account, "test-v3?quiet_wipe=1", &json!({"operation":"wipe_fixture","data":data}), engram_worker_harness::V2Credential::AccountJwt).unwrap();
            assert_eq!(response.status, 200, "{}", response.text());
            response.json().unwrap_or(Value::Null)
        };
        tokio::task::block_in_place(|| {
            fixture(json!({"action":"manual","on":true}));
            let response = client.post_v2(account, "lifecycle", &json!({"operation":"signed_act","record":wire}), engram_worker_harness::V2Credential::AccountJwt).unwrap();
            assert_eq!(response.status, 200, "{}", response.text());
        });
        let pending_params = params.clone();
        let pending = tokio::spawn(async move { call(&mut stream, route, "engram.backup_wipe", pending_params, true).await });
        let store_path = daemon.temp_dir.join("data/cortexkit/engram/store.db");
        let deadline = std::time::Instant::now()+std::time::Duration::from_secs(30);
        loop {
            let db = rusqlite::Connection::open(&store_path).unwrap();
            if db.query_row("SELECT phase FROM backup_wipe_journal WHERE id=1", [], |r| r.get::<_, String>(0)).ok().as_deref() == Some("joining") { break; }
            assert!(std::time::Instant::now()<deadline, "join intent was not durably recorded");
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        pending.abort();
        let (_module, mut stream, route) = support::crash_and_restart_engram_route(&daemon, module).await;
        let refused = call(&mut stream, route, "engram.backup_wipe", json!({"workerUrl":proxy.url(),"accountJwt":jwt,"fresh":true}), false).await;
        assert!(refused.to_string().contains("backup_wipe_incomplete"), "{refused}");
        tokio::task::block_in_place(|| {
            let mut complete = false;
            for _ in 0..150 {
                if fixture(json!({"action":"page"}))["complete"] == true { complete = true; break; }
            }
            assert!(complete, "joined cloud wipe did not finish");
        });
        let joined = call(&mut stream, route, "engram.backup_wipe", params, true).await;
        assert_eq!(joined["result"]["resumed"], true, "{joined}");
        assert_eq!(proxy.take_requests().iter().filter(|r| r.method == "POST" && r.path.ends_with("/lifecycle")).count(), 0, "joining must never sign another act");
        let db = rusqlite::Connection::open(&store_path).unwrap();
        assert_eq!(db.query_row("SELECT record_wire FROM backup_wipe_journal", [], |r| r.get::<_,Vec<u8>>(0)).unwrap(), wire);
    });
}

fn op(request: &ProxiedRequest) -> Option<&str> {
    request
        .json_body
        .as_ref()?
        .get("request")?
        .get("op")?
        .as_str()
}

fn store_value(db: &rusqlite::Connection, sql: &str) -> i64 {
    db.query_row(sql, [], |row| row.get(0)).unwrap()
}

#[test]
fn backup_wipe_then_first_publish_starts_at_rank_one_with_no_source() {
    if support::run_as_ckdev_test() {
        return;
    }
    let _kdf = support::kdf();
    let mut worker = WorkerHarness::start(
        engram_worker_harness::runtime_or_skip().expect("workerd required"),
        &[],
    )
    .unwrap();
    let account = [0xb7; 16];
    let mut client = worker.client_for_account(account).unwrap();
    let jwt = client.account_jwt().to_string();
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let (daemon, _module, mut stream, route) = support::open_engram_route_with_storage().await;
        let enrolled = call(&mut stream, route, "engram.enroll", json!({"accountJwt":jwt,"quotaBytes":100_000_000}), true).await;
        crate::support::assert_vault_enrolled(&enrolled);
        let source = daemon.temp_dir.join("source");
        std::fs::create_dir_all(source.join("tree")).unwrap();
        std::fs::write(source.join("tree/stable.bin"), vec![0x5a; 120_000]).unwrap();
        let descriptor = daemon.temp_dir.join("catalog.json");
        std::fs::write(&descriptor, r#"{"schema_version":1,"module_id":"configs","entries":[{"entry_id":"configs/tree","class":"portable","mechanism":"filetree","path":"tree"}]}"#).unwrap();
        let params = json!({"descriptorPath":descriptor,"sourceRoot":source,"workerUrl":proxy.url(),"accountJwt":jwt});
        let first = call(&mut stream, route, "backup.run", params.clone(), true).await;
        assert_eq!(first["result"]["published"], true, "{first}");
        assert_eq!(first["result"]["generation"], 1, "{first}");
        let store_path = daemon.temp_dir.join("data/cortexkit/engram/store.db");

        // Stand in for the production starting point: an account created
        // before v3, and a device whose v2 journal cursor had advanced.
        tokio::task::block_in_place(|| {
            worker
                .with_worker_stopped(|persist| {
                    let (db, _) = engram_worker_harness::open_account_do(persist, account)?;
                    db.execute("UPDATE v2_registers SET v3_ready=0 WHERE id=1", [])
                        .map_err(|e| e.to_string())?;
                    Ok(())
                })
                .unwrap();
        });
        rusqlite::Connection::open(&store_path)
            .unwrap()
            .execute("INSERT INTO journal_chain(id,next_seq,prev_object_id) VALUES(1,7,randomblob(16)) ON CONFLICT(id) DO UPDATE SET next_seq=7", [])
            .unwrap();
        // Before the wipe the old account refuses this device's publish.
        call(&mut stream, route, "backup.run", params.clone(), false).await;

        proxy.take_requests();
        let prompts_before = support::prompt_events(&daemon.operator_events).len();
        let wipe_params = json!({"workerUrl":proxy.url(),"accountJwt":jwt});
        let started = call(&mut stream, route, "engram.backup_wipe", wipe_params.clone(), true).await;
        // The first backup's upload receipts are still valid, so the cloud
        // holds v3 closed until they expire; finishing is a resume of the
        // same recorded wipe, which must not ask the person again.
        assert_eq!(started["result"]["status"], "draining", "{started}");
        drain_backup_wipe(&worker, account, started["result"]["readyAtMs"].as_u64().unwrap());
        let wiped = call(&mut stream, route, "engram.backup_wipe", wipe_params, true).await;
        assert_eq!(wiped["result"]["wiped"], true, "{wiped}");
        assert_eq!(wiped["result"]["resumed"], true, "{wiped}");
        let prompts = support::prompt_events(&daemon.operator_events);
        assert_eq!(prompts.len(), prompts_before + 1, "the wipe must ask the person first");
        assert!(prompts.last().unwrap().to_string().contains("conversation copies"), "{:?}", prompts.last());
        let wipe_acts = proxy
            .take_requests()
            .into_iter()
            .filter(|r| r.method == "POST" && r.path.ends_with("/lifecycle"))
            .count();
        assert_eq!(wipe_acts, 1, "one signed BackupWipe act");

        tokio::task::block_in_place(|| {
            let registers = worker.account_rows(account, "SELECT v3_ready,current_rank,backup_wiping FROM v2_registers WHERE id=1").unwrap();
            assert_eq!(registers[0].iter().map(|v| v.as_deref()).collect::<Vec<_>>(), vec![Some("1"), Some("0"), Some("0")]);
            let generations = worker.account_rows(account, "SELECT COUNT(*) FROM v3_generations").unwrap();
            assert_eq!(generations[0][0].as_deref(), Some("0"));
            let journal = worker.account_rows(account, "SELECT COUNT(*) FROM v2_journal").unwrap();
            assert_eq!(journal[0][0].as_deref(), Some("0"));
        });
        {
            let db = rusqlite::Connection::open(&store_path).unwrap();
            assert_eq!(store_value(&db, "SELECT COUNT(*) FROM generations"), 0);
            assert_eq!(store_value(&db, "SELECT COUNT(*) FROM journal_chain"), 0);
            assert_eq!(store_value(&db, "SELECT reserved_through FROM generation_seq_watermark WHERE id=1"), 0);
        }

        let second = call(&mut stream, route, "backup.run", params.clone(), true).await;
        assert_eq!(second["result"]["published"], true, "{second}");
        assert_eq!(second["result"]["generation"], 1, "the emptied account's first generation is rank 1: {second}");
        let requests = proxy.take_requests();
        let reserve = requests.iter().find(|r| op(r) == Some("v3.reserve")).unwrap().json_body.as_ref().unwrap();
        assert_eq!(reserve["request"]["sources"], json!([]), "nothing survives the wipe to reuse from");
        let db = rusqlite::Connection::open(&store_path).unwrap();
        assert_eq!(store_value(&db, "SELECT COALESCE(MAX(next_seq),0) FROM journal_chain"), 0, "the journal restarts at seq 0, as the emptied Worker journal admits");
        let ks: Value = serde_json::from_slice(&crate::support::keystore_bytes(&daemon.temp_dir.join("data/cortexkit/engram/keystore.json"))).unwrap();
        let bytes = |name: &str| ks[name].as_array().unwrap().iter().map(|v| v.as_u64().unwrap() as u8).collect::<Vec<_>>();
        let device: [u8; 16] = bytes("device_pseudonym").try_into().unwrap();
        tokio::task::block_in_place(|| {
            client.mint_worker_token(account, &ed25519_dalek::SigningKey::from_bytes(&bytes("device_seed").try_into().unwrap()), bytes("control_head").try_into().unwrap(), ks["account_generation"].as_u64().unwrap() as u32).unwrap();
            let state = client.get_v2_with_header(account, "state", engram_worker_harness::V2Credential::WorkerToken, "x-engram-device-pseudonym", &engram_worker_harness::hex(&device)).unwrap().json().unwrap();
            assert_eq!(state["calling_device_head"]["rank"], 1, "{state}");
            assert_eq!(state["current_rank"], 1, "{state}");
        });
    });
}

/// Turn the Worker's manual wipe mode on or off, or run one wipe page, through
/// the runtime-test control. These are harness controls, not module requests.
fn wipe_fixture(worker: &WorkerHarness, account: [u8; 16], data: Value) -> Value {
    tokio::task::block_in_place(|| {
        let client = worker.client_for_account(account).unwrap();
        let response = client
            .post_v2(
                account,
                "test-v3?quiet_wipe=1",
                &json!({"operation":"wipe_fixture","data":data}),
                engram_worker_harness::V2Credential::AccountJwt,
            )
            .unwrap();
        assert_eq!(response.status, 200, "{}", response.text());
        response.json().unwrap_or(Value::Null)
    })
}

/// Run the held cloud wipe's pages until the account is ready again.
fn finish_cloud_wipe(worker: &WorkerHarness, account: [u8; 16]) {
    for _ in 0..150 {
        if wipe_fixture(worker, account, json!({"action":"page"}))["complete"] == true {
            return;
        }
    }
    panic!("cloud wipe did not finish");
}

/// Wait until the Worker has applied the wipe act and is running its wipe.
async fn wait_for_cloud_wipe(worker: &WorkerHarness, account: [u8; 16]) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    loop {
        let wiping = wipe_fixture(
            worker,
            account,
            json!({"action":"query","sql":"SELECT backup_wiping AS w FROM v2_registers WHERE id=1"}),
        )[0]["w"]
            .as_i64();
        if wiping == Some(1) {
            return;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the wipe act never started the cloud wipe"
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
}

fn journal_phase(store_path: &std::path::Path) -> Option<String> {
    rusqlite::Connection::open(store_path)
        .unwrap()
        .query_row(
            "SELECT phase FROM backup_wipe_journal WHERE id=1",
            [],
            |row| row.get(0),
        )
        .ok()
}

async fn wait_for_journal_phase(store_path: &std::path::Path, phase: &str) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while journal_phase(store_path).as_deref() != Some(phase) {
        assert!(
            std::time::Instant::now() < deadline,
            "the wipe never reached {phase}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
}

/// Land the enrolled device's genesis in the cloud, as the first backup would.
/// Enabling backup is the human bootstrap, so this one request carries the
/// account JWT; nothing the module does afterwards needs it.
fn create_cloud_account(worker: &WorkerHarness, account: [u8; 16], temp_dir: &std::path::Path) {
    let ks: Value = serde_json::from_slice(&crate::support::keystore_bytes(
        &temp_dir.join("data/cortexkit/engram/keystore.json"),
    ))
    .unwrap();
    tokio::task::block_in_place(|| {
        let client = worker.client_for_account(account).unwrap();
        let response = client
            .post_v2(
                account,
                "lifecycle",
                &json!({"operation":"genesis_create","account_generation":ks["account_generation"],"quota_bytes":100_000_000,"control_head":ks["control_head"],"control_record":ks["genesis_wire"],"device":ks["device_pseudonym"]}),
                engram_worker_harness::V2Credential::AccountJwt,
            )
            .unwrap();
        assert_eq!(response.status, 200, "{}", response.text());
    });
}

/// A cloud wipe that outlives the daemon's worker token finishes on a later
/// resume with no account login anywhere: both `engram.backup_wipe` calls pass
/// only `workerUrl`, never an account JWT. The resumed daemon starts with no token and a keystore head from
/// before its own wipe act, so it must mint, sync and verify the chain while
/// the cloud wipe runs. The fresh wipe asks the person once; the resume asks
/// nothing.
#[test]
fn wipe_outliving_its_token_finishes_on_resume_without_any_login() {
    if support::run_as_ckdev_test() {
        return;
    }
    let _kdf = support::kdf();
    let worker = WorkerHarness::start(
        engram_worker_harness::runtime_or_skip().expect("workerd required"),
        &[],
    )
    .unwrap();
    let account = [0xba; 16];
    let jwt = worker
        .client_for_account(account)
        .unwrap()
        .account_jwt()
        .to_string();
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let (daemon, module, mut stream, route) = support::open_engram_route_with_storage().await;
        // Enabling backup is the one step that needs the person's login.
        let enrolled = call(
            &mut stream,
            route,
            "engram.enroll",
            json!({"accountJwt":jwt,"quotaBytes":100_000_000}),
            true,
        )
        .await;
        crate::support::assert_vault_enrolled(&enrolled);
        create_cloud_account(&worker, account, &daemon.temp_dir);
        let store_path = daemon.temp_dir.join("data/cortexkit/engram/store.db");
        // Hold the cloud wipe at its first page for as long as the test needs.
        wipe_fixture(&worker, account, json!({"action":"manual","on":true}));
        let no_login = json!({"workerUrl":proxy.url()});
        let mut fresh = no_login.clone();
        fresh["fresh"] = json!(true);
        let prompts_before = support::prompt_events(&daemon.operator_events).len();
        let pending = tokio::spawn(async move {
            call(&mut stream, route, "engram.backup_wipe", fresh, true).await
        });
        wait_for_cloud_wipe(&worker, account).await;
        // The computer has to have noted that the cloud took the act in. Until
        // then a later call asks again.
        wait_for_journal_phase(&store_path, "joining").await;
        pending.abort();
        assert_eq!(
            support::prompt_events(&daemon.operator_events).len(),
            prompts_before + 1,
            "the fresh wipe asks once"
        );
        let (_module, mut stream, route) =
            support::crash_and_restart_engram_route(&daemon, module).await;
        assert_eq!(journal_phase(&store_path).as_deref(), Some("joining"));
        let lifecycle_posts = proxy
            .take_requests()
            .iter()
            .filter(|r| r.method == "POST" && r.path.ends_with("/lifecycle"))
            .count();
        assert_eq!(
            lifecycle_posts, 1,
            "the act was sent under the device token"
        );

        let prompts_before_resume = support::prompt_events(&daemon.operator_events).len();
        let resume = no_login.clone();
        let resumed = tokio::spawn(async move {
            call(&mut stream, route, "engram.backup_wipe", resume, true).await
        });
        // Let the resume reach the running cloud wipe: it has minted, synced
        // and is polling `/state`, which the running wipe refuses.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        loop {
            let polls = proxy.take_requests();
            if polls
                .iter()
                .any(|r| r.method == "GET" && r.path.contains("/state"))
                || resumed.is_finished()
            {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "the resume never reached the running wipe"
            );
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert!(
            !resumed.is_finished(),
            "the resume ended before the cloud wipe finished"
        );
        finish_cloud_wipe(&worker, account);
        let resumed = resumed
            .await
            .expect("the resume answers once the cloud wipe finishes");
        assert_eq!(resumed["result"]["complete"], true, "{resumed}");
        assert_eq!(resumed["result"]["resumed"], true, "{resumed}");
        assert_eq!(
            support::prompt_events(&daemon.operator_events).len(),
            prompts_before_resume,
            "resuming the recorded wipe asks the person nothing"
        );
        assert_eq!(
            proxy
                .take_requests()
                .iter()
                .filter(|r| r.method == "POST" && r.path.ends_with("/lifecycle"))
                .count(),
            0,
            "a resume appends no second act"
        );
        assert_eq!(journal_phase(&store_path).as_deref(), Some("complete"));
    });
}

/// A daemon that published to the wiped account while its wipe journal was
/// still unfinished must not clear that publication's local records when the
/// wipe resumes: this device's head on the wiped account can only come from a
/// publish after the wipe.
#[test]
fn resume_keeps_local_state_when_this_device_already_published_to_the_wiped_account() {
    if support::run_as_ckdev_test() {
        return;
    }
    let _kdf = support::kdf();
    let worker = WorkerHarness::start(
        engram_worker_harness::runtime_or_skip().expect("workerd required"),
        &[],
    )
    .unwrap();
    let account = [0xbb; 16];
    let jwt = worker
        .client_for_account(account)
        .unwrap()
        .account_jwt()
        .to_string();
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let (daemon, module, mut stream, route) = support::open_engram_route_with_storage().await;
        let enrolled = call(&mut stream, route, "engram.enroll", json!({"accountJwt":jwt,"quotaBytes":100_000_000}), true).await;
        crate::support::assert_vault_enrolled(&enrolled);
        create_cloud_account(&worker, account, &daemon.temp_dir);
        let store_path = daemon.temp_dir.join("data/cortexkit/engram/store.db");
        wipe_fixture(&worker, account, json!({"action":"manual","on":true}));
        let wipe_params = json!({"workerUrl":proxy.url()});
        let mut fresh = wipe_params.clone();
        fresh["fresh"] = json!(true);
        let pending = tokio::spawn(async move { call(&mut stream, route, "engram.backup_wipe", fresh, true).await });
        wait_for_cloud_wipe(&worker, account).await;
        wait_for_journal_phase(&store_path, "joining").await;
        pending.abort();
        let (_module, mut stream, route) = support::crash_and_restart_engram_route(&daemon, module).await;
        finish_cloud_wipe(&worker, account);
        assert_eq!(journal_phase(&store_path).as_deref(), Some("joining"));

        // Stand in for a daemon that published while the journal was
        // unfinished: set the journal aside, publish, and put it back.
        let db = rusqlite::Connection::open(&store_path).unwrap();
        let (journal_account, record_wire): (Vec<u8>, Vec<u8>) = db
            .query_row("SELECT account_id,record_wire FROM backup_wipe_journal WHERE id=1", [], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap();
        db.execute("DELETE FROM backup_wipe_journal WHERE id=1", []).unwrap();
        let source = daemon.temp_dir.join("published-source");
        std::fs::create_dir_all(source.join("tree")).unwrap();
        std::fs::write(source.join("tree/kept.bin"), vec![0x4b; 120_000]).unwrap();
        let descriptor = daemon.temp_dir.join("published-catalog.json");
        std::fs::write(&descriptor, r#"{"schema_version":1,"module_id":"configs","entries":[{"entry_id":"configs/tree","class":"portable","mechanism":"filetree","path":"tree"}]}"#).unwrap();
        let published = call(&mut stream, route, "backup.run", json!({"descriptorPath":descriptor,"sourceRoot":source,"workerUrl":proxy.url()}), true).await;
        assert_eq!(published["result"]["published"], true, "{published}");
        db.execute(
            "INSERT INTO backup_wipe_journal(id,account_id,record_wire,phase) VALUES(1,?1,?2,'joining')",
            rusqlite::params![journal_account, record_wire],
        )
        .unwrap();
        assert_eq!(store_value(&db, "SELECT COUNT(*) FROM generations"), 1);

        let resumed = call(&mut stream, route, "engram.backup_wipe", wipe_params, true).await;
        assert_eq!(resumed["result"]["complete"], true, "{resumed}");
        assert_eq!(journal_phase(&store_path).as_deref(), Some("complete"));
        assert_eq!(store_value(&db, "SELECT COUNT(*) FROM generations"), 1, "the publication made after the wipe keeps its local records");
        let generations = wipe_fixture(
            &worker,
            account,
            json!({"action":"query","sql":"SELECT COUNT(*) AS n FROM v3_generations"}),
        );
        assert_eq!(generations[0]["n"], 1, "{generations}");
    });
}

/// One enrolled daemon and the `backup.run` parameters for its own source.
struct Device {
    daemon: support::TestDaemon,
    _module: support::ModuleProcess,
    stream: tokio::net::TcpStream,
    route: (u16, u32),
    backup: Value,
}

impl Device {
    fn store(&self) -> rusqlite::Connection {
        rusqlite::Connection::open(self.daemon.temp_dir.join("data/cortexkit/engram/store.db"))
            .unwrap()
    }

    fn keystore_path(&self) -> std::path::PathBuf {
        self.daemon
            .temp_dir
            .join("data/cortexkit/engram/keystore.json")
    }

    async fn run(&mut self, method: &str, params: Value, success: bool) -> Value {
        call(&mut self.stream, self.route, method, params, success).await
    }

    async fn backup(&mut self) -> Value {
        let params = self.backup.clone();
        let reply = self.run("backup.run", params, true).await;
        assert_eq!(reply["result"]["published"], true, "{reply}");
        reply
    }

    /// The capture failure streak and the latched outcome code.
    fn capture_latch(&self) -> (i64, Option<String>) {
        self.store()
            .query_row(
                "SELECT consecutive_failures, outcome_code FROM capture_attempt_latch WHERE id=1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap()
    }
}

/// Give `device` a one-file source of its own to back up.
fn backup_source(
    daemon: &support::TestDaemon,
    byte: u8,
) -> (std::path::PathBuf, std::path::PathBuf) {
    let source = daemon.temp_dir.join("device-source");
    std::fs::create_dir_all(source.join("tree")).unwrap();
    std::fs::write(source.join("tree/data.bin"), vec![byte; 120_000]).unwrap();
    let descriptor = daemon.temp_dir.join("device-catalog.json");
    std::fs::write(&descriptor, r#"{"schema_version":1,"module_id":"configs","entries":[{"entry_id":"configs/tree","class":"portable","mechanism":"filetree","path":"tree"}]}"#).unwrap();
    (source, descriptor)
}

/// Device A creates the account and publishes once; device B joins it through
/// the approval ceremony and has published nothing yet. B never holds the
/// account JWT: like a real second Mac, it reaches the cloud with its own
/// device token only.
async fn two_devices(proxy_url: &str, jwt: &str, account: [u8; 16]) -> (Device, Device) {
    two_devices_with_b_default_cloud(proxy_url, proxy_url, jwt, account).await
}

async fn two_devices_with_b_default_cloud(
    proxy_url: &str,
    b_default_url: &str,
    jwt: &str,
    account: [u8; 16],
) -> (Device, Device) {
    let (daemon, module, stream, route) = support::open_engram_route_with_storage().await;
    let (source, descriptor) = backup_source(&daemon, 0x6a);
    let mut a = Device {
        backup: json!({"descriptorPath":descriptor,"sourceRoot":source,"workerUrl":proxy_url,"accountJwt":jwt}),
        daemon,
        _module: module,
        stream,
        route,
    };
    let enrolled = a
        .run(
            "engram.enroll",
            json!({"accountJwt":jwt,"quotaBytes":100_000_000}),
            true,
        )
        .await;
    crate::support::assert_vault_enrolled(&enrolled);
    a.backup().await;

    let (daemon, module, stream, route) =
        support::open_engram_route_with_dev_cloud(&b_default_url.replace("127.0.0.1", "localhost"))
            .await;
    let (source, descriptor) = backup_source(&daemon, 0x7b);
    let mut b = Device {
        backup: json!({"descriptorPath":descriptor,"sourceRoot":source,"workerUrl":proxy_url}),
        daemon,
        _module: module,
        stream,
        route,
    };
    let requested = b
        .run(
            "engram.enroll_request",
            json!({"accountId": engram_worker_harness::hex(&account)}),
            true,
        )
        .await;
    let challenged = a
        .run(
            "engram.enroll_challenge",
            json!({"requestBlob": requested["result"]["requestBlob"]}),
            true,
        )
        .await;
    let approved = a
        .run(
            "engram.enroll_approve",
            json!({"challengeId": challenged["result"]["challengeId"], "confirm": true, "workerUrl": proxy_url, "accountJwt": jwt}),
            true,
        )
        .await;
    let completed = b
        .run(
            "engram.enroll_complete",
            json!({"challengeBlob": challenged["result"]["challengeBlob"], "approveBlob": approved["result"]["approveBlob"]}),
            true,
        )
        .await;
    assert_eq!(completed["result"]["enrolled"], true, "{completed}");
    (a, b)
}

/// Device A wipes the account's backups and waits the wipe out to the end, as
/// the person did on the first Mac.
async fn wipe_from(
    a: &mut Device,
    worker: &WorkerHarness,
    account: [u8; 16],
    proxy_url: &str,
    jwt: &str,
) {
    let params = json!({"workerUrl":proxy_url,"accountJwt":jwt});
    let mut fresh = params.clone();
    fresh["fresh"] = json!(true);
    let started = a.run("engram.backup_wipe", fresh, true).await;
    if started["result"]["status"] == "draining" {
        drain_backup_wipe(
            worker,
            account,
            started["result"]["readyAtMs"].as_u64().unwrap(),
        );
        let finished = a.run("engram.backup_wipe", params, true).await;
        assert_eq!(finished["result"]["complete"], true, "{finished}");
    } else {
        assert_eq!(started["result"]["complete"], true, "{started}");
    }
}

fn cloud_generations(worker: &WorkerHarness, account: [u8; 16]) -> i64 {
    wipe_fixture(
        worker,
        account,
        json!({"action":"query","sql":"SELECT COUNT(*) AS n FROM v3_generations"}),
    )[0]["n"]
        .as_i64()
        .unwrap()
}

fn start_worker() -> WorkerHarness {
    WorkerHarness::start(
        engram_worker_harness::runtime_or_skip().expect("workerd required"),
        &[],
    )
    .unwrap()
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
}

/// The second Mac's case: B published, then A wiped the account's backups.
/// B's ledger still names a head and objects the cloud deleted, so B clears
/// its own copy once, without asking, and publishes a fresh generation, and
/// the stale state never counts as a capture failure.
#[test]
fn second_device_clears_its_backup_state_once_after_another_device_wipes() {
    if support::run_as_ckdev_test() {
        return;
    }
    let _kdf = support::kdf();
    let worker = start_worker();
    let account = [0xc1; 16];
    let jwt = worker
        .client_for_account(account)
        .unwrap()
        .account_jwt()
        .to_string();
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    runtime().block_on(async {
        let (mut a, mut b) = two_devices(&proxy.url(), &jwt, account).await;
        let before = b.backup().await;
        assert_eq!(before["result"]["generation"], 1, "{before}");
        b.backup().await;
        assert_eq!(
            store_value(
                &b.store(),
                "SELECT COUNT(*) FROM generations WHERE published=1"
            ),
            2
        );

        wipe_from(&mut a, &worker, account, &proxy.url(), &jwt).await;
        assert_eq!(cloud_generations(&worker, account), 0);
        let prompts_before = support::prompt_events(&b.daemon.operator_events).len();

        let after = b.backup().await;
        assert_eq!(
            after["result"]["generation"], 1,
            "the wiped account's first generation from B is rank 1: {after}"
        );
        let db = b.store();
        assert_eq!(
            store_value(&db, "SELECT COUNT(*) FROM generations"),
            1,
            "B's pre-wipe generations are gone"
        );
        assert_eq!(
            db.query_row(
                "SELECT phase FROM backup_wipe_journal WHERE id=1",
                [],
                |row| row.get::<_, String>(0)
            )
            .unwrap(),
            "complete",
            "B records the wipe it adopted"
        );
        assert_eq!(
            b.capture_latch(),
            (0, None),
            "the stale state cost B no capture strike"
        );
        assert_eq!(cloud_generations(&worker, account), 1);
        assert_eq!(
            support::prompt_events(&b.daemon.operator_events).len(),
            prompts_before,
            "clearing local state to match an approved wipe asks nothing"
        );

        // Once per wipe: the next backup builds on the fresh generation.
        let next = b.backup().await;
        assert_eq!(next["result"]["generation"], 2, "{next}");
        assert_eq!(
            store_value(
                &b.store(),
                "SELECT COUNT(*) FROM generations WHERE published=1"
            ),
            2
        );
    });
}

/// A healthy second device, on an account nobody wiped, never clears its
/// backup state.
#[test]
fn second_device_without_a_wipe_keeps_its_backup_state() {
    if support::run_as_ckdev_test() {
        return;
    }
    let _kdf = support::kdf();
    let worker = start_worker();
    let account = [0xc2; 16];
    let jwt = worker
        .client_for_account(account)
        .unwrap()
        .account_jwt()
        .to_string();
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    runtime().block_on(async {
        let (mut a, mut b) = two_devices(&proxy.url(), &jwt, account).await;
        b.backup().await;
        a.backup().await;
        let second = b.backup().await;
        assert_eq!(second["result"]["generation"], 2, "{second}");
        let db = b.store();
        assert_eq!(
            store_value(&db, "SELECT COUNT(*) FROM generations WHERE published=1"),
            2
        );
        assert_eq!(
            store_value(&db, "SELECT COUNT(*) FROM backup_wipe_journal"),
            0
        );
        assert_eq!(b.capture_latch(), (0, None));
    });
}

/// A second device that first published after another device's wipe keeps
/// that publication: its head is in the cloud, so nothing it holds is stale.
#[test]
fn second_device_keeps_a_generation_it_published_after_the_wipe() {
    if support::run_as_ckdev_test() {
        return;
    }
    let _kdf = support::kdf();
    let worker = start_worker();
    let account = [0xc3; 16];
    let jwt = worker
        .client_for_account(account)
        .unwrap()
        .account_jwt()
        .to_string();
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let background = RecordingProxy::start(worker.base_url()).unwrap();
    runtime().block_on(async {
        let (mut a, mut b) =
            two_devices_with_b_default_cloud(&proxy.url(), &background.url(), &jwt, account).await;
        // Let B publish through its explicit Worker URL before its session
        // writer can finish adopting the wipe through the default URL.
        let reply_gate = std::sync::Arc::new(tokio::sync::Mutex::new(()));
        let held = std::sync::Arc::clone(&reply_gate).lock_owned().await;
        background.hold_responses(Box::new(move |_| {
            let gate = std::sync::Arc::clone(&reply_gate);
            Some(Box::new(move || drop(gate.blocking_lock())))
        }));
        wipe_from(&mut a, &worker, account, &proxy.url(), &jwt).await;
        let first = b.backup().await;
        assert_eq!(first["result"]["generation"], 1, "{first}");
        let second = b.backup().await;
        assert_eq!(second["result"]["generation"], 2, "{second}");
        let db = b.store();
        let completed_wipes = || {
            store_value(
                &db,
                "SELECT COUNT(*) FROM backup_wipe_journal WHERE phase='complete'",
            )
        };
        assert_eq!(completed_wipes(), 0, "B published before adopting the wipe");
        drop(held);
        // Publication does not wait for the session writer's journal commit.
        tokio::time::timeout(std::time::Duration::from_secs(120), async {
            let mut poll = tokio::time::interval(std::time::Duration::from_millis(20));
            loop {
                poll.tick().await;
                if completed_wipes() != 0 {
                    break;
                }
            }
        })
        .await
        .expect("the session writer did not finish adopting the wipe");
        assert_eq!(
            store_value(&db, "SELECT COUNT(*) FROM generations WHERE published=1"),
            2,
            "the post-wipe generation is kept"
        );
        assert!(
            second["result"]["cloud"]["reusedObjects"]
                .as_u64()
                .is_some_and(|reused| reused > 0),
            "B still knows what it uploaded after the wipe: {second}"
        );
        assert_eq!(
            completed_wipes(),
            1,
            "B notes the wipe as dealt with, although it had nothing to clear"
        );
        assert_eq!(cloud_generations(&worker, account), 2);
    });
}

/// The halted second Mac's exact state: it joined the account through the
/// ceremony with a keystore written before `cloud_account` existed, its local
/// backup records were cleared, it staged captures that never published, and it
/// holds no published generation. Its next backup must publish a fresh
/// generation with no capture strike, rather than reuse its own staged
/// objects, which no cloud source holds.
#[test]
fn second_device_with_only_staged_captures_publishes_without_reusing_them() {
    if support::run_as_ckdev_test() {
        return;
    }
    let _kdf = support::kdf();
    let worker = start_worker();
    let account = [0xc4; 16];
    let jwt = worker
        .client_for_account(account)
        .unwrap()
        .account_jwt()
        .to_string();
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    runtime().block_on(async {
        let (_a, mut b) = two_devices(&proxy.url(), &jwt, account).await;
        let read_keystore = |path: &std::path::Path| -> Value {
            serde_json::from_slice(&crate::support::keystore_bytes(path)).unwrap()
        };
        assert_eq!(
            read_keystore(&b.keystore_path())["cloud_account"],
            true,
            "a ceremony enrollment records its cloud account"
        );

        let mut staged = b.backup.clone();
        staged["stageOnly"] = json!(true);
        // Several distinct objects, as on a real machine: the worker names
        // one stale object per refusal, so a single object would be cleared
        // by the one in-request re-capture and hide the failure.
        let tree = b.daemon.temp_dir.join("device-source/tree");
        let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
        for file in 0..4 {
            let bytes: Vec<u8> = (0..1_500_000)
                .map(|_| {
                    seed ^= seed << 13;
                    seed ^= seed >> 7;
                    seed ^= seed << 17;
                    seed as u8
                })
                .collect();
            std::fs::write(tree.join(format!("varied-{file}.bin")), bytes).unwrap();
        }
        // The first capture stages the objects, the next one reuses them. The
        // daemon marks the keystore again when it checks in with the cloud by
        // itself, so remove the mark each time and allow one capture to miss it.
        let mut reply = Value::Null;
        for _ in 0..3 {
            let mut keystore = read_keystore(&b.keystore_path());
            keystore.as_object_mut().unwrap().remove("cloud_account");
            crate::support::write_keystore(
                &b.keystore_path(),
                &serde_json::to_vec(&keystore).unwrap(),
            );
            reply = b.run("backup.run", staged.clone(), true).await;
            assert_eq!(reply["result"]["published"], false, "{reply}");
            if reply["result"]["pinnedObjects"].as_u64().unwrap() > 2 {
                break;
            }
        }
        assert!(
            reply["result"]["pinnedObjects"].as_u64().unwrap() > 2,
            "the old keystore plans reuse of its own staged objects, as the halted Mac did: {reply}"
        );
        assert_eq!(
            store_value(
                &b.store(),
                "SELECT COUNT(*) FROM generations WHERE published=1"
            ),
            0
        );

        proxy.take_requests();
        let published = b.backup().await;
        assert_eq!(
            b.capture_latch(),
            (0, None),
            "no capture strike: {published}"
        );
        assert_eq!(cloud_generations(&worker, account), 2);
        assert_eq!(
            read_keystore(&b.keystore_path())["cloud_account"],
            true,
            "the cloud's token mint marks the old keystore"
        );

        // From now on B plans no reuse the cloud cannot honour: one commit,
        // no refused commit and re-capture.
        proxy.take_requests();
        b.backup().await;
        let commits = proxy
            .take_requests()
            .iter()
            .filter(|r| op(r) == Some("v3.commit"))
            .count();
        assert_eq!(commits, 1);
    });
}

/// Sign `acts` one after another at the end of the history that the keystore of
/// `daemon` knows. Returns the bytes of each record.
fn sign_acts(
    daemon: &support::TestDaemon,
    acts: Vec<engram_core::control::LifecycleAct>,
) -> Vec<Vec<u8>> {
    let ks: Value = serde_json::from_slice(&crate::support::keystore_bytes(
        &daemon.temp_dir.join("data/cortexkit/engram/keystore.json"),
    ))
    .unwrap();
    let bytes = |name: &str| -> [u8; 32] {
        ks[name]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_u64().unwrap() as u8)
            .collect::<Vec<_>>()
            .try_into()
            .unwrap()
    };
    let key = ed25519_dalek::SigningKey::from_bytes(&bytes("device_seed"));
    let mut parent = bytes("control_head");
    let mut seq = ks["control_seq"].as_u64().unwrap();
    acts.into_iter()
        .map(|act| {
            seq += 1;
            let record = engram_core::control::sign_record(
                parent,
                seq,
                &key,
                engram_core::control::RecordBody::Lifecycle(act),
            );
            parent = engram_core::control::record_hash(&record);
            engram_core::control::record_to_bytes(&record)
        })
        .collect()
}

/// Add a signed record to the account's history without the module's help, as
/// another computer of the account would.
fn append_record(worker: &WorkerHarness, account: [u8; 16], wire: &[u8]) {
    tokio::task::block_in_place(|| {
        let response = worker
            .client_for_account(account)
            .unwrap()
            .post_v2(
                account,
                "lifecycle",
                &json!({"operation":"signed_act","record":wire}),
                engram_worker_harness::V2Credential::AccountJwt,
            )
            .unwrap();
        assert_eq!(response.status, 200, "{}", response.text());
    });
}

fn record_unsent_wipe(daemon: &support::TestDaemon, account: [u8; 16], wire: &[u8]) {
    rusqlite::Connection::open(daemon.temp_dir.join("data/cortexkit/engram/store.db"))
        .unwrap()
        .execute(
            "INSERT OR REPLACE INTO backup_wipe_journal(id,account_id,record_wire,phase)
             VALUES(1,?1,?2,'prepared')",
            rusqlite::params![account.as_slice(), wire],
        )
        .unwrap();
}

fn wipe_posts(proxy: &RecordingProxy) -> usize {
    proxy
        .take_requests()
        .iter()
        .filter(|r| r.method == "POST" && r.path.ends_with("/lifecycle"))
        .count()
}

fn retention_change() -> engram_core::control::LifecycleAct {
    engram_core::control::LifecycleAct::RetentionPolicySet {
        keep_generations: 5,
        keep_days: None,
    }
}

/// The wipe was recorded but never reached the cloud, and then the history of
/// the account went on. The recorded act can't land any more, so a resume has to
/// sign the wipe again, or no backup from this computer uploads ever again.
/// Other computers may have backed up since, so the person is asked once more.
#[test]
fn an_unsent_wipe_is_signed_again_after_another_record_took_its_place() {
    if support::run_as_ckdev_test() {
        return;
    }
    let _kdf = support::kdf();
    let worker = start_worker();
    let account = [0xc5; 16];
    let jwt = worker
        .client_for_account(account)
        .unwrap()
        .account_jwt()
        .to_string();
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    runtime().block_on(async {
        let (daemon, _module, mut stream, route) = support::open_engram_route_with_storage().await;
        let enrolled = call(
            &mut stream,
            route,
            "engram.enroll",
            json!({"accountJwt":jwt,"quotaBytes":100_000_000}),
            true,
        )
        .await;
        crate::support::assert_vault_enrolled(&enrolled);
        let (source, descriptor) = backup_source(&daemon, 0x5c);
        let backup = json!({"descriptorPath":descriptor,"sourceRoot":source,"workerUrl":proxy.url(),"accountJwt":jwt});
        let first = call(&mut stream, route, "backup.run", backup.clone(), true).await;
        assert_eq!(first["result"]["published"], true, "{first}");

        let unsent = sign_acts(&daemon, vec![engram_core::control::LifecycleAct::BackupWipe]);
        let taken = sign_acts(&daemon, vec![retention_change()]);
        record_unsent_wipe(&daemon, account, &unsent[0]);
        append_record(&worker, account, &taken[0]);
        proxy.take_requests();
        let prompts = support::prompt_events(&daemon.operator_events).len();

        let params = json!({"workerUrl":proxy.url(),"accountJwt":jwt});
        let mut reply = call(&mut stream, route, "engram.backup_wipe", params.clone(), true).await;
        if reply["result"]["status"] == "draining" {
            drain_backup_wipe(&worker, account, reply["result"]["readyAtMs"].as_u64().unwrap());
            reply = call(&mut stream, route, "engram.backup_wipe", params, true).await;
        }
        assert_eq!(reply["result"]["complete"], true, "{reply}");
        assert_eq!(wipe_posts(&proxy), 1, "the wipe is sent once, at its new place");
        assert_eq!(cloud_generations(&worker, account), 0);
        let asked = support::prompt_events(&daemon.operator_events);
        assert_eq!(
            asked.len(),
            prompts + 1,
            "once before it is sent, and not again to finish it"
        );
        let question = asked.last().unwrap().to_string();
        assert!(question.contains("of all computers up to now"), "{question}");
        let next = call(&mut stream, route, "backup.run", backup, true).await;
        assert_eq!(next["result"]["published"], true, "{next}");
    });
}

/// The same, but another wipe has completed since, and a backup followed it. The
/// unsent wipe has nothing left to do, and signing it again would delete that
/// backup.
#[test]
fn an_unsent_wipe_joins_a_later_wipe_and_keeps_what_was_backed_up_after_it() {
    if support::run_as_ckdev_test() {
        return;
    }
    let _kdf = support::kdf();
    let worker = start_worker();
    let account = [0xc6; 16];
    let jwt = worker
        .client_for_account(account)
        .unwrap()
        .account_jwt()
        .to_string();
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    runtime().block_on(async {
        let (daemon, _module, mut stream, route) = support::open_engram_route_with_storage().await;
        let enrolled = call(
            &mut stream,
            route,
            "engram.enroll",
            json!({"accountJwt":jwt,"quotaBytes":100_000_000}),
            true,
        )
        .await;
        crate::support::assert_vault_enrolled(&enrolled);
        create_cloud_account(&worker, account, &daemon.temp_dir);
        let wipe = engram_core::control::LifecycleAct::BackupWipe;
        let unsent = sign_acts(&daemon, vec![wipe.clone()]);
        let landed = sign_acts(&daemon, vec![retention_change(), wipe]);
        wipe_fixture(&worker, account, json!({"action":"manual","on":true}));
        for wire in &landed {
            append_record(&worker, account, wire);
        }
        finish_cloud_wipe(&worker, account);
        let (source, descriptor) = backup_source(&daemon, 0x6c);
        let backup = json!({"descriptorPath":descriptor,"sourceRoot":source,"workerUrl":proxy.url(),"accountJwt":jwt});
        let published = call(&mut stream, route, "backup.run", backup, true).await;
        assert_eq!(published["result"]["published"], true, "{published}");
        record_unsent_wipe(&daemon, account, &unsent[0]);
        proxy.take_requests();

        let params = json!({"workerUrl":proxy.url(),"accountJwt":jwt});
        let joined = call(&mut stream, route, "engram.backup_wipe", params, true).await;
        assert_eq!(joined["result"]["complete"], true, "{joined}");
        assert_eq!(wipe_posts(&proxy), 0, "no second wipe is sent");
        assert_eq!(cloud_generations(&worker, account), 1);
        let db =
            rusqlite::Connection::open(daemon.temp_dir.join("data/cortexkit/engram/store.db"))
                .unwrap();
        assert_eq!(store_value(&db, "SELECT COUNT(*) FROM generations"), 1);
        assert_eq!(
            db.query_row("SELECT record_wire FROM backup_wipe_journal", [], |row| row
                .get::<_, Vec<u8>>(0))
                .unwrap(),
            landed[1]
        );
    });
}
