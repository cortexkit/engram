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
        call(&mut stream, route, "engram.recovery_confirm", json!({"recoveryCode":enrolled["result"]["recoveryCode"]}), true).await;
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
        // Publish after the cloud has completed, but before the caller retries
        // its lost management reply. Neither side of that retry may wipe it.
        let published = call(&mut stream, route, "backup.run", backup_params, true).await;
        assert_eq!(published["result"]["published"], true, "{published}");
        proxy.take_requests();
        let resumed = call(&mut stream, route, "engram.backup_wipe", wipe_params.clone(), true).await;
        assert_eq!(proxy.take_requests().iter().filter(|r| r.method == "POST" && r.path.ends_with("/lifecycle")).count(), 0, "a retry must append no second act");
        assert_eq!(resumed["result"]["complete"], true, "{resumed}");
        assert_eq!(resumed["result"]["resumed"], true, "{resumed}");
        let again = call(&mut stream, route, "engram.backup_wipe", wipe_params.clone(), true).await;
        assert_eq!(again["result"], resumed["result"], "completed reruns return the recorded result");
        assert_eq!(proxy.take_requests().iter().filter(|r| r.method == "POST" && r.path.ends_with("/lifecycle")).count(), 0, "a retry must append no second act");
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
        call(&mut stream, route, "engram.recovery_confirm", json!({"recoveryCode":enrolled["result"]["recoveryCode"]}), true).await;
        let ks: Value = serde_json::from_slice(&std::fs::read(daemon.temp_dir.join("data/cortexkit/engram/keystore.json")).unwrap()).unwrap();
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
        call(&mut stream, route, "engram.recovery_confirm", json!({"recoveryCode":enrolled["result"]["recoveryCode"]}), true).await;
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
        let wiped = call(&mut stream, route, "engram.backup_wipe", json!({"workerUrl":proxy.url(),"accountJwt":jwt}), true).await;
        assert_eq!(wiped["result"]["wiped"], true, "{wiped}");
        assert_eq!(wiped["result"]["resumed"], false, "{wiped}");
        let prompts = support::prompt_events(&daemon.operator_events);
        assert_eq!(prompts.len(), prompts_before + 1, "the wipe must ask the person first");
        assert!(prompts.last().unwrap().to_string().contains("conversation-stream"), "{:?}", prompts.last());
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
        let ks: Value = serde_json::from_slice(&std::fs::read(daemon.temp_dir.join("data/cortexkit/engram/keystore.json")).unwrap()).unwrap();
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
