//! `engram.backup_wipe` against local workerd: the clean start of the v3
//! cloud plane, from an account created before v3 to its first publish.
#![forbid(unsafe_code)]
#[path = "support/mod.rs"]
mod support;

use engram_worker_harness::{
    proxy::{ProxiedRequest, RecordingProxy},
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
