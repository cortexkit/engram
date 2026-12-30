//! Daemon publication exercised against local workerd, account SQL and R2.
#![forbid(unsafe_code)]
#[path = "support/mod.rs"]
mod support;

use engram_worker_harness::{
    proxy::{ProxiedRequest, ProxyFault, RecordingProxy},
    V2Credential, WorkerClient, WorkerHarness,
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
fn deletion(url: &str, token: &str, account: [u8; 16], id: [u8; 16]) {
    let r = engram_worker_harness::local_http_client().build().unwrap()
        .post(format!("{url}/a/{}/test-v3", engram_worker_harness::hex(&account)))
        .bearer_auth(token).header("content-type","application/json").body(serde_json::to_vec(&json!({"operation":"retention_fixture","data":{"action":"deletion","id":id,"state":0}})).unwrap()).send().unwrap();
    assert_eq!(r.status(), 200, "{}", r.text().unwrap());
}
fn names_id(value: &Value, id: [u8; 16]) -> bool {
    value == &json!(id)
        || value == &json!(engram_worker_harness::hex(&id))
        || match value {
            Value::Array(a) => a.iter().any(|v| names_id(v, id)),
            Value::Object(o) => o.values().any(|v| names_id(v, id)),
            _ => false,
        }
}

fn second_device_quota_raise(
    worker: &WorkerHarness,
    publisher: &WorkerClient,
    account: [u8; 16],
    ks: &Value,
) -> (WorkerClient, Value, [u8; 32]) {
    use ed25519_dalek::SigningKey;
    use engram_core::control::{
        record_hash, record_to_bytes, sign_record, LifecycleAct, RecordBody,
    };

    let bytes = |name| {
        ks[name]
            .as_array()
            .unwrap()
            .iter()
            .map(|b| b.as_u64().unwrap() as u8)
            .collect::<Vec<_>>()
    };
    let publisher_key = SigningKey::from_bytes(&bytes("device_seed").try_into().unwrap());
    let other_key = SigningKey::from_bytes(&[0x97; 32]);
    let other_pubkey = other_key.verifying_key().to_bytes();
    let other_device = engram_core::cloud::sync::device_pseudonym(&other_pubkey);
    let parent: [u8; 32] = bytes("control_head").try_into().unwrap();
    let seq = ks["control_seq"].as_u64().unwrap() + 1;
    let add = sign_record(
        parent,
        seq,
        &publisher_key,
        RecordBody::RosterAdd {
            new_pubkey: other_pubkey,
            device_pseudonym: other_device,
            ts: seq + 1,
        },
    );
    let head = record_hash(&add);
    let reply = publisher.post_v2(account, "roster", &json!({
        "operation":"control_head_cas", "expected_head":parent, "new_head":head,
        "seq":seq, "record":record_to_bytes(&add), "devices":[bytes("device_pseudonym"), other_device.to_vec()],
    }), V2Credential::WorkerToken).unwrap();
    assert_eq!(reply.status, 200, "{}", reply.text());
    let mut other = worker.client_for_account(account).unwrap();
    other
        .mint_worker_token(
            account,
            &other_key,
            head,
            ks["account_generation"].as_u64().unwrap() as u32,
        )
        .unwrap();
    let quota = sign_record(
        head,
        seq + 1,
        &other_key,
        RecordBody::Lifecycle(LifecycleAct::QuotaRaise {
            quota_bytes: 100_000_002,
        }),
    );
    (
        other,
        json!({"operation":"signed_act", "record":record_to_bytes(&quota)}),
        record_hash(&quota),
    )
}

fn scenario(mode: &'static str) {
    if support::run_as_ckdev_test() {
        return;
    }
    let _kdf = support::kdf();
    let mut worker = WorkerHarness::start(
        engram_worker_harness::runtime_or_skip().expect("workerd required"),
        &[],
    )
    .unwrap();
    let account = [0xe1; 16];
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
        let payload = vec![0x56;180_000];
        std::fs::write(source.join("tree/stable.bin"), &payload).unwrap();
        let descriptor = daemon.temp_dir.join("catalog.json");
        std::fs::write(&descriptor, r#"{"schema_version":1,"module_id":"configs","entries":[{"entry_id":"configs/tree","class":"portable","mechanism":"filetree","path":"tree"}]}"#).unwrap();
        let params = json!({"descriptorPath":descriptor,"sourceRoot":source,"workerUrl":proxy.url(),"accountJwt":jwt});
        let first = call(&mut stream, route, "backup.run", params.clone(), true).await;
        assert_eq!(first["result"]["published"], true, "{first}");
        let first_requests = proxy.take_requests();
        let ks: Value = serde_json::from_slice(&crate::support::keystore_bytes(&daemon.temp_dir.join("data/cortexkit/engram/keystore.json"))).unwrap();
        let bytes = |name: &str| ks[name].as_array().unwrap().iter().map(|v| v.as_u64().unwrap() as u8).collect::<Vec<_>>();
        let device: [u8;16] = bytes("device_pseudonym").try_into().unwrap();
        tokio::task::block_in_place(|| {
            client.mint_worker_token(account, &ed25519_dalek::SigningKey::from_bytes(&bytes("device_seed").try_into().unwrap()), bytes("control_head").try_into().unwrap(), ks["account_generation"].as_u64().unwrap() as u32).unwrap();
            let state = client.get_v2_with_header(account,"state",engram_worker_harness::V2Credential::WorkerToken,"x-engram-device-pseudonym",&engram_worker_harness::hex(&device)).unwrap().json().unwrap();
            assert_eq!(state["calling_device_head"]["rank"], first["result"]["generation"]);
            assert!(state["calling_device_head"]["manifest_id"].is_string());
            let readiness = worker.account_rows(account,"SELECT v3_ready FROM v2_registers WHERE id=1").unwrap();
            assert_eq!(readiness[0][0].as_deref(), Some("1"), "wrapper-first genesis must be v3 ready");
            if mode == "reuse" {
                let sweep = worker.account_rows(account,"SELECT deadline FROM v2_tasks WHERE kind=110").unwrap();
                assert_eq!(sweep.len(),1,"the first v3 commit must arm the daily sweep");
                let deadline: u64 = sweep[0][0].as_deref().unwrap().parse().unwrap();
                let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64;
                assert!(deadline > now && deadline <= now + 24*60*60*1000,"first sweep deadline: {deadline}");
            }
            let raised = client.post_v2(account,"lifecycle",&json!({"operation":"quota_set","quota_bytes":100_000_001}),engram_worker_harness::V2Credential::AccountJwt).unwrap();
            assert_eq!(raised.status,200,"{}",raised.text());
            let readiness = worker.account_rows(account,"SELECT v3_ready FROM v2_registers WHERE id=1").unwrap();
            assert_eq!(readiness[0][0].as_deref(),Some("1"),"ordinary register updates cannot clear readiness");
        });
        let first_puts: std::collections::BTreeSet<_> = first_requests.iter().filter(|r| r.method == "PUT" && r.path.starts_with("/o/")).map(|r| r.path.clone()).collect();
        assert!(!first_puts.is_empty());
        let reserve = first_requests.iter().find(|r| op(r) == Some("v3.reserve")).unwrap().json_body.as_ref().unwrap();
        assert_eq!(reserve["request"]["sources"], json!([]));
        let reserved: u64 = reserve["request"]["bytes"].as_str().unwrap().parse().unwrap();
        assert_eq!(reserved,first_requests.iter().filter(|r|r.method=="PUT"&&r.path.starts_with("/o/")).map(|r|r.request_body_bytes).sum::<u64>(),"only uploaded bytes are reserved");
        let expiry: u64 = reserve["request"]["expires_at"].as_str().unwrap().parse().unwrap();
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64;
        assert!(expiry > now && expiry <= now + 48*60*60*1000);
        assert!(first_requests.iter().filter(|r| op(r) == Some("v3.claim_batch")).all(|r| r.json_body.as_ref().unwrap()["request"]["claims"].as_array().unwrap().len() <= 4096));
        for r in &first_requests {
            if r.method == "GET" && r.path.starts_with("/o/") { assert!(!first_puts.contains(&r.path), "publish must not GET its uploaded bytes"); }
        }
        let staging = daemon.temp_dir.join("data/cortexkit/engram/staging");
        let aside = daemon.temp_dir.join("staging-aside");
        std::fs::rename(&staging, &aside).unwrap();
        let target = daemon.temp_dir.join("restore-first");
        if mode == "cloud_only" {
            let db = rusqlite::Connection::open(daemon.temp_dir.join("data/cortexkit/engram/store.db")).unwrap();
            assert_eq!(db.execute("DELETE FROM generations WHERE device_seq=1",[]).unwrap(),1,"the restore must resolve its manifest digest through /generations, not the local ledger");
        }
        call(&mut stream, route, "restore.run", json!({"generation":first["result"]["generation"],"targetRoot":target,"workerUrl":proxy.url(),"accountJwt":jwt}), true).await;
        assert_eq!(std::fs::read(target.join("configs_tree/stable.bin")).unwrap(), payload);
        if mode == "cloud_only" { return; }
        std::fs::rename(&aside, &staging).unwrap();
        proxy.take_requests();
        let mut second_params = params.clone();
        if mode == "unconfirmed" {
            proxy.set_fault(Some(Box::new(|r|if r.method=="PUT"&&r.path.starts_with("/o/") {Some(ProxyFault::DropRequest)} else {None})));
            call(&mut stream,route,"backup.run",second_params,false).await;
            let requests=proxy.take_requests();
            assert!(requests.iter().any(|r|r.method=="PUT"&&r.fault==Some(ProxyFault::DropRequest)));
            let db=rusqlite::Connection::open(daemon.temp_dir.join("data/cortexkit/engram/store.db")).unwrap();
            let n:i64=db.query_row("SELECT COUNT(*) FROM publication_upload_receipts r JOIN publication_attempts a ON a.pub_id=r.pub_id JOIN generations g ON g.device_seq=a.generation_seq WHERE g.published=0",[],|r|r.get(0)).unwrap();
            assert_eq!(n,0,"an unconfirmed PUT must never create a durable receipt");
            proxy.set_fault(None);
            call(&mut stream,route,"backup.publish",json!({"workerUrl":proxy.url(),"accountJwt":jwt}),true).await;
            return;
        }
        if mode == "stale" { second_params["testPublishWithoutSources"] = json!(true); }
        let refused_id = if mode == "deleted" || mode == "deleted_piece" {
            let claim: engram_core::client_ops::PublishClaim = first_requests.iter()
                .filter(|r| op(r) == Some("v3.claim_batch"))
                .flat_map(|r| r.json_body.as_ref().unwrap()["request"]["claims"].as_array().unwrap())
                .map(|v| serde_json::from_value(v.clone()).unwrap())
                .find(|c: &engram_core::client_ops::PublishClaim| if mode=="deleted_piece" {c.object_type==engram_core::envelope::ObjectType::IndexPiece as u8} else {c.object_type != engram_core::envelope::ObjectType::Manifest as u8 && c.object_type != engram_core::envelope::ObjectType::IndexPiece as u8}).unwrap();
            tokio::task::block_in_place(|| deletion(&worker.base_url(),client.worker_token().unwrap(),account,claim.object_id));
            Some(claim.object_id)
        } else { None };
        if mode == "repeat" {
            let url = worker.base_url();
            let token = client.worker_token().unwrap().to_string();
            proxy.set_fault(Some(Box::new(move |r| {
                if op(r) == Some("v3.claim_batch") {
                    let claim: engram_core::client_ops::PublishClaim = serde_json::from_value(r.json_body.as_ref().unwrap()["request"]["claims"][0].clone()).unwrap();
                    deletion(&url,&token,account,claim.object_id);
                }
                None
            })));
            let error = call(&mut stream, route, "backup.run", second_params, false).await;
            assert!(error["message"].as_str().unwrap().contains("object_being_deleted"),"{error}");
            assert!(error["message"].as_str().unwrap().contains("ids"),"{error}");
            let requests = proxy.take_requests();
            assert_eq!(requests.iter().filter(|r| op(r) == Some("v3.reserve")).count(),2,"exactly one recapture");
            assert_eq!(requests.iter().filter(|r| op(r) == Some("v3.claim_batch")).count(),2);
            let db = rusqlite::Connection::open(daemon.temp_dir.join("data/cortexkit/engram/store.db")).unwrap();
            let n: i64 = db.query_row("SELECT COUNT(*) FROM publication_claim_batches c JOIN publication_attempts a ON a.pub_id=c.pub_id JOIN generations g ON g.device_seq=a.generation_seq WHERE g.published=0",[],|r| r.get(0)).unwrap();
            assert_eq!(n,0,"refused claims persist no receipts");
            return;
        }
        if mode == "resume" { second_params["testStopAfterFirstUpload"] = json!(true); }
        let quota_head = if matches!(mode, "control_begin" | "control_commit" | "control_page") {
            let (other, request, new_head) = tokio::task::block_in_place(|| second_device_quota_raise(&worker, &client, account, &ks));
            proxy.set_fault(Some(Box::new({ let mut changed = false; move |r| {
                let page = r.method=="POST" && r.path.ends_with("/publish") && r.json_body.is_none();
                let at_boundary = match mode {
                    "control_begin" => op(r)==Some("v3.commit_begin"),
                    "control_page" => page,
                    _ => op(r)==Some("v3.commit"),
                };
                if !changed && at_boundary {
                    changed = true;
                    let reply = other.post_v2(account, "lifecycle", &request, V2Credential::WorkerToken).unwrap();
                    assert_eq!(reply.status, 200, "{}", reply.text());
                }
                None
            }})));
            Some(new_head)
        } else { None };
        if mode == "resume" {
            proxy.set_fault(Some(Box::new({let mut dropped=false; move |r| {
                if !dropped && op(r)==Some("v3.claim_batch") {dropped=true;Some(ProxyFault::DropResponse)} else {None}
            }})));
            call(&mut stream, route, "backup.run", second_params, false).await;
            let before = proxy.take_requests();
            let claims: Vec<_> = before.iter().filter(|r|op(r)==Some("v3.claim_batch")).collect();
            assert_eq!(claims.len(),2,"lost claim reply is replayed identically");
            assert_eq!(claims[0].json_body,claims[1].json_body);
            let puts: Vec<_> = before.iter().filter(|r| r.method == "PUT" && r.path.starts_with("/o/")).map(|r| r.path.clone()).collect();
            assert_eq!(puts.len(), 1);
            let store = rusqlite::Connection::open(daemon.temp_dir.join("data/cortexkit/engram/store.db")).unwrap();
            let receipts: i64 = store.query_row("SELECT COUNT(*) FROM publication_upload_receipts", [], |r| r.get(0)).unwrap();
            assert!(receipts >= 1);
            proxy.set_fault(Some(Box::new({let mut dropped = false; let mut page=false; move |r| {
                if !page && r.method=="POST" && r.path.ends_with("/publish") && r.json_body.is_none() { page=true; Some(ProxyFault::DropResponse) }
                else if !dropped && op(r) == Some("v3.commit") { dropped=true; Some(ProxyFault::DropResponse) } else { None }
            }})));
            call(&mut stream, route, "backup.publish", json!({"workerUrl":proxy.url(),"accountJwt":jwt}), true).await;
            let after = proxy.take_requests();
            assert!(!after.iter().any(|r| op(r) == Some("v3.claim_batch")), "durable batches are never re-claimed");
            assert!(!after.iter().any(|r| r.method == "PUT" && puts.contains(&r.path)), "confirmed objects are never re-PUT");
            assert_eq!(after.iter().filter(|r| op(r) == Some("v3.commit")).count(), 1, "lost commit is read back, not replayed");
            assert_eq!(after.iter().filter(|r|r.method=="POST"&&r.path.ends_with("/publish")&&r.json_body.is_none()).count(),2,"lost binary page reply replays exactly");
        } else {
            if mode == "commit_retry" {
                proxy.set_fault(Some(Box::new({let mut dropped=false;move |r| {
                    if !dropped && op(r)==Some("v3.commit") { dropped=true;Some(ProxyFault::DropRequest) } else {None}
                }})));
            }
            if mode == "refused_page" {
                proxy.set_refusal(Some(Box::new(|r|r.method=="POST"&&r.path.ends_with("/publish")&&r.json_body.is_none())));
                call(&mut stream,route,"backup.run",second_params,false).await;
                let requests=proxy.take_requests();
                assert_eq!(requests.iter().filter(|r|r.refused).count(),1,"refused page is not replayed");
                proxy.set_refusal(None);
                call(&mut stream,route,"backup.publish",json!({"workerUrl":proxy.url(),"accountJwt":jwt}),true).await;
                let requests=proxy.take_requests();
                assert!(!requests.iter().any(|r|r.method=="PUT"||op(r)==Some("v3.claim_batch")),"page refusal preserves durable claims and receipts");
                return;
            }
            let second = call(&mut stream, route, "backup.run", second_params, true).await;
            assert_eq!(second["result"]["published"], true, "{second}");
            let requests = proxy.take_requests();
            if let Some(new_head) = quota_head {
                let begins = requests.iter().enumerate().filter(|(_,r)| op(r)==Some("v3.commit_begin")).collect::<Vec<_>>();
                assert_eq!(begins.len(), 2, "re-stage exactly once after the other device changes quota");
                let first = begins[0].1.json_body.as_ref().unwrap();
                let second_begin = begins[1].1.json_body.as_ref().unwrap();
                assert_eq!(first["request"]["pub_id"], second_begin["request"]["pub_id"]);
                assert_ne!(first["control_head"], second_begin["control_head"]);
                assert_eq!(second_begin["control_head"], engram_worker_harness::hex(&new_head));
                assert!(!requests[begins[0].0..].iter().any(|r| r.method=="PUT" || op(r)==Some("v3.claim_batch")), "restaging must not upload or claim objects again");
                assert_eq!(requests.iter().filter(|r| op(r)==Some("v3.commit")).count(), if mode=="control_commit" {2} else {1});
            }
            if mode=="commit_retry" { assert_eq!(requests.iter().filter(|r|op(r)==Some("v3.commit")).count(),2,"only proven not-landed commit is replayed"); }
            assert!(!requests.iter().any(|r| r.method == "PUT" && first_puts.contains(&r.path)), "unchanged objects must be reused without PUT");
            for claim in requests.iter().filter(|r|op(r)==Some("v3.claim_batch")).flat_map(|r|r.json_body.as_ref().unwrap()["request"]["claims"].as_array().unwrap()) {
                let claim: engram_core::client_ops::PublishClaim = serde_json::from_value(claim.clone()).unwrap();
                assert!(!first_puts.contains(&format!("/o/{}",engram_worker_harness::hex(&claim.object_id))),"reused objects must not be claimed");
            }
            let reserve = requests.iter().find(|r| op(r) == Some("v3.reserve")).unwrap().json_body.as_ref().unwrap();
            if mode == "stale" { assert_eq!(reserve["request"]["sources"],json!([])); }
            else { assert_eq!(reserve["request"]["sources"][0]["rank"], "1"); }
            if mode == "reuse" { assert!(second["result"]["cloud"]["reusedObjects"].as_u64().unwrap() > 0); }
            if mode == "stale" || mode == "deleted" || mode == "deleted_piece" {
                assert_eq!(requests.iter().filter(|r| op(r) == Some("v3.commit")).count(),2,"refusal then one recapture commit");
                if let Some(id) = refused_id {
                    let refused_commit = requests.iter().position(|r| op(r)==Some("v3.commit")).unwrap();
                    assert!(!requests[refused_commit+1..].iter().any(|r| r.path.contains(&engram_worker_harness::hex(&id)) || r.json_body.as_ref().is_some_and(|v| names_id(v,id))),"recapture must not name refused ids");
                }
                let db = rusqlite::Connection::open(daemon.temp_dir.join("data/cortexkit/engram/store.db")).unwrap();
                let strikes: i64 = db.query_row("SELECT consecutive_failures FROM capture_attempt_latch WHERE id=1",[],|r|r.get(0)).unwrap();
                assert_eq!(strikes,0,"recapture is not a failure strike");
            }
            std::fs::rename(&staging, &aside).unwrap();
            let target = daemon.temp_dir.join("restore-second");
            call(&mut stream, route, "restore.run", json!({"generation":second["result"]["generation"],"targetRoot":target,"workerUrl":proxy.url(),"accountJwt":jwt}), true).await;
            assert_eq!(std::fs::read(target.join("configs_tree/stable.bin")).unwrap(), payload);
            std::fs::rename(&aside, &staging).unwrap();
            if mode == "reuse" {
                tokio::task::block_in_place(|| {
                    worker.with_worker_stopped(|persist| {
                        let (db,_) = engram_worker_harness::open_account_do(persist,account)?;
                        db.execute("UPDATE v2_registers SET v3_ready=0 WHERE id=1",[]).map_err(|e|e.to_string())?;
                        Ok(())
                    }).unwrap();
                    let genesis = first_requests.iter().filter_map(|r|r.json_body.as_ref()).find(|v|v["operation"]=="genesis_create").unwrap();
                    let reply = client.post_v2(account,"lifecycle",genesis,engram_worker_harness::V2Credential::AccountJwt).unwrap();
                    assert_eq!(reply.status,409,"{}",reply.text());
                    let readiness = worker.account_rows(account,"SELECT v3_ready FROM v2_registers WHERE id=1").unwrap();
                    assert_eq!(readiness[0][0].as_deref(),Some("0"),"a refused second genesis must not upgrade an existing account");
                    worker.with_worker_stopped(|persist| {
                        let (db,_) = engram_worker_harness::open_account_do(persist,account)?;
                        db.execute_batch("UPDATE v2_registers SET v3_ready=1 WHERE id=1; DROP TABLE v3_floors;").map_err(|e|e.to_string())?;
                        Ok(())
                    }).unwrap();
                    let unavailable=client.get_v2_with_header(account,"state",engram_worker_harness::V2Credential::WorkerToken,"x-engram-device-pseudonym",&engram_worker_harness::hex(&device)).unwrap();
                    assert_eq!(unavailable.status,500,"{}",unavailable.text());
                    assert_eq!(unavailable.json().unwrap()["code"],"unavailable","a missing ready-account table is corruption, not a v2 fallback");
                });
            }
        }
    });
}
#[test]
fn v3_fresh_reuse_and_cloud_restore() {
    scenario("reuse");
}
#[test]
fn v3_cloud_only_generation_uses_manifest_digest_not_replay_digest() {
    scenario("cloud_only");
}
#[test]
fn v3_resume_keeps_receipts_and_reads_back_lost_commit() {
    scenario("resume");
}
#[test]
fn v3_stale_reuse_not_in_source_recaptures_once() {
    scenario("stale");
}
#[test]
fn v3_deleted_reuse_recaptures_without_the_refused_id() {
    scenario("deleted");
}
#[test]
fn v3_deleted_piece_is_resealed_before_recapture() {
    scenario("deleted_piece");
}
#[test]
fn v3_repeat_claim_refusal_stops_after_one_recapture() {
    scenario("repeat");
}
#[test]
fn v3_commit_not_landed_is_replayed_after_head_readback() {
    scenario("commit_retry");
}
#[test]
fn v3_begin_restages_after_the_other_device_changes_quota() {
    scenario("control_begin");
}
#[test]
fn v3_commit_restages_after_the_other_device_changes_quota() {
    scenario("control_commit");
}
#[test]
fn v3_page_restages_after_the_other_device_changes_quota() {
    scenario("control_page");
}
#[test]
fn v3_refused_commit_page_keeps_receipts_without_retrying() {
    scenario("refused_page");
}
#[test]
fn v3_unconfirmed_put_never_persists_an_upload_receipt() {
    scenario("unconfirmed");
}
