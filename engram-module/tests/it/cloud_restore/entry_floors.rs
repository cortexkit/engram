use super::super::{bytes, read_keystore, required_runtime, rpc, rpc_error, serial, worker_chain};
use crate::support;
use engram_core::{
    cloud::v3::decide::QUARANTINE_GRACE_MS,
    control::{LifecycleAct, RecordBody},
};
use engram_worker_harness::{hex, proxy::RecordingProxy, V2Credential, WorkerHarness};
use serde_json::{json, Value};

const LIST: &str = "engram.retained_entries";
const RELEASE: &str = "engram.release_entry_floors";

#[test]
fn retained_entry_floors_list_release_and_refuse_through_the_real_worker() {
    if support::run_as_ckdev_test() {
        return;
    }
    let _kdf = support::kdf();
    let _serial = serial();
    let Some(runtime) = required_runtime() else {
        return;
    };
    let worker = WorkerHarness::start(runtime, &[]).unwrap();
    let account = [0xBC; 16];
    let client = worker.client_for_account(account).unwrap();
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let worker_url = proxy.url();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();
    runtime.block_on(async {
        let daemon = support::start_daemon_with_operator_script(true, None, None,
            Some("approve\napprove\napprove\ndecline\n"), None).await;
        let (daemon, _module, mut consumer, route) = support::open_route_on(daemon).await;
        let enrolled = rpc(&mut consumer, route, 1, "engram.enroll", json!({"accountJwt": client.account_jwt(), "workerUrl": worker_url, "quotaBytes": 8_u64 << 30})).await;
        crate::support::assert_vault_enrolled(&enrolled);
        let chain = || tokio::task::block_in_place(|| worker_chain(&client, account));
        let hook = |params: Value| {
            let reply = tokio::task::block_in_place(|| client.post_v2(account, "test-v3", &params, V2Credential::AccountJwt)).unwrap();
            assert_eq!(reply.status, 200, "{}", reply.text());
            reply.json().unwrap_or(Value::Null)
        };
        let retention = || hook(json!({"operation":"run_alarm","task":"Retention"}));
        let events = || support::prompt_events(&daemon.operator_events);
        let source = daemon.temp_dir.join("source");
        let descriptor = daemon.temp_dir.join("engram-catalog.json");
        for id in ["old", "next", "keep"] {
            std::fs::create_dir_all(source.join(id)).unwrap();
            std::fs::write(source.join(id).join("one"), b"alpha").unwrap();
            std::fs::write(source.join(id).join("two"), b"beta").unwrap();
        }
        let catalog = |names: &[&str]| {
            let entries: Vec<_> = names.iter().map(|id| json!({"entry_id":format!("floorproof/{id}"),"class":"portable","mechanism":"filetree","path":id})).collect();
            std::fs::write(&descriptor, json!({"schema_version":1,"module_id":"floorproof","entries":entries}).to_string()).unwrap();
        };
        let capture = json!({"descriptorPath": descriptor,"sourceRoot": source,"workerUrl": worker_url});
        catalog(&["old", "next", "keep"]);
        let before_capture = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64;
        let mut first_capture = capture.clone();
        first_capture["accountJwt"] = json!(client.account_jwt());
        let first = rpc(&mut consumer, route, 3, "backup.run", first_capture).await;
        assert_eq!(first["result"]["published"], true, "{first}");
        let first_rank = &first["result"]["generation"];
        let after_capture = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64;
        rpc(&mut consumer, route, 4, "engram.retention_set", json!({"workerUrl": worker_url, "keepGenerations": 1})).await;
        let ks = read_keystore(&daemon.temp_dir);
        let device = bytes::<16>(&ks, "device_pseudonym");
        let generation_state = |rank: &Value| hook(json!({"operation":"retention_fixture","data":{"action":"state","device":device,"rank":rank}}));
        let list = json!({"workerUrl":worker_url});
        let selector = |entry, rank: &Value| json!({"workerUrl":worker_url,"entries":[{"entryId":entry,"device":hex(&device),"rank":rank}]});
        let original_chain = chain().0;
        let prompt_count = events().len();
        proxy.take_requests();
        let live = rpc_error(&mut consumer, route, 5, RELEASE, selector("floorproof/old", first_rank)).await;
        assert_eq!(live["code"], "floor_entry_live", "{live}");
        assert_eq!(events().len(), prompt_count);
        assert_no_lifecycle(&proxy);
        assert_eq!(chain().0, original_chain);

        catalog(&["next", "keep"]);
        let second = rpc(&mut consumer, route, 6, "backup.run", capture.clone()).await;
        assert_eq!(second["result"]["published"], true, "{second}");
        retention();
        assert_eq!(generation_state(first_rank), 1, "the previous generation enters quarantine");
        let retained = rpc(&mut consumer, route, 7, LIST, list.clone()).await;
        let rows = retained["result"]["entries"].as_array().unwrap();
        assert_eq!(rows.len(), 1, "{retained}");
        let entry = &rows[0];
        assert_eq!(entry["entryId"], "floorproof/old");
        assert_eq!(entry["device"], hex(&device));
        assert_eq!(entry["deviceStatus"], "thisDevice");
        assert_eq!(&entry["rank"], first_rank);
        let stamp = entry["capturedAtMs"].as_u64().unwrap();
        assert!((before_capture..=after_capture).contains(&stamp), "unexpected capture stamp {stamp}");
        assert_eq!(entry["objectCount"], 1, "two small files share a packed object");
        assert_eq!(entry["logicalBytes"], 9);
        assert!(retained["result"]["sizeNote"].as_str().unwrap().contains("Shared objects"));
        assert_eq!(events().len(), prompt_count, "listing must not prompt");

        proxy.take_requests();
        let stale = rpc_error(&mut consumer, route, 8, RELEASE, selector("floorproof/old", &second["result"]["generation"])).await;
        assert_eq!(stale["code"], "floor_rank_stale", "{stale}");
        assert_eq!(events().len(), prompt_count);
        assert_no_lifecycle(&proxy);
        assert_eq!(chain().0, original_chain);
        // After a backup wipe, the same number can belong to a later backup of
        // this entry. The person who read the list didn't choose that one.
        let from_list = |manifest: &Value| {
            let mut request = selector("floorproof/old", first_rank);
            request["entries"][0]["manifestId"] = manifest.clone();
            request
        };
        let another = rpc_error(&mut consumer, route, 9, RELEASE, from_list(&json!("ab".repeat(16)))).await;
        assert_eq!(another["code"], "floor_rank_stale", "{another}");
        assert_eq!(events().len(), prompt_count);
        assert_no_lifecycle(&proxy);
        assert_eq!(chain().0, original_chain);
        let released = rpc(&mut consumer, route, 10, RELEASE, from_list(&entry["manifestId"])).await;
        assert_eq!(released["result"]["released"], json!([entry]), "{released}");
        assert!(released["result"]["deletionNote"].as_str().unwrap().contains("grace"));
        assert_eq!(events().len(), prompt_count + 1);
        let sent = proxy.take_requests().into_iter().filter(|r| r.path.ends_with("/lifecycle")).count();
        assert_eq!(sent, 1, "one approved batch sends one act");
        let (wires, records) = chain();
        assert_eq!(wires.len(), original_chain.len() + 1);
        assert_eq!(wires[..original_chain.len()], original_chain);
        assert!(matches!(&records.last().unwrap().body,
            RecordBody::Lifecycle(LifecycleAct::ReleaseEntryFloors { floors })
                if floors.len() == 1 && floors[0].device == device && floors[0].rank == first_rank.as_u64().unwrap()));
        hook(json!({"operation":"clock_offset","offset_ms": QUARANTINE_GRACE_MS + 60_000}));
        retention();
        let state = generation_state(first_rank).as_u64().unwrap();
        assert!(state == 2 || state == 3, "retention must retire the released generation, got {state}");
        hook(json!({"operation":"clock_offset","offset_ms":0}));
        let empty = rpc(&mut consumer, route, 11, LIST, list.clone()).await;
        assert_eq!(empty["result"]["entries"], json!([]), "{empty}");

        catalog(&["keep"]);
        let third = rpc(&mut consumer, route, 12, "backup.run", capture).await;
        assert_eq!(third["result"]["published"], true, "{third}");
        proxy.take_requests();
        let denied = rpc_error(&mut consumer, route, 13, RELEASE, selector("floorproof/next", &second["result"]["generation"])).await;
        assert_eq!(denied["code"], "operator_declined", "{denied}");
        assert_eq!(events().len(), prompt_count + 2, "refusal asks exactly once");
        assert_no_lifecycle(&proxy);
        assert_eq!(chain().0, wires, "refusal did not append an act");
        let remaining = rpc(&mut consumer, route, 14, LIST, list).await;
        assert_eq!(remaining["result"]["entries"][0]["entryId"], "floorproof/next");
    });
}

fn assert_no_lifecycle(proxy: &RecordingProxy) {
    assert!(
        !proxy
            .take_requests()
            .iter()
            .any(|r| r.path.ends_with("/lifecycle")),
        "a refused request sent a lifecycle act"
    );
}
