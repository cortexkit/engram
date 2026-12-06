use super::{names, object_read, open_engram_route_with_storage, required_runtime, rpc, serial};
use engram_worker_harness::{proxy::RecordingProxy, WorkerHarness};
use serde_json::json;

#[test]
fn cold_page_db_preview_only_fetches_signed_manifest_metadata_and_writes_nothing() {
    if crate::support::run_as_ckdev_test() {
        return;
    }
    let _serial = serial();
    let Some(wrangler) = required_runtime() else {
        return;
    };
    let worker = WorkerHarness::start(wrangler, &[]).expect("start local Worker");
    let client = worker.client_for_account([0xD9; 16]).unwrap();
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();
    runtime.block_on(async {
        let (daemon, _module, mut stream, route) = open_engram_route_with_storage().await;
        let enrolled = rpc(&mut stream, route, 1, "engram.enroll", json!({"accountJwt":client.account_jwt(),"quotaBytes":1_u64<<30})).await;
        rpc(&mut stream, route, 2, "engram.recovery_confirm", json!({"recoveryCode":enrolled["result"]["recoveryCode"]})).await;
        let source = daemon.temp_dir.join("source");
        std::fs::create_dir(&source).unwrap();
        let db_path = source.join("pages.db");
        let db = rusqlite::Connection::open(&db_path).unwrap();
        db.execute_batch("PRAGMA page_size=4096; PRAGMA journal_mode=WAL; CREATE TABLE t(value TEXT); INSERT INTO t VALUES ('ordinary row'); PRAGMA wal_checkpoint(TRUNCATE);").unwrap();
        let expected = std::fs::read(&db_path).unwrap();
        let descriptor = daemon.temp_dir.join("engram-catalog.json");
        std::fs::write(&descriptor, r#"{"schema_version":1,"module_id":"configs","entries":[{"entry_id":"configs/pages","class":"portable","mechanism":"page-db","path":"pages.db","writer_interaction":"read-transaction-live"}]}"#).unwrap();
        let backup = rpc(&mut stream, route, 3, "backup.run", json!({"descriptorPath":descriptor,"sourceRoot":source,"workerUrl":proxy.url(),"accountJwt":client.account_jwt()})).await;
        assert_eq!(backup["result"]["published"], true);
        let data = daemon.temp_dir.join("data/cortexkit/engram");
        std::fs::remove_dir_all(data.join("staging")).unwrap();

        let target = daemon.temp_dir.join("target");
        let live_db = target.join("configs_pages/configs/pages");
        std::fs::create_dir_all(live_db.parent().unwrap()).unwrap();
        std::fs::write(&live_db, &expected).unwrap();
        let scratch_before = names(&data.join("restore"));
        let root_before = names(&target);
        proxy.take_requests();
        let result = rpc(&mut stream, route, 4, "restore.run", json!({"generation":backup["result"]["generation"],"targetRoot":target,"workerUrl":proxy.url(),"accountJwt":client.account_jwt(),"dryRun":true})).await;
        let objects = proxy.take_requests().into_iter().filter(object_read).collect::<Vec<_>>();
        assert_eq!(objects.len(), 2, "only the manifest root and its one index piece may be fetched");
        assert_eq!(std::fs::read(live_db).unwrap(), expected);
        assert_eq!(names(&target), root_before);
        assert_eq!(names(&data.join("restore")), scratch_before);
        let plan = result["result"]["plan"].as_array().unwrap();
        assert_eq!(plan.iter().find(|row| row["path"] == "configs/pages").unwrap()["action"], "replace");
        // The existing live directory keeps its mode on install, so it is not
        // a replacement.
        assert_eq!(plan.iter().find(|row| row["path"] == "configs").unwrap()["action"], "unchanged");
        assert!(result["result"]["warnings"].as_array().unwrap().iter().any(|w| w["code"] == "page_db_preview_identity_unconfirmed"));
    });
}
