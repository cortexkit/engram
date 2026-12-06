use super::{open_engram_route_with_storage, required_runtime, rpc, serial};
use engram_worker_harness::{
    proxy::{ProxiedRequest, ProxyFault, RecordingProxy},
    WorkerHarness,
};
use serde_json::json;
use std::{
    collections::BTreeSet,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

fn object_read(request: &ProxiedRequest) -> bool {
    request.method == "GET" && request.path.starts_with("/o/")
}

#[test]
fn page_db_restore_starts_the_next_slab_while_a_slow_slab_is_in_flight() {
    if crate::support::run_as_ckdev_test() {
        return;
    }
    let _serial = serial();
    let Some(wrangler) = required_runtime() else {
        return;
    };
    let worker = WorkerHarness::start(wrangler, &[]).expect("start local Worker");
    let client = worker.client_for_account([0xD8; 16]).unwrap();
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
        db.execute_batch("PRAGMA page_size=4096; PRAGMA journal_mode=WAL; CREATE TABLE t(value BLOB); WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<12000) INSERT INTO t SELECT randomblob(3750) FROM n; PRAGMA wal_checkpoint(TRUNCATE);").unwrap();
        let expected = std::fs::read(&db_path).unwrap();
        let descriptor = daemon.temp_dir.join("engram-catalog.json");
        std::fs::write(&descriptor, r#"{"schema_version":1,"module_id":"configs","entries":[{"entry_id":"configs/pages","class":"portable","mechanism":"page-db","path":"pages.db","writer_interaction":"read-transaction-live"}]}"#).unwrap();
        let backup = rpc(&mut stream, route, 3, "backup.run", json!({"descriptorPath":descriptor,"sourceRoot":source,"workerUrl":proxy.url(),"accountJwt":client.account_jwt()})).await;
        assert_eq!(backup["result"]["published"], true);
        let data = daemon.temp_dir.join("data/cortexkit/engram");
        std::fs::remove_dir_all(data.join("staging")).unwrap();

        let params = |target| json!({"generation":backup["result"]["generation"],"targetRoot":target,"workerUrl":proxy.url(),"accountJwt":client.account_jwt()});
        proxy.take_requests();
        rpc(&mut stream, route, 4, "restore.run", params(daemon.temp_dir.join("control"))).await;
        // This fixture's random 4 MiB slabs are larger than its root, piece
        // and page map. Recording the control also checks the fixture size.
        let slabs = proxy.take_requests().into_iter().filter(|request| {
            object_read(request) && request.response_body_bytes.unwrap_or_default() >= 1024 * 1024
        }).map(|request| request.path).collect::<BTreeSet<_>>();
        assert!(slabs.len() > 8, "the fixture must exceed the concurrency limit");
        let arrivals = Arc::new(Mutex::new(Vec::new()));
        let arrivals_seen_by_proxy = arrivals.clone();
        // Hold the first slab far longer than decrypting and writing seven 4 MiB
        // slabs takes on a slow debug-build runner (a 2 s hold was exceeded on
        // GitHub's runner). A queue that waits for the first slab still fails:
        // its ninth request cannot start until this hold ends.
        let slow_delay = Duration::from_secs(10);
        let slab_paths = slabs.clone();
        proxy.set_fault(Some(Box::new(move |request| {
            if !object_read(request) || !slab_paths.contains(&request.path) { return None; }
            let mut arrivals = arrivals_seen_by_proxy.lock().unwrap();
            arrivals.push(Instant::now());
            Some(ProxyFault::DelayResponse(if arrivals.len() == 1 { slow_delay } else { Duration::from_millis(20) }))
        })));
        let target = daemon.temp_dir.join("restored");
        rpc(&mut stream, route, 5, "restore.run", params(target.clone())).await;
        let arrivals = arrivals.lock().unwrap();
        assert_eq!(arrivals.len(), slabs.len(), "the restore must fetch each slab once");
        let ninth = arrivals[8] - arrivals[0];
        assert!(ninth < slow_delay, "ninth slab began after {ninth:?}, but the first response was held for {slow_delay:?}");
        assert_eq!(std::fs::read(target.join("configs_pages/configs/pages")).unwrap(), expected);
    });
}
