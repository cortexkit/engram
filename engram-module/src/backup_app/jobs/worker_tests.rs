use super::*;
use crate::restore_runtime::job_plan::TEST_MAP_CACHE_BYTES;
use crate::test_support::{
    ceremony_test_state_at, kdf, page_db_fixture, staged_page_map_tip, touch_a_few_pages,
    upload_retry_fixture,
};
use engram_worker_harness::{proxy::RecordingProxy, V2Credential};

#[test]
fn restore_job_map_cache_reuses_cloud_wires_and_overflow_rereads() {
    let _kdf = kdf();
    let (worker, path, state, cloud) =
        upload_retry_fixture([0x96; 16]).expect("job needs a real local Worker");
    let (db, mut capture) = page_db_fixture(&path);
    capture.as_object_mut().unwrap().remove("captureOnly");
    capture["workerUrl"] = cloud["workerUrl"].clone();
    capture["accountJwt"] = cloud["accountJwt"].clone();
    let store = state.store.as_ref().unwrap();
    let mut maps = Vec::new();
    for pass in 0..2 {
        if pass != 0 {
            touch_a_few_pages(&db, 0xD4);
        }
        let result = state.backup_run_management(&capture).unwrap();
        assert_eq!(result["published"], true, "{result}");
        let row = store.newest_published_generation().unwrap().unwrap();
        maps.push(hex16(
            &staged_page_map_tip(&state, &row, "page-test/db").object_id,
        ));
    }
    assert_ne!(maps[0], maps[1]);
    let row = store.newest_published_generation().unwrap().unwrap();
    let kf = state.keystore.as_ref().unwrap();
    // Keep staging for the pieces and some slabs, but send every map through
    // the counted cloud transport.
    let mut removed = 0;
    for entry in std::fs::read_dir(kf.data_dir().join("staging")).unwrap() {
        let dir = entry.unwrap().path();
        if dir.is_dir() {
            for id in &maps {
                let file = dir.join(id);
                if file.exists() {
                    std::fs::remove_file(file).unwrap();
                    removed += 1;
                }
            }
        }
    }
    assert!(removed > 0);
    let ks = state.enrollment().unwrap();
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let mut client = worker.client_for_account(ks.account_id).unwrap();
    client
        .mint_worker_token(
            ks.account_id,
            &ed25519_dalek::SigningKey::from_bytes(&ks.device_seed),
            ks.control_head,
            ks.account_generation,
        )
        .unwrap();
    let hook = |request| {
        let response = client
            .post_v2(
                ks.account_id,
                "test-v3",
                &request,
                V2Credential::WorkerToken,
            )
            .unwrap();
        assert_eq!(response.status, 200, "{}", response.text());
        serde_json::from_slice::<Value>(&response.body).unwrap_or(Value::Null)
    };
    hook(json!({"operation":"manual_alarms", "paused":true}));
    let trace = |data| hook(json!({"operation":"sweep_fixture", "data":data}));
    let (_, mut cold_state) = ceremony_test_state_at(path.join("cold-state"));
    cold_state.keystore = state.keystore.clone();
    let mut expected_totals = None;
    for overflow in [false, true] {
        let state = if overflow { &cold_state } else { &state };
        trace(json!({"action":"trace_clear"}));
        let root = path.join(if overflow { "cold" } else { "warm" });
        let params =
            json!({"generation":row.device_seq, "targetRoot":root, "workerUrl":proxy.url()});
        let job = Arc::new(Job::new(
            [10 + u8::from(overflow); 16],
            Scope::read(state).unwrap(),
        ));
        let _guard = RunGuard::acquire(state, RunKind::Restore).unwrap();
        let budget = overflow.then(|| TEST_MAP_CACHE_BYTES.replace(0));
        let result = state.restore_run_inner(&params, Some(&job));
        if let Some(budget) = budget {
            TEST_MAP_CACHE_BYTES.set(budget);
        }
        let result = result.unwrap();
        assert_eq!(result["restored"], json!(["page-test/db"]));
        let restored = rusqlite::Connection::open(root.join("page-test_db/page-test/db")).unwrap();
        let value: Vec<u8> = restored
            .query_row("SELECT v FROM t WHERE id=400", [], |row| row.get(0))
            .unwrap();
        assert_eq!(value, vec![0xD4; 512]);
        let requests = proxy.take_requests();
        for id in &maps {
            let count = requests
                .iter()
                .filter(|request| request.method == "GET" && request.path == format!("/o/{id}"))
                .count();
            assert_eq!(count, if overflow { 2 } else { 1 }, "map {id}");
        }
        let status = job.status();
        assert_eq!(status.bytes_total, Some(status.bytes_done));
        assert_eq!(status.objects_total, Some(status.objects_done));
        let totals = (status.bytes_done, status.objects_done);
        assert_eq!(*expected_totals.get_or_insert(totals), totals);
        if overflow {
            let pages = requests
                .iter()
                .filter(|request| {
                    request.method == "GET" && request.path.contains("/generations?after=")
                })
                .count();
            assert_eq!(pages, 1);
            let trace = trace(json!({"action":"trace"}));
            let scans: Vec<_> = trace["reads_by_statement_calls_rows"]
                .as_object()
                .unwrap()
                .values()
                .flat_map(|invocation| invocation.as_object().unwrap())
                .filter(|(statement, _)| {
                    statement.contains("FROM v3_generations")
                        && statement.contains("ORDER BY device,rank")
                })
                .map(|(_, counts)| counts.clone())
                .collect();
            assert_eq!(
                scans,
                [json!([1, 2])],
                "one bounded cloud restore-point page for the two-generation fixture"
            );
        }
    }
}
