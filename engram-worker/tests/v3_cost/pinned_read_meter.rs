use super::*;

fn invocations(harness: &WorkerHarness, route: &str) -> Vec<Value> {
    harness
        .logs()
        .lines()
        .filter_map(|line| {
            let start = line.find("{\"engram_do_rows\":1")?;
            let end = line.rfind('}')?;
            let record: Value = serde_json::from_str(&line[start..=end]).unwrap();
            (record["class"] == "account" && record["route"] == route).then_some(record)
        })
        .collect()
}

fn logged_reads(harness: &WorkerHarness, route: &str, request: impl FnOnce()) -> u64 {
    let before = invocations(harness, route).len();
    request();
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        let records = invocations(harness, route);
        if records.len() > before {
            assert_eq!(records.len(), before + 1, "one {route} invocation");
            assert_eq!(records[before]["outcome"], "complete");
            return records[before]["reads"].as_u64().unwrap();
        }
        assert!(
            std::time::Instant::now() < deadline,
            "no {route} invocation"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn v3_cost_pinned_read_meter_does_not_read_account_history() {
    let mut harness = WorkerHarness::start(
        runtime_or_skip().expect("pinned meter costs require workerd"),
        &[],
    )
    .unwrap();
    let flag = harness.persist_dir().join("product-meters-enabled");
    harness
        .with_worker_stopped(|_| std::fs::write(&flag, b"1").map_err(|e| e.to_string()))
        .unwrap();
    let mut acct = open(&harness, [0x72; 16], [0x73; 32]);
    let object = publish_before_idle(&acct);
    let pin = [0x71; 16];
    let response = acct.post_json(
        "restore",
        &json!({"operation":"pin_set", "pin_id":pin, "device":acct.device,
                "rank":2, "expires_at":now_ms()+600_000}),
    );
    assert_eq!(response.status(), 200, "{}", response.text().unwrap());

    let mut costs = Vec::new();
    let mut restored_bytes = 0;
    let mut previous_tasks = 0;
    for (tables, generations, objects, retired_tasks) in [
        (0, 0, 0, 0),
        (200, 8, 8_192, 0),
        (200, 8, 8_192, 300),
        (200, 8, 8_192, 600),
    ] {
        if generations != 0 && retired_tasks == 0 {
            for n in 0..generations {
                acct.fixture(
                    json!({"action":"seed_retained", "device":hex_of(&[0x74; 16]),
                    "rank":1+n, "start":1_000_000 + n*objects, "count":objects}),
                );
            }
        }
        harness.with_worker_stopped(|persist| {
            let (db, _) = engram_worker_harness::open_account_do(persist, acct.id)?;
            for n in 0..tables {
                db.execute(&format!("CREATE TABLE IF NOT EXISTS cost_meter_{n} (id INTEGER PRIMARY KEY)"), []).map_err(|error| error.to_string())?;
            }
            if retired_tasks != 0 {
                // Older Workers queued one head-update task per publication.
                // The rows remain if the account upgraded before they ran.
                db.execute(
                    "WITH RECURSIVE n(i) AS (VALUES(?1) UNION ALL SELECT i+1 FROM n WHERE i<?2)
                     INSERT INTO v2_tasks(kind,task_key,cursor,deadline) SELECT 11,printf('%032x',i),NULL,1 FROM n",
                    [previous_tasks + 1, retired_tasks],
                ).map_err(|error| error.to_string())?;
            }
            Ok(())
        }).unwrap();
        previous_tasks = retired_tasks;
        acct.base = harness.base_url();
        // Wait for the deferred meter before sending the next GET; otherwise
        // the edge may combine several GETs' usage into one meter post.
        let reads: [u64; 4] = std::array::from_fn(|_| {
            logged_reads(&harness, "meter", || {
                let response = acct
                    .http
                    .get(format!("{}/o/{}", acct.base, hex_of(&object)))
                    .bearer_auth(acct.token())
                    .header("x-engram-restore-pin", hex_of(&pin))
                    .send()
                    .unwrap();
                assert_eq!(response.status(), 200, "pinned object GET");
                let bytes = response.bytes().unwrap().len() as u64;
                assert!(bytes > 0);
                restored_bytes += bytes;
            })
        });
        let state = logged_reads(&harness, "state", || {
            let response = acct
                .http
                .get(acct.url("state"))
                .bearer_auth(acct.token())
                .send()
                .unwrap();
            assert_eq!(response.status(), 200, "{}", response.text().unwrap());
        });
        let session = logged_reads(&harness, "session", || {
            let response = acct.post_json(
                "session",
                &json!({"operation":"v3.device_lease", "instance_id":hex_of(&[0x75;16])}),
            );
            assert_eq!(response.status(), 200, "{}", response.text().unwrap());
        });
        say(format!("PINNED_METER_READS extra_tables={tables} extra_generations={generations} extra_objects={} retired_tasks={retired_tasks}: {reads:?} (first post cold); state={state} session={session}", generations * objects));
        costs.push(reads);
    }
    let usage = acct.fixture(json!({"action":"query", "sql":
        "SELECT sum(quantity) AS bytes FROM v2_usage_product_open WHERE resource='restored_bytes'"}));
    assert_eq!(
        usage[0]["bytes"], restored_bytes,
        "each GET is counted once"
    );
    // Compare steady-state posts. The cold post can seed an alarm, and the
    // first post in a new usage hour can insert a row instead of updating it.
    let steady = |i: usize| costs[i][1..].iter().min().copied();
    assert_eq!(
        steady(0),
        steady(1),
        "account history changed the warm cost: {costs:?}"
    );
    assert_eq!(
        steady(2),
        steady(3),
        "retired task count changed the warm cost: {costs:?}"
    );
    assert!(
        costs.iter().flatten().all(|&reads| reads <= 48),
        "meter read budget: {costs:?}"
    );
}
