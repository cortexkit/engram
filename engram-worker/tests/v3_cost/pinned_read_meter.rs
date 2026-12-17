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

fn pinned_get(acct: &Acct, object: [u8; 16], pin: [u8; 16]) -> u64 {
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
    bytes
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
                restored_bytes += pinned_get(&acct, object, pin);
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

fn publish_large_restore_fixture(acct: &Acct, objects: u32, entries: u32, pieces: u32) -> [u8; 16] {
    const SOURCE_START: u32 = 1_000_000;
    let reused = objects - 1 - pieces;
    acct.fixture(
        json!({"action":"seed_retained", "device":hex_of(&acct.device),
        "rank":1, "start":SOURCE_START, "count":reused}),
    );
    let manifest = reserve_and_put_manifest(
        acct,
        WIRE * u64::from(pieces),
        vec![Source {
            device: Hex(acct.device),
            rank: 1,
        }],
    );
    let claims: Vec<_> = (1..=pieces)
        .map(|n| PublishClaim {
            object_id: id_at(n),
            object_type: ObjectType::IndexPiece as u8,
            wire_len: WIRE,
            wire_b3: [0; 32],
        })
        .collect();
    let mut uploads = Vec::new();
    if pieces > 0 {
        let response = acct.publish(Request::ClaimBatch {
            pub_id: Hex([9; 16]),
            batch_seq: 2,
            claims: claims.clone(),
        });
        assert_eq!(response.status(), 200, "{}", response.text().unwrap());
        // The real manifest supplies the GET body. Other uploads only need
        // receipts so the Worker can commit the full pinned generation.
        let value = acct
            .fixture(json!({"action":"upload_receipts", "pub_id":hex_of(&[9; 16]), "batch_seq":2}));
        let batch_id = decode_hex(value["batch_id"].as_str().unwrap());
        let receipts = value["receipts"].as_array().unwrap();
        assert_eq!(receipts.len(), claims.len());
        uploads.extend(
            claims
                .into_iter()
                .zip(receipts)
                .map(|(claim, receipt)| Upload {
                    claim,
                    batch_id,
                    receipt: decode_hex(receipt.as_str().unwrap()),
                }),
        );
    }
    let object = manifest.claim.object_id;
    uploads.push(manifest);
    let ids = (1..=pieces)
        .chain(SOURCE_START..SOURCE_START + reused)
        .map(id_at)
        .collect::<Vec<_>>();
    let sections = (0..entries)
        .map(|n| {
            let start = (objects - 1) * n / entries;
            let end = (objects - 1) * (n + 1) / entries;
            Entry {
                pseudonym: id_at(n + 1),
                disposition: 0,
                members: ids[start as usize..end as usize].to_vec(),
            }
        })
        .collect();
    commit_restore_fixture(
        acct,
        object,
        Declaration {
            entries: sections,
            uploads,
        },
    );
    object
}

#[test]
fn v3_cost_meter_and_pin_set_do_not_scan_a_large_pinned_generation() {
    let mut harness = WorkerHarness::start(
        runtime_or_skip().expect("pinned-generation costs require workerd"),
        &[],
    )
    .unwrap();
    let flag = harness.persist_dir().join("product-meters-enabled");
    harness
        .with_worker_stopped(|_| std::fs::write(&flag, b"1").map_err(|e| e.to_string()))
        .unwrap();

    let mut samples = Vec::new();
    for (marker, objects, entries, pieces) in [(0x76, 33, 1, 0), (0x77, 64_000, 1_900, 256)] {
        let mut acct = open(&harness, [marker; 16], [marker; 32]);
        let object = publish_large_restore_fixture(&acct, objects, entries, pieces);
        let generation = acct.fixture(
            json!({"action":"query", "sql":"SELECT object_count FROM v3_generations WHERE rank=2"}),
        );
        assert_eq!(generation[0]["object_count"], objects);
        let pages =
            acct.fixture(json!({"action":"set_pages", "device":hex_of(&acct.device), "rank":2}));
        let owners = pages["owners"].as_array().unwrap();
        assert_eq!(owners.len(), 2, "published set and immutable record");
        if objects > 33 {
            assert!(
                owners
                    .iter()
                    .all(|owner| owner["pages"].as_u64().unwrap() >= 2),
                "multi-page generation: {pages}"
            );
        }

        // Finalized batches are only history; none can block the restore pin.
        acct.fixture(json!({"action":"sql", "sql":
            "WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<20)
              INSERT INTO v3_deletion_batches(epoch,seq,batch_id,state,members,bytes,decremented,deleted_at)
              SELECT zeroblob(16),i,zeroblob(16),2,x'',0,1,1 FROM n"}));
        let pin = [marker; 16];
        acct.fixture(json!({"action":"trace_clear"}));
        let mut trace_id = None;
        let pin_set_reads = logged_reads(&harness, "restore", || {
            let response = acct.post_json(
                "restore",
                &json!({"operation":"pin_set", "pin_id":pin,
                "device":acct.device, "rank":2, "expires_at":now_ms()+600_000}),
            );
            assert_eq!(response.status(), 200, "{}", response.text().unwrap());
            trace_id = header_u64(&response, "x-engram-v3-trace-id");
        });
        let trace = acct.fixture(json!({"action":"trace"}));
        let pin_trace = trace["reads_by_statement_calls_rows"]
            [trace_id.expect("pin set trace id").to_string()]
        .as_object()
        .expect("pin set SQL trace");
        let (_, deletion_scan) = pin_trace
            .iter()
            .find(|(sql, _)| {
                sql.starts_with("SELECT members AS payload FROM v3_deletion_batches WHERE state!=2")
            })
            .expect("active-deletion lookup in pin decision");
        let scan_calls = deletion_scan[0].as_u64().unwrap();
        let scan_reads = deletion_scan[1].as_u64().unwrap();
        let pin_owner = idset::OwnerKey {
            kind: 132,
            id: pin,
            version: 0,
        };
        let pin_pages = acct.fixture(json!({"action":"query", "sql":format!(
            "SELECT COUNT(*) AS pages FROM v3_set_chunks WHERE owner_key=x'{}'", hex_of(&pin_owner.encode())
        )}))[0]["pages"].as_u64().unwrap();
        assert_eq!(pin_pages > 1, objects > 33, "large scope must span pages");
        harness.restart().unwrap();
        acct.base = harness.base_url();
        let mut restored_bytes = 0;
        let meter_reads: [u64; 4] = std::array::from_fn(|_| {
            logged_reads(&harness, "meter", || {
                restored_bytes += pinned_get(&acct, object, pin);
            })
        });
        say(format!("PINNED_GENERATION_READS objects={objects} entries={entries} pieces={pieces} pin_set={pin_set_reads} deletion_scans={scan_calls} deletion_reads={scan_reads} meter={meter_reads:?} (first post cold); pin_pages={pin_pages} generation_pages={pages}"));
        let usage = acct.fixture(json!({"action":"query", "sql":
            "SELECT sum(quantity) AS bytes FROM v2_usage_product_open WHERE resource='restored_bytes'"}));
        assert_eq!(
            usage[0]["bytes"], restored_bytes,
            "each GET is counted once"
        );
        samples.push((scan_calls, meter_reads));
    }
    assert_eq!(
        samples[0].1[1..].iter().min(),
        samples[1].1[1..].iter().min(),
        "warm meter reads must not grow with the pin scope: {samples:?}"
    );
    assert!(
        samples
            .iter()
            .flat_map(|(_, reads)| reads)
            .all(|&reads| reads <= 48),
        "meter post read budget: {samples:?}"
    );
    assert!(
        samples.iter().all(|(scans, _)| *scans == 1),
        "pin set must check the same deletion snapshot for the whole closure: {samples:?}"
    );
}
