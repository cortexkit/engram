use super::{
    bytes, open_engram_route_with_storage, read_keystore, required_runtime, rpc, rpc_error, serial,
};
use engram_worker_harness::{
    proxy::{ProxiedRequest, ProxyFault, RecordingProxy},
    WorkerHarness,
};
use serde_json::json;
use std::{
    collections::BTreeSet,
    io::Read,
    time::{Duration, Instant},
};

#[path = "cloud_restore/entry_floors.rs"]
mod entry_floors;
#[path = "cloud_restore/map_chain.rs"]
mod map_chain;
#[path = "cloud_restore/preview.rs"]
mod preview;

fn object_read(request: &ProxiedRequest) -> bool {
    request.method == "GET" && request.path.starts_with("/o/")
}

fn measure_one_get(url: &str, token: &str, path: &str) -> Vec<u8> {
    let http = engram_worker_harness::local_http_client().build().unwrap();
    let mut saved = Vec::new();
    for label in ["cold", "warm", "warm", "warm-with-meter", "warm-with-meter"] {
        let mut request = http.get(format!("{url}{path}")).bearer_auth(token);
        if label == "warm-with-meter" {
            // Schedule the real asynchronous meter path without crediting a
            // live restore pin or adding bytes to the account's restore usage.
            request = request.header("x-engram-restore-pin", "0".repeat(32));
        }
        let started = Instant::now();
        let mut response = request.send().unwrap().error_for_status().unwrap();
        let mut first = [0];
        response.read_exact(&mut first).unwrap();
        let first_byte = started.elapsed();
        let version = response.version();
        saved.clear();
        saved.push(first[0]);
        response.read_to_end(&mut saved).unwrap();
        eprintln!("direct {version:?} slab GET ({label}): {} bytes, TTFB {:.2} ms, remaining transfer {:.2} ms",
            saved.len(), first_byte.as_secs_f64() * 1000.0, (started.elapsed() - first_byte).as_secs_f64() * 1000.0);
    }
    saved
}

fn names(dir: &std::path::Path) -> BTreeSet<std::ffi::OsString> {
    match std::fs::read_dir(dir) {
        Ok(entries) => entries.map(|entry| entry.unwrap().file_name()).collect(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => BTreeSet::new(),
        Err(error) => panic!("read {}: {error}", dir.display()),
    }
}

#[test]
fn cloud_page_db_restore_with_latency() {
    if crate::support::run_as_ckdev_test() {
        return;
    }
    let _serial = serial();
    let Some(wrangler) = required_runtime() else {
        return;
    };
    let mut worker = WorkerHarness::start(wrangler, &[]).expect("start real Worker");
    let account = [0xDF; 16];
    let mut client = worker.client_for_account(account).unwrap();
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();
    runtime.block_on(async {
        let (daemon, _module, mut stream, route) = open_engram_route_with_storage().await;
        let enrolled = rpc(
            &mut stream,
            route,
            1,
            "engram.enroll",
            json!({"accountJwt": client.account_jwt(), "quotaBytes": 8_u64 << 30}),
        )
        .await;
        crate::support::assert_vault_enrolled(&enrolled);

        let source = daemon.temp_dir.join("source");
        std::fs::create_dir_all(&source).unwrap();
        let db_path = source.join("pages.db");
        let db = rusqlite::Connection::open(&db_path).unwrap();
        // Keep ciphertext bodies representative of a large restore: one
        // incompressible record per 4 KiB page, with no repeated empty pages.
        db.execute_batch(
            "PRAGMA page_size=4096; PRAGMA journal_mode=WAL; CREATE TABLE t(id INTEGER PRIMARY KEY, v BLOB); \
             WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<12000) \
             INSERT INTO t SELECT x, randomblob(3750) FROM n;",
        )
        .unwrap();
        db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)").unwrap();
        let expected = std::fs::read(db_path).unwrap();
        let descriptor = daemon.temp_dir.join("engram-catalog.json");
        std::fs::write(
            &descriptor,
            r#"{"schema_version":1,"module_id":"configs","entries":[{"entry_id":"configs/pages","class":"portable","mechanism":"page-db","path":"pages.db","writer_interaction":"read-transaction-live"}]}"#,
        )
        .unwrap();
        let backup = rpc(
            &mut stream,
            route,
            3,
            "backup.run",
            json!({"descriptorPath": descriptor, "sourceRoot": source, "workerUrl": proxy.url(), "accountJwt": client.account_jwt()}),
        )
        .await;
        assert_eq!(backup["result"]["published"], true, "{backup}");
        let generation = &backup["result"]["generation"];
        let staging = daemon.temp_dir.join("data/cortexkit/engram/staging");
        let local_objects = daemon.temp_dir.join("staging-moved-aside");
        std::fs::rename(&staging, &local_objects).unwrap();
        proxy.take_requests();

        let mut requests = 0;
        proxy.set_fault(Some(Box::new(move |request| {
            if !object_read(request) {
                return None;
            }
            let delay = [50, 100, 75][requests % 3];
            requests += 1;
            Some(ProxyFault::DelayResponse(Duration::from_millis(delay)))
        })));
        let target = daemon.temp_dir.join("restored");
        let start = Instant::now();
        rpc(
            &mut stream,
            route,
            4,
            "restore.run",
            json!({"generation": generation, "targetRoot": target, "workerUrl": proxy.url(), "accountJwt": client.account_jwt()}),
        )
        .await;
        let seconds = start.elapsed().as_secs_f64();
        let gets = proxy.take_requests();
        let sizes: Vec<_> = gets.iter().filter(|request| object_read(request))
            .map(|request| request.response_body_bytes.unwrap()).collect();
        assert!(sizes.len() >= 12, "expected many object GETs, got {sizes:?}");
        eprintln!(
            "cloud-only page-db restore: {} GETs, {seconds:.3} s, {:.2} GET/s, {:.2} MB/s restored, {:.2} MB/s wire, wire object sizes: {sizes:?}; other requests: {:?}",
            sizes.len(), sizes.len() as f64 / seconds, expected.len() as f64 / 1e6 / seconds,
            sizes.iter().sum::<u64>() as f64 / 1e6 / seconds,
            gets.iter().filter(|r| !object_read(r)).map(|r| (&r.method, &r.path)).collect::<Vec<_>>()
        );
        assert!(std::fs::read(target.join("configs_pages/configs/pages")).unwrap() == expected);
        let slab_paths = gets.iter().filter(|r| object_read(r) && r.response_body_bytes.unwrap() >= 1024 * 1024)
            .map(|r| r.path.clone()).collect::<Vec<_>>();
        assert!(slab_paths.len() > 8, "exercise at least two fetch windows");
        let damaged_slab = &slab_paths[0];
        let id = damaged_slab.strip_prefix("/o/").unwrap();
        let key = format!("{}/{id}", engram_worker_harness::hex(&account));
        let good_wire = tokio::task::block_in_place(|| {
            let keys = read_keystore(&daemon.temp_dir);
            let device = ed25519_dalek::SigningKey::from_bytes(&bytes(&keys, "device_seed"));
            let started = Instant::now();
            client.mint_worker_token(account, &device, bytes(&keys, "control_head"), keys["account_generation"].as_u64().unwrap() as u32).unwrap();
            eprintln!("direct worker token mint (signed request and full reply): {:.2} ms", started.elapsed().as_secs_f64() * 1000.0);
            let good = measure_one_get(&worker.base_url(), client.worker_token().unwrap(), damaged_slab);
            let mut corrupt = good.clone();
            *corrupt.last_mut().unwrap() ^= 1;
            worker.put_r2_fixture(&key, &corrupt).unwrap();
            good
        });

        let delayed_peers = slab_paths.iter().filter(|p| *p != damaged_slab).cloned().collect::<BTreeSet<_>>();
        let delay = Duration::from_millis(350);
        proxy.set_fault(Some(Box::new(move |r| {
            (object_read(r) && delayed_peers.contains(&r.path)).then_some(ProxyFault::DelayResponse(delay))
        })));
        let failed_target = daemon.temp_dir.join("failed-restore");
        std::fs::create_dir(&failed_target).unwrap();
        let work_dir = daemon.temp_dir.join("data/cortexkit/engram/restore");
        let before = names(&work_dir);
        let parameters = json!({"generation": generation, "targetRoot": failed_target, "workerUrl": proxy.url(), "accountJwt": client.account_jwt()});
        proxy.take_requests();
        let started = Instant::now();
        let error = rpc_error(&mut stream, route, 5, "restore.run", parameters.clone()).await;
        assert_eq!(error["code"], "restore_failed", "{error}");
        assert!(error["message"].as_str().unwrap().contains("ObjectCorrupt"), "{error}");
        assert!(started.elapsed() >= delay, "returning an error must wait for the delayed peer reads");
        let reads = proxy.take_requests();
        assert!(reads.iter().any(|r| r.path == *damaged_slab && object_read(r)));
        assert!(reads.iter().any(|r| r.fault == Some(ProxyFault::DelayResponse(delay)) && r.response_body_bytes.unwrap_or_default() > 1024 * 1024));
        assert!(names(&failed_target).is_empty(), "no installed file or sibling scratch survives a failed fetch");
        assert_eq!(names(&work_dir), before, "no provisional journal work survives a failed fetch");

        tokio::task::block_in_place(|| worker.put_r2_fixture(&key, &good_wire).unwrap());
        proxy.set_fault(None);
        let started = Instant::now();
        rpc(&mut stream, route, 6, "restore.run", parameters).await;
        eprintln!("cloud-only page-db retry without added latency: {:.3} s", started.elapsed().as_secs_f64());
        assert!(std::fs::read(failed_target.join("configs_pages/configs/pages")).unwrap() == expected);

        std::fs::rename(local_objects, &staging).unwrap();
        let local_target = daemon.temp_dir.join("local-restore");
        proxy.take_requests();
        let started = Instant::now();
        rpc(
            &mut stream,
            route,
            7,
            "restore.run",
            json!({"generation": generation, "targetRoot": local_target, "workerUrl": proxy.url(), "accountJwt": client.account_jwt()}),
        ).await;
        eprintln!("page-db restore with the published index in staging: {:.3} s", started.elapsed().as_secs_f64());
        // Staging keeps the root, the index and the page maps of a published
        // backup. Only its slabs come from the cloud.
        let reads = proxy.take_requests().into_iter().filter(object_read).map(|r| r.path).collect::<BTreeSet<_>>();
        assert!(slab_paths.iter().all(|slab| reads.contains(slab)), "{reads:?}");
        for kept in names(&staging).iter().flat_map(|dir| names(&staging.join(dir))) {
            assert!(!reads.contains(&format!("/o/{}", kept.to_string_lossy())), "{kept:?} is in staging");
        }
        assert!(std::fs::read(local_target.join("configs_pages/configs/pages")).unwrap() == expected);
        drop(db);
    });
}

#[test]
fn cloud_page_db_patch_chain_read_amplification() {
    if crate::support::run_as_ckdev_test() {
        return;
    }
    let _serial = serial();
    let Some(wrangler) = required_runtime() else {
        return;
    };
    let worker = WorkerHarness::start(wrangler, &[]).expect("start real Worker");
    let client = worker.client_for_account([0xDE; 16]).unwrap();
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();
    runtime.block_on(async {
        let (daemon, _module, mut stream, route) = open_engram_route_with_storage().await;
        let enrolled = rpc(&mut stream, route, 1, "engram.enroll", json!({"accountJwt": client.account_jwt(), "quotaBytes": 8_u64 << 30})).await;
        crate::support::assert_vault_enrolled(&enrolled);

        let source = daemon.temp_dir.join("source");
        std::fs::create_dir_all(&source).unwrap();
        let db_path = source.join("pages.db");
        let db = rusqlite::Connection::open(&db_path).unwrap();
        // 1 KiB pages model the byte size of historical 256 × 4 KiB slabs
        // with today's 1,024-slot writer. Partly compressible rows keep the
        // base slab wire sizes in the hundreds of kilobytes.
        db.execute_batch(
            "PRAGMA page_size=1024; PRAGMA journal_mode=WAL; CREATE TABLE t(id INTEGER PRIMARY KEY, v BLOB); \
             WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<8000) \
             INSERT INTO t SELECT x, CAST(zeroblob(700)||randomblob(200) AS BLOB) FROM n;",
        ).unwrap();
        let descriptor = daemon.temp_dir.join("engram-catalog.json");
        std::fs::write(&descriptor, r#"{"schema_version":1,"module_id":"configs","entries":[{"entry_id":"configs/pages","class":"portable","mechanism":"page-db","path":"pages.db","writer_interaction":"read-transaction-live"}]}"#).unwrap();
        let backup_params = json!({"descriptorPath": descriptor, "sourceRoot": source, "workerUrl": proxy.url(), "accountJwt": client.account_jwt()});
        let mut generation = json!(null);
        for patch in 0..=7 {
            if patch != 0 {
                // Alter a different sparse set across the entire database on
                // each publish, so old and new slabs are interleaved on disk.
                db.execute("UPDATE t SET v=CAST(zeroblob(700)||randomblob(200) AS BLOB) WHERE id % 127 = ?1", [patch]).unwrap();
            }
            db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)").unwrap();
            let backup = rpc(&mut stream, route, 10 + patch as u64, "backup.run", backup_params.clone()).await;
            assert_eq!(backup["result"]["published"], true, "{backup}");
            assert_eq!(backup["result"]["pageDb"][0]["capture"], if patch == 0 { "base" } else { "patch" }, "{backup}");
            generation = backup["result"]["generation"].clone();
        }
        let expected = std::fs::read(db_path).unwrap();
        std::fs::remove_dir_all(daemon.temp_dir.join("data/cortexkit/engram/staging")).unwrap();
        proxy.take_requests();
        proxy.set_fault(Some(Box::new(|request| object_read(request).then_some(ProxyFault::DelayResponse(Duration::from_millis(75))))));
        let target = daemon.temp_dir.join("restored");
        let start = Instant::now();
        rpc(&mut stream, route, 20, "restore.run", json!({"generation": generation, "targetRoot": target, "workerUrl": proxy.url(), "accountJwt": client.account_jwt()})).await;
        let seconds = start.elapsed().as_secs_f64();
        assert!(std::fs::read(target.join("configs_pages/configs/pages")).unwrap() == expected);

        let gets = proxy.take_requests();
        let mut objects = std::collections::BTreeMap::new();
        let mut total_wire = 0;
        let mut total_gets = 0;
        for r in gets.iter().filter(|r| object_read(r)) {
            let bytes = r.response_body_bytes.unwrap();
            total_gets += 1;
            total_wire += bytes;
            objects.entry(&r.path).and_modify(|(_, count)| *count += 1).or_insert((bytes, 1));
        }
        let unique_wire = objects.values().map(|(bytes, _)| bytes).sum::<u64>();
        eprintln!("long-history cloud-only page-db: {} output bytes; {total_gets} GETs ({} distinct); {total_wire} wire bytes ({unique_wire} unique); {seconds:.3} s, {:.2} GET/s, {:.2} MB/s restored; (wire size, requests) by object: {:?}",
            expected.len(), objects.len(), total_gets as f64 / seconds, expected.len() as f64 / 1e6 / seconds, objects.values().collect::<Vec<_>>());
        assert!(objects.len() > 8, "the fixture must exceed one fetch window");
        assert_eq!(total_gets, objects.len(), "page order must not cause repeated GETs of the same slab");
        assert_eq!(total_wire, unique_wire, "cloud reads must not amplify wire bytes");
        drop(db);
    });
}
