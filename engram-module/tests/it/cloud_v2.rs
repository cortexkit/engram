#![forbid(unsafe_code)]

use crate::support;

use std::{
    io::{Read, Write},
    net::TcpListener,
    thread,
};

use ed25519_dalek::SigningKey;
use engram_worker_harness::{
    hex,
    proxy::{ProxiedRequest, ProxyFault, RecordingProxy},
    runtime_availability, RuntimeAvailability, V2Credential, WorkerHarness,
};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use subc_protocol::FrameType;

#[path = "session_retention.rs"]
mod session_retention;

#[path = "session_v3_f1.rs"]
mod session_v3_f1;

/// Every test here runs a real Worker, a real engram module and an in-process
/// subc daemon, and drives uploads through them. Run in parallel on one
/// machine they contend badly enough that a later Worker misses its 240 s
/// startup deadline: measured on 2026-09-23, the seven tests in parallel took
/// 1,175 s with two startup failures, and the same seven in series took 385 s
/// and all passed. Holding this lock for each whole test body makes the suite
/// run in series under any runner, including CI's default parallel threads.
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// For the synchronous tests, taken before they build their own runtime.
/// An async lock rather than std's, because the async tests below must hold
/// it across awaits. It also does not poison, so a test that panicked while
/// holding it cannot fail the rest.
fn serial() -> tokio::sync::MutexGuard<'static, ()> {
    SERIAL.blocking_lock()
}

/// For the `#[tokio::test]` tests, which already run inside a runtime.
async fn serial_async() -> tokio::sync::MutexGuard<'static, ()> {
    SERIAL.lock().await
}

use support::{
    control_rpc, open_engram_route_with_storage, open_engram_route_with_storage_logged,
    route_request_with, CLOUD_WORK_TIMEOUT, MODULE_ID,
};

fn required_runtime() -> Option<std::path::PathBuf> {
    match runtime_availability() {
        RuntimeAvailability::Available(path) => Some(path),
        RuntimeAvailability::Missing(reason) => {
            // The same variable the Worker suites and CI use; a second name here
            // meant CI's required-runtime setting never reached this suite, so a
            // missing runtime would have skipped it green.
            if engram_worker_harness::worker_runtime_required() {
                panic!("real-Worker runtime is required: {reason}; install it with `npm ci --prefix engram-worker --ignore-scripts`, or set `ENGRAM_ALLOW_WORKER_RUNTIME_SKIP=1` to explicitly allow this test to skip");
            }
            eprintln!("SKIP cloud_v2: real-Worker runtime is absent: {reason}");
            None
        }
    }
}

async fn rpc(
    stream: &mut tokio::net::TcpStream,
    route: (u16, u32),
    corr: u64,
    method: &str,
    params: Value,
) -> Value {
    rpc_with_wait(stream, route, corr, method, params, CLOUD_WORK_TIMEOUT).await
}

async fn rpc_with_wait(
    stream: &mut tokio::net::TcpStream,
    route: (u16, u32),
    corr: u64,
    method: &str,
    params: Value,
    wait: std::time::Duration,
) -> Value {
    let frame = route_request_with(
        stream,
        route,
        corr,
        serde_json::json!({ "method": method, "params": params }),
        wait,
    )
    .await;
    assert_eq!(
        frame.header.ty,
        FrameType::Response,
        "{method} failed: {}",
        String::from_utf8_lossy(&frame.body)
    );
    serde_json::from_slice(&frame.body).unwrap()
}

async fn rpc_error(
    stream: &mut tokio::net::TcpStream,
    route: (u16, u32),
    corr: u64,
    method: &str,
    params: Value,
) -> Value {
    let frame = route_request_with(
        stream,
        route,
        corr,
        serde_json::json!({ "method": method, "params": params }),
        CLOUD_WORK_TIMEOUT,
    )
    .await;
    assert_eq!(
        frame.header.ty,
        FrameType::Error,
        "{method} unexpectedly succeeded: {}",
        String::from_utf8_lossy(&frame.body)
    );
    serde_json::from_slice(&frame.body).unwrap()
}

fn bytes<const N: usize>(value: &Value, field: &str) -> [u8; N] {
    let values = value[field].as_array().expect("keystore byte array");
    assert_eq!(values.len(), N, "keystore {field} length");
    std::array::from_fn(|index| values[index].as_u64().unwrap() as u8)
}

fn fixed_hex<const N: usize>(value: &str) -> [u8; N] {
    assert_eq!(value.len(), N * 2, "fixed-width hex");
    std::array::from_fn(|index| u8::from_str_radix(&value[index * 2..index * 2 + 2], 16).unwrap())
}

#[test]
fn enroll_capture_publish_incremental_reuse_and_restore_from_real_worker() {
    if crate::support::run_as_ckdev_test() {
        return;
    }
    let _kdf_slot = crate::support::kdf();
    let _serial = serial();
    let Some(wrangler) = required_runtime() else {
        return;
    };
    let worker = WorkerHarness::start(wrangler, &[]).expect("start real Worker");
    let account_id = [0xC2; 16];
    let mut worker_client = worker
        .client_for_account(account_id)
        .expect("account client");
    let account_jwt = worker_client.account_jwt().to_string();
    let worker_url = worker.base_url();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();
    runtime.block_on(async {
    let (daemon, _module, mut consumer, route) = open_engram_route_with_storage().await;
    let enrolled = rpc(
        &mut consumer,
        route,
        10,
        "engram.enroll",
        serde_json::json!({
            "accountJwt": account_jwt,
            "quotaBytes": 96_u64 * 1024 * 1024 * 1024,
        }),
    )
    .await;
    assert_eq!(enrolled["result"]["account"], hex(&account_id));
    let recovery_code = enrolled["result"]["recoveryCode"].as_str().unwrap();
    rpc(
        &mut consumer,
        route,
        11,
        "engram.recovery_confirm",
        serde_json::json!({ "recoveryCode": recovery_code }),
    )
    .await;

    let source = daemon.temp_dir.join("source");
    std::fs::create_dir_all(source.join("tree")).unwrap();
    std::fs::write(source.join("tree/stable.bin"), vec![0x51; 180_000]).unwrap();
    std::fs::write(source.join("tree/changing.txt"), b"first generation\n").unwrap();
    let db = rusqlite::Connection::open(source.join("pages.db")).unwrap();
    db.execute_batch("PRAGMA page_size=512; PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0; CREATE TABLE t(id INTEGER PRIMARY KEY, v BLOB)").unwrap();
    let tx = db.unchecked_transaction().unwrap();
    {
        let mut insert = tx.prepare("INSERT INTO t VALUES (?1, zeroblob(400))").unwrap();
        // A 5 MiB map needs more than 93,622 fixed 56-byte page rows. Keep
        // 100,000 records so SQLite's page count clears that boundary with margin.
        for id in 0..100_000 {
            insert.execute([id]).unwrap();
        }
    }
    tx.commit().unwrap();
    db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)").unwrap();
    let expected_db = std::fs::read(source.join("pages.db")).unwrap();
    let descriptor = daemon.temp_dir.join("engram-catalog.json");
    std::fs::write(
        &descriptor,
        r#"{"schema_version":1,"module_id":"configs","entries":[{"entry_id":"configs/tree","class":"portable","mechanism":"filetree","path":"tree"},{"entry_id":"configs/pages","class":"portable","mechanism":"page-db","path":"pages.db","writer_interaction":"read-transaction-live"},{"entry_id":"configs/omitted","class":"excluded","mechanism":"filetree","path":"omitted","reason":"disposable output"}]}"#,
    )
    .unwrap();

    let cloud_params = |descriptor: &std::path::Path, source: &std::path::Path| {
        serde_json::json!({
            "descriptorPath": descriptor,
            "sourceRoot": source,
            "workerUrl": worker_url,
            "accountJwt": worker_client.account_jwt(),
        })
    };
    let first = rpc(
        &mut consumer,
        route,
        12,
        "backup.run",
        cloud_params(&descriptor, &source),
    )
    .await;
    assert_eq!(first["result"]["published"], true, "{first}");

    let status = rpc(
        &mut consumer,
        route,
        13,
        "backup.status",
        serde_json::json!({
            "workerUrl": worker_url,
            "accountJwt": worker_client.account_jwt(),
        }),
    )
    .await;
    let entries = status["result"]["lastGeneration"]["entries"]
        .as_array()
        .expect("backup.status.lastGeneration.entries[]");
    assert_eq!(entries.len(), 2, "{status}");
    assert_eq!(status["result"]["lastGeneration"]["published"], true, "{status}");
    assert_eq!(status["result"]["lastGeneration"]["skippedEntries"], 2, "{status}");
    assert_eq!(status["result"]["lastGeneration"]["skips"][0]["entryId"], "configs/omitted");
    assert_eq!(status["result"]["lastGeneration"]["skips"][0]["cause"], "excluded_path_absent");
    assert_eq!(status["result"]["lastGeneration"]["skips"][1]["entryId"], "repo");
    assert_eq!(status["result"]["lastGeneration"]["skips"][1]["cause"], "entorhinal_unavailable");
    let capture_keys: Value = serde_json::from_slice(&std::fs::read(
        daemon.temp_dir.join("data/cortexkit/engram/keystore.json")).unwrap()).unwrap();
    let bmk = bytes::<32>(&serde_json::json!({"bmk": capture_keys["bmks"][0][1]}), "bmk");
    let stage_dir = std::fs::read_dir(daemon.temp_dir.join("data/cortexkit/engram/staging"))
        .unwrap().map(|entry| entry.unwrap().path()).find(|path| path.join("journal.bin").exists()).unwrap();
    let staged = engram_core::staging::Staging {
        dir: stage_dir, bmk: &bmk, chunker_bmk_epoch0: &bmk, account_id,
        keyset_id: bytes(&capture_keys, "keyset_id"), key_epoch: 0,
    }.resume().unwrap();
    let declaration = &staged.publication.as_ref().unwrap().declaration;
    let page_refs: Vec<_> = engram_core::staging::entry_closure(&staged.entries["configs/pages"]).collect();
    let page_maps: Vec<_> = page_refs
        .iter()
        .filter(|reference| reference.object_type == engram_core::envelope::ObjectType::PageMap)
        .collect();
    let largest_map = page_maps
        .iter()
        .max_by_key(|reference| reference.wire_len)
        .expect("PageDb closure contains a page map");
    eprintln!(
        "module PageDb fixture: {} pages, {} PageMap objects, largest wire {} bytes",
        expected_db.len() / 512,
        page_maps.len(),
        largest_map.wire_len.unwrap()
    );
    assert!(page_maps.len() >= 6);
    assert!(page_maps.iter().all(|reference| {
        reference.wire_len.unwrap()
            <= 5 * 1024 * 1024 / 4 + engram_core::fmt::OBJECT_HEADER_LEN as u64
    }));
    assert!(page_refs.iter().filter(|r| r.object_type == engram_core::envelope::ObjectType::Slab).count() >= 100);
    let pseudonym = engram_core::account::entry_pseudonym(&engram_core::account::derive_entry_pseudonym_key(&bmk), "configs/pages");
    // Index pieces are shared by every entry they hold items for, so status
    // counts them once on their own line, never under each entry. The entry's
    // own count is its support edges minus the edges to pieces.
    let piece_ids: std::collections::BTreeSet<[u8; 16]> = declaration
        .closure
        .iter()
        .filter(|claim| claim.object_type == engram_core::envelope::ObjectType::IndexPiece as u8)
        .map(|claim| claim.object_id)
        .collect();
    let support_count = declaration
        .support
        .iter()
        .filter(|s| s.entry_pseudonym == pseudonym && !piece_ids.contains(&s.object_id))
        .count();
    let closure_consumer = status["result"]["generationClosure"]["topConsumers"].as_array().unwrap()
        .iter().find(|entry| entry["entryId"] == "configs/pages").unwrap();
    assert_eq!(closure_consumer["objects"].as_u64(), Some(support_count as u64), "generationClosure must equal declaration support");

    std::fs::write(source.join("tree/changing.txt"), b"second generation\n").unwrap();
    let mut second_params = cloud_params(&descriptor, &source);
    second_params["testExpireFirstReservation"] = Value::Bool(true);
    let second = rpc(
        &mut consumer,
        route,
        14,
        "backup.run",
        second_params,
    )
    .await;
    assert_eq!(
        second["result"]["cloud"]["reservationRetries"].as_u64(),
        Some(1),
        "an expired initial reservation must be abandoned and replaced: {second}"
    );
    let reused = second["result"]["cloud"]["reusedObjects"]
        .as_u64()
        .expect("v2 publish reuse count");
    assert!(
        reused > 0,
        "incremental publish must classify Reuse: {second}"
    );

    std::fs::write(source.join("tree/changing.txt"), b"third generation\n").unwrap();
    let mut interrupted_params = cloud_params(&descriptor, &source);
    interrupted_params["testStopAfterFirstUpload"] = Value::Bool(true);
    let interrupted = rpc_error(
        &mut consumer,
        route,
        15,
        "backup.run",
        interrupted_params,
    )
    .await;
    assert_eq!(interrupted["code"], "publish_cloud_publish_failed", "{interrupted}");

    // A v3 PUT stores a durable receipt, so use that receipt as evidence rather
    // than parsing debug error text or fabricating older storage records. The
    // next call expires the stored client deadline.
    let local = rusqlite::Connection::open(daemon.temp_dir.join("data/cortexkit/engram/store.db")).unwrap();
    let (pub_id,uploaded_id): (Vec<u8>,Vec<u8>) = local.query_row(
        "SELECT r.pub_id,r.object_id FROM publication_upload_receipts r JOIN generations g ON g.pub_id=r.pub_id WHERE g.device_seq=3",[],|r| Ok((r.get(0)?,r.get(1)?))
    ).expect("interruption follows a persisted v3 upload receipt");
    assert!(daemon.temp_dir.join("data/cortexkit/engram/staging").join(hex(&pub_id)).join(hex(&uploaded_id)).is_file());
    drop(local);

    let mut recovery_params = serde_json::json!({
        "workerUrl": worker_url,
        "accountJwt": worker_client.account_jwt(),
    });
    recovery_params["testLapseStoredReservation"] = Value::Bool(true);
    let replan = rpc_error(
        &mut consumer,
        route,
        16,
        "backup.publish",
        recovery_params,
    )
    .await;
    assert_eq!(replan["code"], "stale_dedup_plan", "{replan}");
    assert!(
        replan["message"]
            .as_str()
            .is_some_and(|message| message.contains("reservation_expired_after_upload")),
        "a lapsed Upload claim must skip futile pub_id rotation: {replan}"
    );

    let recovered = rpc(
        &mut consumer,
        route,
        17,
        "backup.run",
        cloud_params(&descriptor, &source),
    )
    .await;
    assert_eq!(recovered["result"]["published"], true, "{recovered}");
    let recovered_rank = recovered["result"]["generation"].as_u64().unwrap();

    let keystore: Value = serde_json::from_slice(
        &std::fs::read(daemon.temp_dir.join("data/cortexkit/engram/keystore.json")).unwrap(),
    )
    .unwrap();
    let device_seed = bytes::<32>(&keystore, "device_seed");
    let device_pseudonym = bytes::<16>(&keystore, "device_pseudonym");
    let control_head = bytes::<32>(&keystore, "control_head");
    let account_generation = keystore["account_generation"].as_u64().unwrap() as u32;
        let generations = tokio::task::block_in_place(|| {
            worker_client
                .mint_worker_token(
                    account_id,
                    &SigningKey::from_bytes(&device_seed),
                    control_head,
                    account_generation,
                )
                .expect("mint independent read token");
            worker_client
                .get_v2_with_header(
                    account_id,
                    "generations",
                    V2Credential::WorkerToken,
                    "x-engram-device-pseudonym",
                    &hex(&device_pseudonym),
                )
                .expect("GET /generations")
        });
    assert_eq!(generations.status, 200, "{}", generations.text());
        let generations_body = generations.json().unwrap();
        let rows = generations_body["rows"].as_array().unwrap();
    assert!(rows
        .iter()
        .any(|row| row["rank"] == 1 && row["commit_hash"].is_string()));
    assert!(rows
        .iter()
        .any(|row| row["rank"] == 2 && row["commit_hash"].is_string()));
    assert!(rows.iter().any(
        |row| row["rank"].as_u64() == Some(recovered_rank) && row["commit_hash"].is_string()
    ));
    assert!(
        !rows.iter().any(|row| row["rank"] == 3),
        "the abandoned partial publication must not land: {generations_body}"
    );

    let staging = daemon.temp_dir.join("data/cortexkit/engram/staging");

    // A cloud-source verify with local staging moved aside: every object,
    // manifest included, comes through the real Worker, and the page-db entry
    // is checked through its page map rather than read as a chunk.
    let staging_aside = daemon.temp_dir.join("staging-moved-aside");
    std::fs::rename(&staging, &staging_aside).expect("published staging exists");
    let verified = rpc(
        &mut consumer,
        route,
        21,
        "backup.verify",
        serde_json::json!({
            "generation": recovered_rank,
            "sample": 4,
            "source": "cloud",
            "workerUrl": worker_url,
            "accountJwt": worker_client.account_jwt(),
        }),
    )
    .await;
    let verified = &verified["result"];
    assert_eq!(verified["ok"], true, "{verified}");
    assert_eq!(verified["source"], "cloud", "{verified}");
    assert_eq!(verified["reads"]["local"], 0, "{verified}");
    assert!(verified["reads"]["cloud"].as_u64().unwrap() > 0, "{verified}");
    assert!(verified["mapObjectsChecked"].as_u64().unwrap() > 0, "{verified}");
    let pages_entry = verified["entries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["entry"] == "configs/pages")
        .expect("the page-db entry is verified");
    assert_eq!(pages_entry["checked"], 4, "{verified}");
    std::fs::rename(&staging_aside, &staging).unwrap();

    std::fs::remove_dir_all(&staging).expect("published staging exists");

    // A `device` selector that is not a device pseudonym is refused, even
    // though generation 1 is in this machine's ledger: generation numbers are
    // per device, so a selector that cannot be read cannot be proven to name
    // this device, and ignoring it would restore this device's generation 1
    // whatever the caller meant.
    let malformed_restore = daemon.temp_dir.join("restored-malformed-device");
    let refused = rpc_error(
        &mut consumer,
        route,
        20,
        "restore.run",
        serde_json::json!({
            "generation": 1,
            "device": "local-ledger-control",
            "targetRoot": malformed_restore,
            "workerUrl": worker_url,
            "accountJwt": worker_client.account_jwt(),
        }),
    )
    .await;
    assert_eq!(refused["code"], "invalid_params", "{refused}");
    assert!(!malformed_restore.exists(), "a refused restore writes nothing");

    // Naming this device explicitly reads the local ledger row, with its
    // staging swept above.
    let this_device = bytes::<16>(&read_keystore(&daemon.temp_dir), "device_pseudonym");
    let local_restore = daemon.temp_dir.join("restored-local-ledger");
    rpc(
        &mut consumer,
        route,
        18,
        "restore.run",
        serde_json::json!({
            "generation": 1,
            "device": hex(&this_device),
            "targetRoot": local_restore,
            "workerUrl": worker_url,
            "accountJwt": worker_client.account_jwt(),
        }),
    )
    .await;
    assert_eq!(
        std::fs::read(local_restore.join("configs_tree/changing.txt")).unwrap(),
        b"first generation\n"
    );
    assert_eq!(
        std::fs::read(local_restore.join("configs_pages/configs/pages")).unwrap(),
        expected_db
    );

    let local_store_path = daemon.temp_dir.join("data/cortexkit/engram/store.db");
    let local_store = rusqlite::Connection::open(&local_store_path).unwrap();
    assert_eq!(
        local_store
            .execute("DELETE FROM generations WHERE device_seq = ?1", [1_i64])
            .unwrap(),
        1,
        "the cloud fallback requires the requested local generation row to be absent"
    );
    drop(local_store);

    let cloud_restore = daemon.temp_dir.join("restored-cloud-fallback");
    rpc(
        &mut consumer,
        route,
        19,
        "restore.run",
        serde_json::json!({
            "generation": 1,
            "targetRoot": cloud_restore,
            "workerUrl": worker_url,
            "accountJwt": worker_client.account_jwt(),
        }),
    )
    .await;
    assert_eq!(
        std::fs::read(cloud_restore.join("configs_tree/changing.txt")).unwrap(),
        b"first generation\n"
    );
    assert_eq!(
        std::fs::read(cloud_restore.join("configs_pages/configs/pages")).unwrap(),
        expected_db
    );
    drop(db);
    });
}

/// Where the second PageDb capture of the trial below finds the head map.
#[derive(Clone, Copy, PartialEq, Eq)]
enum HeadMapTrial {
    /// As a device normally runs: the first publish cached its head map.
    CachedAfterPublish,
    /// The cache is deleted and the first generation's staging swept before
    /// the second capture, so only the cloud holds the head's map objects.
    RebuiltFromCloud,
}

/// Enroll, capture and publish a PageDb entry, change a few pages, capture
/// and publish again. The second generation must PATCH the first one's page
/// map (reusing its slabs) instead of re-uploading every page, and must
/// restore byte for byte from the cloud alone.
fn pagedb_second_capture_patches_the_published_head(trial: HeadMapTrial) {
    let _serial = serial();
    let Some(wrangler) = required_runtime() else {
        return;
    };
    let worker = WorkerHarness::start(wrangler, &[]).expect("start real Worker");
    let account_id = match trial {
        HeadMapTrial::CachedAfterPublish => [0xC6; 16],
        HeadMapTrial::RebuiltFromCloud => [0xC7; 16],
    };
    let worker_client = worker
        .client_for_account(account_id)
        .expect("account client");
    let worker_url = worker.base_url();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();
    runtime.block_on(async {
        let (daemon, _module, mut consumer, route) = open_engram_route_with_storage().await;
        let enrolled = rpc(
            &mut consumer,
            route,
            10,
            "engram.enroll",
            json!({
                "accountJwt": worker_client.account_jwt(),
                "quotaBytes": 96_u64 * 1024 * 1024 * 1024,
            }),
        )
        .await;
        let recovery_code = enrolled["result"]["recoveryCode"].as_str().unwrap();
        rpc(
            &mut consumer,
            route,
            11,
            "engram.recovery_confirm",
            json!({ "recoveryCode": recovery_code }),
        )
        .await;

        let source = daemon.temp_dir.join("source");
        std::fs::create_dir_all(&source).unwrap();
        let db = rusqlite::Connection::open(source.join("pages.db")).unwrap();
        db.execute_batch(
            "PRAGMA page_size=512; PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0; \
             CREATE TABLE t(id INTEGER PRIMARY KEY, v BLOB)",
        )
        .unwrap();
        let tx = db.unchecked_transaction().unwrap();
        {
            // One 400-byte record per 512-byte page: ~20,000 pages, ~80 slabs.
            let mut insert = tx.prepare("INSERT INTO t VALUES (?1, zeroblob(400))").unwrap();
            for id in 0..20_000 {
                insert.execute([id]).unwrap();
            }
        }
        tx.commit().unwrap();
        db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)").unwrap();
        let descriptor = daemon.temp_dir.join("engram-catalog.json");
        std::fs::write(
            &descriptor,
            r#"{"schema_version":1,"module_id":"configs","entries":[{"entry_id":"configs/pages","class":"portable","mechanism":"page-db","path":"pages.db","writer_interaction":"read-transaction-live"}]}"#,
        )
        .unwrap();
        let cloud_params = json!({
            "descriptorPath": descriptor,
            "sourceRoot": source,
            "workerUrl": worker_url,
            "accountJwt": worker_client.account_jwt(),
        });

        let first = rpc(&mut consumer, route, 12, "backup.run", cloud_params.clone()).await;
        assert_eq!(first["result"]["published"], true, "{first}");
        assert_eq!(first["result"]["pageDb"][0]["capture"], "base", "{first}");

        let data_dir = daemon.temp_dir.join("data/cortexkit/engram");
        let cache_dir = data_dir.join("page-map-cache");
        let staging_root = data_dir.join("staging");
        let cached_maps = || {
            std::fs::read_dir(&cache_dir)
                .map(|entries| {
                    entries
                        .flatten()
                        .filter(|entry| entry.path().extension().is_some_and(|ext| ext == "pagemap"))
                        .count()
                })
                .unwrap_or(0)
        };
        assert_eq!(cached_maps(), 1, "a landed publish caches its head map");
        if trial == HeadMapTrial::RebuiltFromCloud {
            std::fs::remove_dir_all(&cache_dir).unwrap();
            for dir in std::fs::read_dir(&staging_root).unwrap().flatten() {
                std::fs::remove_dir_all(dir.path()).unwrap();
            }
        }

        // A few scattered rows change: a handful of the ~20,000 pages.
        for id in [17, 5_003, 12_345, 19_990] {
            db.execute("UPDATE t SET v = ?1 WHERE id = ?2", (vec![0x5A_u8; 400], id))
                .unwrap();
        }
        db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)").unwrap();
        let expected_db = std::fs::read(source.join("pages.db")).unwrap();

        let second = rpc(&mut consumer, route, 13, "backup.run", cloud_params.clone()).await;
        assert_eq!(second["result"]["published"], true, "{second}");
        let reported = &second["result"]["pageDb"][0];
        assert_eq!(reported["capture"], "patch", "{second}");
        assert_eq!(
            reported["headMapSource"],
            match trial {
                HeadMapTrial::CachedAfterPublish => "cache",
                HeadMapTrial::RebuiltFromCloud => "cloud",
            },
            "{second}"
        );
        assert!(
            second["result"]["cloud"]["reusedObjects"].as_u64().unwrap() > 0,
            "{second}"
        );
        let second_generation = second["result"]["generation"].as_u64().unwrap();

        // The second generation's own journal is the authority on what it did.
        let keys: Value =
            serde_json::from_slice(&std::fs::read(data_dir.join("keystore.json")).unwrap())
                .unwrap();
        let bmk = bytes::<32>(&json!({"bmk": keys["bmks"][0][1]}), "bmk");
        let journals: Vec<_> = std::fs::read_dir(&staging_root)
            .unwrap()
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| path.join("journal.bin").exists())
            .collect();
        assert_eq!(
            journals.len(),
            1,
            "only the newest published generation keeps staging"
        );
        let journal = engram_core::staging::Staging {
            dir: journals[0].clone(),
            bmk: &bmk, chunker_bmk_epoch0: &bmk,
            account_id,
            keyset_id: bytes(&keys, "keyset_id"),
            key_epoch: 0,
        }
        .resume()
        .unwrap();
        let status = journal.page_db["configs/pages"];
        assert!(!status.is_base, "{status:?}");
        assert_eq!(status.seq, 1, "{status:?}");
        assert!(status.slabs_reused > 0, "{status:?}");
        let total = status.slabs_written + status.slabs_reused;
        assert!(
            status.slabs_written * 20 <= total,
            "four changed rows must cost a small fraction of the slabs: {status:?}"
        );
        eprintln!(
            "PageDb patch trial ({}): {status:?}",
            reported["headMapSource"]
        );

        // Restore the second generation with nothing local to lean on.
        std::fs::rename(&staging_root, daemon.temp_dir.join("staging-moved-aside")).unwrap();
        let restored = daemon.temp_dir.join("restored-second");
        rpc(
            &mut consumer,
            route,
            14,
            "restore.run",
            json!({
                "generation": second_generation,
                "targetRoot": restored,
                "workerUrl": worker_url,
                "accountJwt": worker_client.account_jwt(),
            }),
        )
        .await;
        assert!(
            std::fs::read(restored.join("configs_pages/configs/pages")).unwrap() == expected_db,
            "the restored database differs from the source captured by the second generation"
        );
        drop(db);
    });
}

#[test]
fn pagedb_capture_patches_the_head_map_cached_by_the_last_publish() {
    if crate::support::run_as_ckdev_test() {
        return;
    }
    let _kdf_slot = crate::support::kdf();
    pagedb_second_capture_patches_the_published_head(HeadMapTrial::CachedAfterPublish);
}

#[test]
fn pagedb_capture_patches_a_head_map_rebuilt_from_cloud_map_objects() {
    if crate::support::run_as_ckdev_test() {
        return;
    }
    let _kdf_slot = crate::support::kdf();
    pagedb_second_capture_patches_the_published_head(HeadMapTrial::RebuiltFromCloud);
}

#[test]
fn pagedb_unchanged_second_capture_publishes_reused_map_and_restores_from_cloud() {
    if crate::support::run_as_ckdev_test() {
        return;
    }
    let _kdf_slot = crate::support::kdf();
    let _serial = serial();
    let Some(wrangler) = required_runtime() else {
        return;
    };
    let worker = WorkerHarness::start(wrangler, &[]).expect("start real Worker");
    let account_id = [0xCE; 16];
    let worker_client = worker
        .client_for_account(account_id)
        .expect("account client");
    let proxy = RecordingProxy::start(worker.base_url()).expect("start recording proxy");
    let proxy_url = proxy.url();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();
    runtime.block_on(async {
        let (daemon, _module, mut consumer, route) = open_engram_route_with_storage().await;
        let enrolled = rpc(
            &mut consumer,
            route,
            10,
            "engram.enroll",
            json!({
                "accountJwt": worker_client.account_jwt(),
                "quotaBytes": 96_u64 * 1024 * 1024 * 1024,
            }),
        )
        .await;
        let recovery_code = enrolled["result"]["recoveryCode"].as_str().unwrap();
        rpc(
            &mut consumer,
            route,
            11,
            "engram.recovery_confirm",
            json!({ "recoveryCode": recovery_code }),
        )
        .await;

        let source = daemon.temp_dir.join("source");
        std::fs::create_dir_all(&source).unwrap();
        let db = rusqlite::Connection::open(source.join("pages.db")).unwrap();
        db.execute_batch(
            "PRAGMA page_size=512; PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0; \
             CREATE TABLE t(id INTEGER PRIMARY KEY, v BLOB)",
        )
        .unwrap();
        let tx = db.unchecked_transaction().unwrap();
        {
            let mut insert = tx.prepare("INSERT INTO t VALUES (?1, zeroblob(400))").unwrap();
            for id in 0..1_000 {
                insert.execute([id]).unwrap();
            }
        }
        tx.commit().unwrap();
        db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)").unwrap();

        let file_dir = source.join("tree");
        std::fs::create_dir_all(&file_dir).unwrap();
        std::fs::write(file_dir.join("f.bin"), vec![0x11; 96_000]).unwrap();

        let descriptor = daemon.temp_dir.join("engram-catalog.json");
        std::fs::write(
            &descriptor,
            r#"{"schema_version":1,"module_id":"configs","entries":[
                {"entry_id":"configs/pages","class":"portable","mechanism":"page-db","path":"pages.db","writer_interaction":"read-transaction-live"},
                {"entry_id":"configs/file","class":"portable","mechanism":"filetree","path":"tree"}
            ]}"#,
        )
        .unwrap();
        let cloud_params = json!({
            "descriptorPath": descriptor,
            "sourceRoot": source,
            "workerUrl": proxy_url,
            "accountJwt": worker_client.account_jwt(),
        });

        // Generation 1: both entries captured fresh and published.
        let first = rpc(&mut consumer, route, 12, "backup.run", cloud_params.clone()).await;
        assert_eq!(first["result"]["published"], true, "{first}");
        assert_eq!(first["result"]["pageDb"][0]["capture"], "base", "{first}");

        // Generation 2: modify a few rows in pages.db so it publishes a Patch with a predecessor chain
        for id in [10, 20, 30] {
            db.execute("UPDATE t SET v = ?1 WHERE id = ?2", (vec![0xAA_u8; 400], id)).unwrap();
        }
        db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)").unwrap();
        let second = rpc(&mut consumer, route, 13, "backup.run", cloud_params.clone()).await;
        assert_eq!(second["result"]["published"], true, "{second}");
        assert_eq!(second["result"]["pageDb"][0]["capture"], "patch", "{second}");

        let expected_db = std::fs::read(source.join("pages.db")).unwrap();

        // Read gen 2's published chain map objects from its staging journal
        let data_dir = daemon.temp_dir.join("data/cortexkit/engram");
        let keys: Value =
            serde_json::from_slice(&std::fs::read(data_dir.join("keystore.json")).unwrap())
                .unwrap();
        let bmk = bytes::<32>(&json!({"bmk": keys["bmks"][0][1]}), "bmk");
        let staging_root = data_dir.join("staging");
        let gen2_journals: Vec<_> = std::fs::read_dir(&staging_root)
            .unwrap()
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| path.join("journal.bin").exists())
            .collect();
        assert_eq!(gen2_journals.len(), 1, "only gen 2 should have staging");
        let gen2_journal = engram_core::staging::Staging {
            dir: gen2_journals[0].clone(),
            bmk: &bmk, chunker_bmk_epoch0: &bmk,
            account_id,
            keyset_id: bytes(&keys, "keyset_id"),
            key_epoch: 0,
        }
        .resume()
        .unwrap();
        let gen2_pages_item = &gen2_journal.entries["configs/pages"][0];
        let gen2_tip_ref = &gen2_pages_item.chunks[0];
        let gen2_tip_hex = object_id_hex(&json!(gen2_tip_ref.object_id));
        let mut gen2_chain_map_objects = BTreeSet::new();
        gen2_chain_map_objects.insert(gen2_tip_hex.clone());
        for reference in &gen2_pages_item.closure_only {
            if reference.object_type == engram_core::envelope::ObjectType::PageMap {
                gen2_chain_map_objects.insert(object_id_hex(&json!(reference.object_id)));
            }
        }
        assert!(
            gen2_chain_map_objects.len() >= 2,
            "gen 2 patched map chain must have at least 2 map objects (base and patch tip), got {:?}",
            gen2_chain_map_objects
        );

        // Clear proxy requests so we record gen 3's exact wire declaration
        proxy.take_requests();

        // Generation 3:
        // configs/pages is UNCHANGED (reuses Gen 2's patch map, whose chain includes Gen 1's base map).
        // configs/file has CHANGED content so generation 3 has work to commit.
        std::fs::write(file_dir.join("f.bin"), vec![0x22; 96_000]).unwrap();

        let third = rpc(&mut consumer, route, 14, "backup.run", cloud_params.clone()).await;
        assert_eq!(third["result"]["published"], true, "{third}");
        let third_generation = third["result"]["generation"].as_u64().unwrap();

        let gen3_requests = proxy.take_requests();

        // Verify gen 3 took the reused branch in its staging journal: tip equals gen 2's tip
        let gen3_journals: Vec<_> = std::fs::read_dir(&staging_root)
            .unwrap()
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| path.join("journal.bin").exists())
            .collect();
        assert_eq!(gen3_journals.len(), 1);
        let gen3_journal = engram_core::staging::Staging {
            dir: gen3_journals[0].clone(),
            bmk: &bmk, chunker_bmk_epoch0: &bmk,
            account_id,
            keyset_id: bytes(&keys, "keyset_id"),
            key_epoch: 0,
        }
        .resume()
        .unwrap();
        let gen3_pages_item = &gen3_journal.entries["configs/pages"][0];
        let gen3_tip_ref = &gen3_pages_item.chunks[0];
        let gen3_tip_hex = object_id_hex(&json!(gen3_tip_ref.object_id));
        assert_eq!(
            gen3_tip_hex, gen2_tip_hex,
            "gen 3 must reuse gen 2's page map tip"
        );
        assert!(
            !gen3_tip_ref.staged_locally,
            "gen 3 reused map tip must have staged_locally == false"
        );

        // Reused map-chain members still travel in the committed binary set,
        // but neither receive a new claim nor a PUT under the v3 source rule.
        let mut gen3_declared_object_counts: std::collections::BTreeMap<String, usize> =
            std::collections::BTreeMap::new();
        for id in forwarded_declaration(&gen3_requests).entries.iter().flat_map(|entry|&entry.members) {
            *gen3_declared_object_counts.entry(hex(id)).or_insert(0)+=1;
        }
        let mut gen3_claim_counts: std::collections::BTreeMap<String, usize> =
            std::collections::BTreeMap::new();
        for (_,ids) in forwarded_claim_batches(&gen3_requests) {
            for id in ids {*gen3_claim_counts.entry(id).or_insert(0)+=1;}
        }

        // Assert gen 3's closure contains every PageDb map object of gen 2's published chain,
        // each exactly once
        for map_obj in &gen2_chain_map_objects {
            assert_eq!(
                gen3_declared_object_counts.get(map_obj).copied(),
                Some(1),
                "gen 3 declaration must contain gen 2 chain map object {map_obj} exactly once, declared: {gen3_declared_object_counts:?}"
            );
            assert_eq!(
                gen3_claim_counts.get(map_obj).copied().unwrap_or(0),
                0,
                "gen 3 must not claim a reused chain map object {map_obj}: {gen3_claim_counts:?}"
            );
            assert!(!forwarded_put_ids(&gen3_requests).contains(map_obj),"unchanged map {map_obj} must receive no PUT");
        }

        // Query backup.status and verify entry newObjects == 0 for the unchanged PageDb entry
        let status = rpc(&mut consumer, route, 15, "backup.status", cloud_params.clone()).await;
        let entries = status["result"]["lastGeneration"]["entries"]
            .as_array()
            .expect("entries array");
        let pages_entry = entries
            .iter()
            .find(|e| e["entryId"] == "configs/pages")
            .expect("configs/pages entry");
        // Unchanged entries count only their own payload, which is none here;
        // the shared piece for the configs group is counted once on its own
        // line, not under each entry.
        assert_eq!(
            pages_entry["newObjects"],
            json!(0),
            "unchanged PageDb entry counts no new payload"
        );
        assert_eq!(
            pages_entry["newBytes"],
            json!(0),
            "unchanged PageDb entry counts no new payload"
        );

        let file_entry = entries
            .iter()
            .find(|e| e["entryId"] == "configs/file")
            .expect("configs/file entry");
        assert!(file_entry["newObjects"].as_u64().unwrap() > 0);
        assert!(file_entry["newBytes"].as_u64().unwrap() > 0);

        // Move local staging and page-map cache aside so restore is forced to read from the cloud
        std::fs::rename(&staging_root, daemon.temp_dir.join("staging-moved-aside")).unwrap();
        let cache_dir = data_dir.join("page-map-cache");
        if cache_dir.exists() {
            std::fs::rename(&cache_dir, daemon.temp_dir.join("cache-moved-aside")).unwrap();
        }

        let restored = daemon.temp_dir.join("restored-third");
        let restore_reply = rpc(
            &mut consumer,
            route,
            16,
            "restore.run",
            json!({
                "generation": third_generation,
                "targetRoot": restored,
                "workerUrl": proxy_url,
                "accountJwt": worker_client.account_jwt(),
            }),
        )
        .await;
        assert!(
            restore_reply["result"]["restored"]
                .as_array()
                .unwrap()
                .contains(&json!("configs/pages")),
            "{restore_reply}"
        );
        assert_eq!(
            std::fs::read(restored.join("configs_pages/configs/pages")).unwrap(),
            expected_db,
            "restoring unchanged PageDb from cloud must reproduce source byte-for-byte"
        );
        drop(db);
    });
}

/// Every object id an entry's staged items name, by object type, as hex.
fn entry_objects(
    journal: &engram_core::staging::Journal,
    entry_id: &str,
) -> std::collections::BTreeMap<String, engram_core::envelope::ObjectType> {
    engram_core::staging::entry_closure(&journal.entries[entry_id])
        .map(|reference| (hex(&reference.object_id), reference.object_type))
        .collect()
}

/// The staged journal of the only staging directory under `staging_root`.
/// After a cloud publish, the post-publish sweep keeps exactly the newest
/// published generation's directory.
fn only_staged_journal(
    staging_root: &std::path::Path,
    keys: &Value,
    account_id: [u8; 16],
) -> engram_core::staging::Journal {
    let dirs: Vec<_> = std::fs::read_dir(staging_root)
        .unwrap()
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.join("journal.bin").exists())
        .collect();
    assert_eq!(dirs.len(), 1, "one published staging directory: {dirs:?}");
    let bmk = bytes::<32>(&json!({"bmk": keys["bmks"][0][1]}), "bmk");
    engram_core::staging::Staging {
        dir: dirs[0].clone(),
        bmk: &bmk,
        chunker_bmk_epoch0: &bmk,
        account_id,
        keyset_id: bytes(keys, "keyset_id"),
        key_epoch: 0,
    }
    .resume()
    .unwrap()
}

fn v3_test_hook(
    client: &engram_worker_harness::WorkerClient,
    account: [u8; 16],
    body: Value,
) -> Value {
    let reply = client
        .post_v2(account, "test-v3", &body, V2Credential::AccountJwt)
        .unwrap();
    assert_eq!(reply.status, 200, "{body}: {}", reply.text());
    reply.json().unwrap_or(Value::Null)
}

fn v3_object_exists(
    client: &engram_worker_harness::WorkerClient,
    account: [u8; 16],
    id: &str,
) -> bool {
    v3_test_hook(client,account,json!({"operation":"sweep_fixture","data":{"action":"head","key":format!("{}/{id}",hex(&account))}}))["exists"].as_bool().unwrap()
}

fn use_old_plan_sessions(worker: &WorkerHarness, keys: &Value) {
    let account = bytes(keys, "account_id");
    let client = worker.client_for_account(account).unwrap();
    v3_test_hook(
        &client,
        account,
        json!({"operation":"sweep_fixture","data":{"action":"sql","sql":"UPDATE v2_registers SET v3_ready=0 WHERE id=1"}}),
    );
}

/// Drive real retention and whole sweep epochs across both quarantine and
/// candidate grace periods. No row seeding or manual object deletion is used:
/// disappearance in R2 is the control that proves reclamation actually ran.
fn reclaim_v3_objects(
    client: &engram_worker_harness::WorkerClient,
    account: [u8; 16],
    obsolete: &BTreeSet<String>,
    current: &BTreeSet<String>,
) {
    assert!(
        !obsolete.is_empty(),
        "reclamation needs an unreferenced control object"
    );
    let day = 24 * 60 * 60 * 1000u64;
    let mut done = false;
    for round in 0..8 {
        v3_test_hook(
            client,
            account,
            json!({"operation":"clock_offset","offset_ms":round*(8*day)}),
        );
        v3_test_hook(
            client,
            account,
            json!({"operation":"run_alarm","task":"Retention"}),
        );
        for phase in ["Mark", "Scan", "Delete", "Verify"] {
            v3_test_hook(
                client,
                account,
                json!({"operation":"run_sweep_phase","phase":phase}),
            );
        }
        v3_test_hook(
            client,
            account,
            json!({"operation":"run_alarm","task":"GenerationRemoval"}),
        );
        for id in current {
            assert!(
                v3_object_exists(client, account, id),
                "current member {id} must survive every real sweep epoch"
            );
        }
        if obsolete
            .iter()
            .all(|id| !v3_object_exists(client, account, id))
        {
            done = true;
            break;
        }
    }
    v3_test_hook(
        client,
        account,
        json!({"operation":"clock_offset","offset_ms":0}),
    );
    assert!(
        done,
        "all obsolete control objects must be deleted by real v3 reclamation"
    );
}

/// A module whose descriptor breaks keeps its cloud data through a real
/// reclamation pass. Generation 1 captures modules xmod (a PageDb database and
/// a filetree) and ymod. Then xmod's descriptor breaks and ymod's files change,
/// and generation 2 publishes with xmod carried forward. Retention is set to
/// one generation and the account clock is aged past the reclamation grace
/// until nothing more is deleted: generation 1 is deleted and so is ymod's
/// generation-1 pack, which nothing references any more. That deletion is the
/// control that shows the pass ran. Every object of xmod's carried entries,
/// its page maps and slabs included, must still be Live, and restoring
/// generation 2 from the cloud returns xmod's last good bytes.
#[test]
fn carried_entries_of_a_rejected_module_survive_a_real_reclamation_pass() {
    if crate::support::run_as_ckdev_test() {
        return;
    }
    let _kdf_slot = crate::support::kdf();
    let _serial = serial();
    let Some(wrangler) = required_runtime() else {
        return;
    };
    let mut worker = WorkerHarness::start(wrangler, &[]).expect("start real Worker");
    let account_id = [0xD7; 16];
    let client = worker
        .client_for_account(account_id)
        .expect("account client");
    let jwt = client.account_jwt().to_string();
    let url = worker.base_url();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();
    runtime.block_on(async {
        let (daemon, _module, mut consumer, route) = open_engram_route_with_storage().await;
        let enrolled = rpc(
            &mut consumer,
            route,
            10,
            "engram.enroll",
            json!({"accountJwt": jwt, "quotaBytes": 96_u64 * 1024 * 1024 * 1024}),
        )
        .await;
        let recovery_code = enrolled["result"]["recoveryCode"].as_str().unwrap();
        rpc(
            &mut consumer,
            route,
            11,
            "engram.recovery_confirm",
            json!({ "recoveryCode": recovery_code }),
        )
        .await;

        let data_home = daemon.temp_dir.join("data/cortexkit");
        let xmod = data_home.join("xmod");
        std::fs::create_dir_all(xmod.join("notes")).unwrap();
        let db = rusqlite::Connection::open(xmod.join("pages.db")).unwrap();
        db.execute_batch(
            "PRAGMA page_size=512; PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0; \
             CREATE TABLE t(id INTEGER PRIMARY KEY, v BLOB)",
        )
        .unwrap();
        let tx = db.unchecked_transaction().unwrap();
        {
            let mut insert = tx.prepare("INSERT INTO t VALUES (?1, randomblob(400))").unwrap();
            for id in 0..600 {
                insert.execute([id]).unwrap();
            }
        }
        tx.commit().unwrap();
        db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)").unwrap();
        let mut notes = Vec::with_capacity(70_000);
        let mut x: u64 = 0x5DEECE66D;
        while notes.len() < 70_000 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            notes.extend_from_slice(&x.to_le_bytes());
        }
        std::fs::write(xmod.join("notes/n.bin"), &notes).unwrap();
        std::fs::write(
            xmod.join("engram-catalog.json"),
            r#"{"schema_version":1,"module_id":"xmod","entries":[
                {"entry_id":"xmod/pages","class":"portable","mechanism":"page-db","path":"pages.db","writer_interaction":"read-transaction-live"},
                {"entry_id":"xmod/notes","class":"portable","mechanism":"filetree","path":"notes"}
            ]}"#,
        )
        .unwrap();
        let ymod = data_home.join("ymod");
        std::fs::create_dir_all(ymod.join("docs")).unwrap();
        std::fs::write(ymod.join("docs/d.bin"), vec![0x31; 90_000]).unwrap();
        std::fs::write(
            ymod.join("engram-catalog.json"),
            r#"{"schema_version":1,"module_id":"ymod","entries":[
                {"entry_id":"ymod/docs","class":"portable","mechanism":"filetree","path":"docs"}
            ]}"#,
        )
        .unwrap();
        let cloud_params = json!({"workerUrl": url, "accountJwt": jwt});

        let first = rpc(&mut consumer, route, 12, "backup.run", cloud_params.clone()).await;
        assert_eq!(first["result"]["published"], true, "{first}");
        let data_dir = data_home.join("engram");
        let keys: Value =
            serde_json::from_slice(&std::fs::read(data_dir.join("keystore.json")).unwrap())
                .unwrap();
        let staging_root = data_dir.join("staging");
        let first_journal = only_staged_journal(&staging_root, &keys, account_id);
        let mut carried_objects = entry_objects(&first_journal, "xmod/pages");
        carried_objects.extend(entry_objects(&first_journal, "xmod/notes"));
        for object_type in [
            engram_core::envelope::ObjectType::PageMap,
            engram_core::envelope::ObjectType::Slab,
        ] {
            assert!(
                carried_objects.values().any(|kind| *kind == object_type),
                "the carried database must name a {object_type:?}: {carried_objects:?}"
            );
        }
        let ymod_first_objects = entry_objects(&first_journal, "ymod/docs");
        let expected_db = std::fs::read(xmod.join("pages.db")).unwrap();

        // xmod's descriptor loses a required field; its data keeps changing.
        // ymod changes, so its generation-1 pack is referenced by nothing new.
        std::fs::write(
            xmod.join("engram-catalog.json"),
            r#"{"schema_version":1,"module_id":"xmod"}"#,
        )
        .unwrap();
        db.execute("UPDATE t SET v = randomblob(400) WHERE id < 50", [])
            .unwrap();
        db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)").unwrap();
        std::fs::write(xmod.join("notes/n.bin"), b"after the break").unwrap();
        std::fs::write(ymod.join("docs/d.bin"), vec![0x32; 90_000]).unwrap();
        let second = rpc(&mut consumer, route, 13, "backup.run", cloud_params.clone()).await;
        assert_eq!(second["result"]["published"], true, "{second}");
        let second_generation = second["result"]["generation"].as_u64().unwrap();
        let second_journal = only_staged_journal(&staging_root, &keys, account_id);
        let mut second_carried = entry_objects(&second_journal, "xmod/pages");
        second_carried.extend(entry_objects(&second_journal, "xmod/notes"));
        assert_eq!(
            second_carried, carried_objects,
            "generation 2 carries xmod's generation-1 objects unchanged"
        );
        assert!(
            ymod_first_objects
                .keys()
                .all(|id| !entry_objects(&second_journal, "ymod/docs").contains_key(id)),
            "control fixture: ymod's generation-1 objects must be unreferenced by generation 2"
        );

        rpc(
            &mut consumer,
            route,
            14,
            "engram.retention_set",
            json!({"keepGenerations": 1, "workerUrl": url, "accountJwt": jwt}),
        )
        .await;

        tokio::task::block_in_place(|| {
            reclaim_v3_objects(&client,account_id,&ymod_first_objects.keys().cloned().collect(),&carried_objects.keys().cloned().collect());
            let generations = worker.account_rows(account_id,"SELECT COUNT(*) FROM v3_generations WHERE state=0").unwrap();
            assert_eq!(generations,vec![vec![Some("1".into())]],"only generation 2 remains retained");
        });

        // Restore generation 2 from the cloud alone.
        std::fs::rename(&staging_root, daemon.temp_dir.join("staging-moved-aside")).unwrap();
        let cache_dir = data_dir.join("page-map-cache");
        if cache_dir.exists() {
            std::fs::rename(&cache_dir, daemon.temp_dir.join("cache-moved-aside")).unwrap();
        }
        let restored = daemon.temp_dir.join("restored-carried");
        let reply = rpc(
            &mut consumer,
            route,
            15,
            "restore.run",
            json!({
                "generation": second_generation,
                "targetRoot": restored,
                "workerUrl": url,
                "accountJwt": jwt,
            }),
        )
        .await;
        assert_eq!(
            reply["result"]["restored"],
            json!(["xmod/notes", "xmod/pages", "ymod/docs"]),
            "{reply}"
        );
        assert_eq!(
            std::fs::read(restored.join("xmod_pages/xmod/pages")).unwrap(),
            expected_db,
            "xmod's last good database, byte for byte"
        );
        assert_eq!(std::fs::read(restored.join("xmod_notes/n.bin")).unwrap(), notes);
        assert_eq!(
            std::fs::read(restored.join("ymod_docs/d.bin")).unwrap(),
            vec![0x32; 90_000]
        );
        drop(db);
    });
}

/// Object ids as the module sends them: lowercase hex. A `[u8; 16]` serialises
/// as a JSON array of numbers; accept a hex string too so a wire change to
/// either spelling does not silently empty every set below.
fn object_id_hex(value: &Value) -> String {
    match value {
        Value::String(text) => text.to_ascii_lowercase(),
        Value::Array(bytes) => {
            let bytes: Vec<u8> = bytes
                .iter()
                .map(|byte| byte.as_u64().expect("object id byte") as u8)
                .collect();
            hex(&bytes)
        }
        other => panic!("unexpected object id encoding: {other}"),
    }
}

/// The decimal batch sequence of a v3 publish claim request, if it is one.
fn claim_batch_seq(request: &ProxiedRequest) -> Option<u64> {
    let body = request.json_body.as_ref()?;
    (request.method == "POST"
        && request.path.ends_with("/publish")
        && body["request"]["op"] == "v3.claim_batch")
        .then(|| {
            body["request"]["batch_seq"]
                .as_str()
                .and_then(|seq| seq.parse().ok())
        })
        .flatten()
}

/// Claim batches the Worker actually received, as (batch_seq, object ids).
fn forwarded_claim_batches(requests: &[ProxiedRequest]) -> Vec<(u64, BTreeSet<String>)> {
    requests
        .iter()
        .filter(|request| !request.refused)
        .filter_map(|request| {
            let seq = claim_batch_seq(request)?;
            let ids = request.json_body.as_ref()?["request"]["claims"]
                .as_array()
                .expect("claim batch carries claims")
                .iter()
                .map(|claim| object_id_hex(&claim["object_id"]))
                .collect();
            Some((seq, ids))
        })
        .collect()
}

/// Rebuild the actual binary stream and check the page chain against Begin's
/// commitment before using its membership as evidence in a wire assertion.
fn forwarded_declaration(
    requests: &[ProxiedRequest],
) -> engram_core::cloud::v3::publication::Declaration {
    use engram_core::cloud::v3::{
        publication::{self, Counts, Page},
        session::Hex,
    };
    let envelope = requests
        .iter()
        .filter(|r| !r.refused)
        .filter_map(|r| r.json_body.as_ref())
        .find(|b| b["request"]["op"] == "v3.commit_begin")
        .expect("one v3 begin");
    let begin = &envelope["request"];
    let number = |name: &str| begin[name].as_str().unwrap().parse::<u64>().unwrap();
    let pub_id = serde_json::from_value::<Hex<16>>(begin["pub_id"].clone())
        .unwrap()
        .0;
    let device = serde_json::from_value::<Hex<16>>(begin["device"].clone())
        .unwrap()
        .0;
    let counts = Counts {
        entries: number("entry_count"),
        members: number("member_count"),
        uploads: number("upload_count"),
    };
    let control_head = serde_json::from_value::<Hex<32>>(envelope["control_head"].clone())
        .unwrap()
        .0;
    let mut running = publication::chain_start(pub_id, device, number("rank"), counts);
    let mut payload = Vec::new();
    let mut index = 0;
    for bytes in requests
        .iter()
        .filter(|r| !r.refused)
        .filter_map(|r| r.binary_publish_page.as_ref())
    {
        let page = Page::decode(bytes).unwrap();
        assert_eq!(
            (page.pub_id, page.page_index, page.control_head),
            (pub_id, index, control_head),
            "canonical page order and control fence"
        );
        running = publication::fold_page(&running, index, bytes);
        payload.extend_from_slice(&page.payload);
        index += 1;
    }
    assert_eq!(index, number("page_count"));
    let expected = serde_json::from_value::<Hex<32>>(begin["commitment"].clone())
        .unwrap()
        .0;
    assert_eq!(running, expected, "Begin commits to every binary page byte");
    publication::Declaration::decode(&payload).unwrap()
}

/// Object ids the Worker received a PUT for, counted at the wire.
fn forwarded_put_ids(requests: &[ProxiedRequest]) -> Vec<String> {
    requests
        .iter()
        .filter(|request| !request.refused && request.method == "PUT")
        .filter_map(|request| request.path.strip_prefix("/o/"))
        .map(|id| id.to_ascii_lowercase())
        .collect()
}

/// (batch_seq, upload confirmed) for every durable claim batch in the module's
/// store. A fresh store holds exactly one publication, so no pub_id filter.
fn stored_batch_markers(daemon_dir: &std::path::Path) -> Vec<(u64, bool)> {
    let store =
        rusqlite::Connection::open(daemon_dir.join("data/cortexkit/engram/store.db")).unwrap();
    let mut statement = store
        .prepare(
            "SELECT batch_seq, uploaded_at IS NOT NULL FROM publication_claim_batches ORDER BY batch_seq",
        )
        .unwrap();
    let rows = statement
        .query_map([], |row| {
            Ok((row.get::<_, i64>(0)? as u64, row.get::<_, bool>(1)?))
        })
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    rows
}

/// Files in the many-object fixture. Every file is its own filetree entry and
/// has distinct content: small files of one entry share a pack, so one file per
/// entry is what makes each its own Upload object, and the publication spans
/// a full 4,096-claim batch plus the manifest and index pieces in a second.
const MANY_OBJECT_FILES: usize = 4096;

// This cloud-only restore performs 4,098–4,099 GETs: it took 480–505 seconds
// alone and exceeded 600 seconds in the full suite. The completed-batch and
// partial-batch resume fixtures get 20 minutes for this cloud-only restore;
// other cloud work keeps its 600-second limit.
const MANY_OBJECT_RESTORE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(1200);

fn many_object_file(index: usize) -> Vec<u8> {
    format!("resume fixture object {index:05}\n")
        .into_bytes()
        .repeat(40)
}

/// Enroll a fresh module, write the many-object fixture, and return the
/// parameters a cloud backup.run needs.
async fn enroll_with_many_object_fixture(
    consumer: &mut tokio::net::TcpStream,
    route: (u16, u32),
    temp_dir: &std::path::Path,
    worker_url: &str,
    account_jwt: &str,
) -> Value {
    let enrolled = rpc(
        consumer,
        route,
        80,
        "engram.enroll",
        serde_json::json!({
            "accountJwt": account_jwt,
            "quotaBytes": 96_u64 * 1024 * 1024 * 1024,
        }),
    )
    .await;
    let recovery_code = enrolled["result"]["recoveryCode"].as_str().unwrap();
    rpc(
        consumer,
        route,
        81,
        "engram.recovery_confirm",
        serde_json::json!({ "recoveryCode": recovery_code }),
    )
    .await;
    let source = temp_dir.join("resume-source");
    let mut entries = Vec::with_capacity(MANY_OBJECT_FILES);
    for index in 0..MANY_OBJECT_FILES {
        let dir = source.join(format!("tree/t{index:05}"));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join(format!("object-{index:05}.txt")),
            many_object_file(index),
        )
        .unwrap();
        entries.push(format!(
            r#"{{"entry_id":"resume/t{index:05}","class":"portable","mechanism":"filetree","path":"tree/t{index:05}"}}"#
        ));
    }
    let descriptor = temp_dir.join("resume-catalog.json");
    std::fs::write(
        &descriptor,
        format!(
            r#"{{"schema_version":1,"module_id":"resume","entries":[{}]}}"#,
            entries.join(",")
        ),
    )
    .unwrap();
    serde_json::json!({
        "descriptorPath": descriptor,
        "sourceRoot": source,
        "workerUrl": worker_url,
        "accountJwt": account_jwt,
    })
}

/// Restore generation 1 from the cloud alone (staging and the local generation
/// row removed first) and check every fixture file came back byte-exact.
async fn assert_cloud_restore_of_many_object_fixture(
    consumer: &mut tokio::net::TcpStream,
    route: (u16, u32),
    temp_dir: &std::path::Path,
    worker_url: &str,
    account_jwt: &str,
) {
    std::fs::remove_dir_all(temp_dir.join("data/cortexkit/engram/staging"))
        .expect("published staging exists");
    let local_store =
        rusqlite::Connection::open(temp_dir.join("data/cortexkit/engram/store.db")).unwrap();
    assert_eq!(
        local_store
            .execute("DELETE FROM generations WHERE device_seq = ?1", [1_i64])
            .unwrap(),
        1,
        "the cloud restore requires the local generation row to be absent"
    );
    drop(local_store);
    let target = temp_dir.join("resume-restored");
    let started = std::time::Instant::now();
    eprintln!(
        "many-object restore.run: entries={MANY_OBJECT_FILES} timeout_s={}",
        MANY_OBJECT_RESTORE_TIMEOUT.as_secs()
    );
    rpc_with_wait(
        consumer,
        route,
        90,
        "restore.run",
        serde_json::json!({
            "generation": 1,
            "targetRoot": target,
            "workerUrl": worker_url,
            "accountJwt": account_jwt,
        }),
        MANY_OBJECT_RESTORE_TIMEOUT,
    )
    .await;
    eprintln!(
        "many-object restore.run completed: elapsed_s={:.3}",
        started.elapsed().as_secs_f64()
    );
    for index in 0..MANY_OBJECT_FILES {
        assert_eq!(
            std::fs::read(target.join(format!("resume_t{index:05}/object-{index:05}.txt")))
                .unwrap(),
            many_object_file(index),
            "restored fixture file {index} differs"
        );
    }
}

/// A publish interrupted after a whole claim batch's receipts were persisted
/// must not send those batches' objects again when it resumes. The count is
/// taken at the wire, between the module and the real Worker, so it cannot be
/// satisfied by a module that merely reports fewer uploads.
#[test]
fn resumed_publish_sends_no_object_from_batches_an_earlier_run_confirmed() {
    if crate::support::run_as_ckdev_test() {
        return;
    }
    let _kdf_slot = crate::support::kdf();
    let _serial = serial();
    let Some(wrangler) = required_runtime() else {
        return;
    };
    let worker = WorkerHarness::start(wrangler, &[]).expect("start real Worker");
    let account_id = [0xC4; 16];
    let worker_client = worker
        .client_for_account(account_id)
        .expect("account client");
    let account_jwt = worker_client.account_jwt().to_string();
    let proxy = RecordingProxy::start(worker.base_url()).expect("start recording proxy");
    let proxy_url = proxy.url();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();
    runtime.block_on(async {
        let (daemon, _module, mut consumer, route) = open_engram_route_with_storage().await;
        let params = enroll_with_many_object_fixture(
            &mut consumer,
            route,
            &daemon.temp_dir,
            &proxy_url,
            &account_jwt,
        )
        .await;

        // Stop before the second claim reaches the Worker. The first batch's
        // 4,096 upload receipts must already be durable.
        const COMPLETE_BATCHES: u64 = 1;
        proxy.set_refusal(Some(Box::new(|request| {
            claim_batch_seq(request) == Some(COMPLETE_BATCHES)
        })));
        let interrupted = rpc_error(&mut consumer, route, 82, "backup.run", params).await;
        let first = proxy.take_requests();
        assert!(
            first.iter().any(
                |request| request.refused && claim_batch_seq(request) == Some(COMPLETE_BATCHES)
            ),
            "the interruption must be the refused claim batch: {interrupted}"
        );
        let first_batches = forwarded_claim_batches(&first);
        assert_eq!(
            first_batches
                .iter()
                .map(|(seq, _)| *seq)
                .collect::<Vec<_>>(),
            (0..COMPLETE_BATCHES).collect::<Vec<_>>(),
            "{interrupted}"
        );
        let completed_ids: BTreeSet<String> = first_batches
            .iter()
            .flat_map(|(_, ids)| ids.iter().cloned())
            .collect();
        let first_puts: BTreeSet<String> = forwarded_put_ids(&first).into_iter().collect();
        assert!(
            first_puts.len() == 4096,
            "the fixture must upload one full v3 batch, got {}",
            first_puts.len()
        );
        assert!(first_puts.is_subset(&completed_ids));
        assert_eq!(
            stored_batch_markers(&daemon.temp_dir),
            vec![(0, true)],
            "the finished batch must be recorded as uploaded"
        );

        proxy.set_refusal(None);
        let resumed = rpc(
            &mut consumer,
            route,
            83,
            "backup.publish",
            serde_json::json!({ "workerUrl": proxy_url, "accountJwt": account_jwt }),
        )
        .await;
        assert_eq!(resumed["result"]["published"], true, "{resumed}");
        let second = proxy.take_requests();
        let second_puts = forwarded_put_ids(&second);
        let repeated: Vec<&String> = second_puts
            .iter()
            .filter(|id| completed_ids.contains(*id))
            .collect();
        assert!(
            repeated.is_empty(),
            "the resumed publish re-sent {} objects from batches an earlier run confirmed: {:?}",
            repeated.len(),
            repeated.iter().take(5).collect::<Vec<_>>()
        );
        assert!(
            forwarded_claim_batches(&second)
                .iter()
                .all(|(seq, _)| *seq >= COMPLETE_BATCHES),
            "confirmed batches resume from their durable claim, not a new one"
        );
        // The resumed run's report separates what it sent from what an
        // earlier run had already confirmed.
        let cloud = &resumed["result"]["cloud"];
        let second_distinct: BTreeSet<&String> = second_puts.iter().collect();
        assert_eq!(
            cloud["transferredObjects"].as_u64(),
            Some(second_distinct.len() as u64),
            "{resumed}"
        );
        assert_eq!(
            cloud["resumedObjects"].as_u64(),
            Some(first_puts.len() as u64),
            "{resumed}"
        );
        assert_eq!(
            cloud["uploadedObjects"].as_u64(),
            Some((first_puts.len() + second_distinct.len()) as u64),
            "{resumed}"
        );
        assert!(
            stored_batch_markers(&daemon.temp_dir).is_empty(),
            "a completed publication must leave no claim batch or marker behind"
        );

        assert_cloud_restore_of_many_object_fixture(
            &mut consumer,
            route,
            &daemon.temp_dir,
            &proxy_url,
            &account_jwt,
        )
        .await;
        drop(daemon);
    });
}

/// A batch marker follows the last durable upload receipt. An interrupted
/// batch keeps its earlier per-id receipts, so resume sends only missing ids.
#[test]
fn publish_interrupted_inside_a_batch_resumes_only_ids_without_upload_receipts() {
    if crate::support::run_as_ckdev_test() {
        return;
    }
    let _kdf_slot = crate::support::kdf();
    let _serial = serial();
    let Some(wrangler) = required_runtime() else {
        return;
    };
    let worker = WorkerHarness::start(wrangler, &[]).expect("start real Worker");
    let account_id = [0xC5; 16];
    let worker_client = worker
        .client_for_account(account_id)
        .expect("account client");
    let account_jwt = worker_client.account_jwt().to_string();
    let proxy = RecordingProxy::start(worker.base_url()).expect("start recording proxy");
    let proxy_url = proxy.url();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();
    runtime.block_on(async {
        let (daemon, _module, mut consumer, route) = open_engram_route_with_storage().await;
        let params = enroll_with_many_object_fixture(
            &mut consumer,
            route,
            &daemon.temp_dir,
            &proxy_url,
            &account_jwt,
        )
        .await;

        // The shared fixture ends in two claims after the full 4,096 batch.
        // Add a non-packable file so batch 1 has a third PUT to refuse.
        let extra = vec![0xE2; engram_core::filetree_pack::PACK_MEMBER_MAX as usize + 1];
        std::fs::write(
            daemon.temp_dir.join("resume-source/tree/t00000/extra.bin"),
            &extra,
        )
        .unwrap();

        // Fail uploads from the third PUT of batch 1 onward. A single HTTP 503
        // now recovers inside the publish, so the storage outage must persist
        // through its retry budget to exercise interrupted-batch recovery. The
        // first two PUTs still land and persist receipts before the batch stops.
        const INTERRUPTED_BATCH: u64 = 1;
        let mut current_batch = None;
        let mut puts_in_batch = 0usize;
        proxy.set_refusal(Some(Box::new(move |request| {
            if let Some(seq) = claim_batch_seq(request) {
                current_batch = Some(seq);
                puts_in_batch = 0;
                return false;
            }
            if request.method != "PUT" || current_batch != Some(INTERRUPTED_BATCH) {
                return false;
            }
            puts_in_batch += 1;
            puts_in_batch >= 3
        })));
        let interrupted = rpc_error(&mut consumer, route, 84, "backup.run", params).await;
        let first = proxy.take_requests();
        assert!(
            first
                .iter()
                .any(|request| request.refused && request.method == "PUT"),
            "the interruption must be the refused object PUT: {interrupted}"
        );
        let first_batches = forwarded_claim_batches(&first);
        assert_eq!(
            first_batches
                .iter()
                .map(|(seq, _)| *seq)
                .collect::<Vec<_>>(),
            vec![0, INTERRUPTED_BATCH]
        );
        let first_puts = forwarded_put_ids(&first);
        let landed_in_interrupted: BTreeSet<String> = first_puts
            .iter()
            .filter(|id| first_batches[1].1.contains(*id))
            .cloned()
            .collect();
        // At least the two PUTs sent before the refused one landed. More may
        // have: the upload lanes run side by side, so PUTs already in flight
        // beside the refused one finish. What matters is checked below: the
        // batch is not marked, and the resume preserves the earlier receipts.
        assert!(
            landed_in_interrupted.len() >= 2,
            "the objects of the interrupted batch sent before the refusal landed: {}",
            landed_in_interrupted.len()
        );
        assert_eq!(
            stored_batch_markers(&daemon.temp_dir),
            vec![(0, true), (INTERRUPTED_BATCH, false)],
            "a batch with objects still unsent must not be recorded as uploaded"
        );

        proxy.set_refusal(None);
        let resumed = rpc(
            &mut consumer,
            route,
            85,
            "backup.publish",
            serde_json::json!({ "workerUrl": proxy_url, "accountJwt": account_jwt }),
        )
        .await;
        assert_eq!(resumed["result"]["published"], true, "{resumed}");
        let second = proxy.take_requests();
        let second_puts: BTreeSet<String> = forwarded_put_ids(&second).into_iter().collect();
        assert!(
            landed_in_interrupted.is_disjoint(&second_puts),
            "durable per-id receipts prevent repeating confirmed PUTs inside an interrupted batch"
        );
        assert!(
            forwarded_claim_batches(&second).is_empty(),
            "both claims were durably accepted before the cut"
        );
        assert!(
            second_puts
                .iter()
                .all(|id| !first_batches[0].1.contains(id)),
            "the batch confirmed before the cut must still be skipped"
        );
        assert_eq!(
            second_puts,
            first_batches[1]
                .1
                .difference(&landed_in_interrupted)
                .cloned()
                .collect(),
            "resume sends exactly the interrupted batch's still-unconfirmed ids"
        );

        assert_cloud_restore_of_many_object_fixture(
            &mut consumer,
            route,
            &daemon.temp_dir,
            &proxy_url,
            &account_jwt,
        )
        .await;
        assert_eq!(
            std::fs::read(
                daemon
                    .temp_dir
                    .join("resume-restored/resume_t00000/extra.bin")
            )
            .unwrap(),
            extra
        );
        drop(daemon);
    });
}

/// A Worker that answers every request 404. It stands for an account whose
/// objects and Durable Object state are already gone -- the state the v1->v2
/// cutover leaves behind, because the pre-cutover device is not in the new
/// roster and the sweep therefore has to be driven from outside the module.
struct PurgedAccountWorker {
    url: String,
    _thread: thread::JoinHandle<()>,
}

impl PurgedAccountWorker {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let handle = thread::spawn(move || {
            for mut stream in listener.incoming().flatten().take(8) {
                let mut request = [0u8; 4096];
                let _ = stream.read(&mut request);
                // Refuse a missing bearer exactly as the edge does. Without this
                // the double answers an EMPTY credential, and the test would
                // certify a module that presents nothing on /state.
                let head = String::from_utf8_lossy(&request);
                if !head.contains("authorization: Bearer ")
                    && !head.contains("Authorization: Bearer ")
                {
                    let body = b"missing bearer token";
                    let response = format!(
                        "HTTP/1.1 401 Unauthorized\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    stream.write_all(response.as_bytes()).unwrap();
                    stream.write_all(body).unwrap();
                    continue;
                }
                // A purged account answers /state with an EMPTY ROSTER rather
                // than 404: purge deletes rows, so the account reads like a
                // fresh one. The device asks whether the cloud still lists it.
                let body = br#"{"account_generation":0,"used_bytes":0,"quota_bytes":0,"current_rank":0,"purging":false,"roster":[],"control_head":"","pending_deletion":0,"migration_pending_count":0}"#;
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                stream.write_all(response.as_bytes()).unwrap();
                stream.write_all(body).unwrap();
            }
        });
        Self {
            url,
            _thread: handle,
        }
    }
}

/// `engram.unenroll` reads a LOCAL flag that only `engram.purge` sets, and has
/// no force flag on purpose. So a purge completed by any other route -- which
/// the cutover requires -- would strand the enrollment permanently: keys for an
/// account that no longer exists, and no way to delete them. The purge path
/// reconciles that state instead, and this proves the full sequence an operator
/// runs: purge reports `reconciled`, and unenroll then succeeds.
///
/// The control arm is the one that matters for safety: when the cloud is
/// UNREACHABLE rather than answering 404, nothing may be recorded, because
/// deleting the only copy of a device key on a network blip is unrecoverable.
#[tokio::test]
async fn purge_reconciles_an_already_absent_account_and_unenroll_then_succeeds() {
    if crate::support::run_as_ckdev_test() {
        return;
    }
    let _kdf_slot = crate::support::kdf();
    let _serial = serial_async().await;
    let worker = PurgedAccountWorker::start();
    let (daemon, _module, mut consumer, route) = open_engram_route_with_storage().await;
    let enrolled = rpc(
        &mut consumer,
        route,
        60,
        "engram.enroll",
        serde_json::json!({ "localOnly": true }),
    )
    .await;
    let code = enrolled["result"]["recoveryCode"].as_str().unwrap();
    rpc(
        &mut consumer,
        route,
        61,
        "engram.recovery_confirm",
        serde_json::json!({ "recoveryCode": code }),
    )
    .await;

    // Control: an unreachable cloud must leave the enrollment alone. Port 1 on
    // loopback refuses immediately, which is a transport failure rather than an
    // answer, so the module must not read it as "the account is gone".
    let refused = route_request_with(
        &mut consumer,
        route,
        62,
        serde_json::json!({ "method": "engram.purge", "params": {
            "confirmPhrase": "delete my cloud backups permanently",
            "workerUrl": "http://127.0.0.1:1",
            "accountJwt": "unused-on-an-unreachable-host",
        }}),
        CLOUD_WORK_TIMEOUT,
    )
    .await;
    assert_eq!(refused.header.ty, FrameType::Error);
    let still_enrolled = route_request_with(
        &mut consumer,
        route,
        63,
        serde_json::json!({ "method": "engram.unenroll", "params": {
            "confirmPhrase": "delete my local engram enrollment",
        }}),
        CLOUD_WORK_TIMEOUT,
    )
    .await;
    assert_eq!(still_enrolled.header.ty, FrameType::Error);
    let body: Value = serde_json::from_slice(&still_enrolled.body).unwrap();
    assert_eq!(
        body["code"], "account_still_live",
        "an unreachable cloud must not license deleting the keystore: {body}"
    );

    // Third control, and the one that proves the roster is READ rather than
    // merely fetched: an account that still lists this device is LIVE, so the
    // purge must not record a completion and unenroll must still refuse.
    // Without this arm an implementation that answers "absent" unconditionally
    // passes every other arm in this test.
    let status = rpc(
        &mut consumer,
        route,
        70,
        "backup.status",
        serde_json::json!({}),
    )
    .await;
    let pseudonym = status["result"]["stage"]["devicePseudonym"]
        .as_str()
        .or_else(|| status["result"]["devicePseudonym"].as_str())
        .unwrap_or_else(|| panic!("status must expose the device pseudonym: {status}"))
        .to_string();
    let live = LiveRosterWorker::start(&pseudonym);
    let refused_live = route_request_with(
        &mut consumer,
        route,
        71,
        serde_json::json!({ "method": "engram.purge", "params": {
            "confirmPhrase": "delete my cloud backups permanently",
            "workerUrl": live.url,
            "accountJwt": "unused",
        }}),
        CLOUD_WORK_TIMEOUT,
    )
    .await;
    assert_eq!(
        refused_live.header.ty,
        FrameType::Error,
        "a live account must not reconcile as purged"
    );
    let still_live = route_request_with(
        &mut consumer,
        route,
        72,
        serde_json::json!({ "method": "engram.unenroll", "params": {
            "confirmPhrase": "delete my local engram enrollment",
        }}),
        CLOUD_WORK_TIMEOUT,
    )
    .await;
    assert_eq!(still_live.header.ty, FrameType::Error);
    let body: Value = serde_json::from_slice(&still_live.body).unwrap();
    assert_eq!(
        body["code"], "account_still_live",
        "an account that still lists this device must keep its keystore: {body}"
    );

    // Second control: a 200 that does not carry a roster field must NOT read as
    // an empty roster. This is the shape a wire change or a wrong route would
    // produce, and reading an absent field as "no devices" would delete the
    // keystore on a misunderstanding rather than on an observation.
    let fieldless = RosterlessWorker::start();
    let refused_fieldless = route_request_with(
        &mut consumer,
        route,
        66,
        serde_json::json!({ "method": "engram.purge", "params": {
            "confirmPhrase": "delete my cloud backups permanently",
            "workerUrl": fieldless.url,
            "accountJwt": "unused",
        }}),
        CLOUD_WORK_TIMEOUT,
    )
    .await;
    assert_eq!(refused_fieldless.header.ty, FrameType::Error);
    let body: Value = serde_json::from_slice(&refused_fieldless.body).unwrap();
    assert!(
        body["message"]
            .as_str()
            .unwrap_or_default()
            .contains("roster"),
        "a response with no roster field must be refused by name: {body}"
    );

    let reconciled = rpc(
        &mut consumer,
        route,
        64,
        "engram.purge",
        serde_json::json!({
            "confirmPhrase": "delete my cloud backups permanently",
            "workerUrl": worker.url,
            "accountJwt": "unused-because-the-account-is-absent",
        }),
    )
    .await;
    assert_eq!(
        reconciled["result"]["job"]["reconciled"],
        serde_json::json!(true),
        "an absent account should record the purge another route completed: {reconciled}"
    );
    assert_eq!(reconciled["result"]["purged"], serde_json::json!(true));
    let unenrolled = rpc(
        &mut consumer,
        route,
        65,
        "engram.unenroll",
        serde_json::json!({ "confirmPhrase": "delete my local engram enrollment" }),
    )
    .await;
    assert_eq!(
        unenrolled["result"]["unenrolled"],
        serde_json::json!(true),
        "unenroll must succeed once the purge is recorded: {unenrolled}"
    );
    drop(daemon);
}

/// Answers 200 with a roster that CONTAINS the calling device: a live account.
struct LiveRosterWorker {
    url: String,
    _thread: thread::JoinHandle<()>,
}

impl LiveRosterWorker {
    fn start(pseudonym: &str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let body = format!(
            r#"{{"account_generation":1,"used_bytes":0,"quota_bytes":0,"current_rank":0,"purging":false,"roster":["{pseudonym}"],"control_head":"","pending_deletion":0,"migration_pending_count":0}}"#
        );
        let handle = thread::spawn(move || {
            for mut stream in listener.incoming().flatten().take(8) {
                let mut request = [0u8; 4096];
                let _ = stream.read(&mut request);
                // Refuse a missing bearer exactly as the edge does. Without this
                // the double answers an EMPTY credential, and the test would
                // certify a module that presents nothing on /state.
                let head = String::from_utf8_lossy(&request);
                if !head.contains("authorization: Bearer ")
                    && !head.contains("Authorization: Bearer ")
                {
                    let body = b"missing bearer token";
                    let response = format!(
                        "HTTP/1.1 401 Unauthorized\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    stream.write_all(response.as_bytes()).unwrap();
                    stream.write_all(body).unwrap();
                    continue;
                }
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                stream.write_all(response.as_bytes()).unwrap();
                stream.write_all(body.as_bytes()).unwrap();
            }
        });
        Self {
            url,
            _thread: handle,
        }
    }
}

/// Answers 200 with no `roster` field: the shape a wire change would produce.
struct RosterlessWorker {
    url: String,
    _thread: thread::JoinHandle<()>,
}

impl RosterlessWorker {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let handle = thread::spawn(move || {
            for mut stream in listener.incoming().flatten().take(8) {
                let mut request = [0u8; 4096];
                let _ = stream.read(&mut request);
                // Refuse a missing bearer exactly as the edge does. Without this
                // the double answers an EMPTY credential, and the test would
                // certify a module that presents nothing on /state.
                let head = String::from_utf8_lossy(&request);
                if !head.contains("authorization: Bearer ")
                    && !head.contains("Authorization: Bearer ")
                {
                    let body = b"missing bearer token";
                    let response = format!(
                        "HTTP/1.1 401 Unauthorized\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    stream.write_all(response.as_bytes()).unwrap();
                    stream.write_all(body).unwrap();
                    continue;
                }
                let body = br#"{"account_generation":0,"quota_bytes":0}"#;
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                stream.write_all(response.as_bytes()).unwrap();
                stream.write_all(body).unwrap();
            }
        });
        Self {
            url,
            _thread: handle,
        }
    }
}

struct VersionOneWorker {
    url: String,
    _thread: thread::JoinHandle<()>,
}

impl VersionOneWorker {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let handle = thread::spawn(move || {
            for mut stream in listener.incoming().flatten().take(4) {
                let mut request = [0u8; 4096];
                let _ = stream.read(&mut request);
                let body = br#"{"status":"ok","version":1}"#;
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                stream.write_all(response.as_bytes()).unwrap();
                stream.write_all(body).unwrap();
            }
        });
        Self {
            url,
            _thread: handle,
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rb2_preflight_refuses_version_one_before_cloud_mutation() {
    if crate::support::run_as_ckdev_test() {
        return;
    }
    let _kdf_slot = crate::support::kdf();
    let _serial = serial_async().await;
    let worker = VersionOneWorker::start();
    let (daemon, _module, mut consumer, route) = open_engram_route_with_storage().await;
    let enrolled = rpc(
        &mut consumer,
        route,
        30,
        "engram.enroll",
        serde_json::json!({ "localOnly": true }),
    )
    .await;
    let code = enrolled["result"]["recoveryCode"].as_str().unwrap();
    rpc(
        &mut consumer,
        route,
        31,
        "engram.recovery_confirm",
        serde_json::json!({ "recoveryCode": code }),
    )
    .await;
    let source = daemon.temp_dir.join("rb2-source");
    std::fs::create_dir_all(&source).unwrap();
    std::fs::write(source.join("value"), b"rb2").unwrap();
    let descriptor = daemon.temp_dir.join("rb2-catalog.json");
    std::fs::write(
        &descriptor,
        r#"{"schema_version":1,"module_id":"rb2","entries":[{"entry_id":"rb2/value","class":"portable","mechanism":"filetree","path":"value"}]}"#,
    )
    .unwrap();
    let frame = route_request_with(
        &mut consumer,
        route,
        32,
        serde_json::json!({ "method": "backup.run", "params": {
            "descriptorPath": descriptor,
            "sourceRoot": source,
            "workerUrl": worker.url,
            "accountJwt": "not-used-before-version-preflight",
        }}),
        CLOUD_WORK_TIMEOUT,
    )
    .await;
    assert_eq!(frame.header.ty, FrameType::Error);
    let body: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_eq!(body["code"], "cloud_plane_version_mismatch", "{body}");
}

/// RB-1 runs the export against the pre-v2 worker on purpose: it precedes the
/// worker deploy and only reads objects. So the export must NOT be gated by the
/// cloud-plane version preflight that refuses mutation above. The control arm
/// (`rb2_preflight_refuses_version_one_before_cloud_mutation`) proves the same
/// worker does refuse a mutating call; this arm proves the export gets past the
/// preflight and fails, if at all, on something later than the version.
#[tokio::test]
async fn rb1_export_is_not_gated_by_the_cloud_plane_version_preflight() {
    if crate::support::run_as_ckdev_test() {
        return;
    }
    let _kdf_slot = crate::support::kdf();
    let _serial = serial_async().await;
    let worker = VersionOneWorker::start();
    let (daemon, _module, mut consumer, route) = open_engram_route_with_storage().await;
    let enrolled = rpc(
        &mut consumer,
        route,
        40,
        "engram.enroll",
        serde_json::json!({ "localOnly": true }),
    )
    .await;
    let code = enrolled["result"]["recoveryCode"].as_str().unwrap();
    rpc(
        &mut consumer,
        route,
        41,
        "engram.recovery_confirm",
        serde_json::json!({ "recoveryCode": code }),
    )
    .await;
    let dir = daemon.temp_dir.join("rb1-export");
    let frame = route_request_with(
        &mut consumer,
        route,
        42,
        serde_json::json!({ "method": "engram.export_generation", "params": {
            "generationSeq": 1,
            "dir": dir,
            "workerUrl": worker.url,
            "accountJwt": "not-used-before-version-preflight",
        }}),
        CLOUD_WORK_TIMEOUT,
    )
    .await;
    assert_eq!(frame.header.ty, FrameType::Error);
    let body: Value = serde_json::from_slice(&frame.body).unwrap();
    assert_ne!(
        body["code"], "cloud_plane_version_mismatch",
        "export must not be refused on the worker version: {body}"
    );
}

/// An interrupted upload keeps its reservation and claim batches, but health
/// must not claim it is still uploading after the attempt failed. Metrics
/// preserve both that failure and the durable progress. Resuming successfully
/// clears the failure and reports the publisher idle.
#[test]
fn an_interrupted_publish_is_visible_on_health_and_status_until_it_lands() {
    if crate::support::run_as_ckdev_test() {
        return;
    }
    let _kdf_slot = crate::support::kdf();
    let _serial = serial();
    let Some(wrangler) = required_runtime() else {
        return;
    };
    let worker = WorkerHarness::start(wrangler, &[]).expect("start real Worker");
    let account_id = [0xD9; 16];
    let worker_client = worker
        .client_for_account(account_id)
        .expect("account client");
    let worker_url = worker.base_url();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();
    runtime.block_on(async {
    let (daemon, _module, mut consumer, route) = open_engram_route_with_storage().await;
    let enrolled = rpc(
        &mut consumer,
        route,
        10,
        "engram.enroll",
        serde_json::json!({
            "accountJwt": worker_client.account_jwt(),
            "quotaBytes": 96_u64 * 1024 * 1024 * 1024,
        }),
    )
    .await;
    let recovery_code = enrolled["result"]["recoveryCode"].as_str().unwrap();
    rpc(
        &mut consumer,
        route,
        11,
        "engram.recovery_confirm",
        serde_json::json!({ "recoveryCode": recovery_code }),
    )
    .await;

    let source = daemon.temp_dir.join("publish-health-src");
    std::fs::create_dir_all(source.join("tree")).unwrap();
    std::fs::write(source.join("tree/blob.bin"), vec![0x5Bu8; 300_000]).unwrap();
    std::fs::write(source.join("tree/notes.txt"), b"publish health fixture\n").unwrap();
    let descriptor = daemon.temp_dir.join("publish-health-catalog.json");
    std::fs::write(
        &descriptor,
        r#"{"schema_version":1,"module_id":"configs","entries":[{"entry_id":"configs/tree","class":"portable","mechanism":"filetree","path":"tree"}]}"#,
    )
    .unwrap();

    // Cut the publish after its first durable object upload: the run errors,
    // but the reservation and the claimed batch it reached stay durable.
    let mut interrupted_params = serde_json::json!({
        "descriptorPath": descriptor,
        "sourceRoot": source,
        "workerUrl": worker_url,
        "accountJwt": worker_client.account_jwt(),
    });
    interrupted_params["testStopAfterFirstUpload"] = Value::Bool(true);
    let interrupted = rpc_error(&mut consumer, route, 12, "backup.run", interrupted_params).await;
    assert_eq!(
        interrupted["code"], "publish_cloud_publish_failed",
        "the armed interruption must cut the publish: {interrupted}"
    );

    // The store is the ground truth the health lane is checked against.
    let store_path = daemon.temp_dir.join("data/cortexkit/engram/store.db");
    let store = rusqlite::Connection::open(&store_path).unwrap();
    let claimed_store = store
        .query_row("SELECT COUNT(*) FROM publication_claim_batches", [], |row| {
            row.get::<_, i64>(0)
        })
        .unwrap() as u64;
    let uploaded_store = store
        .query_row(
            "SELECT COUNT(*) FROM publication_claim_batches WHERE uploaded_at IS NOT NULL",
            [],
            |row| row.get::<_, i64>(0),
        )
        .unwrap() as u64;
    let reservation_expires_store = store
        .query_row("SELECT expires_at FROM publication_reservations", [], |row| {
            row.get::<_, i64>(0)
        })
        .unwrap() as u64;
    drop(store);
    assert_eq!(
        claimed_store, 1,
        "the interruption fires inside the first claim batch"
    );
    assert_eq!(
        uploaded_store, 0,
        "the batch marker lands only after the whole batch, which the cut preempted"
    );

    // The supervisor reports the failed attempt and its durable progress
    // from the snapshot, without store I/O on the health probe path.
    let probe = control_rpc(
        &mut consumer,
        90,
        serde_json::json!({ "op": "supervisor.health_probe", "module_id": MODULE_ID }),
    )
    .await;
    assert_eq!(
        probe.header.ty,
        FrameType::Response,
        "health probe must answer: {}",
        String::from_utf8_lossy(&probe.body)
    );
    let probe_body: Value = serde_json::from_slice(&probe.body).unwrap();
    let detail = probe_body["detail"].as_str().expect("health detail text");
    assert!(
        detail.contains("Cloud backup failing") && !detail.contains("uploading"),
        "a failed attempt must not claim ongoing uploads: {detail}"
    );
    assert!(probe_body["metrics"]["publishing"]["reservationExpiresInSeconds"].is_u64());
    assert_eq!(probe_body["metrics"]["lastPublishFailure"]["code"], "publish_cloud_publish_failed");
    assert!(probe_body["metrics"]["lastPublishFailure"]["at"].is_u64());
    assert!(probe_body["metrics"]["lastPublishFailure"]["usedBytes"].is_u64());
    assert!(probe_body["metrics"]["lastPublishFailure"]["quotaBytes"].is_u64());
    assert_eq!(probe_body["metrics"]["publishing"]["state"], json!("in_flight"));
    assert_eq!(
        probe_body["metrics"]["publishing"]["claimedBatches"],
        json!(claimed_store),
        "the health metric must equal the durable claim-batch count"
    );
    assert_eq!(
        probe_body["metrics"]["publishing"]["uploadedBatches"],
        json!(uploaded_store)
    );
    assert_eq!(
        probe_body["metrics"]["publishing"]["reservationExpiresAtUnixMs"],
        json!(reservation_expires_store)
    );

    // backup.status derives from the same durable rows and must agree.
    let status = rpc(
        &mut consumer,
        route,
        13,
        "backup.status",
        serde_json::json!({}),
    )
    .await;
    assert_eq!(status["result"]["publishing"]["state"], json!("in_flight"), "{status}");
    assert_eq!(status["result"]["publishing"]["claimedBatches"], json!(claimed_store));
    assert_eq!(status["result"]["publishing"]["uploadedBatches"], json!(uploaded_store));
    assert_eq!(
        status["result"]["publishing"]["reservationExpiresAtUnixMs"],
        json!(reservation_expires_store)
    );

    // Resume: the interrupted publish lands, the reservation is consumed,
    // and both surfaces must then say idle in as many words.
    let resumed = rpc(
        &mut consumer,
        route,
        14,
        "backup.publish",
        serde_json::json!({
            "workerUrl": worker_url,
            "accountJwt": worker_client.account_jwt(),
        }),
    )
    .await;
    assert_eq!(resumed["result"]["generation"], json!(1), "{resumed}");

    let probe = control_rpc(
        &mut consumer,
        91,
        serde_json::json!({ "op": "supervisor.health_probe", "module_id": MODULE_ID }),
    )
    .await;
    let probe_body: Value = serde_json::from_slice(&probe.body).unwrap();
    let detail = probe_body["detail"].as_str().expect("health detail text");
    assert!(!detail.contains("uploading"), "{detail}");
    assert_eq!(probe_body["metrics"]["publishing"]["state"], json!("idle"));
    assert_eq!(probe_body["metrics"]["lastPublishFailure"], Value::Null);
    let status = rpc(
        &mut consumer,
        route,
        15,
        "backup.status",
        serde_json::json!({}),
    )
    .await;
    assert_eq!(status["result"]["publishing"]["state"], json!("idle"), "{status}");
    });
}

/// A binary declaration larger than one 1 MiB publication page publishes and
/// restores. CommitBegin carries counts and the commitment, not membership;
/// the page chain contains the canonical entries and upload receipts. Padding
/// shares real members, so transport paging needs no synthetic object PUTs.
#[test]
fn a_declaration_larger_than_one_request_publishes_and_restores() {
    if crate::support::run_as_ckdev_test() {
        return;
    }
    let _kdf_slot = crate::support::kdf();
    let _serial = serial();
    let Some(wrangler) = required_runtime() else {
        return;
    };
    let worker = WorkerHarness::start(wrangler, &[]).expect("start real Worker");
    let account_id = [0xDC; 16];
    let worker_client = worker
        .client_for_account(account_id)
        .expect("account client");
    let account_jwt = worker_client.account_jwt().to_string();
    let proxy = RecordingProxy::start(worker.base_url()).expect("start recording proxy");
    let proxy_url = proxy.url();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();
    runtime.block_on(async {
        let (daemon, _module, mut consumer, route) = open_engram_route_with_storage().await;
        let enrolled = rpc(
            &mut consumer,
            route,
            10,
            "engram.enroll",
            serde_json::json!({
                "accountJwt": account_jwt,
                "quotaBytes": 96_u64 * 1024 * 1024 * 1024,
            }),
        )
        .await;
        let recovery_code = enrolled["result"]["recoveryCode"].as_str().unwrap();
        rpc(
            &mut consumer,
            route,
            11,
            "engram.recovery_confirm",
            serde_json::json!({ "recoveryCode": recovery_code }),
        )
        .await;

        let source = daemon.temp_dir.join("oversized-declaration-src");
        std::fs::create_dir_all(source.join("tree")).unwrap();
        std::fs::write(source.join("tree/notes.txt"), b"oversized declaration fixture\n").unwrap();
        for index in 0..17u8 {
            std::fs::write(source.join(format!("tree/payload-{index}")), vec![index; engram_core::filetree_pack::PACK_MEMBER_MAX as usize+1]).unwrap();
        }
        let descriptor = daemon.temp_dir.join("oversized-declaration-catalog.json");
        std::fs::write(
            &descriptor,
            r#"{"schema_version":1,"module_id":"configs","entries":[{"entry_id":"configs/tree","class":"portable","mechanism":"filetree","path":"tree"}]}"#,
        )
        .unwrap();
        // Enrollment talked to the Worker; only the backup.run below counts.
        proxy.take_requests();

        // Repeat real membership edges past the page cap without adding claims.
        let published = rpc(
            &mut consumer,
            route,
            12,
            "backup.run",
            serde_json::json!({
                "descriptorPath": descriptor,
                "sourceRoot": source,
                "workerUrl": proxy_url,
                "accountJwt": account_jwt,
                "testInflateDeclarationBytes": engram_core::cloud::v3::publication::PAGE_MAX,
            }),
        )
        .await;
        assert!(published.get("error").is_none(), "{published}");
        let requests = proxy.take_requests();
        let bodies = |op: &str| -> Vec<usize> {
            requests
                .iter()
                .filter(|request| request.method == "POST" && request.path.ends_with("/publish"))
                .filter_map(|request| request.json_body.as_ref())
                .filter(|body| body["request"]["op"] == op)
                .map(|body| {
                    assert!(body.get("declaration").is_none(), "{op} carries no declaration");
                    serde_json::to_vec(body).unwrap().len()
                })
                .collect()
        };
        let begins = bodies("v3.commit_begin");
        assert_eq!(begins.len(), 1, "one CommitBegin");
        assert!(begins[0] < 4 * 1024, "CommitBegin is {} bytes", begins[0]);
        let pages: Vec<_> = requests.iter().filter_map(|r|r.binary_publish_page.as_ref()).map(Vec::len).collect();
        let paged: usize = pages.iter().sum();
        assert!(
            paged > engram_core::cloud::v3::publication::PAGE_MAX && pages.len()>1,
            "the declaration must span pages; its pages total {paged} bytes"
        );
        assert!(
            pages.iter().all(|&page| page <= engram_core::cloud::v3::publication::PAGE_MAX),
            "every page fits one request: {pages:?}"
        );
        assert_eq!(bodies("v3.commit").len(), 1, "one Commit");
        let wire = forwarded_declaration(&requests);
        let begin = requests.iter().filter_map(|r|r.json_body.as_ref()).find(|b|b["request"]["op"]=="v3.commit_begin").unwrap();
        assert_eq!(begin["request"]["entry_count"].as_str().unwrap().parse::<usize>().unwrap(),wire.entries.len());
        assert_eq!(begin["request"]["upload_count"].as_str().unwrap().parse::<usize>().unwrap(),wire.uploads.len());
        assert_eq!(wire.uploads.len(),forwarded_put_ids(&requests).len(),"padding must not invent extra upload claims");

        let restored = daemon.temp_dir.join("oversized-declaration-restored");
        rpc(
            &mut consumer,
            route,
            13,
            "restore.run",
            serde_json::json!({
                "generation": 1,
                "targetRoot": restored,
                "workerUrl": proxy_url,
                "accountJwt": account_jwt,
            }),
        )
        .await;
        assert_eq!(
            std::fs::read(restored.join("configs_tree/notes.txt")).unwrap(),
            b"oversized declaration fixture\n"
        );
        drop(daemon);
    });
}

/// The numeric value of `name=` in a space-separated log line.
fn log_field(line: &str, name: &str) -> u64 {
    let prefix = format!("{name}=");
    line.split_whitespace()
        .find_map(|field| field.strip_prefix(prefix.as_str()))
        .unwrap_or_else(|| panic!("{line} lacks {name}"))
        .parse()
        .unwrap_or_else(|error| panic!("{name} in {line}: {error}"))
}

/// Pin the daemon's one-line v3 publish summary against requests observed at
/// the wire. Receipts replace v2's validation HEADs; server SQL and phase costs
/// belong to the Worker's per-request row logs, not this client summary.
#[test]
fn the_v3_commit_log_line_carries_measured_requests_pages_and_uploaded_bytes() {
    if crate::support::run_as_ckdev_test() {
        return;
    }
    let _kdf_slot = crate::support::kdf();
    let _serial = serial();
    let Some(wrangler) = required_runtime() else {
        return;
    };
    let worker = WorkerHarness::start(wrangler, &[]).expect("start real Worker");
    let account_id = [0xD7; 16];
    let worker_client = worker
        .client_for_account(account_id)
        .expect("account client");
    let account_jwt = worker_client.account_jwt().to_string();
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let worker_url = proxy.url();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();
    runtime.block_on(async {
        let (daemon, _module, mut consumer, route, log) =
            open_engram_route_with_storage_logged().await;
        let enrolled = rpc(
            &mut consumer,
            route,
            10,
            "engram.enroll",
            serde_json::json!({
                "accountJwt": account_jwt,
                "quotaBytes": 1024_u64 * 1024 * 1024,
            }),
        )
        .await;
        let recovery_code = enrolled["result"]["recoveryCode"].as_str().unwrap();
        rpc(
            &mut consumer,
            route,
            11,
            "engram.recovery_confirm",
            serde_json::json!({ "recoveryCode": recovery_code }),
        )
        .await;

        let source = daemon.temp_dir.join("commit-timing-src");
        std::fs::create_dir_all(source.join("tree")).unwrap();
        std::fs::write(source.join("tree/notes.txt"), b"commit timing fixture\n").unwrap();
        let descriptor = daemon.temp_dir.join("commit-timing-catalog.json");
        std::fs::write(
            &descriptor,
            r#"{"schema_version":1,"module_id":"configs","entries":[{"entry_id":"configs/tree","class":"portable","mechanism":"filetree","path":"tree"}]}"#,
        )
        .unwrap();
        proxy.take_requests();
        let published = rpc(
            &mut consumer,
            route,
            12,
            "backup.run",
            serde_json::json!({
                "descriptorPath": descriptor,
                "sourceRoot": source,
                "workerUrl": worker_url,
                "accountJwt": account_jwt,
            }),
        )
        .await;
        assert!(published.get("error").is_none(), "{published}");

        let lines = log.lines();
        let commits: Vec<&String> = lines
            .iter()
            .filter(|line| line.contains("v3 publish committed"))
            .collect();
        assert_eq!(commits.len(), 1, "one commit line per publish: {lines:#?}");
        let line = commits[0];
        let requests = log_field(line, "requests");
        let observed = proxy.take_requests();
        let binary_pages = observed.iter().filter(|r| r.binary_publish_page.is_some()).count() as u64;
        let begin_and_commit = observed.iter().filter(|r| r.json_body.as_ref().is_some_and(|b| matches!(b["request"]["op"].as_str(),Some("v3.commit_begin" | "v3.commit")))).count() as u64;
        assert_eq!(requests,begin_and_commit+binary_pages,"every commit transport request is counted: {line}");
        assert_eq!(begin_and_commit,2,"one begin and one final commit");
        assert_eq!(log_field(line,"pages"),binary_pages,"{line}");
        assert!(binary_pages>0,"the declaration travels in binary pages");
        let uploaded_bytes: u64 = observed.iter().filter(|r|r.method=="PUT" && r.path.starts_with("/o/")).map(|r|r.request_body_bytes).sum();
        assert!(uploaded_bytes>0,"fixture must upload fresh objects");
        assert_eq!(log_field(line,"uploaded_bytes"),uploaded_bytes,"{line}");
        let round_trip_ms = log_field(line, "round_trip_ms");
        assert!(round_trip_ms>0,"real commit round trips are measured: {line}");
        assert!(
            round_trip_ms <= log_field(line, "elapsed_ms"),
            "the round trips are part of the commit's wall time: {line}"
        );
        drop(daemon);
    });
}

/// Deterministic bytes for the packed-tree fixture.
fn packed_fixture_bytes(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as u8
        })
        .collect()
}

/// Filetree packing against the real Worker (`FILETREE_PACKING.md`): small
/// files publish as slices of Slab packs, the next generation pins the packs
/// of its unchanged files, and both generations restore byte-exact from the
/// cloud alone.
#[test]
fn a_packed_filetree_publishes_pins_its_packs_and_restores_from_the_cloud() {
    if crate::support::run_as_ckdev_test() {
        return;
    }
    let _kdf_slot = crate::support::kdf();
    let _serial = serial();
    let Some(wrangler) = required_runtime() else {
        return;
    };
    let worker = WorkerHarness::start(wrangler, &[]).expect("start real Worker");
    let account_id = [0xFA; 16];
    let worker_client = worker
        .client_for_account(account_id)
        .expect("account client");
    let account_jwt = worker_client.account_jwt().to_string();
    let worker_url = worker.base_url().to_string();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();
    runtime.block_on(async {
        let (daemon, _module, mut consumer, route) = open_engram_route_with_storage().await;
        let enrolled = rpc(
            &mut consumer,
            route,
            20,
            "engram.enroll",
            serde_json::json!({
                "accountJwt": account_jwt,
                "quotaBytes": 96_u64 * 1024 * 1024 * 1024,
            }),
        )
        .await;
        let recovery_code = enrolled["result"]["recoveryCode"].as_str().unwrap();
        rpc(
            &mut consumer,
            route,
            21,
            "engram.recovery_confirm",
            serde_json::json!({ "recoveryCode": recovery_code }),
        )
        .await;

        // Small cold files, small hot files, medium files, empty files and one
        // file too large to pack.
        let source = daemon.temp_dir.join("packed-src");
        let tree = source.join("tree");
        let write = |relative: &str, content: Vec<u8>, age_secs: u64| {
            let path = tree.join(relative);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, content).unwrap();
            std::fs::File::options()
                .write(true)
                .open(&path)
                .unwrap()
                .set_modified(
                    std::time::SystemTime::now() - std::time::Duration::from_secs(age_secs),
                )
                .unwrap();
        };
        for index in 0..30u64 {
            let len = 2_000 + index as usize * 700;
            write(&format!("cold/c{index:02}"), packed_fixture_bytes(len, index), 3 * 86_400);
        }
        for index in 0..10u64 {
            write(&format!("hot/h{index:02}"), packed_fixture_bytes(5_000, 100 + index), 60);
        }
        for index in 0..3u64 {
            write(
                &format!("medium/m{index}"),
                packed_fixture_bytes(600 * 1024, 200 + index),
                3 * 86_400,
            );
        }
        write("empty/e0", Vec::new(), 60);
        write("empty/e1", Vec::new(), 3 * 86_400);
        write("large.bin", packed_fixture_bytes(1536 * 1024, 300), 3 * 86_400);
        let first_files = tree_files(&tree);
        let descriptor = daemon.temp_dir.join("packed-catalog.json");
        std::fs::write(
            &descriptor,
            r#"{"schema_version":1,"module_id":"packed","entries":[{"entry_id":"packed/tree","class":"portable","mechanism":"filetree","path":"tree"}]}"#,
        )
        .unwrap();
        let params = serde_json::json!({
            "descriptorPath": descriptor,
            "sourceRoot": source,
            "workerUrl": worker_url,
            "accountJwt": account_jwt,
        });

        let first = rpc(&mut consumer, route, 22, "backup.run", params.clone()).await;
        assert!(first.get("error").is_none(), "{first}");
        assert_eq!(first["result"]["published"], json!(true), "{first}");
        let packing = &first["result"]["filetree"][0];
        assert_eq!(packing["membersPacked"], json!(43), "{first}");
        assert_eq!(packing["largeFiles"], json!(1), "{first}");
        assert!(
            packing["packsWritten"].as_u64().unwrap() <= packing["packBound"].as_u64().unwrap(),
            "{first}"
        );

        // One hot file changes and one is added; everything else is pinned as
        // its range of a pack the first generation uploaded.
        write("hot/h00", packed_fixture_bytes(4_000, 999), 60);
        write("hot/new", packed_fixture_bytes(3_000, 998), 60);
        let second_files = tree_files(&tree);
        let second = rpc(&mut consumer, route, 23, "backup.run", params.clone()).await;
        assert!(second.get("error").is_none(), "{second}");
        assert_eq!(second["result"]["published"], json!(true), "{second}");
        let packing = &second["result"]["filetree"][0];
        assert_eq!(packing["membersReused"], json!(42), "{second}");
        assert_eq!(packing["membersPacked"], json!(2), "{second}");
        assert!(
            second["result"]["pinnedObjects"].as_u64().unwrap() > 0,
            "the reused packs are pinned, not uploaded: {second}"
        );

        // Restore both generations from the cloud alone.
        std::fs::remove_dir_all(daemon.temp_dir.join("data/cortexkit/engram/staging"))
            .expect("published staging exists");
        let local_store =
            rusqlite::Connection::open(daemon.temp_dir.join("data/cortexkit/engram/store.db"))
                .unwrap();
        local_store.execute("DELETE FROM generations", []).unwrap();
        drop(local_store);
        for (id, generation, expected) in [(24, 1, &first_files), (25, 2, &second_files)] {
            let target = daemon.temp_dir.join(format!("packed-restored-{generation}"));
            let restored = rpc(
                &mut consumer,
                route,
                id,
                "restore.run",
                serde_json::json!({
                    "generation": generation,
                    "targetRoot": target,
                    "workerUrl": worker_url,
                    "accountJwt": account_jwt,
                }),
            )
            .await;
            assert!(restored.get("error").is_none(), "{restored}");
            assert!(
                tree_files(&target.join("packed_tree")) == *expected,
                "generation {generation} did not restore byte-exact"
            );
        }
        drop(daemon);
    });
}

/// Decode the length-prefixed record stream `GET /a/:id/chain` serves.
fn decode_chain_body(body: &[u8]) -> Vec<Vec<u8>> {
    let mut records = Vec::new();
    let mut at = 0usize;
    while at + 4 <= body.len() {
        let len = u32::from_le_bytes(body[at..at + 4].try_into().unwrap()) as usize;
        at += 4;
        records.push(body[at..at + len].to_vec());
        at += len;
    }
    assert_eq!(at, body.len(), "trailing bytes in the served chain");
    records
}

/// Approving a second device, driven against the real Worker. Approval is a
/// control-chain append: the enrolled device signs a ROSTER_ADD and lands it
/// through the Worker's roster CAS (`POST /a/:id/roster`, `control_head_cas`).
/// The Worker accepts an append only when the claimed new head equals
/// `control::record_hash` of the record, a domain-separated hash of the
/// canonical bytes with the signature excluded. A client that names the head
/// any other way has every append refused with `control_record_hash_mismatch`,
/// and approval, revocation, key rotation and recovery all append the same way.
///
/// The assertions read the effects back from the Worker instead of trusting
/// the RPC reply: the ROSTER_ADD must be on the served chain, the Worker's
/// control head must be its hash, the Worker's roster must list both devices,
/// and the approving device's keystore must hold the same head as the Worker.
///
/// Total-loss recovery appends through its own route and is driven by
/// `total_loss_recovery_on_a_fresh_machine_restores_from_the_real_worker`.
#[test]
fn approving_a_second_device_lands_its_roster_add_on_the_real_worker_chain() {
    if crate::support::run_as_ckdev_test() {
        return;
    }
    second_device_enrollment(false);
}

#[test]
fn worker_url_only_second_device_enrollment_completes_and_retries_chain_read() {
    if crate::support::run_as_ckdev_test() {
        return;
    }
    second_device_enrollment(true);
}

fn second_device_enrollment(complete: bool) {
    let _kdf_slot = crate::support::kdf();
    let _serial = serial();
    let Some(wrangler) = required_runtime() else {
        return;
    };
    let worker = WorkerHarness::start(wrangler, &[]).expect("start real Worker");
    let account_id = [0xE4; 16];
    let worker_client = worker
        .client_for_account(account_id)
        .expect("account client");
    let worker_url = worker.base_url();
    let proxy = RecordingProxy::start(worker_url.clone()).unwrap();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();
    runtime.block_on(async {
        // The approving device: enroll, confirm the code, and publish once so
        // the genesis record exists cloud-side and the device can mint tokens.
        let (daemon, _module, mut consumer, route) = open_engram_route_with_storage().await;
        let enrolled = rpc(
            &mut consumer,
            route,
            10,
            "engram.enroll",
            serde_json::json!({
                "accountJwt": worker_client.account_jwt(),
                "quotaBytes": 96_u64 * 1024 * 1024 * 1024,
            }),
        )
        .await;
        let recovery_code = enrolled["result"]["recoveryCode"].as_str().unwrap();
        rpc(
            &mut consumer,
            route,
            11,
            "engram.recovery_confirm",
            serde_json::json!({ "recoveryCode": recovery_code }),
        )
        .await;
        let source = daemon.temp_dir.join("approve-src");
        std::fs::create_dir_all(source.join("tree")).unwrap();
        std::fs::write(source.join("tree/notes.txt"), b"approval fixture\n").unwrap();
        let descriptor = daemon.temp_dir.join("approve-catalog.json");
        std::fs::write(
            &descriptor,
            r#"{"schema_version":1,"module_id":"configs","entries":[{"entry_id":"configs/tree","class":"portable","mechanism":"filetree","path":"tree"}]}"#,
        )
        .unwrap();
        let published = rpc(
            &mut consumer,
            route,
            12,
            "backup.run",
            serde_json::json!({
                "descriptorPath": descriptor,
                "sourceRoot": source,
                "workerUrl": worker_url,
                "accountJwt": worker_client.account_jwt(),
            }),
        )
        .await;
        assert_eq!(published["result"]["published"], true, "{published}");
        let approver_keystore_path = daemon.temp_dir.join("data/cortexkit/engram/keystore.json");
        let before: Value =
            serde_json::from_slice(&std::fs::read(&approver_keystore_path).unwrap()).unwrap();
        let approver_pseudonym = bytes::<16>(&before, "device_pseudonym");
        assert_eq!(before["control_seq"], 0, "{before}");

        if complete {
            let config_dir = daemon.temp_dir.join("config/cortexkit");
            std::fs::create_dir_all(&config_dir).unwrap();
            std::fs::write(
                config_dir.join("engram.jsonc"),
                serde_json::to_vec(&json!({
                    "workerUrl": worker_url.replace("127.0.0.1", "localhost")
                }))
                .unwrap(),
            )
            .unwrap();
        }

        // The new device asks; the enrolled device challenges and approves.
        let (daemon2, _module2, mut consumer2, route2) = open_engram_route_with_storage().await;
        let config_dir = daemon2.temp_dir.join("config/cortexkit");
        std::fs::create_dir_all(&config_dir).unwrap();
        std::fs::write(
            config_dir.join("engram.jsonc"),
            serde_json::to_vec(&json!({
                "workerUrl": proxy.url().replace("127.0.0.1", "localhost")
            }))
            .unwrap(),
        )
        .unwrap();
        let requested = rpc(
            &mut consumer2,
            route2,
            20,
            "engram.enroll_request",
            serde_json::json!({ "accountId": hex(&account_id) }),
        )
        .await;
        let challenged = rpc(
            &mut consumer,
            route,
            21,
            "engram.enroll_challenge",
            serde_json::json!({ "requestBlob": requested["result"]["requestBlob"] }),
        )
        .await;
        let approved = rpc(
            &mut consumer,
            route,
            22,
            "engram.enroll_approve",
            if complete {
                json!({
                    "challengeId": challenged["result"]["challengeId"],
                    "confirm": true,
                })
            } else {
                json!({
                    "challengeId": challenged["result"]["challengeId"],
                    "confirm": true,
                    "workerUrl": worker_url,
                    "accountJwt": worker_client.account_jwt(),
                })
            },
        )
        .await;
        let new_pseudonym: [u8; 16] =
            fixed_hex(approved["result"]["devicePseudonym"].as_str().unwrap());

        let keystore: Value =
            serde_json::from_slice(&std::fs::read(&approver_keystore_path).unwrap()).unwrap();
        let local_head = bytes::<32>(&keystore, "control_head");
        assert_eq!(keystore["control_seq"], 1, "{keystore}");

        let (chain, state) = tokio::task::block_in_place(|| {
            let mut reader = worker
                .client_for_account(account_id)
                .expect("account client");
            reader
                .mint_worker_token(
                    account_id,
                    &SigningKey::from_bytes(&bytes::<32>(&keystore, "device_seed")),
                    local_head,
                    keystore["account_generation"].as_u64().unwrap() as u32,
                )
                .expect("mint a read token against the new head");
            let chain = reader
                .get_v2_with_header(
                    account_id,
                    "chain?from=0",
                    V2Credential::WorkerToken,
                    "x-engram-device-pseudonym",
                    &hex(&approver_pseudonym),
                )
                .expect("GET /chain");
            let state = reader
                .get_v2(account_id, "state", V2Credential::AccountJwt)
                .expect("GET /state");
            (chain, state)
        });
        assert_eq!(chain.status, 200, "{}", chain.text());
        assert_eq!(state.status, 200, "{}", state.text());
        let chain: Vec<_> = decode_chain_body(&chain.body)
            .iter()
            .map(|wire| engram_core::control::record_from_bytes(wire).expect("served record"))
            .collect();
        assert_eq!(chain.len(), 2, "genesis and the ROSTER_ADD: {chain:?}");
        match &chain[1].body {
            engram_core::control::RecordBody::RosterAdd {
                device_pseudonym, ..
            } => assert_eq!(device_pseudonym, &new_pseudonym),
            other => panic!("seq 1 must be ROSTER_ADD, found {other:?}"),
        }
        engram_core::control::verify_chain(&chain).expect("served chain verifies");

        let state = state.json().unwrap();
        let worker_head = engram_core::control::record_hash(&chain[1]);
        assert_eq!(state["control_head"], hex(&worker_head), "{state}");
        assert_eq!(
            local_head, worker_head,
            "the approving keystore must hold the Worker's control head"
        );
        let mut roster: Vec<String> = serde_json::from_value(state["roster"].clone()).unwrap();
        roster.sort();
        let mut expected = vec![hex(&approver_pseudonym), hex(&new_pseudonym)];
        expected.sort();
        assert_eq!(roster, expected, "{state}");

        if complete {
            let blobs = json!({
                "challengeBlob": challenged["result"]["challengeBlob"],
                "approveBlob": approved["result"]["approveBlob"],
            });
            // A failed cloud read must leave the original pending request usable:
            // the approval is already on the roster and need not be reissued.
            proxy.set_refusal(Some(Box::new(|request| {
                request.method == "GET" && request.path.contains("/chain?")
            })));
            let failed = rpc_error(
                &mut consumer2, route2, 23, "engram.enroll_complete", blobs.clone(),
            )
            .await;
            assert!(
                failed.to_string().contains("recording proxy refused"),
                "{failed}"
            );
            assert!(!daemon2
                .temp_dir
                .join("data/cortexkit/engram/keystore.json")
                .exists());
            assert!(proxy
                .take_requests()
                .iter()
                .any(|request| request.refused && request.path.contains("/chain?")));
            proxy.set_refusal(None);
            let completed = rpc(&mut consumer2, route2, 24, "engram.enroll_complete", blobs).await;
            assert_eq!(completed["result"]["enrolled"], true, "{completed}");
            assert_eq!(completed["result"]["devicePseudonym"], hex(&new_pseudonym));
            let requests = proxy.take_requests();
            for suffix in ["/sync-challenge", "/sync", "/auth", "/chain?from=0"] {
                assert!(
                    requests.iter().any(|request| request.path.ends_with(suffix)),
                    "missing {suffix}: {requests:?}"
                );
            }
            let new_keys = read_keystore(&daemon2.temp_dir);
            assert_eq!(bytes::<32>(&new_keys, "control_head"), worker_head);
            assert_eq!(bytes::<16>(&new_keys, "device_pseudonym"), new_pseudonym);
            tokio::task::block_in_place(|| {
                let mut reader = worker.client_for_account(account_id).unwrap();
                reader
                    .mint_worker_token(
                        account_id,
                        &SigningKey::from_bytes(&bytes::<32>(&new_keys, "device_seed")),
                        bytes::<32>(&new_keys, "control_head"),
                        new_keys["account_generation"].as_u64().unwrap() as u32,
                    )
                    .expect("new device mints its own worker token");
                let state = reader
                    .get_v2(account_id, "state", V2Credential::WorkerToken)
                    .unwrap();
                assert_eq!(state.status, 200, "{}", state.text());
            });
            let status = rpc(&mut consumer2, route2, 25, "backup.status", json!({})).await;
            assert_eq!(status["result"]["enrolled"], true, "{status}");
        }
    });
}

/// The file device A publishes, which the recovered machine must restore byte
/// for byte.
const RECOVERY_NOTES: &[u8] = b"total-loss recovery fixture\n";

/// Enroll device A, confirm its recovery code, and publish one generation so
/// the genesis record and the generation exist on the Worker. Returns A's
/// recovery code and its keystore.
async fn enroll_and_publish_for_recovery(
    consumer: &mut tokio::net::TcpStream,
    route: (u16, u32),
    temp_dir: &std::path::Path,
    worker_url: &str,
    account_jwt: &str,
) -> (String, Value) {
    let enrolled = rpc(
        consumer,
        route,
        10,
        "engram.enroll",
        serde_json::json!({
            "accountJwt": account_jwt,
            "quotaBytes": 96_u64 * 1024 * 1024 * 1024,
        }),
    )
    .await;
    let recovery_code = enrolled["result"]["recoveryCode"]
        .as_str()
        .unwrap()
        .to_string();
    rpc(
        consumer,
        route,
        11,
        "engram.recovery_confirm",
        serde_json::json!({ "recoveryCode": recovery_code }),
    )
    .await;
    let source = temp_dir.join("recovery-src");
    std::fs::create_dir_all(source.join("tree")).unwrap();
    std::fs::write(source.join("tree/notes.txt"), RECOVERY_NOTES).unwrap();
    let descriptor = temp_dir.join("recovery-catalog.json");
    std::fs::write(
        &descriptor,
        r#"{"schema_version":1,"module_id":"configs","entries":[{"entry_id":"configs/tree","class":"portable","mechanism":"filetree","path":"tree"}]}"#,
    )
    .unwrap();
    let published = rpc(
        consumer,
        route,
        12,
        "backup.run",
        serde_json::json!({
            "descriptorPath": descriptor,
            "sourceRoot": source,
            "workerUrl": worker_url,
            "accountJwt": account_jwt,
        }),
    )
    .await;
    assert_eq!(published["result"]["published"], true, "{published}");
    let keystore: Value = serde_json::from_slice(
        &std::fs::read(temp_dir.join("data/cortexkit/engram/keystore.json")).unwrap(),
    )
    .unwrap();
    (recovery_code, keystore)
}

async fn enroll_and_publish_for_old_plan_sessions(
    worker: &WorkerHarness,
    consumer: &mut tokio::net::TcpStream,
    route: (u16, u32),
    temp_dir: &std::path::Path,
    session_url: &str,
    account_jwt: &str,
) -> (String, Value) {
    // The plan cache only upgrades. Bootstrap the new-plan backup directly,
    // then use a fresh proxy endpoint for old-plan sessions; production never
    // switches back to old-plan after a new-plan backup.
    assert_ne!(session_url, worker.base_url());
    let enrolled =
        enroll_and_publish_for_recovery(consumer, route, temp_dir, &worker.base_url(), account_jwt)
            .await;
    tokio::task::block_in_place(|| use_old_plan_sessions(worker, &enrolled.1));
    // Discover the old protocol with an unacquired probe, not a writer lease:
    // first-copy fixtures must still stage their entire WAL before acquisition.
    let mut probe =
        json!({"sessionRef":hex(&[0xff;16]),"workerUrl":session_url,"accountJwt":account_jwt});
    rpc(consumer, route, 13, "session.register", probe.clone()).await;
    probe["includeCloudArchives"] = true.into();
    rpc(consumer, route, 14, "session.status", probe).await;
    enrolled
}

/// The Worker's chain, read with the account JWT, decoded and verified.
fn worker_chain(
    client: &engram_worker_harness::WorkerClient,
    account_id: [u8; 16],
) -> (Vec<Vec<u8>>, Vec<engram_core::control::ControlRecord>) {
    let response = client
        .get_v2(account_id, "chain?from=0", V2Credential::AccountJwt)
        .expect("GET /chain");
    assert_eq!(response.status, 200, "{}", response.text());
    let wires = decode_chain_body(&response.body);
    let records: Vec<_> = wires
        .iter()
        .map(|wire| engram_core::control::record_from_bytes(wire).expect("served record"))
        .collect();
    engram_core::control::verify_chain(&records).expect("served chain verifies");
    (wires, records)
}

/// The RECOVERY_RESET the recovery code authorises for the Worker's current
/// chain, built exactly as `engram.recover` builds it.
fn correct_recovery_reset(
    client: &engram_worker_harness::WorkerClient,
    account_id: [u8; 16],
    recovery_code: &str,
) -> engram_core::control::ControlRecord {
    let (_, chain) = worker_chain(client, account_id);
    let roster = engram_core::control::verify_chain(&chain).unwrap();
    let wrapper = client
        .get_wrapper(&roster.wrapper_locator, V2Credential::AccountJwt)
        .expect("GET wrapper");
    assert_eq!(wrapper.status, 200, "{}", wrapper.text());
    engram_core::account::recover_account(&chain, &wrapper.body, recovery_code, account_id, None, 1)
        .expect("the recovery code opens the account")
        .reset_record
}

fn post_recovery(
    client: &engram_worker_harness::WorkerClient,
    account_id: [u8; 16],
    record: &[u8],
    credential: V2Credential,
) -> engram_worker_harness::HttpResponse {
    client
        .post_v2(
            account_id,
            "recovery",
            &serde_json::json!({ "record": record }),
            credential,
        )
        .expect("POST /recovery")
}

fn assert_refused(response: &engram_worker_harness::HttpResponse, status: u16, code: &str) {
    assert_eq!(response.status, status, "{}", response.text());
    assert_eq!(
        response.json().unwrap()["code"],
        code,
        "{}",
        response.text()
    );
}

/// Run the unauthenticated sync challenge and signed sync request for `key`
/// and return the status of the first refusal, or of the sync POST. A key
/// the roster no longer binds is refused at the challenge, before any POST.
fn sync_status(
    client: &engram_worker_harness::WorkerClient,
    account_id: [u8; 16],
    key: &SigningKey,
) -> u16 {
    let challenge = client
        .get_v2_with_header(
            account_id,
            "sync-challenge",
            V2Credential::None,
            "x-engram-device-key",
            &hex(&key.verifying_key().to_bytes()),
        )
        .expect("GET /sync-challenge");
    if challenge.status != 200 {
        return challenge.status;
    }
    let challenge: engram_core::cloud::sync::SyncChallenge =
        serde_json::from_slice(&challenge.body).unwrap();
    let secret = x25519_dalek::StaticSecret::from([0xA7; 32]);
    let request = engram_core::cloud::sync::sign_request(
        key,
        challenge,
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64,
        x25519_dalek::PublicKey::from(&secret).to_bytes(),
    );
    client
        .post_v2(
            account_id,
            "sync",
            &serde_json::to_value(request).unwrap(),
            V2Credential::None,
        )
        .expect("POST /sync")
        .status
}

/// A device-auth (worker-token mint) request signed by `key`, and its reply.
fn device_auth(
    client: &mut engram_worker_harness::WorkerClient,
    account_id: [u8; 16],
    key: &SigningKey,
    control_head: [u8; 32],
    marker: u8,
) -> engram_worker_harness::HttpResponse {
    let context = engram_core::client_ops::OpContext {
        account_id,
        control_head,
        account_generation: 0,
        expiry_do_ms: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64
            + 120_000,
    };
    let nonce = client.next_nonce();
    let body = engram_core::client_ops::device_auth(
        key,
        &context,
        "engram-worker",
        900,
        [marker; 16],
        nonce,
    )
    .expect("fixed ASCII audience");
    client
        .post_device_auth(account_id, body)
        .expect("POST /auth")
}

/// Total-loss recovery against the real Worker: device A enrolls and publishes,
/// then a SEPARATE fresh module with no keystore recovers with A's recovery
/// code alone (`engram.recover`, then `engram.recovery_confirm`).
///
/// Before the Worker admitted it, this path failed on its first call: the
/// fresh machine has no device token, and the Worker refused the account JWT
/// on `GET /chain`. Past that, the RECOVERY_RESET could not land, because the
/// roster route admits only callers already on the roster. The recovering
/// machine now reads the chain and appends its reset under the account JWT;
/// the reset must be signed by the account's recovery authority.
///
/// Every assertion about the outcome reads the Worker, not the RPC reply.
#[test]
fn total_loss_recovery_on_a_fresh_machine_restores_from_the_real_worker() {
    if crate::support::run_as_ckdev_test() {
        return;
    }
    let _kdf_slot = crate::support::kdf();
    let _serial = serial();
    let Some(wrangler) = required_runtime() else {
        return;
    };
    let worker = WorkerHarness::start(wrangler, &[]).expect("start real Worker");
    let account_id = [0xE6; 16];
    let worker_client = worker
        .client_for_account(account_id)
        .expect("account client");
    let account_jwt = worker_client.account_jwt().to_string();
    let worker_url = worker.base_url();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();
    runtime.block_on(async {
        let (daemon, _module, mut consumer, route) = open_engram_route_with_storage().await;
        let (recovery_code, device_a) = enroll_and_publish_for_recovery(
            &mut consumer,
            route,
            &daemon.temp_dir,
            &worker_url,
            &account_jwt,
        )
        .await;
        let a_pseudonym = bytes::<16>(&device_a, "device_pseudonym");

        // The fresh machine: its own module and storage, no keystore.
        let (fresh, _fresh_module, mut fresh_consumer, fresh_route) =
            open_engram_route_with_storage().await;
        let keystore_path = fresh.temp_dir.join("data/cortexkit/engram/keystore.json");
        assert!(!keystore_path.exists(), "the fresh machine starts empty");
        let recovered = rpc(
            &mut fresh_consumer,
            fresh_route,
            30,
            "engram.recover",
            serde_json::json!({
                "workerUrl": worker_url,
                "accountJwt": account_jwt,
                "accountId": hex(&account_id),
                "recoveryCode": recovery_code,
            }),
        )
        .await;
        assert_eq!(
            recovered["result"]["recoveryConfirmationRequired"], true,
            "{recovered}"
        );
        let bootstrap: Value =
            serde_json::from_slice(&std::fs::read(&keystore_path).unwrap()).unwrap();
        let bootstrap_key = SigningKey::from_bytes(&bytes::<32>(&bootstrap, "device_seed"));
        let recovered_pseudonym = bytes::<16>(&bootstrap, "device_pseudonym");
        let bootstrap_head = bytes::<32>(&bootstrap, "control_head");
        assert_ne!(
            recovered_pseudonym,
            engram_core::cloud::sync::device_pseudonym(&bootstrap_key.verifying_key().to_bytes()),
            "the recovered pseudonym comes from the recovery seed, not the key"
        );

        // Between the reset and the rekey, the bootstrap key is the recovered
        // device: the Worker must identify it by its chain binding.
        tokio::task::block_in_place(|| {
            let mut reader = worker.client_for_account(account_id).unwrap();
            let minted = device_auth(&mut reader, account_id, &bootstrap_key, bootstrap_head, 0x31);
            assert_eq!(minted.status, 200, "bootstrap key mints: {}", minted.text());
            assert_eq!(
                sync_status(&reader, account_id, &bootstrap_key),
                200,
                "bootstrap key syncs"
            );
        });

        let confirmed = rpc(
            &mut fresh_consumer,
            fresh_route,
            31,
            "engram.recovery_confirm",
            serde_json::json!({
                "recoveryCode": recovery_code,
                "workerUrl": worker_url,
                "accountJwt": account_jwt,
            }),
        )
        .await;
        assert_eq!(confirmed["result"]["complete"], true, "{confirmed}");
        let operational: Value =
            serde_json::from_slice(&std::fs::read(&keystore_path).unwrap()).unwrap();
        let operational_key = SigningKey::from_bytes(&bytes::<32>(&operational, "device_seed"));
        let local_head = bytes::<32>(&operational, "control_head");
        assert_ne!(
            operational_key.verifying_key(),
            bootstrap_key.verifying_key(),
            "confirmation replaces the derived bootstrap key"
        );
        assert_eq!(bytes::<16>(&operational, "device_pseudonym"), recovered_pseudonym);

        tokio::task::block_in_place(|| {
            let mut reader = worker.client_for_account(account_id).unwrap();
            let (wires, chain) = worker_chain(&reader, account_id);
            assert_eq!(chain.len(), 3, "genesis, RECOVERY_RESET, ROSTER_REKEY: {chain:?}");
            match &chain[1].body {
                engram_core::control::RecordBody::RecoveryReset {
                    new_device_pubkey,
                    device_pseudonym,
                    ..
                } => {
                    assert_eq!(new_device_pubkey, &bootstrap_key.verifying_key().to_bytes());
                    assert_eq!(device_pseudonym, &recovered_pseudonym);
                }
                other => panic!("seq 1 must be RECOVERY_RESET, found {other:?}"),
            }
            match &chain[2].body {
                engram_core::control::RecordBody::RosterRekey {
                    old_pubkey,
                    new_pubkey,
                    device_pseudonym,
                    ..
                } => {
                    assert_eq!(old_pubkey, &bootstrap_key.verifying_key().to_bytes());
                    assert_eq!(new_pubkey, &operational_key.verifying_key().to_bytes());
                    assert_eq!(device_pseudonym, &recovered_pseudonym);
                }
                other => panic!("seq 2 must be ROSTER_REKEY, found {other:?}"),
            }

            let state = reader
                .get_v2(account_id, "state", V2Credential::AccountJwt)
                .expect("GET /state");
            assert_eq!(state.status, 200, "{}", state.text());
            let state = state.json().unwrap();
            let worker_head = engram_core::control::record_hash(&chain[2]);
            assert_eq!(state["control_head"], hex(&worker_head), "{state}");
            assert_eq!(
                local_head, worker_head,
                "the recovered keystore must hold the Worker's control head"
            );
            let mut roster: Vec<String> =
                serde_json::from_value(state["roster"].clone()).unwrap();
            roster.sort();
            let mut expected = vec![hex(&a_pseudonym), hex(&recovered_pseudonym)];
            expected.sort();
            assert_eq!(roster, expected, "{state}");

            // The rekey moved the pseudonym to the operational key, so the
            // bootstrap key is no longer anyone.
            let retired = device_auth(&mut reader, account_id, &bootstrap_key, worker_head, 0x32);
            assert_refused(&retired, 403, "device_not_enrolled");
            assert_eq!(sync_status(&reader, account_id, &bootstrap_key), 403);

            // (d) A RECOVERY_RESET whose parent is no longer the head: the
            // exact reset that landed, sent again.
            let stale = post_recovery(&reader, account_id, &wires[1], V2Credential::AccountJwt);
            assert_refused(&stale, 409, "control_head_mismatch");
            assert_eq!(worker_chain(&reader, account_id).0, wires, "nothing moved");

            reader
                .mint_worker_token(account_id, &operational_key, worker_head, 0)
                .expect("the operational key mints a worker token");
            assert_eq!(
                sync_status(&reader, account_id, &operational_key),
                200,
                "operational key syncs"
            );
        });

        // The recovered machine restores A's generation from the cloud alone.
        let target = fresh.temp_dir.join("recovered-restore");
        rpc(
            &mut fresh_consumer,
            fresh_route,
            32,
            "restore.run",
            serde_json::json!({
                "generation": 1,
                "device": hex(&a_pseudonym),
                "targetRoot": target,
                "workerUrl": worker_url,
                "accountJwt": account_jwt,
            }),
        )
        .await;
        assert_eq!(
            std::fs::read(target.join("configs_tree/notes.txt")).unwrap(),
            RECOVERY_NOTES,
            "restored bytes differ from what device A published"
        );

        // And publishes as itself.
        let source = fresh.temp_dir.join("recovered-src");
        std::fs::create_dir_all(source.join("tree")).unwrap();
        std::fs::write(source.join("tree/after.txt"), b"published after recovery\n").unwrap();
        let descriptor = fresh.temp_dir.join("recovered-catalog.json");
        std::fs::write(
            &descriptor,
            r#"{"schema_version":1,"module_id":"configs","entries":[{"entry_id":"configs/tree","class":"portable","mechanism":"filetree","path":"tree"}]}"#,
        )
        .unwrap();
        let published = rpc(
            &mut fresh_consumer,
            fresh_route,
            33,
            "backup.run",
            serde_json::json!({
                "descriptorPath": descriptor,
                "sourceRoot": source,
                "workerUrl": worker_url,
                "accountJwt": account_jwt,
            }),
        )
        .await;
        assert_eq!(published["result"]["published"], true, "{published}");
    });
}

/// Every regular file under `root`, keyed by its path relative to `root`.
fn tree_files(root: &std::path::Path) -> std::collections::BTreeMap<String, Vec<u8>> {
    fn walk(
        root: &std::path::Path,
        dir: &std::path::Path,
        out: &mut std::collections::BTreeMap<String, Vec<u8>>,
    ) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(root, &path, out);
            } else {
                let relative = path
                    .strip_prefix(root)
                    .unwrap()
                    .to_string_lossy()
                    .into_owned();
                out.insert(relative, std::fs::read(&path).unwrap());
            }
        }
    }
    let mut out = std::collections::BTreeMap::new();
    walk(root, root, &mut out);
    out
}

/// Generation numbers are counted per device, so two devices on one account
/// each have a generation 1. Device A publishes its generation 1; device B
/// recovers the account and publishes its own generation 1 with different
/// contents. From B, `restore.run {generation: 1, device: A}` must restore A's
/// bytes and `restore.run {generation: 1}` B's, both while B's local staging
/// for its generation 1 is present and after it is swept.
///
/// The defect this pins: restore used to look the number up in B's local
/// ledger before looking at `device`, so asking for A's generation 1 silently
/// restored B's generation 1 and reported success.
#[test]
fn restore_run_resolves_the_generation_number_against_the_named_device() {
    if crate::support::run_as_ckdev_test() {
        return;
    }
    let _kdf_slot = crate::support::kdf();
    const B_CONTENT: &[u8] = b"device B's own generation 1\n";
    let _serial = serial();
    let Some(wrangler) = required_runtime() else {
        return;
    };
    let worker = WorkerHarness::start(wrangler, &[]).expect("start real Worker");
    let account_id = [0xE7; 16];
    let worker_client = worker
        .client_for_account(account_id)
        .expect("account client");
    let account_jwt = worker_client.account_jwt().to_string();
    let worker_url = worker.base_url();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();
    runtime.block_on(async {
        let (a, _a_module, mut a_consumer, a_route) = open_engram_route_with_storage().await;
        let (recovery_code, a_keystore) = enroll_and_publish_for_recovery(
            &mut a_consumer,
            a_route,
            &a.temp_dir,
            &worker_url,
            &account_jwt,
        )
        .await;
        let a_pseudonym = bytes::<16>(&a_keystore, "device_pseudonym");
        let a_source = tree_files(&a.temp_dir.join("recovery-src/tree"));
        let a_target = a.temp_dir.join("restore-own-generation");
        let a_restore = rpc(
            &mut a_consumer,
            a_route,
            13,
            "restore.run",
            serde_json::json!({
                "generation": 1,
                "targetRoot": a_target,
                "workerUrl": worker_url,
                "accountJwt": account_jwt,
            }),
        )
        .await;
        assert_eq!(a_restore["result"]["origin"]["author"], hex(&a_pseudonym), "{a_restore}");
        assert_eq!(a_restore["result"]["origin"]["thisMachine"], true, "{a_restore}");
        assert_eq!(a_restore["result"]["warnings"], json!([]), "{a_restore}");
        assert_eq!(
            tree_files(&a_target.join("configs_tree")),
            a_source,
            "A restores its own published generation"
        );

        let (b, _b_module, mut b_consumer, b_route) = open_engram_route_with_storage().await;
        recover_on_fresh_machine(
            &mut b_consumer,
            b_route,
            &worker_url,
            &account_jwt,
            account_id,
            &recovery_code,
        )
        .await;
        let b_pseudonym = bytes::<16>(&read_keystore(&b.temp_dir), "device_pseudonym");
        assert_ne!(a_pseudonym, b_pseudonym);

        let b_source_root = b.temp_dir.join("b-src");
        std::fs::create_dir_all(b_source_root.join("tree")).unwrap();
        std::fs::write(b_source_root.join("tree/after.txt"), B_CONTENT).unwrap();
        let descriptor = b.temp_dir.join("b-catalog.json");
        std::fs::write(
            &descriptor,
            r#"{"schema_version":1,"module_id":"configs","entries":[{"entry_id":"configs/tree","class":"portable","mechanism":"filetree","path":"tree"}]}"#,
        )
        .unwrap();
        let published = rpc(
            &mut b_consumer,
            b_route,
            40,
            "backup.run",
            serde_json::json!({
                "descriptorPath": descriptor,
                "sourceRoot": b_source_root,
                "workerUrl": worker_url,
                "accountJwt": account_jwt,
            }),
        )
        .await;
        assert_eq!(published["result"]["published"], true, "{published}");
        assert_eq!(
            published["result"]["generation"], 1,
            "B's first generation shares A's number: {published}"
        );
        let b_source = tree_files(&b_source_root.join("tree"));
        assert_ne!(a_source, b_source, "the two generations must differ to tell them apart");

        let staging = b.temp_dir.join("data/cortexkit/engram/staging");
        assert!(
            std::fs::read_dir(&staging).unwrap().next().is_some(),
            "B's staging for its generation 1 is present: the state that triggered the defect"
        );

        let mut corr = 41;
        for phase in ["staged", "swept"] {
            if phase == "swept" {
                std::fs::remove_dir_all(&staging).unwrap();
            }
            let cases = [
                ("device-a", Some(a_pseudonym), &a_source),
                ("no-device", None, &b_source),
                ("device-b", Some(b_pseudonym), &b_source),
            ];
            for (label, device, expected) in cases {
                if phase == "staged" && label == "device-a" {
                    let plan_target = b.temp_dir.join("restore-staged-device-a-plan");
                    let planned = rpc(
                        &mut b_consumer,
                        b_route,
                        corr,
                        "restore.run",
                        serde_json::json!({
                            "generation": 1,
                            "device": hex(&a_pseudonym),
                            "targetRoot": plan_target,
                            "dryRun": true,
                            "workerUrl": worker_url,
                            "accountJwt": account_jwt,
                        }),
                    )
                    .await;
                    corr += 1;
                    assert_eq!(planned["result"]["origin"]["author"], hex(&a_pseudonym), "{planned}");
                    assert_eq!(planned["result"]["origin"]["thisMachine"], false, "{planned}");
                    assert_eq!(
                        planned["result"]["warnings"][0],
                        json!({
                            "code": "restore_from_another_machine",
                            "author": hex(&a_pseudonym),
                        }),
                        "{planned}"
                    );
                    assert!(!plan_target.exists(), "a dry plan writes no target tree");
                }
                let target = b.temp_dir.join(format!("restore-{phase}-{label}"));
                let mut params = serde_json::json!({
                    "generation": 1,
                    "targetRoot": target,
                    "workerUrl": worker_url,
                    "accountJwt": account_jwt,
                });
                if let Some(device) = device {
                    params["device"] = json!(hex(&device));
                }
                let restored = rpc(&mut b_consumer, b_route, corr, "restore.run", params).await;
                corr += 1;
                let expected_machine = label != "device-a";
                assert_eq!(
                    restored["result"]["origin"]["author"],
                    hex(if label == "device-a" { &a_pseudonym } else { &b_pseudonym }),
                    "{phase}/{label}: {restored}"
                );
                assert_eq!(
                    restored["result"]["origin"]["thisMachine"],
                    expected_machine,
                    "{phase}/{label}: {restored}"
                );
                if expected_machine {
                    assert_eq!(restored["result"]["warnings"], json!([]), "{phase}/{label}: {restored}");
                } else {
                    assert_eq!(
                        restored["result"]["warnings"][0]["code"],
                        "restore_from_another_machine",
                        "{phase}/{label}: {restored}"
                    );
                    assert_eq!(
                        restored["result"]["warnings"][0]["author"],
                        hex(&a_pseudonym),
                        "{phase}/{label}: {restored}"
                    );
                }
                assert_eq!(
                    &tree_files(&target.join("configs_tree")),
                    expected,
                    "{phase}/{label}: restored tree differs byte for byte from its source"
                );
            }
        }

        // A device or generation that does not exist is refused by name, and
        // nothing is written; no other device's generation stands in for it.
        let unknown_device = [0xAB; 16];
        for (label, generation, device) in [
            ("unknown-device", 1_u64, Some(unknown_device)),
            ("unknown-generation-of-a", 7, Some(a_pseudonym)),
            ("unknown-generation-of-b", 7, None),
        ] {
            let target = b.temp_dir.join(format!("restore-refused-{label}"));
            let mut params = serde_json::json!({
                "generation": generation,
                "targetRoot": target,
                "workerUrl": worker_url,
                "accountJwt": account_jwt,
            });
            if let Some(device) = device {
                params["device"] = json!(hex(&device));
            }
            let refused = rpc_error(&mut b_consumer, b_route, corr, "restore.run", params).await;
            corr += 1;
            assert_eq!(refused["code"], "not_found", "{label}: {refused}");
            let message = refused["message"].as_str().unwrap();
            let named = hex(&device.unwrap_or(b_pseudonym));
            assert!(
                message.contains(&named) && message.contains(&generation.to_string()),
                "{label}: the refusal names the device and generation: {message}"
            );
            assert!(!target.exists(), "{label}: a refused restore writes nothing");
        }

        // The ops that read only this device's ledger refuse another device's
        // generation instead of answering with this device's.
        let refused = rpc_error(
            &mut b_consumer,
            b_route,
            corr,
            "backup.verify",
            serde_json::json!({
                "generation": 1,
                "device": hex(&a_pseudonym),
                "workerUrl": worker_url,
                "accountJwt": account_jwt,
            }),
        )
        .await;
        assert_eq!(refused["code"], "device_not_local", "{refused}");
        let export_dir = b.temp_dir.join("export-refused");
        let refused = rpc_error(
            &mut b_consumer,
            b_route,
            corr + 1,
            "engram.export_generation",
            serde_json::json!({
                "generationSeq": 1,
                "device": hex(&a_pseudonym),
                "dir": export_dir,
                "workerUrl": worker_url,
                "accountJwt": account_jwt,
            }),
        )
        .await;
        assert_eq!(refused["code"], "device_not_local", "{refused}");
        assert!(!export_dir.exists(), "a refused export writes nothing");
    });
}

/// The keystore the module under `temp_dir` holds right now.
fn read_keystore(temp_dir: &std::path::Path) -> Value {
    serde_json::from_slice(
        &std::fs::read(temp_dir.join("data/cortexkit/engram/keystore.json")).unwrap(),
    )
    .unwrap()
}

/// Recover on the fresh machine behind `consumer` with A's recovery code:
/// `engram.recover`, then `engram.recovery_confirm`. Returns both replies.
async fn recover_on_fresh_machine(
    consumer: &mut tokio::net::TcpStream,
    route: (u16, u32),
    worker_url: &str,
    account_jwt: &str,
    account_id: [u8; 16],
    recovery_code: &str,
) -> (Value, Value) {
    let recovered = rpc(
        consumer,
        route,
        30,
        "engram.recover",
        serde_json::json!({
            "workerUrl": worker_url,
            "accountJwt": account_jwt,
            "accountId": hex(&account_id),
            "recoveryCode": recovery_code,
        }),
    )
    .await;
    assert_eq!(
        recovered["result"]["recoveryConfirmationRequired"], true,
        "{recovered}"
    );
    let confirmed = rpc(
        consumer,
        route,
        31,
        "engram.recovery_confirm",
        serde_json::json!({
            "recoveryCode": recovery_code,
            "workerUrl": worker_url,
            "accountJwt": account_jwt,
        }),
    )
    .await;
    assert_eq!(confirmed["result"]["complete"], true, "{confirmed}");
    (recovered, confirmed)
}

/// `backup.status.roster` on the module behind `consumer`.
async fn roster_status(
    consumer: &mut tokio::net::TcpStream,
    route: (u16, u32),
    corr: u64,
) -> Value {
    let status = rpc(
        consumer,
        route,
        corr,
        "backup.status",
        serde_json::json!({}),
    )
    .await;
    status["result"]["roster"].clone()
}

/// The control chain a clean revocation of A after recovery leaves on the
/// Worker: A's genesis, the recovering machine's RECOVERY_RESET and
/// ROSTER_REKEY, then ROSTER_REVOKE naming A's key and the KEY_ROTATE that
/// moves the account to epoch 1. Both the uninterrupted and the crash-resumed
/// revocation must end exactly here.
fn assert_chain_ends_in_revoke_then_rotation(
    chain: &[engram_core::control::ControlRecord],
    a_pubkey: [u8; 32],
) {
    use engram_core::control::RecordBody;
    let kinds: Vec<&str> = chain
        .iter()
        .map(|record| match &record.body {
            RecordBody::Genesis { .. } => "GENESIS",
            RecordBody::RecoveryReset { .. } => "RECOVERY_RESET",
            RecordBody::RosterRekey { .. } => "ROSTER_REKEY",
            RecordBody::RosterRevoke { .. } => "ROSTER_REVOKE",
            RecordBody::KeyRotate { .. } => "KEY_ROTATE",
            RecordBody::RosterAdd { .. } => "ROSTER_ADD",
            _ => "OTHER",
        })
        .collect();
    assert_eq!(
        kinds,
        [
            "GENESIS",
            "RECOVERY_RESET",
            "ROSTER_REKEY",
            "ROSTER_REVOKE",
            "KEY_ROTATE"
        ],
        "one revocation followed by exactly one key rotation: {chain:?}"
    );
    match &chain[3].body {
        RecordBody::RosterRevoke { revoked_pubkey, .. } => assert_eq!(
            revoked_pubkey, &a_pubkey,
            "the ROSTER_REVOKE must name the lost device's key"
        ),
        _ => unreachable!(),
    }
    match &chain[4].body {
        RecordBody::KeyRotate { new_key_epoch, .. } => assert_eq!(*new_key_epoch, 1),
        _ => unreachable!(),
    }
}

/// Read the Worker after A was revoked from B and check every effect there,
/// not in an RPC reply: the chain shape, the Worker's roster (B alone), B's
/// keystore head against the Worker's head, A's key refused a worker token,
/// B's key still minting one, and `new_recovery_code` opening the wrapper the
/// KEY_ROTATE names, as the recovery authority a later total-loss recovery
/// would need. Returns the served chain.
fn assert_revocation_on_worker(
    worker: &WorkerHarness,
    account_id: [u8; 16],
    a_seed: [u8; 32],
    b_keystore: &Value,
    new_recovery_code: &str,
) -> Vec<engram_core::control::ControlRecord> {
    let a_key = SigningKey::from_bytes(&a_seed);
    let b_key = SigningKey::from_bytes(&bytes::<32>(b_keystore, "device_seed"));
    let b_pseudonym = bytes::<16>(b_keystore, "device_pseudonym");
    tokio::task::block_in_place(|| {
        let mut reader = worker.client_for_account(account_id).unwrap();
        let (_, chain) = worker_chain(&reader, account_id);
        assert_chain_ends_in_revoke_then_rotation(&chain, a_key.verifying_key().to_bytes());

        let state = reader
            .get_v2(account_id, "state", V2Credential::AccountJwt)
            .expect("GET /state");
        assert_eq!(state.status, 200, "{}", state.text());
        let state = state.json().unwrap();
        let worker_head = engram_core::control::record_hash(chain.last().unwrap());
        assert_eq!(state["control_head"], hex(&worker_head), "{state}");
        assert_eq!(
            bytes::<32>(b_keystore, "control_head"),
            worker_head,
            "B's keystore must hold the Worker's control head"
        );
        assert_eq!(b_keystore["control_seq"], 4, "{b_keystore}");
        let roster: Vec<String> = serde_json::from_value(state["roster"].clone()).unwrap();
        assert_eq!(
            roster,
            vec![hex(&b_pseudonym)],
            "A is off the roster: {state}"
        );

        let refused = device_auth(&mut reader, account_id, &a_key, worker_head, 0x41);
        assert_refused(&refused, 403, "device_not_enrolled");
        assert_eq!(
            sync_status(&reader, account_id, &a_key),
            403,
            "the revoked key cannot sync"
        );
        reader
            .mint_worker_token(account_id, &b_key, worker_head, 0)
            .expect("B still mints a worker token");

        let roster = engram_core::control::verify_chain(&chain).unwrap();
        let wrapper = reader
            .get_wrapper(&roster.wrapper_locator, V2Credential::AccountJwt)
            .expect("GET wrapper");
        assert_eq!(wrapper.status, 200, "{}", wrapper.text());
        engram_core::account::recover_account(
            &chain,
            &wrapper.body,
            new_recovery_code,
            account_id,
            None,
            1,
        )
        .expect("the recovery code shown after rotation opens the rotated wrapper");
        chain
    })
}

/// B backs up a file after the rotation and restores it from the cloud byte
/// for byte, and still restores A's pre-rotation generation.
#[allow(clippy::too_many_arguments)]
async fn back_up_and_restore_after_rotation(
    consumer: &mut tokio::net::TcpStream,
    route: (u16, u32),
    temp_dir: &std::path::Path,
    worker_url: &str,
    account_jwt: &str,
    a_pseudonym: [u8; 16],
    b_pseudonym: [u8; 16],
    corr: u64,
) {
    const AFTER_ROTATION: &[u8] = b"published after the lost device was revoked\n";
    // A's pre-rotation generation, restored from the cloud by naming A.
    let old = temp_dir.join("pre-rotation-restore");
    rpc(
        consumer,
        route,
        corr,
        "restore.run",
        serde_json::json!({
            "generation": 1,
            "device": hex(&a_pseudonym),
            "targetRoot": old,
            "workerUrl": worker_url,
            "accountJwt": account_jwt,
        }),
    )
    .await;
    assert_eq!(
        std::fs::read(old.join("configs_tree/notes.txt")).unwrap(),
        RECOVERY_NOTES,
        "the lost device's pre-rotation generation must still restore"
    );

    let source = temp_dir.join("post-rotation-src");
    std::fs::create_dir_all(source.join("tree")).unwrap();
    std::fs::write(source.join("tree/after.txt"), AFTER_ROTATION).unwrap();
    let descriptor = temp_dir.join("post-rotation-catalog.json");
    std::fs::write(
        &descriptor,
        r#"{"schema_version":1,"module_id":"configs","entries":[{"entry_id":"configs/tree","class":"portable","mechanism":"filetree","path":"tree"}]}"#,
    )
    .unwrap();
    let published = rpc(
        consumer,
        route,
        corr + 1,
        "backup.run",
        serde_json::json!({
            "descriptorPath": descriptor,
            "sourceRoot": source,
            "workerUrl": worker_url,
            "accountJwt": account_jwt,
        }),
    )
    .await;
    assert_eq!(published["result"]["published"], true, "{published}");
    let generation = published["result"]["generation"].as_u64().unwrap();
    // Restore from the cloud, not from what this machine staged.
    let _ = std::fs::remove_dir_all(temp_dir.join("data/cortexkit/engram/staging"));

    let target = temp_dir.join("post-rotation-restore");
    rpc(
        consumer,
        route,
        corr + 2,
        "restore.run",
        serde_json::json!({
            "generation": generation,
            "device": hex(&b_pseudonym),
            "targetRoot": target,
            "workerUrl": worker_url,
            "accountJwt": account_jwt,
        }),
    )
    .await;
    assert_eq!(
        std::fs::read(target.join("configs_tree/after.txt")).unwrap(),
        AFTER_ROTATION,
        "a generation captured after the rotation must restore byte-identical"
    );
}

/// The second half of total-loss recovery, against the real Worker. Device A
/// enrolls and publishes; a fresh machine B recovers with A's recovery code.
/// Recovery leaves A enrolled, so a stolen A could still act on the account:
/// `engram.recovery_confirm` must say so by listing A in `otherDevices`, and
/// `backup.status` must count two devices. B then revokes A with
/// `engram.revoke`, which appends ROSTER_REVOKE through `control_append` and
/// rotates the account key.
///
/// Every assertion about the revocation reads the Worker: the chain ends in
/// ROSTER_REVOKE for A and one KEY_ROTATE, the Worker's roster is B alone,
/// B's keystore holds the Worker's head, A's key is refused a worker token,
/// the new recovery code opens the rotated wrapper, and B still backs up and
/// restores.
#[test]
fn revoking_a_lost_device_after_recovery_rotates_the_account_on_the_real_worker() {
    if crate::support::run_as_ckdev_test() {
        return;
    }
    let _kdf_slot = crate::support::kdf();
    let _serial = serial();
    let Some(wrangler) = required_runtime() else {
        return;
    };
    let worker = WorkerHarness::start(wrangler, &[]).expect("start real Worker");
    let account_id = [0xEB; 16];
    let account_jwt = worker
        .client_for_account(account_id)
        .expect("account client")
        .account_jwt()
        .to_string();
    let worker_url = worker.base_url();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();
    runtime.block_on(async {
        let (daemon_a, module_a, mut consumer_a, route_a) = open_engram_route_with_storage().await;
        let (recovery_code, device_a) = enroll_and_publish_for_recovery(
            &mut consumer_a,
            route_a,
            &daemon_a.temp_dir,
            &worker_url,
            &account_jwt,
        )
        .await;
        drop((module_a, consumer_a));
        let a_pseudonym = bytes::<16>(&device_a, "device_pseudonym");
        let a_seed = bytes::<32>(&device_a, "device_seed");
        let genesis_ts = tokio::task::block_in_place(|| {
            let reader = worker.client_for_account(account_id).unwrap();
            match worker_chain(&reader, account_id).1[0].body {
                engram_core::control::RecordBody::Genesis { ts, .. } => ts,
                ref other => panic!("seq 0 must be GENESIS, found {other:?}"),
            }
        });

        let (b, _b_module, mut consumer, route) = open_engram_route_with_storage().await;
        let (recovered, confirmed) = recover_on_fresh_machine(
            &mut consumer,
            route,
            &worker_url,
            &account_jwt,
            account_id,
            &recovery_code,
        )
        .await;
        let lost = serde_json::json!([{
            "devicePseudonym": hex(&a_pseudonym),
            "addedSeq": 0,
            "addedAtMicros": genesis_ts,
            "addedBy": "genesis",
        }]);
        assert_eq!(
            confirmed["result"]["otherDevices"], lost,
            "recovery_confirm must list the device still enrolled: {confirmed}"
        );
        assert!(
            confirmed["result"]["otherDevicesNotice"]
                .as_str()
                .is_some_and(|notice| notice.contains("until they are revoked")),
            "{confirmed}"
        );
        assert_eq!(recovered["result"]["otherDevices"], lost, "{recovered}");
        assert_eq!(
            roster_status(&mut consumer, route, 32).await,
            serde_json::json!({ "enrolledDevices": 2, "onlyDevice": false, "controlSeq": 2 }),
        );

        let revoked = rpc(
            &mut consumer,
            route,
            33,
            "engram.revoke",
            serde_json::json!({
                "devicePseudonym": hex(&a_pseudonym),
                "confirm": true,
                "workerUrl": worker_url,
                "accountJwt": account_jwt,
            }),
        )
        .await;
        // The Worker's chain is the authority on what the revoke did; the
        // reply is only read afterwards, for the recovery code it shows.
        tokio::task::block_in_place(|| {
            let reader = worker.client_for_account(account_id).unwrap();
            let (_, chain) = worker_chain(&reader, account_id);
            assert_chain_ends_in_revoke_then_rotation(
                &chain,
                SigningKey::from_bytes(&a_seed).verifying_key().to_bytes(),
            );
        });
        assert_eq!(revoked["result"]["rotation"], "landed", "{revoked}");
        let new_code = revoked["result"]["recoveryCode"]
            .as_str()
            .expect("rotation shows a new recovery code")
            .to_string();
        assert_ne!(new_code, recovery_code);
        let confirmed_rotation = rpc(
            &mut consumer,
            route,
            34,
            "engram.recovery_confirm",
            serde_json::json!({ "recoveryCode": new_code }),
        )
        .await;
        assert_eq!(
            confirmed_rotation["result"]["keyEpoch"], 1,
            "{confirmed_rotation}"
        );

        let b_keystore = read_keystore(&b.temp_dir);
        assert_revocation_on_worker(&worker, account_id, a_seed, &b_keystore, &new_code);
        assert_eq!(
            roster_status(&mut consumer, route, 35).await,
            serde_json::json!({ "enrolledDevices": 1, "onlyDevice": true, "controlSeq": 4 }),
        );

        back_up_and_restore_after_rotation(
            &mut consumer,
            route,
            &b.temp_dir,
            &worker_url,
            &account_jwt,
            a_pseudonym,
            bytes::<16>(&b_keystore, "device_pseudonym"),
            40,
        )
        .await;
    });
}

/// True when `request` is a control append carrying a KEY_ROTATE record.
fn is_key_rotate_append(request: &ProxiedRequest) -> bool {
    let Some(record) = request
        .json_body
        .as_ref()
        .and_then(|body| body["record"].as_array())
    else {
        return false;
    };
    let wire: Vec<u8> = record
        .iter()
        .filter_map(|byte| byte.as_u64().map(|byte| byte as u8))
        .collect();
    engram_core::control::record_from_bytes(&wire).is_some_and(|record| {
        matches!(
            record.body,
            engram_core::control::RecordBody::KeyRotate { .. }
        )
    })
}

/// The same revocation, interrupted after the KEY_ROTATE reached the Worker
/// but before B applied it locally.
///
/// There is no crash hook in the module, so the crash is made from outside:
/// B talks to the Worker through a recording proxy that forwards the
/// KEY_ROTATE append and refuses every request after it. B's revoke then fails
/// on its chain readback, which returns before anything local is written, so
/// B is left exactly as a crash at that point would leave it: rotation WAL
/// prepared, keystore still at the pre-revocation head, rotation landed on the
/// Worker. The module is then killed with SIGKILL and a new process started on
/// the same storage.
///
/// `engram.revoke` on the restarted B must finish through `resume_rotation`
/// without sending a second KEY_ROTATE or re-uploading the wrapper, and the
/// recovery code it shows must open the wrapper the crashed process uploaded:
/// the rotation material is re-derived from the WAL's seed, not rolled again.
/// The Worker must end in the same state the uninterrupted revocation leaves.
#[test]
fn a_revocation_interrupted_after_the_key_rotation_landed_resumes_on_the_real_worker() {
    if crate::support::run_as_ckdev_test() {
        return;
    }
    let _kdf_slot = crate::support::kdf();
    let _serial = serial();
    let Some(wrangler) = required_runtime() else {
        return;
    };
    let worker = WorkerHarness::start(wrangler, &[]).expect("start real Worker");
    let account_id = [0xEC; 16];
    let account_jwt = worker
        .client_for_account(account_id)
        .expect("account client")
        .account_jwt()
        .to_string();
    let worker_url = worker.base_url();
    let proxy = RecordingProxy::start(worker.base_url()).expect("start recording proxy");
    let proxy_url = proxy.url();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();
    runtime.block_on(async {
        let (daemon_a, module_a, mut consumer_a, route_a) = open_engram_route_with_storage().await;
        let (recovery_code, device_a) = enroll_and_publish_for_recovery(
            &mut consumer_a,
            route_a,
            &daemon_a.temp_dir,
            &worker_url,
            &account_jwt,
        )
        .await;
        drop((module_a, consumer_a));
        let a_pseudonym = bytes::<16>(&device_a, "device_pseudonym");
        let a_seed = bytes::<32>(&device_a, "device_seed");

        let (b, b_module, mut consumer, route) = open_engram_route_with_storage().await;
        recover_on_fresh_machine(
            &mut consumer,
            route,
            &proxy_url,
            &account_jwt,
            account_id,
            &recovery_code,
        )
        .await;
        let revoke_params = serde_json::json!({
            "devicePseudonym": hex(&a_pseudonym),
            "confirm": true,
            "workerUrl": proxy_url,
            "accountJwt": account_jwt,
        });

        let mut rotation_forwarded = false;
        proxy.take_requests();
        proxy.set_refusal(Some(Box::new(move |request| {
            if rotation_forwarded {
                return true;
            }
            rotation_forwarded = is_key_rotate_append(request);
            false
        })));
        let interrupted = rpc_error(
            &mut consumer,
            route,
            33,
            "engram.revoke",
            revoke_params.clone(),
        )
        .await;
        assert_eq!(
            interrupted["code"], "rotation_reconcile_failed",
            "{interrupted}"
        );
        let crashed_run = proxy.take_requests();
        assert!(
            crashed_run
                .iter()
                .any(|request| !request.refused && is_key_rotate_append(request)),
            "the KEY_ROTATE append must have reached the Worker"
        );
        assert!(
            crashed_run.iter().any(|request| request.refused),
            "the interruption must be a refused request after the append"
        );
        let stalled = read_keystore(&b.temp_dir);
        assert_eq!(
            stalled["control_seq"], 2,
            "the interrupted run must not have applied anything locally: {stalled}"
        );
        tokio::task::block_in_place(|| {
            let reader = worker.client_for_account(account_id).unwrap();
            let (_, chain) = worker_chain(&reader, account_id);
            assert_chain_ends_in_revoke_then_rotation(
                &chain,
                SigningKey::from_bytes(&a_seed).verifying_key().to_bytes(),
            );
        });

        proxy.set_refusal(None);
        let (_b_module, mut consumer, route) =
            support::crash_and_restart_engram_route(&b, b_module).await;
        let resumed = rpc(&mut consumer, route, 34, "engram.revoke", revoke_params).await;
        assert_eq!(resumed["result"]["rotation"], "landed", "{resumed}");
        let new_code = resumed["result"]["recoveryCode"]
            .as_str()
            .expect("the resumed rotation shows the recovery code")
            .to_string();
        let resumed_run = proxy.take_requests();
        assert!(
            !resumed_run.iter().any(is_key_rotate_append),
            "the resumed run must not send a second KEY_ROTATE"
        );
        assert!(
            !resumed_run
                .iter()
                .any(|request| request.method == "PUT" && request.path.contains("/wrapper/")),
            "the resumed run must reuse the wrapper the interrupted run uploaded"
        );
        rpc(
            &mut consumer,
            route,
            35,
            "engram.recovery_confirm",
            serde_json::json!({ "recoveryCode": new_code }),
        )
        .await;

        let b_keystore = read_keystore(&b.temp_dir);
        assert_revocation_on_worker(&worker, account_id, a_seed, &b_keystore, &new_code);
        assert_eq!(
            roster_status(&mut consumer, route, 36).await,
            serde_json::json!({ "enrolledDevices": 1, "onlyDevice": true, "controlSeq": 4 }),
        );
        back_up_and_restore_after_rotation(
            &mut consumer,
            route,
            &b.temp_dir,
            &proxy_url,
            &account_jwt,
            a_pseudonym,
            bytes::<16>(&b_keystore, "device_pseudonym"),
            40,
        )
        .await;
    });
}

/// Start a Worker, enroll and publish device A on `account_id`, and hand the
/// test A's recovery code, A's keystore and an account client.
fn with_enrolled_account(
    account_id: [u8; 16],
    test: impl FnOnce(&WorkerHarness, &mut engram_worker_harness::WorkerClient, &str, &Value),
) {
    let _serial = serial();
    let Some(wrangler) = required_runtime() else {
        return;
    };
    let worker = WorkerHarness::start(wrangler, &[]).expect("start real Worker");
    let mut client = worker
        .client_for_account(account_id)
        .expect("account client");
    let account_jwt = client.account_jwt().to_string();
    let worker_url = worker.base_url();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();
    let (recovery_code, keystore, _daemon) = runtime.block_on(async {
        let (daemon, module, mut consumer, route) = open_engram_route_with_storage().await;
        let (code, keystore) = enroll_and_publish_for_recovery(
            &mut consumer,
            route,
            &daemon.temp_dir,
            &worker_url,
            &account_jwt,
        )
        .await;
        drop((module, consumer));
        (code, keystore, daemon)
    });
    test(&worker, &mut client, &recovery_code, &keystore);
}

/// (a) A RECOVERY_RESET signed by a key that is not the account's recovery
/// authority is refused, even under a valid account JWT. The forged record
/// differs from the genuine one only in its signer, and the genuine one lands
/// afterwards, so the refusal is the signer check and nothing else.
#[test]
fn a_recovery_reset_not_signed_by_the_recovery_authority_is_refused() {
    if crate::support::run_as_ckdev_test() {
        return;
    }
    let _kdf_slot = crate::support::kdf();
    with_enrolled_account([0xE7; 16], |_worker, client, code, _keystore| {
        let account_id = [0xE7; 16];
        let genuine = correct_recovery_reset(client, account_id, code);
        let impostor = SigningKey::from_bytes(&[0x5A; 32]);
        let forged = engram_core::control::sign_record(
            genuine.parent,
            genuine.seq,
            &impostor,
            genuine.body.clone(),
        );
        let (before, _) = worker_chain(client, account_id);
        let refused = post_recovery(
            client,
            account_id,
            &engram_core::control::record_to_bytes(&forged),
            V2Credential::AccountJwt,
        );
        assert_refused(&refused, 403, "recovery_reset_unauthorized");
        assert_eq!(worker_chain(client, account_id).0, before, "nothing moved");
        let landed = post_recovery(
            client,
            account_id,
            &engram_core::control::record_to_bytes(&genuine),
            V2Credential::AccountJwt,
        );
        assert_eq!(landed.status, 200, "{}", landed.text());
    });
}

/// (b) The genuine RECOVERY_RESET with no account JWT is refused at the edge;
/// the same bytes under the JWT then land.
#[test]
fn a_recovery_reset_without_an_account_jwt_is_refused() {
    if crate::support::run_as_ckdev_test() {
        return;
    }
    let _kdf_slot = crate::support::kdf();
    with_enrolled_account([0xE8; 16], |_worker, client, code, _keystore| {
        let account_id = [0xE8; 16];
        let genuine = engram_core::control::record_to_bytes(&correct_recovery_reset(
            client, account_id, code,
        ));
        let (before, _) = worker_chain(client, account_id);
        let refused = post_recovery(client, account_id, &genuine, V2Credential::None);
        assert_eq!(refused.status, 401, "{}", refused.text());
        assert_eq!(worker_chain(client, account_id).0, before, "nothing moved");
        let landed = post_recovery(client, account_id, &genuine, V2Credential::AccountJwt);
        assert_eq!(landed.status, 200, "{}", landed.text());
    });
}

/// (c) Only a RECOVERY_RESET may arrive on the recovery path. A ROSTER_ADD
/// signed by the enrolled device is a record the chain fold would accept, so
/// the record-type restriction is the only thing that can refuse it here.
#[test]
fn the_recovery_path_refuses_every_record_but_a_recovery_reset() {
    if crate::support::run_as_ckdev_test() {
        return;
    }
    let _kdf_slot = crate::support::kdf();
    with_enrolled_account([0xE9; 16], |_worker, client, code, keystore| {
        let account_id = [0xE9; 16];
        let (before, chain) = worker_chain(client, account_id);
        let device = SigningKey::from_bytes(&bytes::<32>(keystore, "device_seed"));
        let newcomer = SigningKey::from_bytes(&[0x5B; 32]);
        let add = engram_core::control::sign_record(
            engram_core::control::record_hash(chain.last().unwrap()),
            chain.len() as u64,
            &device,
            engram_core::control::RecordBody::RosterAdd {
                new_pubkey: newcomer.verifying_key().to_bytes(),
                device_pseudonym: engram_core::cloud::sync::device_pseudonym(
                    &newcomer.verifying_key().to_bytes(),
                ),
                ts: 2,
            },
        );
        let mut extended = chain.clone();
        extended.push(add.clone());
        engram_core::control::verify_chain(&extended)
            .expect("the ROSTER_ADD is valid for the chain fold");
        let refused = post_recovery(
            client,
            account_id,
            &engram_core::control::record_to_bytes(&add),
            V2Credential::AccountJwt,
        );
        assert_refused(&refused, 403, "recovery_reset_required");
        assert_eq!(worker_chain(client, account_id).0, before, "nothing moved");
        let genuine = engram_core::control::record_to_bytes(&correct_recovery_reset(
            client, account_id, code,
        ));
        let landed = post_recovery(client, account_id, &genuine, V2Credential::AccountJwt);
        assert_eq!(landed.status, 200, "{}", landed.text());
    });
}

/// The module's destructive management operations sign lifecycle records.
///
/// Against the real Worker, which refuses these operations on the account JWT
/// alone: `engram.retention_set` lands a `RetentionPolicySet` record signed by
/// the enrolled device (the chain read back ends with it and `/state` equals
/// its values), `engram.quota_set` lowers through a signed `QuotaLower` and
/// raises as a plain request, a later publish still syncs past the new
/// records, and `engram.purge` acknowledges the account wipe without waiting
/// for the alarm's receipt-window cleanup. Re-enrollment stays fenced until
/// that cleanup finishes.
#[test]
fn retention_quota_and_purge_sign_lifecycle_records_through_the_module() {
    if crate::support::run_as_ckdev_test() {
        return;
    }
    let _kdf_slot = crate::support::kdf();
    use engram_core::control::{LifecycleAct, RecordBody};
    let _serial = serial();
    let Some(wrangler) = required_runtime() else {
        return;
    };
    let account_id = [0xEA; 16];
    let worker = WorkerHarness::start(wrangler, &[]).expect("start real Worker");
    let client = worker
        .client_for_account(account_id)
        .expect("account client");
    let account_jwt = client.account_jwt().to_string();
    let worker_url = worker.base_url();
    // The harness client is blocking; inside the async body its calls run
    // through `block_in_place`.
    let state = |label: &str| -> Value {
        let response =
            tokio::task::block_in_place(|| client.state(account_id)).expect("GET /state");
        assert_eq!(response.status, 200, "{label}: {}", response.text());
        response.json().unwrap()
    };
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();
    // The daemon owns a runtime of its own, so it is handed out of `block_on`
    // and dropped outside any async context.
    let _daemon = runtime.block_on(async {
        let (daemon, _module, mut consumer, route) = open_engram_route_with_storage().await;
        let (_code, keystore) = enroll_and_publish_for_recovery(
            &mut consumer,
            route,
            &daemon.temp_dir,
            &worker_url,
            &account_jwt,
        )
        .await;
        let device = SigningKey::from_bytes(&bytes::<32>(&keystore, "device_seed"));
        let device_pubkey = device.verifying_key().to_bytes();
        let tail_act = || -> (LifecycleAct, [u8; 32]) {
            let (_, records) =
                tokio::task::block_in_place(|| worker_chain(&client, account_id));
            let tail = records.last().unwrap().clone();
            match tail.body {
                RecordBody::Lifecycle(act) => (act, tail.signer_pubkey),
                other => panic!("chain tail is not a lifecycle record: {other:?}"),
            }
        };

        for (corr, params, field) in [
            (16, json!({ "keepGenerations": 0 }), "keepGenerations"),
            (17, json!({ "keepGenerations": 30, "keepDays": 0 }), "keepDays"),
            (18, json!({ "retentionN": 3 }), "keepGenerations"),
        ] {
            let invalid = rpc_error(&mut consumer, route, corr, "engram.retention_set", params).await;
            assert!(invalid.to_string().contains(field), "{invalid}");
        }
        let missing_jwt = rpc_error(
            &mut consumer,
            route,
            19,
            "engram.retention_set",
            json!({ "keepGenerations": 30, "workerUrl": worker_url }),
        )
        .await;
        assert!(missing_jwt.to_string().contains("account JWT"), "{missing_jwt}");
        let set = rpc(
            &mut consumer,
            route,
            20,
            "engram.retention_set",
            json!({ "keepGenerations": 30, "keepDays": 30, "workerUrl": worker_url, "accountJwt": account_jwt }),
        )
        .await;
        assert_eq!(set["result"]["applied"], json!(true), "{set}");
        assert_eq!(
            tail_act(),
            (
                LifecycleAct::RetentionPolicySet {
                    keep_generations: 30,
                    keep_days: Some(30),
                },
                device_pubkey
            ),
            "the module signed the retention record with its device key"
        );
        let after = state("after retention");
        assert_eq!(after["retention_keep_generations"], json!(30));
        assert_eq!(after["retention_keep_days"], json!(30));

        let without_days = rpc(
            &mut consumer,
            route,
            23,
            "engram.retention_set",
            json!({ "keepGenerations": 31, "workerUrl": worker_url, "accountJwt": account_jwt }),
        )
        .await;
        assert_eq!(without_days["result"]["applied"], json!(true), "{without_days}");
        assert_eq!(state("after clearing days")["retention_keep_days"], Value::Null);

        let quota = after["quota_bytes"].as_u64().unwrap();
        let lowered = rpc(
            &mut consumer,
            route,
            21,
            "engram.quota_set",
            json!({ "quotaBytes": quota - 1024, "workerUrl": worker_url, "accountJwt": account_jwt }),
        )
        .await;
        assert_eq!(lowered["result"]["ok"], json!(true), "{lowered}");
        assert_eq!(
            tail_act(),
            (
                LifecycleAct::QuotaLower {
                    quota_bytes: quota - 1024
                },
                device_pubkey
            ),
            "lowering quota lands a signed record"
        );
        assert_eq!(state("after lowering")["quota_bytes"], json!(quota - 1024));
        let chain_before_raise = tokio::task::block_in_place(|| worker_chain(&client, account_id)).0.len();
        let raised = rpc(
            &mut consumer,
            route,
            22,
            "engram.quota_set",
            json!({ "quotaBytes": quota, "workerUrl": worker_url, "accountJwt": account_jwt }),
        )
        .await;
        assert_eq!(raised["result"]["ok"], json!(true), "{raised}");
        assert_eq!(state("after raising")["quota_bytes"], json!(quota));
        assert_eq!(
            tokio::task::block_in_place(|| worker_chain(&client, account_id)).0.len(),
            chain_before_raise,
            "raising quota needs no record"
        );

        // A publish after the head moved: the module syncs past the lifecycle
        // records (which its chain reader must decode) and publishes again.
        let source = daemon.temp_dir.join("recovery-src");
        std::fs::write(source.join("tree/notes.txt"), b"changed after retention\n").unwrap();
        let published = rpc(
            &mut consumer,
            route,
            23,
            "backup.run",
            json!({
                "descriptorPath": daemon.temp_dir.join("recovery-catalog.json"),
                "sourceRoot": source,
                "workerUrl": worker_url,
                "accountJwt": account_jwt,
            }),
        )
        .await;
        assert_eq!(published["result"]["published"], true, "{published}");

        let deadline = tokio::task::block_in_place(|| {
            v3_test_hook(
                &client,
                account_id,
                json!({"operation":"wipe_fixture","data":{"action":"query","sql":"SELECT MAX(expires_at) AS expiry FROM v3_claim_batches"}}),
            )[0]["expiry"]
                .as_u64()
                .unwrap()
                + 180_000
        });
        let cleanup_message = format!(
            "Cloud cleanup from the purge can finish after {}; try re-enabling backup after that. Final cleanup can start then, and a retry soon after usually works.",
            chrono::DateTime::from_timestamp_millis((deadline.div_ceil(60_000) * 60_000) as i64)
                .unwrap()
                .format("%H:%M UTC on %-d %b")
        );
        let started = std::time::Instant::now();
        let purged = rpc(
            &mut consumer,
            route,
            24,
            "engram.purge",
            json!({
                "confirmPhrase": "delete my cloud backups permanently",
                "workerUrl": worker_url,
                "accountJwt": account_jwt,
            }),
        )
        .await;
        let elapsed = started.elapsed();
        eprintln!("module purge account-wipe acknowledgement took {elapsed:?}");
        assert!(elapsed < std::time::Duration::from_secs(30), "{elapsed:?}");
        assert_eq!(purged["result"]["purged"], json!(true), "{purged}");
        assert_eq!(purged["result"]["job"]["complete"], true, "{purged}");
        assert_eq!(purged["result"]["job"]["cleanupUntilMs"], deadline, "{purged}");
        assert_eq!(purged["result"]["cloudCleanup"], cleanup_message, "{purged}");

        let genesis = engram_core::control::sign_record(
            [0; 32],
            0,
            &device,
            RecordBody::Genesis {
                account_id,
                keyset_id: [2; 16],
                device_pseudonym: bytes::<16>(&keystore, "device_pseudonym"),
                recovery_authority_pubkey: SigningKey::from_bytes(&[43; 32]).verifying_key().to_bytes(),
                bmk_commitment: [3; 32],
                wrapper_locator: [4; 32],
                ts: 1,
            },
        );
        let create = || tokio::task::block_in_place(|| {
            client.post_v2(account_id, "lifecycle", &json!({
                "operation":"genesis_create", "account_generation":1, "quota_bytes":quota,
                "control_head":engram_core::control::record_hash(&genesis),
                "control_record":engram_core::control::record_to_bytes(&genesis),
                "device":bytes::<16>(&keystore, "device_pseudonym"),
            }), V2Credential::AccountJwt).unwrap()
        });
        let refused = create();
        assert_eq!(refused.status, 409, "{}", refused.text());
        let refused = refused.json().unwrap();
        assert_eq!(refused["code"], "purge_followup_pending");
        assert_eq!(refused["cleanupUntilMs"], deadline, "{refused}");

        // Re-enable through the module too: its setup path must explain
        // the same fence instead of reporting an opaque upload failure.
        rpc(&mut consumer, route, 25, "engram.unenroll", json!({
            "confirmPhrase":"delete my local engram enrollment",
        })).await;
        let enrolled = rpc(&mut consumer, route, 26, "engram.enroll", json!({
            "accountJwt":account_jwt, "quotaBytes":quota,
        })).await;
        rpc(&mut consumer, route, 27, "engram.recovery_confirm", json!({
            "recoveryCode":enrolled["result"]["recoveryCode"],
        })).await;
        let refused = rpc_error(&mut consumer, route, 28, "backup.run", json!({
            "descriptorPath":daemon.temp_dir.join("recovery-catalog.json"),
            "sourceRoot":source, "workerUrl":worker_url, "accountJwt":account_jwt,
        })).await;
        assert_eq!(refused["code"], "publish_purge_followup_pending", "{refused}");
        assert_eq!(refused["message"], cleanup_message, "{refused}");

        let followup_at = |at: u64| tokio::task::block_in_place(|| {
            let response = client.post_v2_with_header(account_id, "test-usage?quiet=1",
                &json!({"op":"followup"}), V2Credential::AccountJwt,
                "x-engram-test-now-ms", &at.to_string()).unwrap();
            assert_eq!(response.status, 200, "{}", response.text());
            response.json().unwrap()
        });
        let before = followup_at(deadline - 1);
        assert_eq!(before["cleanupUntilMs"], deadline, "{before}");
        assert_eq!(before["ran"], false, "{before}");
        assert_eq!(before["pending"], true, "{before}");
        let mut finished = false;
        for _ in 0..32 {
            let progress = followup_at(deadline + 1);
            assert_eq!(progress["ran"], true, "{progress}");
            if progress["pending"] == false {
                finished = true;
                break;
            }
        }
        assert!(finished, "final late-upload sweep did not finish");
        let created = create();
        assert_eq!(created.status, 200, "{}", created.text());
        daemon
    });
}

/// A publication reserves only the bytes it uploads.
///
/// The Worker debits a reservation from the account's used bytes for as long
/// as the reservation lives, while every reused object is already counted
/// there. The second generation here keeps a large incompressible file and
/// changes one small one, and the quota is lowered to half again the used
/// bytes: above used + the bytes the generation uploads, below used + its
/// whole closure. Reserving the whole closure is refused at the storage
/// safety ceiling (`storage_ceiling_exceeded`); reserving the uploads publishes.
#[test]
fn a_mostly_reused_generation_publishes_under_a_quota_its_whole_closure_exceeds() {
    if crate::support::run_as_ckdev_test() {
        return;
    }
    let _kdf_slot = crate::support::kdf();
    let _serial = serial();
    let Some(wrangler) = required_runtime() else {
        return;
    };
    let account_id = [0xEB; 16];
    let worker = WorkerHarness::start(wrangler, &[]).expect("start real Worker");
    let client = worker
        .client_for_account(account_id)
        .expect("account client");
    let account_jwt = client.account_jwt().to_string();
    let worker_url = worker.base_url();
    // The harness client is blocking; inside the async body its calls run
    // through `block_in_place`.
    let state = |label: &str| -> Value {
        let response =
            tokio::task::block_in_place(|| client.state(account_id)).expect("GET /state");
        assert_eq!(response.status, 200, "{label}: {}", response.text());
        response.json().unwrap()
    };
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();
    // The daemon owns a runtime of its own, so it is handed out of `block_on`
    // and dropped outside any async context.
    let _daemon = runtime.block_on(async {
        let (daemon, _module, mut consumer, route) = open_engram_route_with_storage().await;
        let enrolled = rpc(
            &mut consumer,
            route,
            10,
            "engram.enroll",
            json!({ "accountJwt": account_jwt, "quotaBytes": 96_u64 * 1024 * 1024 * 1024 }),
        )
        .await;
        let recovery_code = enrolled["result"]["recoveryCode"].as_str().unwrap();
        rpc(
            &mut consumer,
            route,
            11,
            "engram.recovery_confirm",
            json!({ "recoveryCode": recovery_code }),
        )
        .await;

        let source = daemon.temp_dir.join("quota-src");
        std::fs::create_dir_all(source.join("tree")).unwrap();
        // Incompressible, so its sealed wire bytes dominate the closure.
        let mut seed = 0x9E37_79B9_7F4A_7C15_u64;
        let stable: Vec<u8> = (0..4 * 1024 * 1024)
            .map(|_| {
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                seed as u8
            })
            .collect();
        std::fs::write(source.join("tree/stable.bin"), stable).unwrap();
        std::fs::write(source.join("tree/notes.txt"), b"first generation\n").unwrap();
        let descriptor = daemon.temp_dir.join("quota-catalog.json");
        std::fs::write(
            &descriptor,
            r#"{"schema_version":1,"module_id":"configs","entries":[{"entry_id":"configs/tree","class":"portable","mechanism":"filetree","path":"tree"}]}"#,
        )
        .unwrap();
        let params = json!({
            "descriptorPath": descriptor,
            "sourceRoot": source,
            "workerUrl": worker_url,
            "accountJwt": account_jwt,
        });
        let first = rpc(&mut consumer, route, 12, "backup.run", params.clone()).await;
        assert_eq!(first["result"]["published"], true, "{first}");

        let used = state("after the first generation")["used_bytes"]
            .as_u64()
            .unwrap();
        let quota = used + used / 2;
        let lowered = rpc(
            &mut consumer,
            route,
            13,
            "engram.quota_set",
            json!({ "quotaBytes": quota, "workerUrl": worker_url, "accountJwt": account_jwt }),
        )
        .await;
        assert_eq!(lowered["result"]["ok"], json!(true), "{lowered}");
        assert_eq!(state("after lowering")["quota_bytes"], json!(quota));

        std::fs::write(source.join("tree/notes.txt"), b"second generation\n").unwrap();
        let second = rpc(&mut consumer, route, 14, "backup.run", params).await;
        assert_eq!(
            second["result"]["published"], true,
            "a mostly reused generation must fit a quota its uploads fit: {second}"
        );
        let cloud = &second["result"]["cloud"];
        assert!(cloud["reusedObjects"].as_u64().unwrap() > 0, "{second}");
        let reserved = cloud["reservedBytes"].as_u64().unwrap();
        assert_eq!(
            Some(reserved),
            cloud["uploadedBytes"].as_u64(),
            "the reservation is exactly the bytes uploaded: {second}"
        );

        // The quota really does separate the two rules: the whole closure,
        // which the old rule reserved, would not have fit.
        let status = rpc(&mut consumer, route, 15, "backup.status", json!({})).await;
        let closure = status["result"]["saturationAlarm"]["stagedBytes"]
            .as_u64()
            .unwrap_or_else(|| panic!("saturationAlarm.stagedBytes: {status}"));
        assert!(used + reserved <= quota, "used {used} + reserved {reserved} > quota {quota}");
        assert!(
            used + closure > quota,
            "used {used} + closure {closure} fits quota {quota}, so the test cannot tell the rules apart"
        );
        daemon
    });
}

/// The control head the Worker holds now: the hash of its chain's last record.
fn worker_head(client: &engram_worker_harness::WorkerClient, account_id: [u8; 16]) -> [u8; 32] {
    let (_, chain) = worker_chain(client, account_id);
    engram_core::control::record_hash(chain.last().expect("the chain has a genesis record"))
}

/// The control head this module has persisted in its keystore.
fn persisted_head(temp_dir: &std::path::Path) -> [u8; 32] {
    bytes::<32>(&read_keystore(temp_dir), "control_head")
}

/// `backup.status`'s `gc` block, read through `worker_url`. The block is
/// rendered from the `/state` read the status call makes with a worker token,
/// so it shows that read's failure in `error` when the token cannot be minted.
async fn status_gc(
    consumer: &mut tokio::net::TcpStream,
    route: (u16, u32),
    corr: u64,
    worker_url: &str,
    account_jwt: &str,
) -> Value {
    let status = rpc(
        consumer,
        route,
        corr,
        "backup.status",
        json!({ "workerUrl": worker_url, "accountJwt": account_jwt }),
    )
    .await;
    status["result"]["gc"].clone()
}

/// A signed lifecycle act leaves the device holding the Worker's new control
/// head, so the worker-token reads after it succeed.
///
/// The Worker mints a worker token only for a request signed at its current
/// control head (`device_auth_account_mismatch` otherwise), and
/// `engram.retention_set` appends a `RetentionPolicySet` record that moves
/// that head. A token is minted straight from the head the keystore persisted
/// BEFORE `backup.status` runs, because the status read re-syncs on a stale
/// head refusal and would otherwise hide a module that kept its old head.
#[test]
fn a_retention_change_leaves_the_device_at_the_workers_new_control_head() {
    if crate::support::run_as_ckdev_test() {
        return;
    }
    let _kdf_slot = crate::support::kdf();
    let _serial = serial();
    let Some(wrangler) = required_runtime() else {
        return;
    };
    let account_id = [0xF1; 16];
    let worker = WorkerHarness::start(wrangler, &[]).expect("start real Worker");
    let mut client = worker
        .client_for_account(account_id)
        .expect("account client");
    let account_jwt = client.account_jwt().to_string();
    let worker_url = worker.base_url();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();
    let _daemon = runtime.block_on(async {
        let (daemon, _module, mut consumer, route) = open_engram_route_with_storage().await;
        let (_code, keystore) = enroll_and_publish_for_recovery(
            &mut consumer,
            route,
            &daemon.temp_dir,
            &worker_url,
            &account_jwt,
        )
        .await;
        let device = SigningKey::from_bytes(&bytes::<32>(&keystore, "device_seed"));
        let head_before = tokio::task::block_in_place(|| worker_head(&client, account_id));

        let set = rpc(
            &mut consumer,
            route,
            20,
            "engram.retention_set",
            json!({ "keepGenerations": 30, "keepDays": 30, "workerUrl": worker_url, "accountJwt": account_jwt }),
        )
        .await;
        assert_eq!(set["result"]["applied"], json!(true), "{set}");
        let head_after = tokio::task::block_in_place(|| worker_head(&client, account_id));
        assert_ne!(head_before, head_after, "the retention record moved the Worker's head");

        let persisted = persisted_head(&daemon.temp_dir);
        let minted = tokio::task::block_in_place(|| {
            device_auth(&mut client, account_id, &device, persisted, 0x51)
        });
        assert_eq!(
            minted.status,
            200,
            "a worker token must mint at the head the device persisted: {}",
            minted.text()
        );
        assert_eq!(persisted, head_after, "the keystore holds the Worker's head");

        let gc = status_gc(&mut consumer, route, 21, &worker_url, &account_jwt).await;
        assert_eq!(gc["error"], Value::Null, "{gc}");
        assert_eq!(gc["retentionKeepDays"], json!(30), "{gc}");
        assert_eq!(persisted_head(&daemon.temp_dir), head_after);
        daemon
    });
}

/// A worker-token read recovers when the Worker's control head moved without
/// this module syncing past it.
///
/// A `RetentionPolicySet` signed by this device's key is landed straight on
/// the Worker, as another enrolled device's append would be, so the module's
/// persisted head is one record behind. `backup.status` mints a worker token
/// for its `/state` read; that mint is refused `device_auth_account_mismatch`,
/// and the module must sync once and mint again instead of reporting the `gc`
/// block as unavailable.
#[test]
fn a_worker_token_read_recovers_after_the_head_moved_elsewhere() {
    if crate::support::run_as_ckdev_test() {
        return;
    }
    let _kdf_slot = crate::support::kdf();
    use engram_core::control::{LifecycleAct, RecordBody};
    let _serial = serial();
    let Some(wrangler) = required_runtime() else {
        return;
    };
    let account_id = [0xF2; 16];
    let worker = WorkerHarness::start(wrangler, &[]).expect("start real Worker");
    let client = worker
        .client_for_account(account_id)
        .expect("account client");
    let account_jwt = client.account_jwt().to_string();
    let worker_url = worker.base_url();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();
    let _daemon = runtime.block_on(async {
        let (daemon, _module, mut consumer, route) = open_engram_route_with_storage().await;
        let (_code, keystore) = enroll_and_publish_for_recovery(
            &mut consumer,
            route,
            &daemon.temp_dir,
            &worker_url,
            &account_jwt,
        )
        .await;
        let device = SigningKey::from_bytes(&bytes::<32>(&keystore, "device_seed"));
        let before = persisted_head(&daemon.temp_dir);

        let record = tokio::task::block_in_place(|| {
            let (_, chain) = worker_chain(&client, account_id);
            let record = engram_core::control::sign_record(
                engram_core::control::record_hash(chain.last().unwrap()),
                chain.len() as u64,
                &device,
                RecordBody::Lifecycle(LifecycleAct::RetentionPolicySet {
                    keep_generations: 30,
                    keep_days: Some(30),
                }),
            );
            let landed = client
                .post_v2(
                    account_id,
                    "lifecycle",
                    &json!({
                        "operation": "signed_act",
                        "record": engram_core::control::record_to_bytes(&record),
                    }),
                    V2Credential::AccountJwt,
                )
                .expect("POST /lifecycle");
            assert_eq!(landed.status, 200, "{}", landed.text());
            record
        });
        let moved = engram_core::control::record_hash(&record);
        assert_eq!(
            tokio::task::block_in_place(|| worker_head(&client, account_id)),
            moved
        );
        assert_eq!(
            persisted_head(&daemon.temp_dir),
            before,
            "the module has not seen the record the Worker now ends with"
        );
        assert_ne!(before, moved);

        let gc = status_gc(&mut consumer, route, 20, &worker_url, &account_jwt).await;
        assert_eq!(gc["error"], Value::Null, "{gc}");
        assert_eq!(gc["retentionKeepDays"], json!(30), "{gc}");
        assert_eq!(
            persisted_head(&daemon.temp_dir),
            moved,
            "the recovery persisted the Worker's head"
        );
        daemon
    });
}

/// A lifecycle act that landed when the sync after it failed is reported as
/// both: the act landed, and the device's control head was not brought level.
///
/// A recording proxy refuses every sealed-sync challenge once the lifecycle
/// request has been forwarded, so `engram.retention_set` lands its record and
/// then fails the follow-up sync. The error must say both things, the record
/// must be on the Worker, and once the proxy forwards again the next
/// worker-token read closes the gap.
#[test]
fn a_failed_sync_after_a_landed_retention_change_reports_both_outcomes() {
    if crate::support::run_as_ckdev_test() {
        return;
    }
    let _kdf_slot = crate::support::kdf();
    use engram_core::control::{LifecycleAct, RecordBody};
    let _serial = serial();
    let Some(wrangler) = required_runtime() else {
        return;
    };
    let account_id = [0xF3; 16];
    let worker = WorkerHarness::start(wrangler, &[]).expect("start real Worker");
    let client = worker
        .client_for_account(account_id)
        .expect("account client");
    let account_jwt = client.account_jwt().to_string();
    let worker_url = worker.base_url();
    let proxy = RecordingProxy::start(worker.base_url()).expect("start recording proxy");
    let proxy_url = proxy.url();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();
    let _daemon = runtime.block_on(async {
        let (daemon, _module, mut consumer, route) = open_engram_route_with_storage().await;
        let (_code, keystore) = enroll_and_publish_for_recovery(
            &mut consumer,
            route,
            &daemon.temp_dir,
            &worker_url,
            &account_jwt,
        )
        .await;
        let device_pubkey = SigningKey::from_bytes(&bytes::<32>(&keystore, "device_seed"))
            .verifying_key()
            .to_bytes();
        let before = persisted_head(&daemon.temp_dir);

        let mut act_forwarded = false;
        proxy.set_refusal(Some(Box::new(move |request| {
            if request.path.ends_with("/lifecycle") {
                act_forwarded = true;
                return false;
            }
            act_forwarded && request.path.contains("/sync-challenge")
        })));
        let failed = rpc_error(
            &mut consumer,
            route,
            20,
            "engram.retention_set",
            json!({ "keepGenerations": 30, "keepDays": 30, "workerUrl": proxy_url, "accountJwt": account_jwt }),
        )
        .await;
        assert_eq!(failed["code"], "landed_unreconciled", "{failed}");
        let text = failed.to_string();
        assert!(text.contains("landed in the cloud"), "{failed}");
        assert!(text.contains("cloud_sync_failed"), "{failed}");
        assert!(
            proxy.take_requests().iter().any(|request| request.refused),
            "the failure must be the proxy's refusal of the follow-up sync"
        );

        let (_, chain) = tokio::task::block_in_place(|| worker_chain(&client, account_id));
        let tail = chain.last().unwrap();
        assert_eq!(
            tail.body,
            RecordBody::Lifecycle(LifecycleAct::RetentionPolicySet {
                keep_generations: 30,
                keep_days: Some(30),
            }),
            "the retention record landed"
        );
        assert_eq!(tail.signer_pubkey, device_pubkey);
        assert_eq!(
            persisted_head(&daemon.temp_dir),
            before,
            "the failed sync left the persisted head behind"
        );

        proxy.set_refusal(None);
        let gc = status_gc(&mut consumer, route, 21, &proxy_url, &account_jwt).await;
        assert_eq!(gc["error"], Value::Null, "{gc}");
        assert_eq!(gc["retentionKeepDays"], json!(30), "{gc}");
        assert_eq!(
            persisted_head(&daemon.temp_dir),
            engram_core::control::record_hash(tail)
        );
        daemon
    });
}

/// The control sequence number this module has persisted in its keystore.
fn persisted_seq(temp_dir: &std::path::Path) -> u64 {
    read_keystore(temp_dir)["control_seq"]
        .as_u64()
        .expect("keystore control_seq")
}

/// Overwrite the persisted control head and sequence number, as a keystore an
/// earlier build left behind would hold them. The file keeps its 0600 mode.
fn write_persisted_root(temp_dir: &std::path::Path, head: [u8; 32], seq: u64) {
    let mut keystore = read_keystore(temp_dir);
    keystore["control_head"] = json!(head.to_vec());
    keystore["control_seq"] = json!(seq);
    std::fs::write(
        temp_dir.join("data/cortexkit/engram/keystore.json"),
        serde_json::to_vec(&keystore).unwrap(),
    )
    .unwrap();
}

/// The Worker's control head and its sequence number.
fn worker_root(
    client: &engram_worker_harness::WorkerClient,
    account_id: [u8; 16],
) -> ([u8; 32], u64) {
    let (_, chain) = worker_chain(client, account_id);
    let head =
        engram_core::control::record_hash(chain.last().expect("the chain has a genesis record"));
    (head, chain.len() as u64 - 1)
}

/// Land a `RetentionPolicySet` signed by `device` straight on the Worker, as
/// another enrolled device's append would, and return the Worker's new head.
/// The module is not told, so its persisted head is now one record behind.
fn land_record_behind_the_modules_back(
    client: &engram_worker_harness::WorkerClient,
    account_id: [u8; 16],
    device: &SigningKey,
    keep_generations: u64,
) -> [u8; 32] {
    use engram_core::control::{LifecycleAct, RecordBody};
    let (_, chain) = worker_chain(client, account_id);
    let record = engram_core::control::sign_record(
        engram_core::control::record_hash(chain.last().unwrap()),
        chain.len() as u64,
        device,
        RecordBody::Lifecycle(LifecycleAct::RetentionPolicySet {
            keep_generations,
            keep_days: Some(30),
        }),
    );
    let landed = client
        .post_v2(
            account_id,
            "lifecycle",
            &json!({
                "operation": "signed_act",
                "record": engram_core::control::record_to_bytes(&record),
            }),
            V2Credential::AccountJwt,
        )
        .expect("POST /lifecycle");
    assert_eq!(landed.status, 200, "{}", landed.text());
    engram_core::control::record_hash(&record)
}

/// A sync that fails after it has learned the cloud's new control head leaves
/// the keystore able to sync again, with its head and sequence number level
/// with the Worker's.
///
/// The sync learns the new head from the sealed `/sync` reply, then mints a
/// worker token, reads `/chain` and reads `/roster`, and only the chain read
/// yields the head's sequence number. A keystore that saved the new head as
/// soon as it learned it, and lost the rest to a failure, held a head that is
/// not at its sequence number; every later sync then refused the account as
/// `chain_rollback_detected`. For each of those three requests in turn, the
/// test lands a record on the Worker behind the module's back, has the
/// recording proxy (which sits between module and Worker) refuse that request
/// during `engram.retention_set`, then sends another `engram.retention_set`
/// straight to the Worker, whose sync must finish and leave the keystore
/// level with the Worker. The keystore must also be unchanged by the refused
/// attempt.
#[test]
fn a_sync_interrupted_after_learning_a_new_head_leaves_the_next_sync_able_to_finish() {
    if crate::support::run_as_ckdev_test() {
        return;
    }
    let _kdf_slot = crate::support::kdf();
    let _serial = serial();
    let Some(wrangler) = required_runtime() else {
        return;
    };
    let account_id = [0xF4; 16];
    let worker = WorkerHarness::start(wrangler, &[]).expect("start real Worker");
    let client = worker
        .client_for_account(account_id)
        .expect("account client");
    let account_jwt = client.account_jwt().to_string();
    let worker_url = worker.base_url();
    let proxy = RecordingProxy::start(worker.base_url()).expect("start recording proxy");
    let proxy_url = proxy.url();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();
    let _daemon = runtime.block_on(async {
        let (daemon, _module, mut consumer, route) = open_engram_route_with_storage().await;
        let (_code, keystore) = enroll_and_publish_for_recovery(
            &mut consumer,
            route,
            &daemon.temp_dir,
            &worker_url,
            &account_jwt,
        )
        .await;
        let device = SigningKey::from_bytes(&bytes::<32>(&keystore, "device_seed"));

        type Step = fn(&ProxiedRequest) -> bool;
        let arms: [(&str, Step, &str); 3] = [
            (
                "the chain read",
                |request| request.method == "GET" && request.path.contains("/chain?"),
                "cloud_unreachable",
            ),
            (
                "the roster read",
                |request| request.method == "GET" && request.path.ends_with("/roster"),
                "cloud_unreachable",
            ),
            (
                "the worker token mint",
                |request| request.method == "POST" && request.path.ends_with("/auth"),
                "cloud_credential_failed",
            ),
        ];
        let mut corr = 20;
        for (arm, (label, step, expected_code)) in arms.into_iter().enumerate() {
            let arm = arm as u64;
            let before = (
                persisted_head(&daemon.temp_dir),
                persisted_seq(&daemon.temp_dir),
            );
            let moved = tokio::task::block_in_place(|| {
                land_record_behind_the_modules_back(&client, account_id, &device, 40 + arm)
            });
            assert_ne!(persisted_head(&daemon.temp_dir), moved, "{label}");

            let mut refused_once = false;
            proxy.set_refusal(Some(Box::new(move |request| {
                if refused_once || !step(request) {
                    return false;
                }
                refused_once = true;
                true
            })));
            corr += 1;
            let failed = rpc_error(
                &mut consumer,
                route,
                corr,
                "engram.retention_set",
                json!({ "keepGenerations": 50 + arm, "workerUrl": proxy_url, "accountJwt": account_jwt }),
            )
            .await;
            assert_eq!(failed["code"], expected_code, "{label}: {failed}");
            let refused: Vec<_> = proxy
                .take_requests()
                .into_iter()
                .filter(|request| request.refused)
                .collect();
            assert_eq!(refused.len(), 1, "{label}: one refused request");
            assert!(step(&refused[0]), "{label}: refused {:?}", refused[0]);
            let after_failure = (
                persisted_head(&daemon.temp_dir),
                persisted_seq(&daemon.temp_dir),
            );
            proxy.set_refusal(None);

            corr += 1;
            let set = rpc(
                &mut consumer,
                route,
                corr,
                "engram.retention_set",
                json!({ "keepGenerations": 60 + arm, "workerUrl": worker_url, "accountJwt": account_jwt }),
            )
            .await;
            assert_eq!(set["result"]["applied"], json!(true), "{label}: {set}");
            let (head, seq) = tokio::task::block_in_place(|| worker_root(&client, account_id));
            assert_eq!(persisted_head(&daemon.temp_dir), head, "{label}");
            assert_eq!(persisted_seq(&daemon.temp_dir), seq, "{label}");
            // The interrupted sync must not have changed the keystore at all.
            // Compared only now, after the retention change above, so that a
            // keystore it did change still reaches that change's sync, which
            // shows how such a keystore fares there.
            assert_eq!(
                after_failure, before,
                "{label}: the interrupted sync changed the persisted root"
            );
        }
        daemon
    });
}

/// A keystore already holding a head ahead of its sequence number on the same
/// chain, as a sync that failed after saving only the head left it in older
/// builds, is repaired by the next sync. A keystore whose root the served chain
/// does not hold at or after its sequence number is still refused as rollback.
#[test]
fn a_head_saved_ahead_of_its_sequence_number_is_repaired_and_a_rollback_is_still_refused() {
    if crate::support::run_as_ckdev_test() {
        return;
    }
    let _kdf_slot = crate::support::kdf();
    let _serial = serial();
    let Some(wrangler) = required_runtime() else {
        return;
    };
    let account_id = [0xF5; 16];
    let worker = WorkerHarness::start(wrangler, &[]).expect("start real Worker");
    let client = worker
        .client_for_account(account_id)
        .expect("account client");
    let account_jwt = client.account_jwt().to_string();
    let worker_url = worker.base_url();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();
    let _daemon = runtime.block_on(async {
        let (daemon, _module, mut consumer, route) = open_engram_route_with_storage().await;
        let (_code, keystore) = enroll_and_publish_for_recovery(
            &mut consumer,
            route,
            &daemon.temp_dir,
            &worker_url,
            &account_jwt,
        )
        .await;
        let device = SigningKey::from_bytes(&bytes::<32>(&keystore, "device_seed"));
        let behind_seq = persisted_seq(&daemon.temp_dir);
        let moved = tokio::task::block_in_place(|| {
            land_record_behind_the_modules_back(&client, account_id, &device, 41)
        });
        // Store the new head with the sequence number of the record before
        // it: the head is one record ahead of the stored sequence number.
        write_persisted_root(&daemon.temp_dir, moved, behind_seq);

        let set = rpc(
            &mut consumer,
            route,
            20,
            "engram.retention_set",
            json!({ "keepGenerations": 42, "workerUrl": worker_url, "accountJwt": account_jwt }),
        )
        .await;
        assert_eq!(set["result"]["applied"], json!(true), "{set}");
        let (head, seq) = tokio::task::block_in_place(|| worker_root(&client, account_id));
        assert_eq!(persisted_head(&daemon.temp_dir), head);
        assert_eq!(persisted_seq(&daemon.temp_dir), seq);

        let (_, chain) = tokio::task::block_in_place(|| worker_chain(&client, account_id));
        let genesis = engram_core::control::record_hash(&chain[0]);
        for (label, rolled_back_head, rolled_back_seq, corr) in [
            // This device verified a longer chain than the Worker now serves.
            ("a shorter served chain", [0xEE; 32], seq + 3, 21),
            // The served chain holds the head earlier than this device recorded.
            ("the head served at an earlier position", genesis, seq, 22),
        ] {
            write_persisted_root(&daemon.temp_dir, rolled_back_head, rolled_back_seq);
            let refused = rpc_error(
                &mut consumer,
                route,
                corr,
                "engram.retention_set",
                json!({ "keepGenerations": 43, "workerUrl": worker_url, "accountJwt": account_jwt }),
            )
            .await;
            assert_eq!(refused["code"], "chain_rollback_detected", "{label}: {refused}");
            assert_eq!(persisted_head(&daemon.temp_dir), rolled_back_head, "{label}");
            assert_eq!(persisted_seq(&daemon.temp_dir), rolled_back_seq, "{label}");
        }
        daemon
    });
}

#[test]
fn session_two_streams_fold_past_256_turns_handoff_and_replay_from_real_worker() {
    if crate::support::run_as_ckdev_test() {
        return;
    }
    let _kdf_slot = crate::support::kdf();
    let _serial = serial();
    let Some(wrangler) = required_runtime() else {
        return;
    };
    let worker = WorkerHarness::start(wrangler, &[]).expect("start real Worker");
    let account = [0xD7; 16];
    let mut client = worker.client_for_account(account).unwrap();
    let jwt = client.account_jwt().to_owned();
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let url = proxy.url();
    let stalled_renew = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();
    runtime.block_on(async {
        let (a, _a_module, mut a_stream, a_route, a_log) = open_engram_route_with_storage_logged().await;
        a_log.keep_lease_timeline(worker.diagnostic_log("module-a-lease.log").unwrap());
        let (code, a_keys) = enroll_and_publish_for_old_plan_sessions(&worker, &mut a_stream, a_route, &a.temp_dir, &url, &jwt).await;
        let config_dir = a.temp_dir.join("config/cortexkit");
        std::fs::create_dir_all(&config_dir).unwrap();
        let jwt_path = config_dir.join("account.jwt");
        std::fs::write(&jwt_path, &jwt).unwrap();
        std::fs::write(config_dir.join("engram.jsonc"), serde_json::to_vec(&json!({"workerUrl": url.replace("127.0.0.1", "localhost"), "jwtPath": jwt_path})).unwrap()).unwrap();
        let session = hex(&[0x73; 16]);
        let params = json!({"sessionRef": session, "workerUrl": url, "accountJwt": jwt});
        rpc(&mut a_stream, a_route, 40, "session.register", params.clone()).await;
        let mut take = params.clone(); take["confirm"] = true.into();
        let taken = rpc(&mut a_stream, a_route, 41, "session.force_take", take.clone()).await;
        assert_eq!(taken["result"]["leaseState"], "active", "{taken}");
        let stalled = stalled_renew.clone();
        proxy.set_fault(Some(Box::new(move |request| {
            if request.json_body.as_ref().is_some_and(|body| body["operation"] == "lease_renew")
                && !stalled.swap(true, std::sync::atomic::Ordering::SeqCst) {
                Some(ProxyFault::DelayResponse(std::time::Duration::from_secs(6)))
            } else { None }
        })));
        // Wait for the independent lease timer to start a renewal, then
        // admit WAL while its response is stalled beyond the old five-second bound.
        let renew_deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(45);
        while !stalled_renew.load(std::sync::atomic::Ordering::SeqCst) {
            assert!(tokio::time::Instant::now() < renew_deadline, "scheduler never sent a renewal");
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        let mut offsets = std::collections::BTreeMap::from([("host", 0u64), ("mc", 0u64)]);
        let mut expected = Vec::new();
        let mut confirmed_token_seq = 0;
        for turn in 0..270u64 {
            let label = if turn % 3 == 0 { "mc" } else { "host" };
            let raw = [turn.to_le_bytes().to_vec(), vec![0, 255, 0]].concat();
            let encoded = hex(&raw);
            let offset = offsets[label];
            let mut admit = params.clone(); admit["stream"] = label.into(); admit["fromOffset"] = offset.into(); admit["walBytes"] = encoded.clone().into();
            let reply = rpc(&mut a_stream, a_route, 100 + turn, "session.admit", admit).await;
            assert!(reply["result"]["writerUpload"]["error"].is_null(), "turn {turn}: {reply}");
            let upload = &reply["result"]["writerUpload"];
            let uploaded = upload["uploaded"].as_u64();
            assert!(uploaded.is_some_and(|count| count <= 1) || upload["deferred"] == "lease_not_active", "turn {turn}: {reply}");
            if uploaded != Some(1) {
                // Renewal may temporarily mark the lease uncertain; the WAL
                // append is durable but publication waits for lease readback.
                let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(20);
                loop {
                    let progress = rpc(&mut a_stream, a_route, 10_000 + turn, "session.admit", params.clone()).await;
                    assert!(progress["result"]["writerUpload"]["error"].is_null(), "{progress}");
                    if progress["result"]["classification"]["cloudDurable"] == true { break; }
                    assert!(tokio::time::Instant::now() < deadline, "turn {turn} never became cloud durable: {progress}");
                    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                }
            }
            assert_eq!(reply["result"]["classification"]["cloudDurable"], false, "new record cannot already be covered by the previous token");
            offsets.insert(label, offset + raw.len() as u64);
            assert_eq!(reply["result"]["durableOffset"], offsets[label]);
            expected.push(json!({"stream": label, "offset": offset, "walBytes": encoded}));
            if turn == 128 || turn == 269 {
                // Two successive checkpoints exercise the production publisher,
                // including readback and attestation, rather than a helper mock.
                tokio::task::block_in_place(|| {
                    client.mint_worker_token(account, &SigningKey::from_bytes(&bytes::<32>(&a_keys, "device_seed")), bytes::<32>(&a_keys, "control_head"), a_keys["account_generation"].as_u64().unwrap() as u32).unwrap();
                    let response = client.post_v2(account, "session", &json!({"operation": "lease_read", "session_ref": vec![0x73u8; 16], "device": bytes::<16>(&a_keys, "device_pseudonym")}), V2Credential::WorkerToken).unwrap();
                    assert_eq!(response.status, 200, "{}", response.text());
                    let status = response.json().unwrap();
                    let seq = status["tokenSeq"].as_u64().expect("published token sequence");
                    assert!(seq > confirmed_token_seq, "the next production CAS must not remain unresolved: {status}");
                    assert_eq!(status["outboxRefused"], json!([]), "{status}");
                    assert!(!status["attestedRoots"].as_array().unwrap().is_empty(), "{status}");
                    confirmed_token_seq = seq;
                });
            }
        }
        let covered = rpc(&mut a_stream, a_route, 400, "session.admit", params.clone()).await;
        assert_eq!(covered["result"]["classification"]["cloudDurable"], true, "{covered}");
        let mut mismatch = params.clone(); mismatch["stream"] = "mc".into(); mismatch["fromOffset"] = 0.into(); mismatch["walBytes"] = "00".into();
        let error = rpc_error(&mut a_stream, a_route, 401, "session.admit", mismatch).await;
        assert_eq!(error["code"], "offset_mismatch", "{error}");
        assert_eq!(error["expectedOffset"], offsets["mc"], "{error}");
        let mut archive_params = params.clone(); archive_params["includeCloudArchives"] = true.into();
        let archive_status = rpc(&mut a_stream, a_route, 600, "session.status", archive_params).await;
        let archives = &archive_status["result"]["sessions"][0]["cloudArchives"];
        let direct = archives["direct"].as_array().expect("production archive inspection supplies direct ids");
        let indexed = archives["indexed"].as_array().expect("production indexed reader supplies archive ids");
        assert_eq!(direct.len(), 1, "only the newest archive is direct: {archive_status}");
        let all: BTreeSet<_> = direct.iter().chain(indexed).map(|id| id.as_str().unwrap()).collect();
        assert!(all.len() >= 4, "folds must land before takeover: {archive_status}");
        assert!(indexed.iter().any(|id| !direct.contains(id)), "older archives must be leaf children: {archive_status}");
        tokio::task::block_in_place(|| {
            client.mint_worker_token(account, &SigningKey::from_bytes(&bytes::<32>(&a_keys, "device_seed")), bytes::<32>(&a_keys, "control_head"), a_keys["account_generation"].as_u64().unwrap() as u32).unwrap();
            let status = client.post_v2(account, "session", &json!({"operation": "lease_read", "session_ref": vec![0x73u8; 16], "device": bytes::<16>(&a_keys, "device_pseudonym")}), V2Credential::WorkerToken).unwrap().json().unwrap();
            assert_eq!(status["cumulativeArchiveIndex"].as_array().unwrap().len(), 1, "only newest archive stays direct: {status}");
            let roots = status["attestedRoots"].as_array().expect("each CAS must attest the current holder's roots");
            eprintln!("session-root-observation holder=original count={} tokenSeq={} lastSettledTokenSeq={} status={status}",roots.len(),status["tokenSeq"],status["lastSettledTokenSeq"]);
            assert!(!roots.is_empty() && roots.len() < 64, "obsolete roots must not accumulate during the original writer's life: root_count={} tokenSeq={} lastSettledTokenSeq={}; status={status}", roots.len(),status["tokenSeq"],status["lastSettledTokenSeq"]);
            assert_eq!(status["outboxRefused"], json!([]), "{status}");
        });
        let handed = rpc(&mut a_stream, a_route, 402, "session.handoff", params.clone()).await;
        assert_eq!(handed["result"]["leaseState"], "inactive", "{handed}");
        let (b, _b_module, mut b_stream, b_route, b_log) = open_engram_route_with_storage_logged().await;
        b_log.keep_lease_timeline(worker.diagnostic_log("module-b-lease.log").unwrap());
        recover_on_fresh_machine(&mut b_stream, b_route, &url, &jwt, account, &code).await;
        let b_keys: Value = serde_json::from_slice(&std::fs::read(b.temp_dir.join("data/cortexkit/engram/keystore.json")).unwrap()).unwrap();
        assert_ne!(bytes::<16>(&a_keys, "device_pseudonym"), bytes::<16>(&b_keys, "device_pseudonym"));
        rpc(&mut b_stream, b_route, 403, "session.register", params.clone()).await;
        let taken = rpc(&mut b_stream, b_route, 404, "session.force_take", take).await;
        assert_eq!(taken["result"]["leaseState"], "active", "{taken}");
        let read = rpc(&mut b_stream, b_route, 405, "session.read", params.clone()).await;
        assert_eq!(read["result"]["records"], json!(expected), "cloud replay must preserve both stream labels and record boundaries");
        let mut filtered = params.clone(); filtered["stream"] = "mc".into();
        let read = rpc(&mut b_stream, b_route, 406, "session.read", filtered).await;
        assert_eq!(read["result"]["records"], json!(expected.iter().filter(|record| record["stream"] == "mc").collect::<Vec<_>>()));
        let mut next = params.clone(); next["stream"] = "mc".into(); next["fromOffset"] = offsets["mc"].into(); next["walBytes"] = "aa00ff".into();
        let continued = rpc(&mut b_stream, b_route, 407, "session.admit", next).await;
        assert!(continued["result"]["writerUpload"]["error"].is_null(), "{continued}");
        assert_eq!(continued["result"]["durableOffset"], offsets["mc"] + 3, "takeover must import stream cursors: {continued}");
        assert_eq!(b_log.lines().iter().filter(|line| line.contains("session claim cursor advanced to")).count(), 0, "the fresh device reads the authoritative account cursor before allocating claims, without a refusal");
        let read = rpc(&mut b_stream, b_route, 408, "session.read", params.clone()).await;
        expected.push(json!({"stream": "mc", "offset": offsets["mc"], "walBytes": "aa00ff"}));
        assert_eq!(read["result"]["records"], json!(expected));
        let mut archive_params = params.clone(); archive_params["includeCloudArchives"] = true.into();
        let archive_status = rpc(&mut b_stream, b_route, 601, "session.status", archive_params).await;
        let archives = &archive_status["result"]["sessions"][0]["cloudArchives"];
        let direct = archives["direct"].as_array().unwrap();
        let indexed = archives["indexed"].as_array().unwrap();
        assert_eq!(direct.len(), 1, "only newest archive stays direct after takeover: {archive_status}");
        assert!(direct.iter().chain(indexed).map(|id| id.as_str().unwrap()).collect::<BTreeSet<_>>().len() >= 4, "folds must land after takeover: {archive_status}");
        assert!(indexed.iter().any(|id| !direct.contains(id)), "older archives stay indexed after takeover: {archive_status}");
        tokio::task::block_in_place(|| {
            client.mint_worker_token(account, &SigningKey::from_bytes(&bytes::<32>(&b_keys, "device_seed")), bytes::<32>(&b_keys, "control_head"), b_keys["account_generation"].as_u64().unwrap() as u32).unwrap();
            let status = client.post_v2(account, "session", &json!({"operation": "lease_read", "session_ref": vec![0x73u8; 16], "device": bytes::<16>(&b_keys, "device_pseudonym")}), V2Credential::WorkerToken).unwrap();
            assert_eq!(status.status, 200, "{}", status.text());
            let status = status.json().unwrap();
            assert_eq!(status["cumulativeArchiveIndex"].as_array().unwrap().len(), 1, "only newest archive stays direct: {status}");
            assert_eq!(status["outboxRefused"], json!([]), "settlement must not hit the root bound: {status}");
            eprintln!("session-root-observation holder=receiver count={} tokenSeq={} lastSettledTokenSeq={} status={status}",status["attestedRoots"].as_array().unwrap().len(),status["tokenSeq"],status["lastSettledTokenSeq"]);
            assert!(status["attestedRoots"].as_array().unwrap().len() < 64, "folds must compact the protected closure: root_count={} tokenSeq={} lastSettledTokenSeq={}; status={status}",status["attestedRoots"].as_array().unwrap().len(),status["tokenSeq"],status["lastSettledTokenSeq"]);
        });
    });
}

#[test]
fn deliberate_module_assertion_keeps_panic_and_rpc_reply() {
    if crate::support::run_as_ckdev_test() {
        return;
    }
    let _kdf_slot = crate::support::kdf();
    let _serial = serial();
    let Some(wrangler) = required_runtime() else {
        return;
    };
    let mut worker = WorkerHarness::start(wrangler, &[]).expect("start real Worker");
    worker.failure_report("prepare deliberate panic evidence");
    let kept = worker.kept_failure_dir().unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let mut reply = Value::Null;
    let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _worker = worker;
        runtime.block_on(async {
            let (_daemon, _module, mut consumer, route) = open_engram_route_with_storage().await;
            reply = rpc_error(&mut consumer, route, 1, "deliberately.unknown", json!({})).await;
            assert_eq!(reply, Value::Null, "deliberate module assertion evidence");
        });
    }));
    assert!(panic.is_err());
    let reasons = std::fs::read_to_string(kept.join("REASONS.txt")).unwrap();
    assert!(
        reasons.contains("deliberate module assertion evidence"),
        "{reasons}"
    );
    assert!(reasons.contains("deliberately.unknown"), "{reasons}");
    let recorded = reasons
        .split("last RPC reply: deliberately.unknown: ")
        .nth(1)
        .expect("complete RPC reply")
        .lines()
        .next()
        .unwrap();
    assert_eq!(serde_json::from_str::<Value>(recorded).unwrap(), reply);
    let failed = reasons
        .split("last failing RPC reply: deliberately.unknown: ")
        .nth(1)
        .expect("complete failing RPC reply")
        .lines()
        .next()
        .unwrap();
    assert_eq!(serde_json::from_str::<Value>(failed).unwrap(), reply);
}

// Fold traffic is classified by referenced object id: commits and indexes use
// Slab envelopes too, so the envelope type cannot distinguish record payloads.
fn session_fixture_open(
    client: &engram_worker_harness::WorkerClient,
    keys: &Value,
    id: [u8; 16],
) -> Vec<u8> {
    use engram_core::envelope::{self, ObjectContext};
    let response = client.get_object(&hex(&id)).unwrap();
    assert_eq!(response.status, 200, "{}", response.text());
    let header = envelope::parse_header(&response.body).unwrap();
    let epoch_key = keys["bmks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|pair| pair[0].as_u64() == Some(u64::from(header.key_epoch)))
        .unwrap();
    let key: [u8; 32] = std::array::from_fn(|i| epoch_key[1][i].as_u64().unwrap() as u8);
    envelope::open(
        &key,
        &ObjectContext {
            account_id: bytes(keys, "account_id"),
            keyset_id: bytes(keys, "keyset_id"),
            object_id: id,
            object_type: header.object_type,
            key_epoch: header.key_epoch,
            encoding: header.encoding,
        },
        &response.body,
    )
    .unwrap()
}

fn session_fixture_state(
    client: &engram_worker_harness::WorkerClient,
    keys: &Value,
    session: [u8; 16],
) -> (
    engram_core::cloud::token::TokenBody,
    engram_core::commit::SessionCommit,
    Vec<(
        engram_core::commit::ObjRef,
        engram_core::commit::SessionIndex,
    )>,
) {
    use engram_core::{
        cloud::token::SignedToken,
        commit::{SessionIndex, SessionIndexLevel as Level, SignedSessionCommit},
    };
    let status = client
        .post_v2(
            bytes(keys, "account_id"),
            "session",
            &json!({"operation": "lease_read", "session_ref": session}),
            V2Credential::WorkerToken,
        )
        .unwrap()
        .json()
        .unwrap();
    let token_id = fixed_hex(status["currentObjectId"].as_str().unwrap());
    let token = SignedToken::decode_plaintext(&session_fixture_open(client, keys, token_id))
        .unwrap()
        .body;
    let reference = token.folded_commit.as_ref().unwrap();
    let commit = SignedSessionCommit::decode_plaintext(&session_fixture_open(
        client,
        keys,
        reference.object_id,
    ))
    .unwrap();
    assert_eq!(commit.commit_hash().unwrap(), reference.commit_hash);
    let mut indexes = Vec::new();
    for reference in commit
        .body
        .closed_super_indexes
        .iter()
        .chain(commit.body.open_super_index.iter())
        .chain(commit.body.open_leaf.iter())
    {
        let index =
            SessionIndex::decode(&session_fixture_open(client, keys, reference.object_id)).unwrap();
        if index.level == Level::Super {
            for child in &index.entries {
                indexes.push((
                    child.obj.clone(),
                    SessionIndex::decode(&session_fixture_open(client, keys, child.obj.object_id))
                        .unwrap(),
                ));
            }
        }
        indexes.push((reference.clone(), index));
    }
    (token, commit.body, indexes)
}

fn session_fixture_sealed_slab_size(size: usize) -> u64 {
    use engram_core::envelope::{self, Encoding, ObjectContext, ObjectType};
    envelope::seal(
        &[0; 32],
        &ObjectContext {
            account_id: [0; 16],
            keyset_id: [0; 16],
            object_id: [0; 16],
            object_type: ObjectType::Slab,
            key_epoch: 0,
            encoding: Encoding::Raw,
        },
        &[0; 24],
        &vec![0; size],
    )
    .unwrap()
    .len() as u64
}

/// Checks that a fold claimed its objects as one claim set, given every
/// `session_claim_batch` body the proxy saw while the fold ran and the ids of
/// the objects the fold PUT.
///
/// The fold sends one claim batch covering all of its uploads. Further batches
/// can still appear in that window, and they are correct as long as they repeat
/// the very same claims:
/// - a resend of the identical body after a lost reply or a 502/504
///   (`session_claim_batch` is replayable, see `session_operation_replays` in
///   engram-module/src/cloud.rs);
/// - the fold claiming its batch again for a fresh receipt when an upload could
///   outlast the current one (`put_session_fold_batch`);
/// - the lease renewal timer's claim refresh (`refresh_writer_claims` in
///   engram-module/src/main.rs), which renews the claims of every journaled,
///   unsettled fold publication after uploads finish. The durable pending plan
///   excludes its objects from ordinary refresh: the fold renews its upload
///   permission in plan order during PUTs, and only recorded, accepted claims
///   allow an ordered renewal while token publication is pending. After token
///   confirmation, ordinary object-id ordering applies until the server
///   transfers the claims to session roots.
///
/// All of these change at most each claim's expiry and the order of the claims.
/// A fold that split its objects across batches would instead show two
/// different claim sets, which is what this check refuses.
fn assert_session_fold_claims_once(batches: &[&Value], puts: &BTreeSet<String>) {
    // A claim without its expiry: the binding a resend or renewal must repeat.
    let claim_set = |body: &Value| -> BTreeSet<String> {
        body["claims"]
            .as_array()
            .expect("claim batch carries a claims array")
            .iter()
            .map(|claim| {
                let mut binding = claim.clone();
                binding
                    .as_object_mut()
                    .expect("claim is an object")
                    .remove("claim_expiry")
                    .expect("claim carries an expiry");
                binding.to_string()
            })
            .collect()
    };
    let sets: BTreeSet<_> = batches.iter().map(|body| claim_set(body)).collect();
    assert_eq!(
        sets.len(),
        1,
        "fold claims all objects in one claim set, not split across batches: {batches:#?}"
    );
    let claimed: BTreeSet<String> = batches[0]["claims"]
        .as_array()
        .unwrap()
        .iter()
        .map(|claim| {
            claim["object_id"]
                .as_str()
                .expect("hex object id")
                .to_owned()
        })
        .collect();
    assert_eq!(
        &claimed, puts,
        "the fold's one claim set covers exactly the objects it uploads"
    );
    let resends = batches[1..]
        .iter()
        .filter(|body| **body == batches[0])
        .count();
    eprintln!(
        "fold claim batches: {} sent, one claim set, {resends} identical resend(s), {} renewal(s) of the same claims",
        batches.len(),
        batches.len() - 1 - resends
    );
}

fn assert_session_fold_transfer(
    requests: &[ProxiedRequest],
    old: &engram_core::commit::SessionCommit,
    state: &engram_core::commit::SessionCommit,
    tails: &[engram_core::commit::ObjRef],
    old_indexes: &[(
        engram_core::commit::ObjRef,
        engram_core::commit::SessionIndex,
    )],
    indexes: &[(
        engram_core::commit::ObjRef,
        engram_core::commit::SessionIndex,
    )],
) {
    use engram_core::commit::SessionIndexChildKind as Kind;
    let slab_refs: Vec<_> = old_indexes
        .iter()
        .chain(indexes)
        .flat_map(|(_, index)| &index.entries)
        .filter(|entry| entry.kind == Kind::Slab)
        .map(|entry| &entry.obj)
        .chain(old.open_slab.iter())
        .chain(state.open_slab.iter())
        .chain(tails.iter())
        .collect();
    let slabs: BTreeSet<_> = slab_refs.iter().map(|r| hex(&r.object_id)).collect();
    let puts: BTreeSet<_> = requests
        .iter()
        .filter(|r| r.method == "PUT")
        .map(|r| r.path.trim_start_matches("/o/").to_owned())
        .collect();
    let new_full: std::collections::BTreeMap<_, _> = indexes
        .iter()
        .flat_map(|(_, i)| &i.entries)
        .filter(|e| e.kind == Kind::Slab && puts.contains(&hex(&e.obj.object_id)))
        .map(|e| (hex(&e.obj.object_id), &e.obj))
        .collect();
    let allowance = new_full
        .values()
        .map(|r| session_fixture_sealed_slab_size(r.raw_len as usize))
        .sum::<u64>()
        + session_fixture_sealed_slab_size(3 * 1024 * 1024);
    let written_indexes: Vec<_> = indexes
        .iter()
        .filter(|(r, _)| puts.contains(&hex(&r.object_id)))
        .collect();
    assert!(written_indexes.len() <= 2);
    let rows = written_indexes
        .iter()
        .map(|(_, i)| i.entries.len() as u64 * 17)
        .sum::<u64>();
    let mut metadata = rows;
    let mut slab_put = 0;
    let mut control = 0;
    let mut chunks = 0;
    let mut claim_batches: Vec<&Value> = Vec::new();
    let mut commit_download = 0;
    let mut index_download = 0;
    for request in requests {
        if request
            .json_body
            .as_ref()
            .is_some_and(|body| body["operation"] == "lease_renew")
        {
            continue;
        }
        assert!(
            !request.refused && request.fault.is_none(),
            "unexpected recovery: {request:?}"
        );
        assert!(
            request.response_body_bytes.is_some(),
            "unfinished request: {request:?}"
        );
        let id = request.path.trim_start_matches("/o/");
        if request.method == "PUT" {
            if slabs.contains(id) {
                slab_put += request.request_body_bytes;
            } else {
                metadata += request.request_body_bytes;
            }
        } else if request.method == "GET" && request.path.starts_with("/o/") {
            assert!(
                !slabs.contains(id),
                "fold downloaded slab payload: {request:?}"
            );
            assert!(
                !puts.contains(id),
                "fold read back an object it wrote: {request:?}"
            );
            if old_indexes.iter().any(|(r, _)| hex(&r.object_id) == id) {
                index_download += request.response_body_bytes.unwrap();
            } else {
                commit_download += request.response_body_bytes.unwrap();
            }
        } else if request.path.ends_with("/chunk") {
            chunks += request.request_body_bytes;
        } else if !request
            .json_body
            .as_ref()
            .is_some_and(|b| b["operation"] == "lease_renew")
        {
            control += request.request_body_bytes;
            if let Some(body) = request
                .json_body
                .as_ref()
                .filter(|b| b["operation"] == "session_claim_batch")
            {
                claim_batches.push(body);
            }
        }
    }
    assert_eq!(
        chunks, rows,
        "membership row encoding is exactly 17 bytes per child"
    );
    assert_session_fold_claims_once(&claim_batches, &puts);
    assert!(
        slab_put <= allowance,
        "slab upload {slab_put} > sealed allowance {allowance}"
    );
    assert!(metadata <= 196_608, "metadata {metadata}");
    assert!(
        control <= 65_536 + 512 * (new_full.len() + usize::from(state.open_slab.is_some())) as u64,
        "control {control}"
    );
    assert!(
        commit_download <= 65_536,
        "commit download {commit_download}"
    );
    assert!(
        index_download <= 131_072,
        "open index download {index_download}"
    );
    eprintln!("fixed-cap fold: {slab_put} slab PUT, {metadata} metadata, {control} control, zero slab GET");
}

#[test]
fn session_first_copy_large_backlog_claims_only_slabs_real_worker() {
    if crate::support::run_as_ckdev_test() {
        return;
    }
    session_first_copy_backlogs(&[16 * 1024 * 1024]);
}

#[test]
fn session_first_copy_small_backlog_keeps_tails_real_worker() {
    if crate::support::run_as_ckdev_test() {
        return;
    }
    // Check both sides of the threshold so a writer that always uses tails
    // cannot pass the small-backlog compatibility check on its own.
    session_first_copy_backlogs(&[256 * 1024, 4 * 1024 * 1024]);
}

fn is_session_tail_claim(claim: &engram_core::cloud::rows::SessionClaimWire) -> bool {
    // Tails and folded record slabs share the Slab envelope type. The writer
    // gives tails a separate identity domain, so count those claims even when
    // a later fold has removed every tail from the published token.
    let provenance = &claim.session_provenance;
    let mut material = b"engram/v1/tail".to_vec();
    material.extend(provenance.session_ref);
    for value in [
        provenance.claim_seq,
        provenance.first_seq,
        provenance.last_seq,
    ] {
        material.extend(value.to_le_bytes());
    }
    let digest = blake3::hash(&material);
    let id = &digest.as_bytes()[..16];
    claim.object_id == id
}

fn session_first_copy_backlogs(sizes: &[usize]) {
    let _kdf_slot = crate::support::kdf();
    let _serial = serial();
    let Some(wrangler) = required_runtime() else {
        return;
    };
    let worker = WorkerHarness::start(wrangler, &[]).unwrap();
    let account = [0xDC; 16];
    let mut client = worker.client_for_account(account).unwrap();
    let jwt = client.account_jwt().to_owned();
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let url = proxy.url();
    tokio::runtime::Builder::new_multi_thread().enable_all().worker_threads(2).build().unwrap().block_on(async {
        let (daemon, _module, mut stream, route, _log) = open_engram_route_with_storage_logged().await;
        let (_, keys) = enroll_and_publish_for_old_plan_sessions(&worker, &mut stream, route, &daemon.temp_dir, &url, &jwt).await;
        for (case, &size) in sizes.iter().enumerate() {
            let id = [0xA0 + case as u8; 16];
            let params = json!({"sessionRef": hex(&id), "workerUrl": url, "accountJwt": jwt});
            rpc(&mut stream, route, 40, "session.register", params.clone()).await;
            let mut expected = Vec::new();
            let mut offset = 0usize;
            // Admit before acquiring a lease: all bytes must be durable locally
            // before the first writer pass, rather than trickling into tails.
            while offset < size {
                let raw = packed_fixture_bytes((size - offset).min(700_000), offset as u64 + 1);
                let encoded = hex(&raw);
                let label = format!("copy-{}", expected.len() / 2);
                let stream_offset = (expected.len() % 2) * 700_000;
                let admitted = rpc(&mut stream, route, 100 + expected.len() as u64, "session.admit", json!({"sessionRef": hex(&id), "stream": label, "fromOffset": stream_offset, "walBytes": encoded})).await;
                offset += raw.len();
                assert_eq!(admitted["result"]["durableOffset"], stream_offset + raw.len());
                expected.push(json!({"stream": label, "offset": stream_offset, "walBytes": encoded}));
            }
            proxy.take_requests();
            let mut take = params.clone(); take["confirm"] = true.into();
            let taken = rpc(&mut stream, route, 200, "session.force_take", take).await;
            assert_eq!(taken["result"]["leaseState"], "active", "{taken}");
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(90);
            loop {
                let progress = rpc(&mut stream, route, 201, "session.admit", params.clone()).await;
                assert!(progress["result"]["writerUpload"]["error"].is_null(), "{progress}");
                if progress["result"]["classification"]["cloudDurable"] == true { break; }
                assert!(tokio::time::Instant::now() < deadline, "first copy never became durable: {progress}");
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
            let requests = proxy.take_requests();
            let claims: Vec<engram_core::cloud::rows::SessionClaimWire> = requests.iter().filter_map(|request| request.json_body.as_ref())
                .filter(|body| body["operation"] == "session_claim_batch")
                .flat_map(|body| body["claims"].as_array().unwrap()).map(|claim| serde_json::from_value(claim.clone()).unwrap()).collect();
            assert!(requests.iter().any(|request| request.json_body.as_ref().is_some_and(|body| body["operation"] == "session_claim_batch"))
                && !requests.iter().any(|request| request.json_body.as_ref().and_then(|body| body["operation"].as_str()).is_some_and(|op| op.starts_with("v3."))),
                "the session phase must use v2 claims, never v3 lease or session operations");
            let tails = claims.iter().filter(|claim| is_session_tail_claim(claim)).count();
            let slabs = claims.iter().filter(|claim| claim.object_type == engram_core::envelope::ObjectType::Slab as u8 && claim.session_provenance.first_seq > 0).count();
            if size >= 4 * 1024 * 1024 {
                assert_eq!(tails, 0, "large first copy must not claim tails");
                assert!(slabs > 0, "large first copy must claim at least one record slab");
                tokio::task::block_in_place(|| {
                    client.mint_worker_token(account, &SigningKey::from_bytes(&bytes(&keys, "device_seed")), bytes(&keys, "control_head"), keys["account_generation"].as_u64().unwrap() as u32).unwrap();
                    let (token, state, indexes) = session_fixture_state(&client, &keys, id);
                    assert!(token.tails.is_empty());
                    assert_eq!(state.folded_seq, expected.len() as u64);
                    assert!(state.open_slab.is_some());
                    let slab_ids: BTreeSet<_> = indexes.iter().flat_map(|(_, index)| &index.entries)
                        .filter(|entry| entry.kind == engram_core::commit::SessionIndexChildKind::Slab)
                        .map(|entry| entry.obj.object_id).chain(state.open_slab.iter().map(|reference| reference.object_id)).collect();
                    let claimed_ids: BTreeSet<_> = claims.iter().filter(|claim| claim.session_provenance.first_seq > 0)
                        .map(|claim| claim.object_id).collect();
                    assert_eq!(claimed_ids, slab_ids, "every claimed record object must be a final slab, with no superseded tails");
                });
            } else {
                assert!(tails > 0, "small first copy must still claim tails");
            }
            assert_eq!(requests.iter().filter(|request| request.json_body.as_ref().is_some_and(|body| body["operation"] == "token_head_cas")).count(), 1, "first copy needs one CAS");
            // Read each complete stream, keeping its hex-encoded response under
            // the daemon's 4 MiB frame cap while checking the entire backlog.
            let mut read_bytes = 0usize;
            for records in expected.chunks(2) {
                let mut read_params = params.clone();
                read_params["stream"] = records[0]["stream"].clone();
                let read = rpc(&mut stream, route, 202, "session.read", read_params).await;
                let returned = read["result"]["records"].as_array().unwrap();
                assert!(!returned.is_empty());
                assert_eq!(returned, records, "cloud replay must return every first-copy byte exactly");
                read_bytes += returned.iter().map(|record| record["walBytes"].as_str().unwrap().len() / 2).sum::<usize>();
            }
            assert_eq!(read_bytes, size);
        }
    });
}

#[test]
#[ignore = "scale proof: delta-bounded transfer after cumulative 64 MiB and 256 MiB WAL histories"]
fn session_full_wal_64_and_256_mib_fold_transfer_is_delta_bounded_real_worker() {
    session_full_wal_fold_transfer(&[64, 256]);
}

#[test]
fn session_full_wal_fold_transfer_is_delta_bounded_real_worker() {
    // Four MiB crosses the production 3 MiB slab budget: a covering fold
    // leaves a closed slab that a small-delta fold must neither fetch nor copy.
    session_full_wal_fold_transfer(&[4]);
}

fn session_full_wal_fold_transfer(baseline_mib: &[u64]) {
    if crate::support::run_as_ckdev_test() {
        return;
    }
    let _kdf_slot = crate::support::kdf();
    let _serial = serial();
    let Some(wrangler) = required_runtime() else {
        return;
    };
    let worker = WorkerHarness::start(wrangler, &[]).unwrap();
    let account = [0xDB; 16];
    let mut client = worker.client_for_account(account).unwrap();
    let jwt = client.account_jwt().to_owned();
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let url = proxy.url();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();
    runtime.block_on(async {
        let (a, _module, mut stream, route, _log) = open_engram_route_with_storage_logged().await;
        let (_code, keys) = enroll_and_publish_for_old_plan_sessions(&worker, &mut stream, route, &a.temp_dir, &url, &jwt).await;
        // The independent renewal timer reads the persisted cloud target, just
        // as a long-lived shipped module does, while the fixture admits its WAL.
        let config_dir = a.temp_dir.join("config/cortexkit");
        std::fs::create_dir_all(&config_dir).unwrap();
        let jwt_path = config_dir.join("account.jwt"); std::fs::write(&jwt_path, &jwt).unwrap();
        std::fs::write(config_dir.join("engram.jsonc"), serde_json::to_vec(&json!({"workerUrl": url.replace("127.0.0.1", "localhost"), "jwtPath": jwt_path})).unwrap()).unwrap();
        let id = [0x74; 16]; let params = json!({"sessionRef": hex(&id), "workerUrl": url, "accountJwt": jwt});
        rpc(&mut stream, route, 40, "session.register", params.clone()).await;
        let mut take = params.clone(); take["confirm"] = true.into();
        rpc(&mut stream, route, 41, "session.force_take", take.clone()).await;
        let mut offset = 0u64; let mut seq = 0u64;
        for (leg, &mib) in baseline_mib.iter().enumerate() {
            while offset < mib * 1024 * 1024 {
                let raw = packed_fixture_bytes(700_000, seq + 1); seq += 1;
                let mut admit = params.clone(); admit["stream"] = "host".into(); admit["fromOffset"] = offset.into(); admit["walBytes"] = hex(&raw).into();
                let admitted = rpc(&mut stream, route, 100 + seq, "session.admit", admit).await;
                assert!(admitted["result"]["writerUpload"]["error"].is_null(), "{admitted}"); offset += raw.len() as u64;
                assert_eq!(admitted["result"]["durableOffset"], offset);
            }
            tokio::task::block_in_place(|| client.mint_worker_token(account, &SigningKey::from_bytes(&bytes(&keys, "device_seed")), bytes(&keys, "control_head"), keys["account_generation"].as_u64().unwrap() as u32).unwrap());
            // Empty admissions exercise the production barrier-count fold
            // trigger without releasing/reacquiring the lease and replaying the
            // large baseline. Takeover itself is covered by the scale fixture.
            let mut baseline_folded = false;
            for barrier in 0..192u64 {
                let progress = rpc(&mut stream, route, 1000 + seq + barrier, "session.admit", params.clone()).await;
                assert!(progress["result"]["writerUpload"]["error"].is_null(), "{progress}");
                if barrier % 16 == 15 {
                    let (token, _, _) = tokio::task::block_in_place(|| session_fixture_state(&client, &keys, id));
                    if token.last_seq == seq && token.tails.is_empty() { baseline_folded = true; break; }
                }
            }
            assert!(baseline_folded, "barrier trigger must cover the complete baseline before measuring a small delta");
            let (old_token, old, old_indexes) = tokio::task::block_in_place(|| session_fixture_state(&client, &keys, id));
            assert!(old_indexes.iter().flat_map(|(_, index)| &index.entries).any(|entry| entry.kind == engram_core::commit::SessionIndexChildKind::Slab), "baseline must include a closed slab outside the small delta");
            let mut delta = params.clone(); delta["stream"] = "host".into(); delta["fromOffset"] = offset.into(); delta["walBytes"] = hex(&packed_fixture_bytes(100_000, seq + 999)).into(); seq += 1; offset += 100_000;
            let admitted = rpc(&mut stream, route, 3000 + seq, "session.admit", delta).await;
            assert!(admitted["result"]["writerUpload"]["error"].is_null(), "{admitted}");
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
            loop {
                let progress = rpc(&mut stream, route, 3500 + seq, "session.admit", params.clone()).await;
                assert!(progress["result"]["writerUpload"]["error"].is_null(), "{progress}");
                if progress["result"]["classification"]["cloudDurable"] == true { break; }
                assert_ne!(progress["result"]["writerUpload"]["leaseState"], "local_only", "delta requires an unexpired lease: {progress}");
                assert!(tokio::time::Instant::now() < deadline, "delta checkpoint not durable: {progress}");
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
            // Completed tail upload must not prune the retained open slab or
            // the suffix waiting for a covering fold.
            let db = rusqlite::Connection::open(a.temp_dir.join("data/cortexkit/engram/store.db")).unwrap();
            let count: u64 = db.query_row("SELECT COUNT(*) FROM session_wal_records WHERE session_ref=?1 AND seq>=?2 AND seq<=?3", rusqlite::params![id.as_slice(), old.retention_floor, seq], |r| r.get(0)).unwrap();
            assert_eq!(count, seq - old.retention_floor + 1, "full WAL must retain the open slab and (F,L] after upload");
            let (input_token, _, _) = tokio::task::block_in_place(|| session_fixture_state(&client, &keys, id));
            assert_eq!(input_token.last_seq, seq, "fold input ends at the published tail's L");
            proxy.take_requests();
            let handed = rpc(&mut stream, route, 4000 + seq, "session.handoff", params.clone()).await;
            assert_eq!(handed["result"]["leaseState"], "inactive");
            let mut requests = proxy.take_requests();
            let cas = requests.iter().position(|r| r.json_body.as_ref().is_some_and(|b| b["operation"] == "token_head_cas")).expect("fold CAS must execute");
            let confirmed = requests.iter().enumerate().skip(cas + 1).find(|(_, r)| r.json_body.as_ref().is_some_and(|b| b["operation"] == "lease_read")).map(|(at, _)| at).expect("publication is confirmed by lease readback");
            // Handoff subsequently reads the new token to check coverage and
            // releases the lease. That is after the fold attempt's confirmation,
            // not post-PUT verification by the fold upload path.
            requests.truncate(confirmed + 1);
            let fold_start = requests.iter().position(|r| r.method == "GET" && r.path == format!("/o/{}", hex(&old_token.folded_commit.as_ref().unwrap().object_id))).expect("planner reads the old commit before issuing any fold claim");
            // Renewal may refresh pre-existing claims before planning begins.
            // Measure the attempt from its first planner read, after that cycle.
            requests.drain(..fold_start);
            let (token, state, indexes) = tokio::task::block_in_place(|| session_fixture_state(&client, &keys, id));
            assert_eq!(token.last_seq, seq); assert!(token.tails.is_empty());
            assert_session_fold_transfer(&requests, &old, &state, &input_token.tails, &old_indexes, &indexes);
            let covered: u64 = db.query_row("SELECT covered_through FROM writer_fold_watermarks WHERE session_ref=?1", rusqlite::params![id.as_slice()], |r| r.get(0)).unwrap(); assert_eq!(covered, seq);
            if leg + 1 < baseline_mib.len() { rpc(&mut stream, route, 5000 + seq, "session.force_take", take.clone()).await; }
        }
    });
}

#[test]
fn session_claim_entry_maximum_fields_fit_the_512_byte_allowance() {
    let _kdf_slot = crate::support::kdf();
    use engram_core::cloud::rows::{SessionClaimProvenanceWire, SessionClaimWire};
    let claim = SessionClaimWire {
        object_id: [255; 16],
        object_type: u8::MAX,
        wire_len: u64::MAX,
        wire_b3: [255; 32],
        session_provenance: SessionClaimProvenanceWire {
            session_ref: [255; 16],
            claim_seq: u64::MAX,
            first_seq: u64::MAX,
            last_seq: u64::MAX,
            account_generation: u64::MAX,
            key_epoch: u64::MAX,
        },
        claim_expiry: u64::MAX,
    };
    let encoded = serde_json::to_vec(&claim).unwrap();
    assert!(
        encoded.len() <= 512,
        "maximum claim entry is {} bytes",
        encoded.len()
    );
}

// The regular management fixtures launch modules without a supervisor. This
// variant adds supervisor-issued launch nonces to authenticate module callers
// opening the session-door route, while reusing daemon storage and recovery.
async fn open_supervised_engram_for_door() -> (
    support::TestDaemon,
    subc_daemon::SupervisedModule,
    tokio::net::TcpStream,
    (u16, u32),
    subc_daemon::SupervisorHandle,
) {
    let handle = subc_daemon::SupervisorHandle::new();
    let daemon = support::start_daemon_with_storage_and_supervisor(handle.clone()).await;
    let (module, stream, route) = start_supervised_door(&daemon, &handle).await;
    (daemon, module, stream, route, handle)
}

async fn start_supervised_door(
    daemon: &support::TestDaemon,
    handle: &subc_daemon::SupervisorHandle,
) -> (
    subc_daemon::SupervisedModule,
    tokio::net::TcpStream,
    (u16, u32),
) {
    let module = crate::support::test_supervisor(
        daemon.registry.clone(),
        subc_daemon::RestartPolicy::new(0, std::time::Duration::from_millis(50)),
    )
    .with_handle(handle.clone())
    .with_forwarding(daemon.forwarding())
    .with_connection_file_path(&daemon.connection_file_path)
    .spawn(subc_daemon::ModuleSpec {
        module_id: MODULE_ID.into(),
        program: cortexkit_test_support::ckdev_binary(env!("CARGO_BIN_EXE_ck-engram")),
        args: vec![
            "--subc".into(),
            daemon.connection_file_path.display().to_string(),
        ],
        env: vec![(
            "XDG_CONFIG_HOME".into(),
            daemon.temp_dir.join("config").display().to_string(),
        )],
        reserved: true,
        reserved_prefixes: vec![],
        protocol: Default::default(),
        overlap: Default::default(),
    })
    .unwrap();
    support::wait_for_registration(
        &daemon.registry,
        MODULE_ID,
        std::time::Duration::from_secs(60),
    )
    .await;
    let mut stream = support::connect_consumer(&daemon.connection_file_path).await;
    let route = support::route_open(&mut stream, 1).await;
    (module, stream, route)
}

#[tokio::test]
#[ignore = "supervised participant subprocess used by session_door_two_principals_replay_and_cache_from_real_worker"]
async fn session_door_participant_child() {
    use subc_protocol::{
        manifest::ModuleManifest, Flags, Frame, ModuleHelloBody, Priority, PROTOCOL_VERSION,
    };
    use subc_transport::{read_frame, write_frame};
    let nonce = subc_os::launch_nonce::launch_nonce().unwrap().unwrap();
    let id = std::env::var("DOOR_PARTICIPANT_ID").unwrap();
    let path = std::path::PathBuf::from(std::env::var("DOOR_CONNECTION").unwrap());
    let mut connection = support::connect_consumer(&path).await;
    let manifest = ModuleManifest::builder(&id, "0.1.0")
        .protocol_ver(PROTOCOL_VERSION)
        .build();
    let hello = ModuleHelloBody {
        manifest,
        protocol_ver: PROTOCOL_VERSION,
        control_ops: None,
        launch_nonce: Some(nonce.value().into()),
    };
    write_frame(
        &mut connection,
        &Frame::build(
            FrameType::Hello,
            Flags::new(false, Priority::Passive, false),
            0,
            0,
            1,
            serde_json::to_vec(&hello).unwrap(),
        )
        .unwrap(),
    )
    .await
    .unwrap();
    assert_eq!(
        read_frame(&mut connection)
            .await
            .unwrap()
            .unwrap()
            .header
            .ty,
        FrameType::HelloAck
    );
    // A participant asked to own a scope registers it before announcing its
    // identity, so the test can open a route under that scope as soon as the
    // identity file exists.
    if let Ok(scope_ref) = std::env::var("DOOR_SCOPE_REF") {
        let sync = json!({"op":"scope.sync","generation":1,"scopes":[{"ref":scope_ref,"scope_epoch":1,"kind":"head"}]});
        write_frame(
            &mut connection,
            &Frame::build(
                FrameType::Request,
                Flags::new(false, Priority::Passive, false),
                0,
                0,
                2,
                serde_json::to_vec(&sync).unwrap(),
            )
            .unwrap(),
        )
        .await
        .unwrap();
        loop {
            let frame = read_frame(&mut connection).await.unwrap().unwrap();
            if frame.header.corr != 2 {
                continue;
            }
            assert_eq!(
                frame.header.ty,
                FrameType::Response,
                "scope.sync refused: {}",
                String::from_utf8_lossy(&frame.body)
            );
            break;
        }
    }
    std::fs::write(
        path.with_extension(format!("{id}.identity")),
        serde_json::to_vec(&json!({"kind":"module","module_id":id,"launch_nonce":nonce.value()}))
            .unwrap(),
    )
    .unwrap();
    while let Some(frame) = read_frame(&mut connection).await.unwrap() {
        let value: Value = serde_json::from_slice(&frame.body).unwrap_or(Value::Null);
        if frame.header.ty == FrameType::Request && value["op"] == "health.check" {
            let body = json!({"status":"healthy"});
            write_frame(
                &mut connection,
                &Frame::build(
                    FrameType::Response,
                    frame.header.flags,
                    0,
                    0,
                    frame.header.corr,
                    serde_json::to_vec(&body).unwrap(),
                )
                .unwrap(),
            )
            .await
            .unwrap();
        }
    }
}

async fn open_door_participant(
    daemon: &support::TestDaemon,
    handle: &subc_daemon::SupervisorHandle,
    id: &str,
) -> (
    subc_daemon::SupervisedModule,
    tokio::net::TcpStream,
    (u16, u32),
) {
    let (child, identity) = spawn_participant(daemon, handle, id, None).await;
    let mut stream = support::connect_consumer(&daemon.connection_file_path).await;
    let route = open_door_route(&mut stream, Some(identity)).await;
    (child, stream, route)
}

/// Launch a supervised participant module `id` and wait until it has
/// registered. With `scope_ref`, the participant first registers that scope
/// (epoch 1) as its owner. Returns the child and the consumer identity a
/// route opened on its behalf presents.
async fn spawn_participant(
    daemon: &support::TestDaemon,
    handle: &subc_daemon::SupervisorHandle,
    id: &str,
    scope_ref: Option<&str>,
) -> (subc_daemon::SupervisedModule, Value) {
    let mut env = vec![
        (
            "DOOR_CONNECTION".into(),
            daemon.connection_file_path.display().to_string(),
        ),
        ("DOOR_PARTICIPANT_ID".into(), id.into()),
    ];
    if let Some(scope_ref) = scope_ref {
        env.push(("DOOR_SCOPE_REF".into(), scope_ref.into()));
    }
    let child = crate::support::test_supervisor(
        daemon.registry.clone(),
        subc_daemon::RestartPolicy::new(0, std::time::Duration::from_millis(50)),
    )
    .with_handle(handle.clone())
    .with_connection_file_path(&daemon.connection_file_path)
    .spawn(subc_daemon::ModuleSpec {
        module_id: id.into(),
        program: "/bin/sh".into(),
        args: vec![
            "-c".into(),
            format!(
                "exec '{}' --exact cloud_v2::session_door_participant_child --ignored --nocapture",
                std::env::current_exe().unwrap().display()
            ),
        ],
        env,
        reserved: true,
        reserved_prefixes: vec![],
        protocol: Default::default(),
        overlap: Default::default(),
    })
    .unwrap();
    let identity_path = daemon
        .connection_file_path
        .with_extension(format!("{id}.identity"));
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(60);
    while !identity_path.exists() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "participant {id} never registered"
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let identity: Value = serde_json::from_slice(&std::fs::read(identity_path).unwrap()).unwrap();
    (child, identity)
}

async fn open_door_route(
    stream: &mut tokio::net::TcpStream,
    consumer: Option<Value>,
) -> (u16, u32) {
    open_service_route(stream, consumer, "session-door", None).await
}

/// Open a route to engram's internal service `service`, as `consumer` (none
/// for a direct caller) and, with `scope`, under that scope selector.
async fn open_service_route(
    stream: &mut tokio::net::TcpStream,
    consumer: Option<Value>,
    service: &str,
    scope: Option<Value>,
) -> (u16, u32) {
    let mut request = json!({"op":"route.open","target":{"kind":"internal_service","module_id":MODULE_ID,"service_id":service},"identity":subc_protocol::BindIdentity::new("door-test","session-1")});
    if let Some(consumer) = consumer {
        request["consumer_identity"] = consumer;
    }
    if let Some(scope) = scope {
        request["scope"] = scope;
    }
    let frame = control_rpc(stream, 1, request).await;
    assert_eq!(
        frame.header.ty,
        FrameType::Response,
        "{}",
        String::from_utf8_lossy(&frame.body)
    );
    let body: Value = serde_json::from_slice(&frame.body).unwrap();
    (
        body["route_channel"].as_u64().unwrap() as u16,
        body["route_epoch"].as_u64().unwrap() as u32,
    )
}

fn configure_door_cloud(daemon: &support::TestDaemon, url: &str, jwt: &str) {
    let dir = daemon.temp_dir.join("config/cortexkit");
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("account.jwt");
    std::fs::write(&path, jwt).unwrap();
    std::fs::write(
        dir.join("engram.jsonc"),
        serde_json::to_vec(
            &json!({"workerUrl":url.replace("127.0.0.1","localhost"),"jwtPath":path}),
        )
        .unwrap(),
    )
    .unwrap();
}

#[test]
fn session_door_digest_daemon_dispatch_refuses_a_direct_caller() {
    if crate::support::run_as_ckdev_test() {
        return;
    }
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap()
        .block_on(async {
            let (daemon, module, operator, _, handle) = open_supervised_engram_for_door().await;
            let mut direct = support::connect_consumer(&daemon.connection_file_path).await;
            let route = open_door_route(&mut direct, None).await;
            let error = rpc_error(
                &mut direct,
                route,
                2,
                "session.digest",
                json!({"sessionRef":"00".repeat(16)}),
            )
            .await;
            assert_eq!(error["code"], "caller_forbidden");
            // Authorization rejects direct callers before method lookup. An
            // attested caller also exercises registration and method dispatch.
            let (mc, mut stream, route) = open_door_participant(&daemon, &handle, "mc").await;
            let reply = rpc(
                &mut stream,
                route,
                3,
                "session.digest",
                json!({"sessionRef":"00".repeat(16)}),
            )
            .await;
            assert_eq!(reply["result"]["end"], 0);
            assert_eq!(
                reply["result"]["digest"],
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
            );
            drop(stream);
            drop(mc);
            drop(direct);
            drop(operator);
            drop(module);
            drop(daemon);
        });
}

#[test]
fn session_door_two_principals_replay_and_cache_from_real_worker() {
    if crate::support::run_as_ckdev_test() {
        return;
    }
    let _kdf_slot = support::kdf();
    let _serial = serial();
    let Some(wrangler) = required_runtime() else {
        return;
    };
    let worker = WorkerHarness::start(wrangler, &[]).expect("start real Worker");
    let account = [0xE2; 16];
    let mut client = worker.client_for_account(account).unwrap();
    let jwt = client.account_jwt().to_owned();
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let url = proxy.url();
    tokio::runtime::Builder::new_multi_thread().enable_all().worker_threads(2).build().unwrap().block_on(async {
        let (a,a_module,mut operator,a_route,a_handle) = open_supervised_engram_for_door().await;
        let (code,a_keys) = enroll_and_publish_for_old_plan_sessions(&worker,&mut operator,a_route,&a.temp_dir,&url,&jwt).await;
        configure_door_cloud(&a,&url,&jwt);
        let (mc,mut mc_stream,mc_route) = open_door_participant(&a,&a_handle,"mc").await;
        let (broca,mut broca_stream,broca_route) = open_door_participant(&a,&a_handle,"broca").await;
        let id = hex(&[0x68;16]); let mut expected_mc = Vec::new(); let mut expected_broca = Vec::new();
        let mut direct = support::connect_consumer(&a.connection_file_path).await;
        let direct_route = open_door_route(&mut direct, None).await;
        let refused = rpc_error(&mut direct,direct_route,2,"session.admit",json!({"sessionRef":id,"fromOffset":0,"bytes":"aa"})).await;
        assert_eq!(refused["code"],"caller_forbidden");
        let operator_refusal = rpc_error(&mut operator,a_route,3,"session.admit",json!({"sessionRef":id,"stream":"reserved:mc","fromOffset":0,"walBytes":"aa"})).await;
        assert_eq!(operator_refusal["code"],"invalid_request");
        proxy.take_requests();
        let too_large = rpc_error(&mut mc_stream,mc_route,3,"session.admit",json!({"sessionRef":id,"fromOffset":0,"bytes":"aa".repeat(1_048_577)})).await;
        assert_eq!(too_large["code"],"record_too_large");
        assert_eq!(too_large["detail"]["cap"],1_048_576);
        assert!(proxy.take_requests().is_empty(),"oversized admission must precede any network call");
        for turn in 0..3u64 {
            let mut raw = vec![b'a'+turn as u8;2*1024*1024]; raw[9] = b'\n'; let last = raw.len()-1; raw[last] = b'p';
            // Keep the multi-slab fixture while each hex JSON call fits the door.
            for chunk in raw.chunks(1_048_576) {
                let reply = rpc(&mut mc_stream,mc_route,10+turn,"session.admit",json!({"sessionRef":id,"fromOffset":expected_mc.len(),"bytes":hex(chunk),"stream":"reserved:broca"})).await;
                expected_mc.extend_from_slice(chunk); assert_eq!(reply["result"]["durableOffset"],expected_mc.len());
            }
            let raw = format!("artial-line-{turn}\n").into_bytes();
            let reply = rpc(&mut broca_stream,broca_route,20+turn,"session.admit",json!({"sessionRef":id,"fromOffset":expected_broca.len(),"bytes":hex(&raw)})).await;
            expected_broca.extend(raw); assert_eq!(reply["result"]["durableOffset"],expected_broca.len());
        }
        let mismatch = rpc_error(&mut mc_stream,mc_route,30,"session.admit",json!({"sessionRef":id,"fromOffset":0,"bytes":"aa"})).await;
        assert_eq!(mismatch["code"],"offset_mismatch"); assert_eq!(mismatch["detail"]["expectedOffset"],expected_mc.len());
        let deadline = tokio::time::Instant::now()+std::time::Duration::from_secs(120);
        loop {
            let frame = route_request_with(&mut mc_stream,mc_route,31,json!({"method":"session.cover","params":{"sessionRef":id}}),CLOUD_WORK_TIMEOUT).await;
            let value: Value = serde_json::from_slice(&frame.body).unwrap();
            if value["result"]["cloudOffset"].as_u64()==Some(expected_mc.len() as u64) { break; }
            assert!(tokio::time::Instant::now()<deadline,"coverage never reached the principal end: {value}");
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        let cloud = json!({"sessionRef":id,"workerUrl":url,"accountJwt":jwt});
        let handed = rpc(&mut operator,a_route,40,"session.handoff",cloud.clone()).await;
        assert_eq!(handed["result"]["leaseState"],"inactive");
        let slab_paths: BTreeSet<String> = tokio::task::block_in_place(|| {
            client.mint_worker_token(account, &SigningKey::from_bytes(&bytes::<32>(&a_keys,"device_seed")), bytes::<32>(&a_keys,"control_head"), a_keys["account_generation"].as_u64().unwrap() as u32).unwrap();
            let (token, commit, indexes) = session_fixture_state(&client,&a_keys,[0x68;16]);
            let mut slabs: Vec<_> = token.tails.iter().map(|r|r.object_id).collect();
            slabs.extend(commit.open_slab.iter().map(|r|r.object_id));
            for (_,index) in indexes { slabs.extend(index.entries.into_iter().filter(|e|e.kind==engram_core::commit::SessionIndexChildKind::Slab).map(|e|e.obj.object_id)); }
            slabs.into_iter().map(|id|format!("/o/{}",hex(&id))).collect()
        });
        assert_eq!(slab_paths.len(),3,"the token must reference exactly three record-bearing slabs");
        let (b,b_module,mut b_operator,b_route,b_handle) = open_supervised_engram_for_door().await;
        recover_on_fresh_machine(&mut b_operator,b_route,&url,&jwt,account,&code).await;
        configure_door_cloud(&b,&url,&jwt);
        let (b_mc,mut b_mc_stream,b_mc_route) = open_door_participant(&b,&b_handle,"mc").await;
        let (b_broca,mut b_broca_stream,b_broca_route) = open_door_participant(&b,&b_handle,"broca").await;
        proxy.take_requests();
        let mut imported = Vec::new();
        while imported.len()<expected_mc.len() {
            let reply = rpc(&mut b_mc_stream,b_mc_route,50,"session.read",json!({"sessionRef":id,"fromOffset":imported.len(),"limit":777777})).await;
            let encoded = reply["result"]["bytes"].as_str().unwrap();
            imported.extend((0..encoded.len()).step_by(2).map(|at|u8::from_str_radix(&encoded[at..at+2],16).unwrap()));
            assert_eq!(reply["result"]["streamEnd"],expected_mc.len());
        }
        assert_eq!(imported,expected_mc,"chunked reads preserve bytes across mid-line record boundaries");
        let reply = rpc(&mut b_broca_stream,b_broca_route,51,"session.read",json!({"sessionRef":id,"fromOffset":0,"limit":1000})).await;
        assert_eq!(reply["result"]["bytes"],hex(&expected_broca));
        let requests = proxy.take_requests();
        let mut gets = std::collections::BTreeMap::<String,usize>::new();
        for request in requests.iter().filter(|r|r.method=="GET" && r.path.starts_with("/o/")) { *gets.entry(request.path.clone()).or_default()+=1; }
        assert!(slab_paths.iter().all(|path|gets.get(path)==Some(&1)),"all three record-bearing slabs must be fetched once: {gets:?}");
        assert!(gets.values().all(|n|*n==1),"each cached object is fetched once across chunked reads: {gets:?}");
        let cache_dir = b.temp_dir.join("data/cortexkit/engram/session-read-cache");
        assert!(std::fs::read_dir(&cache_dir).unwrap().count()>=3);
        let acquiring = rpc_error(&mut b_mc_stream,b_mc_route,60,"session.admit",json!({"sessionRef":id,"fromOffset":0,"bytes":"ff"})).await;
        assert_eq!(acquiring["code"],"lease_acquiring");
        let deadline = tokio::time::Instant::now()+std::time::Duration::from_secs(60);
        loop {
            let status = rpc(&mut b_operator,b_route,61,"session.status",cloud.clone()).await;
            if status["result"]["sessions"].as_array().unwrap().iter().any(|row|row["sessionRef"]==id && row["leaseState"]=="active") { break; }
            assert!(tokio::time::Instant::now()<deadline,"verification never activated: {status}");
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert_eq!(std::fs::read_dir(&cache_dir).unwrap().count(),0,"verification consumes cached objects into indexed WAL");
        let import_gets: Vec<_> = proxy.take_requests().into_iter().filter(|r|r.method=="GET" && gets.contains_key(&r.path)).collect();
        assert!(import_gets.is_empty(),"verification must reuse read cache instead of fetching slabs twice: {import_gets:?}");
        let continued = rpc(&mut b_mc_stream,b_mc_route,62,"session.admit",json!({"sessionRef":id,"fromOffset":expected_mc.len(),"bytes":"00ff"})).await;
        assert_eq!(continued["result"]["durableOffset"],expected_mc.len()+2);
        drop((b_mc,b_broca,b_module,mc,broca,a_module));
    });
}

/// Decode a `session.read` reply's hex `bytes`.
fn read_bytes(reply: &Value) -> Vec<u8> {
    let encoded = reply["result"]["bytes"].as_str().unwrap();
    (0..encoded.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&encoded[at..at + 2], 16).unwrap())
        .collect()
}

/// The session's holder reads its own stream back after a completed fold has
/// deleted the oldest WAL seqs from its local store. Bytes in the pruned seqs
/// come from the cloud, bytes in seqs still held come from the local WAL, and
/// a cut-bound read still checks what it serves against the manifest digest.
#[test]
fn session_door_holder_reads_back_after_fold_prunes_its_wal_from_real_worker() {
    if crate::support::run_as_ckdev_test() {
        return;
    }
    let _kdf_slot = support::kdf();
    let _serial = serial();
    let Some(wrangler) = required_runtime() else {
        return;
    };
    let worker = WorkerHarness::start(wrangler, &[]).expect("start real Worker");
    let account = [0xE6; 16];
    let mut client = worker.client_for_account(account).unwrap();
    let jwt = client.account_jwt().to_owned();
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let url = proxy.url();
    tokio::runtime::Builder::new_multi_thread().enable_all().worker_threads(2).build().unwrap().block_on(async {
        let (a,a_module,mut operator,a_route,a_handle) = open_supervised_engram_for_door().await;
        enroll_and_publish_for_old_plan_sessions(&worker,&mut operator,a_route,&a.temp_dir,&url,&jwt).await;
        configure_door_cloud(&a,&url,&jwt);
        let (mc,mut mc_stream,mc_route) = open_door_participant(&a,&a_handle,"mc").await;
        let (ent,mut cut_stream,cut_route) = open_door_participant(&a,&a_handle,"entorhinal").await;
        let session = [0x6a;16]; let id = hex(&session);
        // Eight 1 MiB admissions, one WAL seq each, pass the writer's 4 MiB
        // tail-byte fold trigger. The fold packs them into 3 MiB slabs and keeps
        // only the last, open slab's seqs locally. No two chunks share a byte
        // pattern, so a misplaced range cannot compare equal.
        const CHUNK: usize = 1_048_576;
        let mut payload = Vec::new();
        for chunk in 0..8u64 {
            let bytes: Vec<u8> = (0..CHUNK as u64).map(|at| ((at * 7 + chunk * 13) % 251) as u8).collect();
            let reply = rpc(&mut mc_stream,mc_route,10+chunk,"session.admit",json!({"sessionRef":id,"fromOffset":payload.len(),"bytes":hex(&bytes)})).await;
            payload.extend_from_slice(&bytes);
            assert_eq!(reply["result"]["durableOffset"],payload.len());
        }
        let db = rusqlite::Connection::open(a.temp_dir.join("data/cortexkit/engram/store.db")).unwrap();
        let deadline = tokio::time::Instant::now()+std::time::Duration::from_secs(180);
        let floor = loop {
            let frame = route_request_with(&mut mc_stream,mc_route,30,json!({"method":"session.cover","params":{"sessionRef":id}}),CLOUD_WORK_TIMEOUT).await;
            let value: Value = serde_json::from_slice(&frame.body).unwrap();
            let first: Option<u64> = db.query_row("SELECT MIN(seq) FROM session_wal_records WHERE session_ref=?1",rusqlite::params![session.as_slice()],|r| r.get(0)).unwrap();
            if value["result"]["cloudOffset"].as_u64()==Some(payload.len() as u64) && first.is_some_and(|seq| seq>1) { break first.unwrap(); }
            assert!(tokio::time::Instant::now()<deadline,"no completed fold pruned the holder's WAL: {value}, first held seq {first:?}");
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        };
        assert!(floor<=8,"the open slab's seqs stay local: first held seq {floor}");
        // Seq n holds offsets [(n-1) MiB, n MiB), so the local WAL starts here.
        let held_from = (floor as usize-1)*CHUNK;
        let read = |from: usize, limit: usize, cut: Option<[u8;16]>| {
            let mut params = json!({"sessionRef":id,"fromOffset":from,"limit":limit});
            if let Some(cut) = cut { params["cutId"] = json!(hex(&cut)); }
            params
        };
        // Unbound, from offset 0 to the end, in chunks that cross every seq
        // boundary including the pruned one.
        let mut replay = Vec::new();
        while replay.len()<payload.len() {
            let reply = rpc(&mut mc_stream,mc_route,40,"session.read",read(replay.len(),777777,None)).await;
            assert_eq!(reply["result"]["streamEnd"],payload.len());
            replay.extend(read_bytes(&reply));
        }
        assert!(replay==payload,"an unbound read from offset 0 after pruning returns the exact stream");
        // Partial local hold: a range inside the held seqs, and ranges that
        // straddle the pruned/held boundary, each return exactly their bytes.
        for (from,limit) in [(held_from,1000),(held_from-100,1000),(held_from-CHUNK/2,CHUNK),(0,CHUNK)] {
            let reply = rpc(&mut mc_stream,mc_route,41,"session.read",read(from,limit,None)).await;
            assert!(read_bytes(&reply)==payload[from..from+limit],"unbound read [{from}, +{limit}) after pruning below {held_from}");
            assert_eq!(reply["result"]["endOffset"],from+limit);
        }
        // A cut over the whole stream, sealed after pruning.
        let cut_id = [0x6b;16];
        let item = cut_item(session,"reserved:mc",&payload);
        rpc(&mut cut_stream,cut_route,50,"cut.seal",json!({"cutId":hex(&cut_id),"items":[item.clone()]})).await;
        await_cut(&mut cut_stream,cut_route,cut_id,"state","published").await;
        let mut replay = Vec::new();
        while replay.len()<payload.len() {
            let reply = rpc(&mut mc_stream,mc_route,51,"session.read",read(replay.len(),777777,Some(cut_id))).await;
            assert_eq!(reply["result"]["streamEnd"],payload.len());
            assert_eq!(reply["result"]["digest"],item["digest"],"cut-bound reads carry the sealed stream digest");
            replay.extend(read_bytes(&reply));
        }
        assert!(replay==payload,"a cut-bound read from offset 0 after pruning returns the exact prefix");
        let reply = rpc(&mut mc_stream,mc_route,52,"session.read",read(held_from-100,1000,Some(cut_id))).await;
        assert!(read_bytes(&reply)==payload[held_from-100..held_from+900]);
        // A validly signed manifest naming the wrong digest for the same stream:
        // whatever part of the range is still held locally, the read is refused.
        let wrong_cut = [0x6c;16];
        let mut wrong_item = item.clone(); wrong_item["digest"] = json!("00".repeat(32));
        let a_keys: Value = serde_json::from_slice(&std::fs::read(a.temp_dir.join("data/cortexkit/engram/keystore.json")).unwrap()).unwrap();
        tokio::task::block_in_place(|| {
            client.mint_worker_token(account,&SigningKey::from_bytes(&bytes::<32>(&a_keys,"device_seed")),bytes::<32>(&a_keys,"control_head"),a_keys["account_generation"].as_u64().unwrap() as u32).unwrap();
            let reply = reqwest::blocking::Client::builder().pool_max_idle_per_host(0).build().unwrap()
                .put(format!("{}/a/{}/cut/{}",worker.base_url(),hex(&account),hex(&wrong_cut)))
                .bearer_auth(client.worker_token().unwrap()).body(cut_wire(&a_keys,wrong_cut,wrong_item)).send().unwrap();
            assert_eq!(reply.status(),200);
        });
        for (from,limit) in [(0,1000),(held_from,1000),(held_from-100,1000)] {
            let error = rpc_error(&mut mc_stream,mc_route,53,"session.read",read(from,limit,Some(wrong_cut))).await;
            assert_eq!(error["code"],"unavailable","a cut-bound read must match the manifest digest after pruning: [{from}, +{limit}): {error}");
        }
        drop((mc,ent,a_module));
    });
}

fn cut_item(session: [u8; 16], stream: &str, payload: &[u8]) -> Value {
    use sha2::{Digest, Sha256};
    json!({"sessionRef":hex(&session),"stream":stream,"endOffset":payload.len(),"digest":hex(&Sha256::digest(payload))})
}
async fn await_cut(
    stream: &mut tokio::net::TcpStream,
    route: (u16, u32),
    id: [u8; 16],
    field: &str,
    wanted: &str,
) -> Value {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(180);
    let mut corr = 900;
    loop {
        let reply = rpc(stream, route, corr, "cut.status", json!({"cutId":hex(&id)})).await;
        corr += 1;
        let actual = if field == "state" {
            &reply["result"]["state"]
        } else {
            &reply["result"][field]["state"]
        };
        if actual == wanted {
            return reply["result"].clone();
        }
        assert!(
            actual != "failed" && reply["result"]["state"] != "failed",
            "cut failed instead of {wanted}: {reply}"
        );
        assert!(
            tokio::time::Instant::now() < deadline,
            "cut never reached {field}={wanted}: {reply}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}
async fn stop_supervised_door(
    daemon: &support::TestDaemon,
    module: &subc_daemon::SupervisedModule,
) {
    let pid = module.status().unwrap().pid.unwrap();
    assert!(std::process::Command::new("kill")
        .args(["-KILL", &pid.to_string()])
        .status()
        .unwrap()
        .success());
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(60);
    while daemon.registry.get_module(MODULE_ID).unwrap().is_some() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "source registration did not clear"
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
}

#[test]
fn cut_two_device_publish_takeover_move_back_and_stale_end_real_worker() {
    if crate::support::run_as_ckdev_test() {
        return;
    }
    let _kdf_slot = support::kdf();
    let _serial = serial();
    let Some(wrangler) = required_runtime() else {
        return;
    };
    let mut worker = WorkerHarness::start(wrangler, &[]).unwrap();
    let account = [0xE3; 16];
    let mut client = worker.client_for_account(account).unwrap();
    let jwt = client.account_jwt().to_owned();
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let url = proxy.url();
    tokio::runtime::Builder::new_multi_thread().enable_all().worker_threads(2).build().unwrap().block_on(async {
        let (a,a_module,mut operator,a_route,a_handle)=open_supervised_engram_for_door().await;
        let (code,a_keys)=enroll_and_publish_for_old_plan_sessions(&worker,&mut operator,a_route,&a.temp_dir,&url,&jwt).await;
        configure_door_cloud(&a,&url,&jwt);
        let (a_mc,mut a_stream,a_stream_route)=open_door_participant(&a,&a_handle,"mc").await;
        let (a_ent,mut a_cut,a_cut_route)=open_door_participant(&a,&a_handle,"entorhinal").await;
        let session=[0x71;16];let cut_id=[0x72;16];let mut payload=Vec::new();
        for turn in 0..3u8 {
            let mut record=vec![b'a'+turn;2*1024*1024];record[17]=b'\n';
            // Preserve the full cut prefix using frame-sized admission chunks.
            for chunk in record.chunks(1_048_576) {
                rpc(&mut a_stream,a_stream_route,10+turn as u64,"session.admit",json!({"sessionRef":hex(&session),"fromOffset":payload.len(),"bytes":hex(chunk)})).await;
                payload.extend_from_slice(chunk);
            }
        }
        let seal=json!({"cutId":hex(&cut_id),"items":[cut_item(session,"reserved:mc",&payload)]});
        proxy.take_requests();
        assert_eq!(rpc(&mut a_cut,a_cut_route,20,"cut.seal",seal.clone()).await["result"]["state"],"pending");
        assert!(proxy.take_requests().iter().all(|r| !(r.method=="GET" && r.path.starts_with("/o/"))),"seal must finish index digests without object reads");
        assert_eq!(rpc_error(&mut a_stream,a_stream_route,21,"session.admit",json!({"sessionRef":hex(&session),"fromOffset":payload.len(),"bytes":"ff"})).await["code"],"cut_pending_handoff");
        await_cut(&mut a_cut,a_cut_route,cut_id,"state","published").await;
        assert_eq!(rpc(&mut a_cut,a_cut_route,22,"cut.seal",seal.clone()).await["result"]["state"],"published");
        let mut changed=seal.clone();changed["items"][0]["digest"]=json!("00".repeat(32));
        assert_eq!(rpc_error(&mut a_cut,a_cut_route,23,"cut.seal",changed).await["code"],"id_reused");
        assert_eq!(rpc_error(&mut a_cut,a_cut_route,24,"cut.takeover",json!({"cutId":hex(&cut_id)})).await["code"],"invalid_request");
        let b_proxy=tokio::task::block_in_place(||RecordingProxy::start(worker.base_url()).unwrap());let b_url=b_proxy.url();
        let (b,b_module,mut b_operator,b_route,b_handle)=open_supervised_engram_for_door().await;
        let _diagnostics=CutModuleDiagnostics(vec![a_module.clone(),b_module.clone()]);
        recover_on_fresh_machine(&mut b_operator,b_route,&b_url,&jwt,account,&code).await;
        configure_door_cloud(&b,&b_url,&jwt);
        let (b_mc,mut b_stream,b_stream_route)=open_door_participant(&b,&b_handle,"mc").await;
        let (b_ent,mut b_cut,b_cut_route)=open_door_participant(&b,&b_handle,"entorhinal").await;
        let read=rpc(&mut b_cut,b_cut_route,30,"cut.read",json!({"cutId":hex(&cut_id)})).await;
        assert_eq!(read["result"]["items"],seal["items"]);assert_eq!(read["result"]["author"],hex(&bytes::<16>(&a_keys,"device_pseudonym")));
        assert_eq!(rpc(&mut b_cut,b_cut_route,31,"cut.status",json!({"cutId":hex(&cut_id)})).await["result"]["state"],"published");
        let mut replay=Vec::new();
        while replay.len()<payload.len() {
            let reply=rpc(&mut b_stream,b_stream_route,32,"session.read",json!({"sessionRef":hex(&session),"fromOffset":replay.len(),"limit":777777,"cutId":hex(&cut_id)})).await;
            let encoded=reply["result"]["bytes"].as_str().unwrap();replay.extend((0..encoded.len()).step_by(2).map(|at|u8::from_str_radix(&encoded[at..at+2],16).unwrap()));
            assert_eq!(reply["result"]["streamEnd"],payload.len());
        }
        assert_eq!(replay,payload,"cut-bound cloud reads preserve the exact prefix");
        // Killing the source preserves its unreleased lease and durable cut row.
        // The receiver must make progress without any release from the source.
        drop((operator,a_stream,a_cut));stop_supervised_door(&a,&a_module).await;
        assert_eq!(rpc(&mut b_cut,b_cut_route,40,"cut.takeover",json!({"cutId":hex(&cut_id)})).await["result"]["takeover"],"in_progress");
        await_cut(&mut b_cut,b_cut_route,cut_id,"takeover","taken").await;
        rpc(&mut b_stream,b_stream_route,41,"session.admit",json!({"sessionRef":hex(&session),"fromOffset":payload.len(),"bytes":"00ff"})).await;
        a_module.restart(Some(0)).await.unwrap();
        support::wait_for_registration(&a.registry,MODULE_ID,std::time::Duration::from_secs(60)).await;
        let mut operator=support::connect_consumer(&a.connection_file_path).await;
        let a_route=support::route_open(&mut operator,1).await;
        let identity:Value=serde_json::from_slice(&std::fs::read(a.connection_file_path.with_extension("entorhinal.identity")).unwrap()).unwrap();
        let mut a_cut=support::connect_consumer(&a.connection_file_path).await;let a_cut_route=open_door_route(&mut a_cut, Some(identity)).await;
        proxy.take_requests();
        let handoff=rpc(&mut a_cut,a_cut_route,42,"cut.handoff",json!({"cutId":hex(&cut_id)})).await;
        assert!(matches!(handoff["result"]["state"].as_str(),Some("in_progress"|"taken_over")));
        await_cut(&mut a_cut,a_cut_route,cut_id,"handoff","taken_over").await;
        let identity:Value=serde_json::from_slice(&std::fs::read(a.connection_file_path.with_extension("mc.identity")).unwrap()).unwrap();
        let mut a_stream=support::connect_consumer(&a.connection_file_path).await;let a_stream_route=open_door_route(&mut a_stream, Some(identity)).await;
        assert_eq!(rpc_error(&mut a_stream,a_stream_route,43,"session.admit",json!({"sessionRef":hex(&session),"fromOffset":payload.len(),"bytes":"ff"})).await["code"],"container_handed_off");
        assert_eq!(rpc_error(&mut a_cut,a_cut_route,44,"cut.abort",json!({"cutId":hex(&cut_id)})).await["code"],"cut_handoff_started");
        assert!(proxy.take_requests().iter().all(|r|r.method!="PUT" || r.path.contains("/cut/")),"waking source must not upload container objects after takeover");
        payload.extend([0,255]);let back=[0x73;16];
        rpc(&mut b_cut,b_cut_route,50,"cut.seal",json!({"cutId":hex(&back),"items":[cut_item(session,"reserved:mc",&payload)]})).await;
        await_cut(&mut b_cut,b_cut_route,back,"state","published").await;
        assert_eq!(rpc(&mut b_cut,b_cut_route,51,"cut.handoff",json!({"cutId":hex(&back)})).await["result"]["state"],"in_progress");
        await_cut(&mut b_cut,b_cut_route,back,"handoff","released").await;
        rpc(&mut b_operator,b_route,511,"engram.retention_set",json!({"keepGenerations":1,"workerUrl":url,"accountJwt":jwt})).await;
        let b_keys:Value=serde_json::from_slice(&std::fs::read(b.temp_dir.join("data/cortexkit/engram/keystore.json")).unwrap()).unwrap();
        tokio::task::block_in_place(|| {
            client.mint_worker_token(account,&SigningKey::from_bytes(&bytes::<32>(&b_keys,"device_seed")),bytes::<32>(&b_keys,"control_head"),b_keys["account_generation"].as_u64().unwrap() as u32).unwrap();
            let (token,commit,indexes)=session_fixture_state(&client,&b_keys,session);
            let mut slabs:BTreeSet<_>=token.tails.iter().map(|r|r.object_id).collect();
            slabs.extend(commit.open_slab.iter().map(|r|r.object_id));
            for (_,index) in indexes {slabs.extend(index.entries.into_iter().filter(|e|e.kind==engram_core::commit::SessionIndexChildKind::Slab).map(|e|e.obj.object_id));}
            assert!(!slabs.is_empty(),"deletion safety must inspect real record-bearing objects");
            let before:Vec<_>=slabs.iter().map(|id|{let reply=client.get_object(&hex(id)).unwrap();assert_eq!(reply.status,200);(*id,reply.body)}).collect();
            worker.age_account_clock(account,22*24*60*60*1000).unwrap();
            for _ in 0..3 {assert_eq!(client.post_v2(account,"test-usage",&json!({"op":"account_alarm"}),V2Credential::AccountJwt).unwrap().status,200);}
            for (id,wire) in before {
                let refused=client.post_v2(account,"reclamation",&json!({"operation":"delete_claim","object_id":id}),V2Credential::WorkerToken).unwrap();
                assert_eq!(refused.status,409,"published cut objects must not be reclaimable: {}",refused.text());
                let code=refused.json().unwrap()["code"].as_str().unwrap().to_owned();
                assert!(matches!(code.as_str(),"session_root_protected"|"session_settle_held"|"object_not_delete_candidate"|"object_protectively_referenced"),"cut protection must be structural, not merely an unexpired upload claim: {code}");
                let after=client.get_object(&hex(&id)).unwrap();assert_eq!(after.status,200);assert_eq!(after.body,wire,"published cut bytes survive retention and reclamation passes");
            }
        });
        assert_eq!(rpc(&mut a_cut,a_cut_route,52,"cut.accept",json!({"cutId":hex(&back)})).await["result"]["lifted"],json!([hex(&session)]));
        assert_eq!(rpc(&mut a_cut,a_cut_route,53,"cut.accept",json!({"cutId":hex(&back)})).await["result"]["lifted"],json!([]));
        // Acquisition imports the receiver's new prefix in the background.
        let acquire=rpc_error(&mut a_stream,a_stream_route,54,"session.admit",json!({"sessionRef":hex(&session),"fromOffset":payload.len()-2,"bytes":"aa"})).await;
        assert_eq!(acquire["code"],"lease_acquiring");
        let deadline=tokio::time::Instant::now()+std::time::Duration::from_secs(90);
        loop {
            let status=rpc(&mut operator,a_route,55,"session.status",json!({"sessionRef":hex(&session)})).await;
            if status["result"]["sessions"].as_array().unwrap().iter().any(|r|r["sessionRef"]==hex(&session) && r["leaseState"]=="active") {break}
            assert!(tokio::time::Instant::now()<deadline,"move-back acquisition did not finish: {status}");tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        assert_eq!(rpc(&mut a_stream,a_stream_route,56,"session.admit",json!({"sessionRef":hex(&session),"fromOffset":payload.len(),"bytes":"aa"})).await["result"]["durableOffset"],payload.len()+1);
        // B imports and advances stale_session's reserved:mc stream by one
        // byte, while A retains its earlier three-byte local end. A's later
        // seal must fail verification rather than publish that stale end.
        let stale_session=[0x74;16];let stale_cut=[0x75;16];let old=b"old";
        rpc(&mut a_stream,a_stream_route,60,"session.admit",json!({"sessionRef":hex(&stale_session),"fromOffset":0,"bytes":hex(old)})).await;
        rpc(&mut operator,a_route,61,"session.handoff",json!({"sessionRef":hex(&stale_session),"workerUrl":url,"accountJwt":jwt})).await;
        rpc(&mut b_cut,b_cut_route,62,"cut.read",json!({"cutId":hex(&cut_id)})).await;
        // A plain admission on B must download and verify A's cloud prefix
        // before its next record can continue at the imported stream end.
        assert_eq!(rpc_error(&mut b_stream,b_stream_route,63,"session.admit",json!({"sessionRef":hex(&stale_session),"fromOffset":0,"bytes":"ff"})).await["code"],"lease_acquiring");
        let deadline=tokio::time::Instant::now()+std::time::Duration::from_secs(90);
        loop {
            let status=rpc(&mut b_operator,b_route,64,"session.status",json!({"sessionRef":hex(&stale_session)})).await;
            if status["result"]["sessions"].as_array().unwrap().iter().any(|r|r["sessionRef"]==hex(&stale_session) && r["leaseState"]=="active") {break}
            assert!(tokio::time::Instant::now()<deadline,"stale-end fixture acquisition did not finish: {status}");tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        rpc(&mut b_stream,b_stream_route,65,"session.admit",json!({"sessionRef":hex(&stale_session),"fromOffset":old.len(),"bytes":"ff"})).await;
        rpc(&mut b_operator,b_route,66,"session.handoff",json!({"sessionRef":hex(&stale_session),"workerUrl":url,"accountJwt":jwt})).await;
        rpc(&mut a_cut,a_cut_route,67,"cut.seal",json!({"cutId":hex(&stale_cut),"items":[cut_item(stale_session,"reserved:mc",old)]})).await;
        let deadline=tokio::time::Instant::now()+std::time::Duration::from_secs(90);
        loop {
            let status=rpc(&mut a_cut,a_cut_route,68,"cut.status",json!({"cutId":hex(&stale_cut)})).await;
            if status["result"]["state"]=="failed" {assert_eq!(status["result"]["failure"]["code"],"cut_end_stale");break}
            assert!(tokio::time::Instant::now()<deadline,"seal failed to detect stale imported end: {status}");tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        assert_eq!(rpc_error(&mut b_cut,b_cut_route,69,"cut.read",json!({"cutId":hex(&stale_cut)})).await["code"],"not_found");
        // Cut reads verify the author against the identity-log roster at the
        // cut's signed control head, not today's roster. Revoking A later does
        // not change that historical roster or invalidate the sealed cut.
        let current:Value=serde_json::from_slice(&std::fs::read(a.temp_dir.join("data/cortexkit/engram/keystore.json")).unwrap()).unwrap();
        rpc(&mut b_operator,b_route,70,"engram.revoke",json!({"devicePseudonym":hex(&bytes::<16>(&current,"device_pseudonym")),"confirm":true,"workerUrl":url,"accountJwt":jwt})).await;
        assert_eq!(rpc(&mut b_cut,b_cut_route,71,"cut.read",json!({"cutId":hex(&cut_id)})).await["result"]["author"],hex(&bytes::<16>(&a_keys,"device_pseudonym")));
        drop((a_module,b_module,a_mc,a_ent,b_mc,b_ent));
    });
}

/// An agent with no sessions moves with a cut naming no items. Every step of
/// the move must work for it against the real Worker: seal and publish on A,
/// read and status on B, handoff on A, takeover and accept on B, plus retry,
/// id reuse and abort. Refusals for a cut call sent to the agent-sync
/// service and for a missing cutId must name their cause on the wire.
#[test]
fn cut_zero_item_move_two_device_real_worker() {
    if crate::support::run_as_ckdev_test() {
        return;
    }
    let _kdf_slot = support::kdf();
    let _serial = serial();
    let Some(wrangler) = required_runtime() else {
        return;
    };
    let worker = WorkerHarness::start(wrangler, &[]).unwrap();
    let account = [0xE5; 16];
    let client = worker.client_for_account(account).unwrap();
    let jwt = client.account_jwt().to_owned();
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let url = proxy.url();
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap()
        .block_on(async {
            let (a, a_module, mut operator, a_route, a_handle) =
                open_supervised_engram_for_door().await;
            let (code, a_keys) =
                enroll_and_publish_for_recovery(&mut operator, a_route, &a.temp_dir, &url, &jwt)
                    .await;
            configure_door_cloud(&a, &url, &jwt);
            let (a_ent, mut a_cut, a_cut_route) =
                open_door_participant(&a, &a_handle, "entorhinal").await;
            let cut_id = [0x91; 16];
            let cut = json!({"cutId":hex(&cut_id)});
            let seal = json!({"cutId":hex(&cut_id),"items":[]});
            // agent-sync serves no cut methods; the refusal says so by name.
            let identity: Value = serde_json::from_slice(
                &std::fs::read(a.connection_file_path.with_extension("entorhinal.identity"))
                    .unwrap(),
            )
            .unwrap();
            let mut a_sync = support::connect_consumer(&a.connection_file_path).await;
            let a_sync_route =
                open_service_route(&mut a_sync, Some(identity), "agent-sync", None).await;
            let wrong = rpc_error(&mut a_sync, a_sync_route, 10, "cut.seal", seal.clone()).await;
            assert_eq!(wrong["code"], "invalid_request");
            assert_eq!(
                wrong["detail"],
                json!({"method":"cut.seal","service":"agent-sync"}),
                "wrong-service refusal: {wrong}"
            );
            let missing =
                rpc_error(&mut a_cut, a_cut_route, 11, "cut.seal", json!({"items":[]})).await;
            assert_eq!(missing["code"], "invalid_request");
            assert_eq!(
                missing["detail"]["field"], "cutId",
                "missing cutId refusal: {missing}"
            );
            let sealed = rpc(&mut a_cut, a_cut_route, 20, "cut.seal", seal.clone()).await;
            assert!(
                matches!(
                    sealed["result"]["state"].as_str(),
                    Some("pending" | "published")
                ),
                "empty seal: {sealed}"
            );
            await_cut(&mut a_cut, a_cut_route, cut_id, "state", "published").await;
            assert_eq!(
                rpc(&mut a_cut, a_cut_route, 21, "cut.seal", seal.clone()).await["result"]["state"],
                "published",
                "an empty reseal returns the current state"
            );
            let changed =
                json!({"cutId":hex(&cut_id),"items":[cut_item([0x92;16],"reserved:mc",b"")]});
            assert_eq!(
                rpc_error(&mut a_cut, a_cut_route, 22, "cut.seal", changed).await["code"],
                "id_reused"
            );
            assert_eq!(
                rpc(&mut a_cut, a_cut_route, 23, "cut.status", cut.clone()).await["result"],
                json!({"state":"published","handoff":{"state":"not_started"}})
            );
            let (b, b_module, mut b_operator, b_route, b_handle) =
                open_supervised_engram_for_door().await;
            let _diagnostics = CutModuleDiagnostics(vec![a_module.clone(), b_module.clone()]);
            recover_on_fresh_machine(&mut b_operator, b_route, &url, &jwt, account, &code).await;
            configure_door_cloud(&b, &url, &jwt);
            let (b_ent, mut b_cut, b_cut_route) =
                open_door_participant(&b, &b_handle, "entorhinal").await;
            // Zero items, and no digest anywhere: a cut-bound session.read carries
            // a digest only for an item the cut names, and this cut names none.
            assert_eq!(
                rpc(&mut b_cut, b_cut_route, 30, "cut.read", cut.clone()).await["result"],
                json!({"author":hex(&bytes::<16>(&a_keys,"device_pseudonym")),"items":[]})
            );
            assert_eq!(
                rpc(&mut b_cut, b_cut_route, 31, "cut.status", cut.clone()).await["result"],
                json!({"state":"published"})
            );
            let handoff = rpc(&mut a_cut, a_cut_route, 40, "cut.handoff", cut.clone()).await;
            assert_eq!(
                handoff["result"]["state"], "released",
                "no container to hand off: {handoff}"
            );
            await_cut(&mut a_cut, a_cut_route, cut_id, "handoff", "released").await;
            assert_eq!(
                rpc_error(&mut a_cut, a_cut_route, 41, "cut.abort", cut.clone()).await["code"],
                "cut_handoff_started"
            );
            let own = rpc_error(&mut a_cut, a_cut_route, 42, "cut.takeover", cut.clone()).await;
            assert_eq!(own["code"], "invalid_request");
            assert_eq!(own["detail"]["field"], "cutId");
            assert_eq!(
                rpc(&mut b_cut, b_cut_route, 50, "cut.takeover", cut.clone()).await["result"]
                    ["takeover"],
                "taken",
                "no container to take"
            );
            await_cut(&mut b_cut, b_cut_route, cut_id, "takeover", "taken").await;
            assert_eq!(
                rpc(&mut b_cut, b_cut_route, 51, "cut.accept", cut.clone()).await["result"]
                    ["lifted"],
                json!([])
            );
            // Abort after publication keeps the manifest and ends the move.
            let second = [0x93; 16];
            rpc(
                &mut a_cut,
                a_cut_route,
                60,
                "cut.seal",
                json!({"cutId":hex(&second),"items":[]}),
            )
            .await;
            await_cut(&mut a_cut, a_cut_route, second, "state", "published").await;
            assert_eq!(
                rpc(
                    &mut a_cut,
                    a_cut_route,
                    61,
                    "cut.abort",
                    json!({"cutId":hex(&second)})
                )
                .await["result"],
                json!({"handoff":"aborted","state":"published"})
            );
            assert_eq!(
                rpc(
                    &mut a_cut,
                    a_cut_route,
                    62,
                    "cut.status",
                    json!({"cutId":hex(&second)})
                )
                .await["result"]["handoff"]["state"],
                "aborted"
            );
            drop((a_module, b_module, a_ent, b_ent, a_sync));
        });
}

const ABORT_WIRE_LEN: u64 = (engram_core::agent_sync::limits::CUT_MANIFEST_BODY_CAP
    - engram_core::cut::MAX_ITEMS * engram_core::cut::ITEM_LEN) as u64;
fn cut_wire(keys: &Value, id: [u8; 16], item: Value) -> Vec<u8> {
    use engram_core::agent_sync::{
        self as wire, CommonHeader, CutBody, CutKind, CutRequest, Header, KeyId, ENVELOPE_VERSION,
    };
    let item = engram_core::cut::CutItem {
        session_ref: fixed_hex(item["sessionRef"].as_str().unwrap()),
        stream: item["stream"].as_str().unwrap().into(),
        end_offset: item["endOffset"].as_u64().unwrap(),
        digest: fixed_hex(item["digest"].as_str().unwrap()),
    };
    let signer = SigningKey::from_bytes(&bytes::<32>(keys, "device_seed"));
    let mut nonce = [0; 24];
    getrandom::getrandom(&mut nonce).unwrap();
    let body = CutBody {
        author: bytes(keys, "device_pseudonym"),
        items: vec![item],
    };
    let epoch = keys["bmks"].as_array().unwrap().last().unwrap()[0]
        .as_u64()
        .unwrap() as u32;
    let bmk = bytes::<32>(
        &json!({"bmk":keys["bmks"].as_array().unwrap().last().unwrap()[1]}),
        "bmk",
    );
    let envelope = wire::seal_cut(
        Header::Cut {
            common: CommonHeader {
                envelope_version: ENVELOPE_VERSION,
                account_id: bytes(keys, "account_id"),
                signer: signer.verifying_key().to_bytes(),
                control_head: bytes(keys, "control_head"),
                control_seq: keys["control_seq"].as_u64().unwrap(),
                key_id: KeyId { epoch },
                nonce,
            },
            cut_id: id,
            kind: CutKind::Manifest,
        },
        &body,
        &bmk,
        &signer,
    )
    .unwrap();
    CutRequest {
        digest: engram_core::cut::items_digest(&body.items).unwrap(),
        envelope,
    }
    .encode()
}
async fn existing_participant(
    daemon: &support::TestDaemon,
    id: &str,
) -> (tokio::net::TcpStream, (u16, u32)) {
    let identity: Value = serde_json::from_slice(
        &std::fs::read(
            daemon
                .connection_file_path
                .with_extension(format!("{id}.identity")),
        )
        .unwrap(),
    )
    .unwrap();
    let mut stream = support::connect_consumer(&daemon.connection_file_path).await;
    let route = open_door_route(&mut stream, Some(identity)).await;
    (stream, route)
}

struct CutModuleDiagnostics(Vec<subc_daemon::SupervisedModule>);
impl Drop for CutModuleDiagnostics {
    fn drop(&mut self) {
        if std::thread::panicking() {
            for module in &self.0 {
                eprintln!(
                    "cut module status: {:?}\nstderr: {:?}",
                    module.status(),
                    module.stderr_tail(Some(40), Some(12000))
                );
            }
        }
    }
}
async fn wait_manifest_attempt(proxy: &RecordingProxy, id: [u8; 16]) {
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(120);
    loop {
        if proxy.take_requests().iter().any(|r| {
            r.method == "PUT"
                && r.path.ends_with(&format!("/cut/{}", hex(&id)))
                && r.request_body_bytes > ABORT_WIRE_LEN
        }) {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "coverage never reserved its manifest PUT"
        );
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

#[test]
fn cut_abort_delayed_put_and_lost_receipts_restart_real_worker() {
    if crate::support::run_as_ckdev_test() {
        return;
    }
    let _kdf_slot = support::kdf();
    let _serial = serial();
    let Some(wrangler) = required_runtime() else {
        return;
    };
    let worker = WorkerHarness::start(wrangler, &[]).unwrap();
    let account = [0xE4; 16];
    let mut client = worker.client_for_account(account).unwrap();
    let jwt = client.account_jwt().to_owned();
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let url = proxy.url();
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap()
        .block_on(async {
            let (a, a_module, mut operator, a_route, a_handle) =
                open_supervised_engram_for_door().await;
            let (code, _) = enroll_and_publish_for_old_plan_sessions(
                &worker,
                &mut operator,
                a_route,
                &a.temp_dir,
                &url,
                &jwt,
            )
            .await;
            configure_door_cloud(&a, &url, &jwt);
            let (a_mc, _, _) = open_door_participant(&a, &a_handle, "mc").await;
            let (a_ent, mut a_cut, mut a_cut_route) =
                open_door_participant(&a, &a_handle, "entorhinal").await;
            let (b, b_module, mut b_operator, b_route, b_handle) =
                open_supervised_engram_for_door().await;
            let _diagnostics = CutModuleDiagnostics(vec![a_module.clone(), b_module.clone()]);
            recover_on_fresh_machine(
                &mut b_operator,
                b_route,
                &worker.base_url(),
                &jwt,
                account,
                &code,
            )
            .await;
            configure_door_cloud(&b, &worker.base_url(), &jwt);
            let (b_ent, _, _) = open_door_participant(&b, &b_handle, "entorhinal").await;
            for scenario in 0..4u8 {
                let session = [0x80 + scenario; 16];
                let id = [0x90 + scenario; 16];
                let payload = vec![b'p' + scenario; 128 * 1024];
                let (mut stream, stream_route) = existing_participant(&a, "mc").await;
                rpc(
                    &mut stream,
                    stream_route,
                    100 + scenario as u64,
                    "session.admit",
                    json!({"sessionRef":hex(&session),"fromOffset":0,"bytes":hex(&payload)}),
                )
                .await;
                let item = cut_item(session, "reserved:mc", &payload);
                let seal = json!({"cutId":hex(&id),"items":[item.clone()]});
                let suffix = format!("/cut/{}", hex(&id));
                let fault_suffix = suffix.clone();
                proxy.set_fault(Some(Box::new(move |request| {
                    if request.method == "PUT"
                        && request.path.ends_with(&fault_suffix)
                        && request.request_body_bytes > ABORT_WIRE_LEN
                    {
                        Some(if scenario == 2 {
                            ProxyFault::DropResponse
                        } else {
                            ProxyFault::DropRequest
                        })
                    } else if scenario == 1
                        && request.method == "PUT"
                        && request.path.ends_with(&fault_suffix)
                    {
                        Some(ProxyFault::DropResponse)
                    } else {
                        None
                    }
                })));
                assert_eq!(
                    rpc(
                        &mut a_cut,
                        a_cut_route,
                        200 + scenario as u64,
                        "cut.seal",
                        seal.clone()
                    )
                    .await["result"]["state"],
                    "pending"
                );
                wait_manifest_attempt(&proxy, id).await;
                let keys: Value = serde_json::from_slice(
                    &std::fs::read(a.temp_dir.join("data/cortexkit/engram/keystore.json")).unwrap(),
                )
                .unwrap();
                let wire = cut_wire(&keys, id, item.clone());
                if scenario == 3 {
                    let mut conflicting = item.clone();
                    conflicting["digest"] = json!("00".repeat(32));
                    let conflicting_wire = cut_wire(&keys, id, conflicting);
                    tokio::task::block_in_place(|| {
                        client
                            .mint_worker_token(
                                account,
                                &SigningKey::from_bytes(&bytes::<32>(&keys, "device_seed")),
                                bytes::<32>(&keys, "control_head"),
                                keys["account_generation"].as_u64().unwrap() as u32,
                            )
                            .unwrap();
                        let reply = reqwest::blocking::Client::builder()
                            .pool_max_idle_per_host(0)
                            .build()
                            .unwrap()
                            .put(format!(
                                "{}/a/{}/cut/{}",
                                worker.base_url(),
                                hex(&account),
                                hex(&id)
                            ))
                            .bearer_auth(client.worker_token().unwrap())
                            .body(conflicting_wire)
                            .send()
                            .unwrap();
                        assert_eq!(reply.status().as_u16(), 200);
                    });
                }
                let (mut b_cut, b_cut_route) = existing_participant(&b, "entorhinal").await;
                if scenario == 2 {
                    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(90);
                    let mut corr = 280;
                    loop {
                        let frame = route_request_with(
                            &mut b_cut,
                            b_cut_route,
                            corr,
                            json!({"method":"cut.read","params":{"cutId":hex(&id)}}),
                            CLOUD_WORK_TIMEOUT,
                        )
                        .await;
                        corr += 1;
                        if frame.header.ty == FrameType::Response {
                            break;
                        }
                        let refusal: Value = serde_json::from_slice(&frame.body).unwrap();
                        assert_eq!(refusal["code"], "not_found");
                        assert!(
                            tokio::time::Instant::now() < deadline,
                            "manifest did not commit before crash"
                        );
                        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                    }
                }
                if scenario == 1 {
                    assert_eq!(
                        rpc_error(
                            &mut a_cut,
                            a_cut_route,
                            300,
                            "cut.abort",
                            json!({"cutId":hex(&id)})
                        )
                        .await["code"],
                        "unavailable",
                        "lost abort response must preserve pending for restart reconciliation"
                    );
                }
                if matches!(scenario, 1 | 2) {
                    drop(operator);
                    drop(a_cut);
                    stop_supervised_door(&a, &a_module).await;
                    a_module.restart(Some(0)).await.unwrap();
                    support::wait_for_registration(
                        &a.registry,
                        MODULE_ID,
                        std::time::Duration::from_secs(60),
                    )
                    .await;
                    operator = support::connect_consumer(&a.connection_file_path).await;
                    let reconnected = existing_participant(&a, "entorhinal").await;
                    a_cut = reconnected.0;
                    a_cut_route = reconnected.1;
                    if scenario == 1 {
                        proxy.set_fault(None);
                    }
                }
                let abort = rpc(
                    &mut a_cut,
                    a_cut_route,
                    301 + scenario as u64,
                    "cut.abort",
                    json!({"cutId":hex(&id)}),
                )
                .await;
                let expected = match scenario {
                    2 => "published",
                    3 => "failed",
                    _ => "aborted",
                };
                assert_eq!(abort["result"]["handoff"], "aborted");
                assert_eq!(
                    abort["result"]["state"], expected,
                    "abort must reconcile the immutable receipt: {abort}"
                );
                assert_eq!(
                    rpc(
                        &mut a_cut,
                        a_cut_route,
                        310 + scenario as u64,
                        "cut.abort",
                        json!({"cutId":hex(&id)})
                    )
                    .await["result"],
                    abort["result"]
                );
                assert_eq!(
                    rpc(
                        &mut a_cut,
                        a_cut_route,
                        320 + scenario as u64,
                        "cut.seal",
                        seal
                    )
                    .await["result"]["state"],
                    expected
                );
                assert_eq!(
                    rpc(
                        &mut a_cut,
                        a_cut_route,
                        330 + scenario as u64,
                        "cut.status",
                        json!({"cutId":hex(&id)})
                    )
                    .await["result"]["state"],
                    expected
                );
                if scenario == 0 {
                    // `wire` was prepared before cut.abort but not yet sent. Send
                    // it only after the abort receipt is acknowledged: the stored
                    // abort must prevent this manifest from becoming readable.
                    tokio::task::block_in_place(|| {
                        client
                            .mint_worker_token(
                                account,
                                &SigningKey::from_bytes(&bytes::<32>(&keys, "device_seed")),
                                bytes::<32>(&keys, "control_head"),
                                keys["account_generation"].as_u64().unwrap() as u32,
                            )
                            .unwrap();
                        let reply = reqwest::blocking::Client::builder()
                            .pool_max_idle_per_host(0)
                            .build()
                            .unwrap()
                            .put(format!(
                                "{}/a/{}/cut/{}",
                                worker.base_url(),
                                hex(&account),
                                hex(&id)
                            ))
                            .bearer_auth(client.worker_token().unwrap())
                            .body(wire)
                            .send()
                            .unwrap();
                        assert_eq!(reply.status().as_u16(), 409);
                        let refusal: Value =
                            serde_json::from_slice(&reply.bytes().unwrap()).unwrap();
                        assert_eq!(refusal["error"], "id_reused");
                        assert_eq!(refusal["kind"], "abort");
                    });
                    proxy.set_fault(None);
                }
                if scenario < 2 {
                    assert_eq!(
                        rpc_error(
                            &mut b_cut,
                            b_cut_route,
                            340 + scenario as u64,
                            "cut.read",
                            json!({"cutId":hex(&id)})
                        )
                        .await["code"],
                        "not_found"
                    );
                }
                if scenario == 3 {
                    assert_eq!(
                        rpc(
                            &mut a_cut,
                            a_cut_route,
                            350,
                            "cut.status",
                            json!({"cutId":hex(&id)})
                        )
                        .await["result"]["failure"]["code"],
                        "id_reused"
                    );
                }
            }
            drop((a_module, b_module, a_mc, a_ent, b_ent));
        });
}

// Device streams through the module and a real Worker. The module serves
// `stream.*` on its `device-streams` internal service to the supervised
// `magic-context` participant only; every entry is sealed, signed, stored and
// read back through the real cloud routes.
const STREAM_MODULE: &str = "magic-context";
const DEVICE_STREAMS: &str = "device-streams";

fn now_micros() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_micros() as u64
}

/// The backup master key a module keystore holds for `epoch`.
fn keystore_bmk(keys: &Value, epoch: u64) -> [u8; 32] {
    let entry = keys["bmks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry[0].as_u64() == Some(epoch))
        .unwrap_or_else(|| panic!("keystore holds no key for epoch {epoch}"));
    bytes::<32>(&json!({ "bmk": entry[1] }), "bmk")
}

/// The cloud tag of the Magic Context stream, derived from the epoch-zero key.
fn magic_context_tag(bmk0: &[u8; 32]) -> [u8; 32] {
    engram_core::device_stream::StreamStableKeys::from_epoch_zero(Some(bmk0))
        .unwrap()
        .module_tag(STREAM_MODULE)
}

/// One stream envelope built as `stream.append` builds it (header with the
/// keyed entry digest, sealed under `bmk`, Ed25519-signed by `signer`), but
/// with every header field and the signer chosen by the test, so a test can
/// store entries an honest device would never send.
#[allow(clippy::too_many_arguments)]
fn craft_stream_entry(
    bmk0: &[u8; 32],
    account: [u8; 16],
    writer: [u8; 16],
    signer: &SigningKey,
    control: ([u8; 32], u64),
    epoch: u32,
    bmk: &[u8; 32],
    seq: u64,
    plaintext: &[u8],
) -> Vec<u8> {
    use engram_core::device_stream::*;
    let stable = StreamStableKeys::from_epoch_zero(Some(bmk0)).unwrap();
    let tag = stable.module_tag(STREAM_MODULE);
    let header = StreamHeader {
        common: CommonHeader {
            envelope_version: STREAM_VERSION,
            account_id: account,
            signer: signer.verifying_key().to_bytes(),
            control_head: control.0,
            control_seq: control.1,
            key_id: KeyId { epoch },
            nonce: fresh_nonce().unwrap(),
        },
        writer,
        module_tag: tag,
        seq,
        entry_digest: stable.entry_digest(&writer, &tag, seq, plaintext).unwrap(),
    };
    seal_stream(header, plaintext, bmk, signer)
        .unwrap()
        .encode()
}

/// Land one control record signed by `signer` on the Worker's chain through
/// the roster compare-and-swap, under a worker token minted for `signer` at
/// the Worker's head. Returns the landed record.
fn land_roster_record(
    worker: &WorkerHarness,
    account: [u8; 16],
    signer: &SigningKey,
    body: engram_core::control::RecordBody,
) -> engram_core::control::ControlRecord {
    use engram_core::control::{record_hash, record_to_bytes, sign_record, verify_chain};
    let mut client = worker.client_for_account(account).unwrap();
    let (_, mut chain) = worker_chain(&client, account);
    let parent = record_hash(chain.last().unwrap());
    client
        .mint_worker_token(account, signer, parent, cloud_generation(worker, account))
        .unwrap();
    let record = sign_record(parent, chain.len() as u64, signer, body);
    chain.push(record.clone());
    let devices: Vec<[u8; 16]> = verify_chain(&chain)
        .expect("the landed record extends the verified chain")
        .devices
        .values()
        .copied()
        .collect();
    let reply = client
        .post_v2(
            account,
            "roster",
            &json!({
                "operation": "control_head_cas",
                "expected_head": record.parent,
                "new_head": record_hash(&record),
                "seq": record.seq,
                "record": record_to_bytes(&record),
                "devices": devices,
            }),
            V2Credential::WorkerToken,
        )
        .unwrap();
    assert_eq!(reply.status, 200, "roster record: {}", reply.text());
    record
}

/// `writer`'s stored stream page, read straight from the Worker under a token
/// minted for `reader` (a current roster key) at the Worker's head.
fn cloud_stream_page(
    worker: &WorkerHarness,
    account: [u8; 16],
    reader: &SigningKey,
    writer: [u8; 16],
    tag: [u8; 32],
    after: u64,
    limit: u64,
) -> engram_core::device_stream::StreamPage {
    let mut client = worker.client_for_account(account).unwrap();
    let head = worker_head(&client, account);
    client
        .mint_worker_token(account, reader, head, cloud_generation(worker, account))
        .unwrap();
    let path = format!(
        "stream/{}?tag={}&after={after}&limit={limit}",
        hex(&writer),
        hex(&tag)
    );
    let reply = client
        .get_v2(account, &path, V2Credential::WorkerToken)
        .unwrap();
    assert_eq!(reply.status, 200, "{path}: {}", reply.text());
    engram_core::device_stream::StreamPage::decode(&reply.body).unwrap()
}

/// The account's `/state`, read with the account JWT.
fn cloud_state(worker: &WorkerHarness, account: [u8; 16]) -> Value {
    let client = worker.client_for_account(account).unwrap();
    let state = client.state(account).unwrap();
    assert_eq!(state.status, 200, "{}", state.text());
    state.json().unwrap()
}

fn cloud_used_bytes(worker: &WorkerHarness, account: [u8; 16]) -> u64 {
    cloud_state(worker, account)["used_bytes"].as_u64().unwrap()
}

/// The account generation a worker-token mint must name.
fn cloud_generation(worker: &WorkerHarness, account: [u8; 16]) -> u32 {
    cloud_state(worker, account)["account_generation"]
        .as_u64()
        .unwrap() as u32
}

/// One `/test-stream-row` operation on `writer`'s Magic Context stream.
fn stream_row_seam(
    worker: &WorkerHarness,
    account: [u8; 16],
    writer: [u8; 16],
    tag: [u8; 32],
    mut body: Value,
) {
    body["writer"] = json!(hex(&writer));
    body["module_tag"] = json!(hex(&tag));
    let client = worker.client_for_account(account).unwrap();
    let reply = client
        .post_v2(account, "test-stream-row", &body, V2Credential::AccountJwt)
        .unwrap();
    assert_eq!(
        reply.status,
        200,
        "test-stream-row {body}: {}",
        reply.text()
    );
}

/// Row counts of every table in the module's local store.
fn store_row_counts(daemon_dir: &std::path::Path) -> std::collections::BTreeMap<String, i64> {
    let store =
        rusqlite::Connection::open(daemon_dir.join("data/cortexkit/engram/store.db")).unwrap();
    let names: Vec<String> = store
        .prepare("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    names
        .into_iter()
        .map(|name| {
            let count = store
                .query_row(&format!("SELECT count(*) FROM \"{name}\""), [], |row| {
                    row.get(0)
                })
                .unwrap();
            (name, count)
        })
        .collect()
}

/// A route to the device-streams service on `daemon`'s engram, opened as
/// `consumer` (none for a direct caller) and, with `scope`, under that scope.
async fn device_streams_route(
    daemon: &support::TestDaemon,
    consumer: Option<Value>,
    service: &str,
    scope: Option<Value>,
) -> (tokio::net::TcpStream, (u16, u32)) {
    let mut stream = support::connect_consumer(&daemon.connection_file_path).await;
    let route = open_service_route(&mut stream, consumer, service, scope).await;
    (stream, route)
}

/// The `stream.read` reply for `entries` stored from seq `first`, with
/// `head` and, when given, the first invalid entry.
fn stream_page_reply(
    first: u64,
    entries: &[Vec<u8>],
    head: u64,
    invalid: Option<(u64, &str)>,
) -> Value {
    let mut reply = json!({
        "entries": entries
            .iter()
            .enumerate()
            .map(|(index, bytes)| json!({"seq": first + index as u64, "bytes": hex(bytes)}))
            .collect::<Vec<_>>(),
        "head": head,
    });
    if let Some((seq, reason)) = invalid {
        reply["invalid"] = json!({"seq": seq, "reason": reason});
    }
    reply
}

/// The `stream.heads` reply `me` gets for `account` and `heads`, in ascending hex.
fn stream_heads_reply(account: [u8; 16], heads: &[([u8; 16], u64)], me: [u8; 16]) -> Value {
    let mut heads = heads.to_vec();
    heads.sort_by_key(|(device, _)| hex(device));
    json!({"account": hex(&account), "device": hex(&me), "devices": heads
        .iter()
        .map(|(device, head)| json!({"device": hex(device), "head": head, "self": *device == me}))
        .collect::<Vec<_>>()})
}

async fn stream_read(
    stream: &mut tokio::net::TcpStream,
    route: (u16, u32),
    corr: u64,
    device: [u8; 16],
    after: u64,
) -> Value {
    rpc(
        stream,
        route,
        corr,
        "stream.read",
        json!({"device": hex(&device), "after": after, "limit": 256}),
    )
    .await["result"]
        .clone()
}

/// Two enrolled devices exchange Magic Context stream entries through their
/// modules and a real Worker. Entries are non-UTF-8 bytes, appended in
/// batches from seq 1 and read back in seq order by the other device.
/// `stream.heads` lists every pseudonym the roster ever held: both devices, a
/// roster device that never appended (head 0) and a removed device. Then:
/// locally invalid positions make no cloud call; an overlap with one changed
/// byte is `seq_reused`; a gap or an identical overlap past the head is
/// `seq_moved` at the unchanged head; an append whose reply was lost, resent
/// after a module restart, returns its original `seq_end` with no new row or
/// debit; entries signed before and after the writer's ROSTER_REKEY both
/// verify; and after the writer is revoked the other device still reads all
/// of its entries and still sees its head.
#[test]
fn device_streams_two_devices_round_trip_resend_rekey_and_revocation_real_worker() {
    if crate::support::run_as_ckdev_test() {
        return;
    }
    use engram_core::control::{record_hash, verify_chain, RecordBody};
    use engram_core::device_stream::{StreamAppendRequest, StreamEnvelope};
    let _kdf_slot = support::kdf();
    let _serial = serial();
    let Some(wrangler) = required_runtime() else {
        return;
    };
    let mut worker = WorkerHarness::start(wrangler, &[]).expect("start real Worker");
    let account = [0x5D; 16];
    let jwt = worker
        .client_for_account(account)
        .unwrap()
        .account_jwt()
        .to_owned();
    // One proxy per device, so each spy sees only its own module's calls.
    let a_proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let b_proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let (a_url, b_url) = (a_proxy.url(), b_proxy.url());
    tokio::runtime::Builder::new_multi_thread().enable_all().worker_threads(2).build().unwrap().block_on(async {
        let (a, a_module, mut a_operator, a_route, a_handle) = open_supervised_engram_for_door().await;
        let (code, a_keys) = enroll_and_publish_for_recovery(&mut a_operator, a_route, &a.temp_dir, &a_url, &jwt).await;
        configure_door_cloud(&a, &a_url, &jwt);
        let (b, b_module, mut b_operator, b_route, b_handle) = open_supervised_engram_for_door().await;
        let _diagnostics = CutModuleDiagnostics(vec![a_module.clone(), b_module.clone()]);
        recover_on_fresh_machine(&mut b_operator, b_route, &b_url, &jwt, account, &code).await;
        configure_door_cloud(&b, &b_url, &jwt);
        let (a_mc, a_identity) = spawn_participant(&a, &a_handle, STREAM_MODULE, None).await;
        let (b_mc, b_identity) = spawn_participant(&b, &b_handle, STREAM_MODULE, None).await;
        let (mut a_streams, a_streams_route) = device_streams_route(&a, Some(a_identity.clone()), DEVICE_STREAMS, None).await;
        let (mut b_streams, b_streams_route) = device_streams_route(&b, Some(b_identity), DEVICE_STREAMS, None).await;

        let a_device = bytes::<16>(&a_keys, "device_pseudonym");
        let b_device = bytes::<16>(&read_keystore(&b.temp_dir), "device_pseudonym");
        let a_key = SigningKey::from_bytes(&bytes::<32>(&a_keys, "device_seed"));
        let bmk0 = keystore_bmk(&a_keys, 0);
        let tag = magic_context_tag(&bmk0);
        let pseudonym = |key: &SigningKey| engram_core::cloud::sync::device_pseudonym(&key.verifying_key().to_bytes());
        // C joins the roster and never appends. D joins, appends one entry
        // itself (sealed as a module would) and is then removed.
        let c_key = SigningKey::from_bytes(&[0xC7; 32]);
        let d_key = SigningKey::from_bytes(&[0xD7; 32]);
        let (c_device, d_device) = (pseudonym(&c_key), pseudonym(&d_key));
        let d_entry = vec![0xd0, 0xff, 0x00];
        tokio::task::block_in_place(|| {
            land_roster_record(&worker, account, &a_key, RecordBody::RosterAdd { new_pubkey: c_key.verifying_key().to_bytes(), device_pseudonym: c_device, ts: now_micros() });
            let added = land_roster_record(&worker, account, &a_key, RecordBody::RosterAdd { new_pubkey: d_key.verifying_key().to_bytes(), device_pseudonym: d_device, ts: now_micros() });
            let mut d_client = worker.client_for_account(account).unwrap();
            d_client.mint_worker_token(account, &d_key, record_hash(&added), cloud_generation(&worker, account)).unwrap();
            let wire = craft_stream_entry(&bmk0, account, d_device, &d_key, (record_hash(&added), added.seq), 0, &bmk0, 1, &d_entry);
            let body = StreamAppendRequest { module_tag: tag, seq: 1, fence: None, entries: vec![wire] }.encode().unwrap();
            let reply = d_client.post_v2_bytes(account, "stream/append", body, V2Credential::WorkerToken).unwrap();
            assert_eq!(reply.status, 200, "D's own append: {}", reply.text());
            land_roster_record(&worker, account, &a_key, RecordBody::RosterRevoke { revoked_pubkey: d_key.verifying_key().to_bytes(), reason_class: 1, ts: now_micros() });
        });

        // A appends non-UTF-8 entries in three batches, starting at seq 1.
        let batches: [(u64, Vec<Vec<u8>>); 3] = [
            (1, vec![vec![0xff, 0x00, 0xfe], vec![0x80]]),
            (3, vec![vec![0x00], vec![0xc3, 0x28, 0xff]]),
            (5, vec![vec![0xfe, 0xfe, 0x00, 0x01]]),
        ];
        let mut a_entries: Vec<Vec<u8>> = Vec::new();
        for (corr, (seq, entries)) in (100..).zip(batches.iter()) {
            let reply = rpc(&mut a_streams, a_streams_route, corr, "stream.append", json!({"seq": seq, "entries": entries.iter().map(|e| hex(e)).collect::<Vec<_>>()})).await;
            a_entries.extend(entries.iter().cloned());
            assert_eq!(reply["result"], json!({"seq_end": a_entries.len()}), "batch at seq {seq}");
        }
        let read = stream_read(&mut b_streams, b_streams_route, 110, a_device, 0).await;
        assert_eq!(read["entries"][0]["bytes"], "ff00fe");
        assert_eq!(read, stream_page_reply(1, &a_entries, 5, None), "B reads A's bytes in seq order with A's head");
        let b_entry = vec![0x00, 0xb0, 0xff, 0xfe];
        let reply = rpc(&mut b_streams, b_streams_route, 111, "stream.append", json!({"seq": 1, "entries": [hex(&b_entry)]})).await;
        assert_eq!(reply["result"], json!({"seq_end": 1}));
        assert_eq!(stream_read(&mut a_streams, a_streams_route, 112, b_device, 0).await, stream_page_reply(1, std::slice::from_ref(&b_entry), 1, None), "A reads B's bytes back");
        let heads = [(a_device, 5), (b_device, 1), (c_device, 0), (d_device, 1)];
        assert_eq!(rpc(&mut a_streams, a_streams_route, 113, "stream.heads", json!({})).await["result"], stream_heads_reply(account, &heads, a_device), "heads list every pseudonym the roster ever held, self only for A");
        assert_eq!(rpc(&mut b_streams, b_streams_route, 114, "stream.heads", json!({})).await["result"], stream_heads_reply(account, &heads, b_device), "heads list every pseudonym the roster ever held, self only for B");
        assert_eq!(stream_read(&mut b_streams, b_streams_route, 115, d_device, 0).await, stream_page_reply(1, std::slice::from_ref(&d_entry), 1, None), "a removed device's entry still verifies");

        // A canonical pseudonym the roster never held is refused before any
        // stream route is called, so no head row can appear for it.
        let stranger = [0x99; 16];
        b_proxy.take_requests();
        let refused = rpc_error(&mut b_streams, b_streams_route, 120, "stream.read", json!({"device": hex(&stranger), "after": 0, "limit": 1})).await;
        assert_eq!(refused["code"], "unknown_device", "{refused}");
        assert_eq!(refused["detail"]["device"], hex(&stranger), "{refused}");
        let calls = b_proxy.take_requests();
        assert!(calls.iter().all(|r| !r.path.contains("/stream")), "unknown_device must not reach a stream route: {calls:?}");

        // Positions that are not exact integers are refused with no cloud call.
        a_proxy.take_requests();
        for (corr, (method, params, field)) in (130..).zip([
            ("stream.append", json!({"seq": 0, "entries": ["aa"]}), "seq"),
            ("stream.append", json!({"seq": 1.5, "entries": ["aa"]}), "seq"),
            ("stream.read", json!({"device": hex(&a_device), "after": 0.5, "limit": 1}), "after"),
        ]) {
            let refused = rpc_error(&mut a_streams, a_streams_route, corr, method, params.clone()).await;
            assert_eq!((refused["code"].clone(), refused["detail"]["field"].clone()), (json!("invalid"), json!(field)), "{params}: {refused}");
        }
        let calls = a_proxy.take_requests();
        assert!(calls.is_empty(), "locally invalid positions must make no cloud call: {calls:?}");
        // One changed byte at a stored position is seq_reused. A gap, or an
        // identical overlap that runs past the head, is seq_moved at the head.
        let refused = rpc_error(&mut a_streams, a_streams_route, 140, "stream.append", json!({"seq": 1, "entries": ["ff00ff", "80"]})).await;
        assert_eq!(refused["code"], "seq_reused", "{refused}");
        for (corr, params) in (141..).zip([
            json!({"seq": 7, "entries": ["01"]}),
            json!({"seq": 5, "entries": ["fefe0001", "01"]}),
        ]) {
            let refused = rpc_error(&mut a_streams, a_streams_route, corr, "stream.append", params.clone()).await;
            assert_eq!((refused["code"].clone(), refused["detail"]["head"].clone()), (json!("seq_moved"), json!(5)), "{params}: {refused}");
        }
        assert_eq!(stream_read(&mut b_streams, b_streams_route, 143, a_device, 0).await, stream_page_reply(1, &a_entries, 5, None), "refused appends leave A's stream unchanged");

        // The reply to a committed append is lost, and A's module restarts
        // with nothing retained. The identical resend returns the original
        // seq_end without a new row or a second debit.
        let lost_entry = vec![0xaa, 0x00, 0xbb];
        let used_before = tokio::task::block_in_place(|| cloud_used_bytes(&worker, account));
        a_proxy.set_fault(Some(Box::new(|request: &ProxiedRequest| request.path.ends_with("/stream/append").then_some(ProxyFault::DropResponse))));
        let lost = rpc_error(&mut a_streams, a_streams_route, 150, "stream.append", json!({"seq": 6, "entries": [hex(&lost_entry)]})).await;
        a_proxy.set_fault(None);
        assert_eq!(lost["code"], "unavailable", "{lost}");
        assert!(a_proxy.take_requests().iter().any(|r| r.path.ends_with("/stream/append") && r.fault == Some(ProxyFault::DropResponse)), "the append must have reached the Worker with its reply dropped");
        a_entries.push(lost_entry.clone());
        assert_eq!(stream_read(&mut b_streams, b_streams_route, 151, a_device, 5).await, stream_page_reply(6, std::slice::from_ref(&lost_entry), 6, None), "the append committed although its reply was lost");
        let used_committed = tokio::task::block_in_place(|| cloud_used_bytes(&worker, account));
        assert!(used_committed > used_before, "the committed append debited used_bytes");
        drop((a_streams, a_operator));
        stop_supervised_door(&a, &a_module).await;
        a_module.restart(Some(0)).await.unwrap();
        support::wait_for_registration(&a.registry, MODULE_ID, std::time::Duration::from_secs(60)).await;
        let (mut a_streams, a_streams_route) = device_streams_route(&a, Some(a_identity.clone()), DEVICE_STREAMS, None).await;
        let resent = rpc(&mut a_streams, a_streams_route, 152, "stream.append", json!({"seq": 6, "entries": [hex(&lost_entry)]})).await;
        assert_eq!(resent["result"], json!({"seq_end": 6}), "the resend after restart returns the original seq_end");
        assert_eq!(stream_read(&mut b_streams, b_streams_route, 153, a_device, 0).await, stream_page_reply(1, &a_entries, 6, None), "the resend stored no new entry");
        assert_eq!(tokio::task::block_in_place(|| cloud_used_bytes(&worker, account)), used_committed, "the resend debited nothing");

        // A rekeys its device key under the same pseudonym and appends again.
        // The stream keeps its cloud tag, and entries signed with either key
        // verify.
        let new_seed = [0x5F; 32];
        let new_key = SigningKey::from_bytes(&new_seed);
        tokio::task::block_in_place(|| {
            let rekey = land_roster_record(&worker, account, &a_key, RecordBody::RosterRekey { old_pubkey: a_key.verifying_key().to_bytes(), new_pubkey: new_key.verifying_key().to_bytes(), device_pseudonym: a_device, ts: now_micros() });
            let (_, chain) = worker_chain(&worker.client_for_account(account).unwrap(), account);
            let roster: Vec<(Vec<u8>, Vec<u8>)> = verify_chain(&chain).unwrap().devices.iter().map(|(key, device)| (key.to_vec(), device.to_vec())).collect();
            // Leave A's keystore exactly as a completed rekey would: the new
            // seed, at the head the ROSTER_REKEY created.
            let mut keystore = read_keystore(&a.temp_dir);
            keystore["device_seed"] = json!(new_seed.to_vec());
            keystore["control_head"] = json!(record_hash(&rekey).to_vec());
            keystore["control_seq"] = json!(rekey.seq);
            keystore["roster_devices"] = json!(roster);
            std::fs::write(a.temp_dir.join("data/cortexkit/engram/keystore.json"), serde_json::to_vec(&keystore).unwrap()).unwrap();
        });
        let rekeyed_entry = vec![0x7e, 0x00, 0xff, 0x80];
        let reply = rpc(&mut a_streams, a_streams_route, 160, "stream.append", json!({"seq": 7, "entries": [hex(&rekeyed_entry)]})).await;
        assert_eq!(reply["result"], json!({"seq_end": 7}));
        a_entries.push(rekeyed_entry);
        assert_eq!(stream_read(&mut b_streams, b_streams_route, 161, a_device, 0).await, stream_page_reply(1, &a_entries, 7, None), "entries signed before and after the rekey both verify");
        let b_key = SigningKey::from_bytes(&bytes::<32>(&read_keystore(&b.temp_dir), "device_seed"));
        let stored = tokio::task::block_in_place(|| cloud_stream_page(&worker, account, &b_key, a_device, tag, 0, 256));
        let signers: Vec<[u8; 32]> = stored.entries.iter().map(|row| StreamEnvelope::decode(&row.wire).unwrap().header.common.signer).collect();
        let old_signer = a_key.verifying_key().to_bytes();
        assert_eq!(signers, [vec![old_signer; 6], vec![new_key.verifying_key().to_bytes()]].concat(), "six entries carry the pre-rekey key and the last the new key, under one cloud tag");

        // B revokes A. Every entry A wrote still verifies, and A keeps its head.
        let revoked = rpc(&mut b_operator, b_route, 170, "engram.revoke", json!({"devicePseudonym": hex(&a_device), "confirm": true, "workerUrl": b_url, "accountJwt": jwt})).await;
        assert!(revoked["result"].is_object(), "{revoked}");
        assert_eq!(stream_read(&mut b_streams, b_streams_route, 171, a_device, 0).await, stream_page_reply(1, &a_entries, 7, None), "B reads all of the revoked device's entries with no invalid");
        let heads = [(a_device, 7), (b_device, 1), (c_device, 0), (d_device, 1)];
        assert_eq!(rpc(&mut b_streams, b_streams_route, 172, "stream.heads", json!({})).await["result"], stream_heads_reply(account, &heads, b_device), "heads still list the revoked device at its head");

        // A's stale head first triggers sealed sync, which must also preserve
        // the membership refusal. At the current head the mint refuses directly.
        for (root, first_corr) in [("stale", 180), ("current", 190)] {
            if root == "current" {
                let current = read_keystore(&b.temp_dir);
                let mut keys = read_keystore(&a.temp_dir);
                for field in ["control_head", "control_seq", "account_generation"] {
                    keys[field] = current[field].clone();
                }
                std::fs::write(a.temp_dir.join("data/cortexkit/engram/keystore.json"), serde_json::to_vec(&keys).unwrap()).unwrap();
            }
            for (corr, (method, params)) in (first_corr..).zip([
                ("stream.heads", json!({})),
                ("stream.append", json!({"seq": 8, "entries": ["ff"]})),
                ("stream.read", json!({"device": hex(&b_device), "after": 0, "limit": 1})),
            ]) {
                let refused = rpc_error(&mut a_streams, a_streams_route, corr, method, params).await;
                assert_eq!(refused["code"], "not_member", "revoked device's {method} must not retry as unavailable at a {root} head: {refused}");
            }
        }

        // The stored rows: a head row only for each device that appended (none
        // for the stranger or C), each with exactly as many entries as its
        // head, so the resend added no row.
        let stored = tokio::task::block_in_place(|| {
            worker.account_rows(account, "SELECT h.writer, h.head, (SELECT count(*) FROM v2_stream_entries e WHERE e.writer = h.writer AND e.module_tag = h.module_tag) FROM v2_stream_heads h ORDER BY h.writer").unwrap()
        });
        let mut expected: Vec<Vec<Option<String>>> = [(a_device, 7), (b_device, 1), (d_device, 1)].iter().map(|(device, head)| vec![Some(hex(device)), Some(head.to_string()), Some(head.to_string())]).collect();
        expected.sort();
        assert_eq!(stored, expected, "one head row per device that appended, each with one entry per seq");
        drop((a_mc, b_mc, a_module, b_module));
    });
}

#[test]
fn device_streams_stopped_worker_is_unavailable() {
    if crate::support::run_as_ckdev_test() {
        return;
    }
    let _kdf_slot = support::kdf();
    let _serial = serial();
    let Some(wrangler) = required_runtime() else {
        return;
    };
    let worker = WorkerHarness::start(wrangler, &[]).expect("start real Worker");
    let account = [0x5C; 16];
    let url = worker.base_url().to_owned();
    let jwt = worker
        .client_for_account(account)
        .unwrap()
        .account_jwt()
        .to_owned();
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap()
        .block_on(async {
            let (a, a_module, mut operator, route, handle) =
                open_supervised_engram_for_door().await;
            let _diagnostics = CutModuleDiagnostics(vec![a_module.clone()]);
            let (_, keys) = enroll_and_publish_for_recovery(
                &mut operator, route, &a.temp_dir, &url, &jwt,
            ).await;
            configure_door_cloud(&a, &url, &jwt);
            let (mc, identity) = spawn_participant(&a, &handle, STREAM_MODULE, None).await;
            let (mut streams, streams_route) =
                device_streams_route(&a, Some(identity), DEVICE_STREAMS, None).await;
            drop(worker);
            for (corr, (method, params)) in (100..).zip([
                ("stream.heads", json!({})),
                ("stream.append", json!({"seq": 1, "entries": ["ff"]})),
                ("stream.read", json!({"device": hex(&bytes::<16>(&keys, "device_pseudonym")), "after": 0, "limit": 1})),
            ]) {
                let refused = rpc_error(&mut streams, streams_route, corr, method, params).await;
                assert_eq!(refused["code"], "unavailable", "stopped Worker must remain unavailable for {method}: {refused}");
            }
            drop((mc, a_module));
        });
}

/// Bad stored entries, refused callers and offline behaviour, through the
/// module and a real Worker. Rows of A's stream are rewritten through the
/// Worker's `/test-stream-row` seam; each read returns the valid entries
/// before the bad one, names it in `invalid` with its pinned reason, and a
/// read after it resumes. An entry sealed under key epoch 9, a backup master
/// key epoch this device's keystore never held, ends the page without an
/// `invalid`, and starting a read at it is `key_unavailable`. Direct, scoped and other reserved callers are refused on
/// every stream op, and another service's methods get that service's
/// unknown-method refusal. With the cloud or only the chain unreachable every
/// op is `unavailable`, and an append never reaches the Worker or the local
/// store.
#[test]
fn device_streams_bad_entries_callers_and_offline_real_worker() {
    if crate::support::run_as_ckdev_test() {
        return;
    }
    use engram_core::control::RecordBody;
    let _kdf_slot = support::kdf();
    let _serial = serial();
    let Some(wrangler) = required_runtime() else {
        return;
    };
    let worker = WorkerHarness::start(wrangler, &[]).expect("start real Worker");
    let account = [0x5E; 16];
    let jwt = worker
        .client_for_account(account)
        .unwrap()
        .account_jwt()
        .to_owned();
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let url = proxy.url();
    const SCOPE_REF: &str = "device-streams-scope";
    tokio::runtime::Builder::new_multi_thread().enable_all().worker_threads(2).build().unwrap().block_on(async {
        let (a, a_module, mut a_operator, a_route, a_handle) = open_supervised_engram_for_door().await;
        let _diagnostics = CutModuleDiagnostics(vec![a_module.clone()]);
        let (_, a_keys) = enroll_and_publish_for_recovery(&mut a_operator, a_route, &a.temp_dir, &url, &jwt).await;
        configure_door_cloud(&a, &url, &jwt);
        let (mc, mc_identity) = spawn_participant(&a, &a_handle, STREAM_MODULE, Some(SCOPE_REF)).await;
        let (ent, ent_identity) = spawn_participant(&a, &a_handle, "entorhinal", None).await;
        let (mut streams, streams_route) = device_streams_route(&a, Some(mc_identity.clone()), DEVICE_STREAMS, None).await;
        let a_device = bytes::<16>(&a_keys, "device_pseudonym");
        let a_key = SigningKey::from_bytes(&bytes::<32>(&a_keys, "device_seed"));
        let bmk0 = keystore_bmk(&a_keys, 0);
        let tag = magic_context_tag(&bmk0);

        // Callers the service does not admit are refused on every op, and a
        // method outside a service's own list gets that service's
        // unknown-method refusal. None of these reaches the cloud.
        proxy.take_requests();
        let ops = [
            ("stream.append", json!({"seq": 1, "entries": ["ff"]})),
            ("stream.read", json!({"device": hex(&a_device), "after": 0, "limit": 1})),
            ("stream.heads", json!({})),
        ];
        let scope = json!({"owner": {"kind": "reserved", "module_id": STREAM_MODULE}, "ref": SCOPE_REF, "scope_epoch": 1});
        for (label, consumer, scope) in [
            ("a direct caller", None, None),
            ("a scoped magic-context bind", Some(mc_identity.clone()), Some(scope)),
            ("reserved:entorhinal", Some(ent_identity.clone()), None),
        ] {
            let (mut caller, route) = device_streams_route(&a, consumer, DEVICE_STREAMS, scope).await;
            for (corr, (method, params)) in (10..).zip(ops.iter()) {
                let refused = rpc_error(&mut caller, route, corr, method, params.clone()).await;
                assert_eq!(refused["code"], "caller_forbidden", "{label} must be refused {method}: {refused}");
            }
        }
        let (mut agent_sync, agent_sync_route) = device_streams_route(&a, Some(mc_identity.clone()), "agent-sync", None).await;
        for (corr, (method, params)) in (20..).zip(ops.iter()) {
            let refused = rpc_error(&mut agent_sync, agent_sync_route, corr, method, params.clone()).await;
            assert_eq!(refused["code"], "invalid_request", "{method} on an agent-sync bind: {refused}");
        }
        for (corr, method) in (30..).zip(["record.read", "identity_log.read", "session.admit"]) {
            let refused = rpc_error(&mut streams, streams_route, corr, method, json!({})).await;
            assert_eq!(refused["code"], "invalid_request", "{method} on a device-streams bind: {refused}");
        }
        let calls = proxy.take_requests();
        assert!(calls.is_empty(), "refused callers and methods must not reach the cloud: {calls:?}");

        // C joins the roster; it signs the forged entry below, and its token
        // reads the stored rows.
        let c_key = SigningKey::from_bytes(&[0xC8; 32]);
        let c_device = engram_core::cloud::sync::device_pseudonym(&c_key.verifying_key().to_bytes());
        tokio::task::block_in_place(|| {
            land_roster_record(&worker, account, &a_key, RecordBody::RosterAdd { new_pubkey: c_key.verifying_key().to_bytes(), device_pseudonym: c_device, ts: now_micros() });
        });
        let entries: Vec<Vec<u8>> = (1..=6u8).map(|n| vec![0xff, n, 0x00, 0xfe]).collect();
        for (corr, seq) in (40..).zip([1u64, 4]) {
            let batch: Vec<String> = entries[seq as usize - 1..seq as usize + 2].iter().map(|e| hex(e)).collect();
            let reply = rpc(&mut streams, streams_route, corr, "stream.append", json!({"seq": seq, "entries": batch})).await;
            assert_eq!(reply["result"], json!({"seq_end": seq + 2}));
        }
        assert_eq!(stream_read(&mut streams, streams_route, 42, a_device, 0).await, stream_page_reply(1, &entries, 6, None));
        let stored = tokio::task::block_in_place(|| cloud_stream_page(&worker, account, &c_key, a_device, tag, 0, 6));
        let original = stored.entries[2].wire.clone();
        let (head, head_seq) = tokio::task::block_in_place(|| worker_root(&worker.client_for_account(account).unwrap(), account));

        // Each replacement of seq 3 must leave 1..2 readable, name seq 3, and
        // leave 4..6 readable after it. Every one is undone before the next.
        let mut tampered = original.clone();
        *tampered.last_mut().unwrap() ^= 0x01;
        let wrong_epoch_key = [0x3C; 32];
        // (what the case is, the replacement wire or None for a move, the expected invalid reason)
        type Replacement<'a> = (&'a str, Option<Vec<u8>>, Option<&'a str>);
        let replacements: [Replacement; 5] = [
            ("a tampered stored wire", Some(tampered), Some("signature_invalid")),
            ("seq 5's wire moved to seq 3", None, Some("metadata_mismatch")),
            ("an entry another member signed for A", Some(craft_stream_entry(&bmk0, account, a_device, &c_key, (head, head_seq), 0, &bmk0, 3, &entries[2])), Some("signature_invalid")),
            ("an entry under a control head off the chain", Some(craft_stream_entry(&bmk0, account, a_device, &a_key, ([0x5A; 32], head_seq), 0, &bmk0, 3, &entries[2])), Some("signature_invalid")),
            ("an entry under an epoch key the device lacks", Some(craft_stream_entry(&bmk0, account, a_device, &a_key, (head, head_seq), 9, &wrong_epoch_key, 3, &entries[2])), None),
        ];
        for (corr, (label, wire, reason)) in (50..).step_by(4).zip(replacements) {
            tokio::task::block_in_place(|| match &wire {
                Some(wire) => stream_row_seam(&worker, account, a_device, tag, json!({"op": "overwrite", "seq": 3, "wire": hex(wire)})),
                None => stream_row_seam(&worker, account, a_device, tag, json!({"op": "move", "from": 5, "to": 3, "keep_source": true})),
            });
            let from_start = stream_read(&mut streams, streams_route, corr, a_device, 0).await;
            assert_eq!(from_start, stream_page_reply(1, &entries[..2], 6, reason.map(|reason| (3, reason))), "{label}: reading from 0");
            match reason {
                Some(_) => assert_eq!(stream_read(&mut streams, streams_route, corr + 1, a_device, 3).await, stream_page_reply(4, &entries[3..], 6, None), "{label}: reading after it resumes"),
                None => {
                    let refused = rpc_error(&mut streams, streams_route, corr + 1, "stream.read", json!({"device": hex(&a_device), "after": 2, "limit": 256})).await;
                    assert_eq!(refused["code"], "key_unavailable", "{label}: reading from it: {refused}");
                }
            }
            tokio::task::block_in_place(|| stream_row_seam(&worker, account, a_device, tag, json!({"op": "overwrite", "seq": 3, "wire": hex(&original)})));
            assert_eq!(stream_read(&mut streams, streams_route, corr + 2, a_device, 0).await, stream_page_reply(1, &entries, 6, None), "{label}: restored");
        }

        // Offline. With every cloud call refused, all three ops are
        // unavailable.
        let store_before = store_row_counts(&a.temp_dir);
        proxy.set_refusal(Some(Box::new(|_: &ProxiedRequest| true)));
        for (corr, (method, params)) in (80..).zip(ops.iter()) {
            let mut params = params.clone();
            if *method == "stream.append" {
                params["seq"] = json!(7);
            }
            let refused = rpc_error(&mut streams, streams_route, corr, method, params).await;
            assert_eq!(refused["code"], "unavailable", "{method} with the cloud unreachable: {refused}");
        }
        // With only the control chain unreachable, all three ops are
        // unavailable too, and the append is never sent: it is sealed against
        // the chain, so nothing reaches a stream route.
        proxy.take_requests();
        proxy.set_refusal(Some(Box::new(|request: &ProxiedRequest| request.path.contains("/chain"))));
        for (corr, (method, params)) in (90..).zip(ops.iter()) {
            let mut params = params.clone();
            if *method == "stream.append" {
                params["seq"] = json!(7);
            }
            let refused = rpc_error(&mut streams, streams_route, corr, method, params).await;
            assert_eq!(refused["code"], "unavailable", "{method} with the chain unreachable: {refused}");
        }
        proxy.set_refusal(None);
        let calls = proxy.take_requests();
        assert!(calls.iter().any(|r| r.refused && r.path.contains("/chain")), "the chain read must be what failed: {calls:?}");
        assert!(calls.iter().all(|r| !r.path.contains("/stream")), "no stream call may follow a failed chain read: {calls:?}");
        assert_eq!(tokio::task::block_in_place(|| cloud_stream_page(&worker, account, &c_key, a_device, tag, 0, 1)).head, 6, "the cloud head is unchanged");
        assert_eq!(store_row_counts(&a.temp_dir), store_before, "a failed stream op writes nothing to engram-store");

        // Missing rows. Deleting seq 3 is a gap there; deleting the head is a
        // gap at the head after the entry before it; deleting every row is a
        // gap at seq 1. None of these moves the head.
        tokio::task::block_in_place(|| stream_row_seam(&worker, account, a_device, tag, json!({"op": "delete", "seq": 3})));
        assert_eq!(stream_read(&mut streams, streams_route, 100, a_device, 0).await, stream_page_reply(1, &entries[..2], 6, Some((3, "gap"))), "a deleted seq 3, reading from 0");
        assert_eq!(stream_read(&mut streams, streams_route, 101, a_device, 3).await, stream_page_reply(4, &entries[3..], 6, None), "a deleted seq 3, reading after it");
        tokio::task::block_in_place(|| stream_row_seam(&worker, account, a_device, tag, json!({"op": "delete", "seq": 6})));
        assert_eq!(stream_read(&mut streams, streams_route, 102, a_device, 5).await, stream_page_reply(6, &[], 6, Some((6, "gap"))), "a deleted head, reading after the entry before it");
        tokio::task::block_in_place(|| {
            for seq in [1, 2, 4, 5] {
                stream_row_seam(&worker, account, a_device, tag, json!({"op": "delete", "seq": seq}));
            }
        });
        assert_eq!(stream_read(&mut streams, streams_route, 103, a_device, 0).await, stream_page_reply(1, &[], 6, Some((1, "gap"))), "every row deleted, reading from 0");
        drop((mc, ent, a_module));
    });
}

/// A delayed client plan must be replaced before it can claim data that a newer
/// published head released. Cloud rows are changed only by real retention here.
#[test]
fn obsolete_staged_base_recaptures_once_after_real_reclamation() {
    if crate::support::run_as_ckdev_test() {
        return;
    }
    let _kdf_slot = crate::support::kdf();
    let _serial = serial();
    let wrangler = required_runtime().expect("required Worker runtime");
    let mut worker = WorkerHarness::start(wrangler, &[]).unwrap();
    let account = [0xB7; 16];
    let client = worker.client_for_account(account).unwrap();
    let jwt = client.account_jwt().to_string();
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();
    runtime.block_on(async {
        let (daemon, _module, mut consumer, route) = open_engram_route_with_storage().await;
        let enrolled = rpc(&mut consumer, route, 10, "engram.enroll", json!({"accountJwt":jwt,"quotaBytes":96_u64*1024*1024*1024})).await;
        rpc(&mut consumer, route, 11, "engram.recovery_confirm", json!({"recoveryCode":enrolled["result"]["recoveryCode"]})).await;
        let source = daemon.temp_dir.join("data/cortexkit/reuseproof");
        std::fs::create_dir_all(source.join("files")).unwrap();
        let original = vec![0x31; 90_000];
        std::fs::write(source.join("files/payload"), &original).unwrap();
        std::fs::write(source.join("engram-catalog.json"), r#"{"schema_version":1,"module_id":"reuseproof","entries":[{"entry_id":"reuseproof/pages","class":"portable","mechanism":"page-db","path":"pages.db","writer_interaction":"read-transaction-live"},{"entry_id":"reuseproof/files","class":"portable","mechanism":"filetree","path":"files"}]}"#).unwrap();
        let db = rusqlite::Connection::open(source.join("pages.db")).unwrap();
        db.execute_batch("PRAGMA page_size=512; PRAGMA journal_mode=WAL; CREATE TABLE t(id INTEGER PRIMARY KEY,v BLOB); WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<600) INSERT INTO t SELECT x,zeroblob(400) FROM n; PRAGMA wal_checkpoint(TRUNCATE)").unwrap();
        let params = json!({"workerUrl":proxy.url(),"accountJwt":jwt});
        rpc(&mut consumer, route, 12, "backup.run", params.clone()).await;
        let home = daemon.temp_dir.join("data/cortexkit/engram");
        let keys: Value = serde_json::from_slice(&std::fs::read(home.join("keystore.json")).unwrap()).unwrap();
        let a = only_staged_journal(&home.join("staging"), &keys, account);
        let old_pages = entry_objects(&a, "reuseproof/pages");
        let mut old = old_pages.clone();
        let old_packs = entry_objects(&a, "reuseproof/files");
        old.extend(old_packs.clone());
        let mut stage = params.clone(); stage["captureOnly"] = json!(true);
        let staged = rpc(&mut consumer, route, 13, "backup.run", stage).await;
        let s = staged["result"]["generation"].as_u64().unwrap();
        let store_path = home.join("store.db");
        let local = rusqlite::Connection::open(&store_path).unwrap();
        let saved: Vec<rusqlite::types::Value> = local.query_row("SELECT * FROM generations WHERE device_seq=?1", [s], |row| (0..row.as_ref().column_count()).map(|i| row.get(i)).collect()).unwrap();
        let s_pub: Vec<u8> = local.query_row("SELECT pub_id FROM generations WHERE device_seq=?1", [s], |row| row.get(0)).unwrap();
        let s_manifest: Vec<u8> = local.query_row("SELECT manifest_object_id FROM generations WHERE device_seq=?1", [s], |row| row.get(0)).unwrap();
        let s_dir = home.join("staging").join(hex(&s_pub));
        let bmk = bytes::<32>(&json!({"bmk":keys["bmks"][0][1]}), "bmk");
        let s_journal = engram_core::staging::Staging {
            dir: s_dir.clone(), bmk: &bmk, chunker_bmk_epoch0: &bmk,
            account_id: account, keyset_id: bytes(&keys, "keyset_id"), key_epoch: 0,
        }.resume().unwrap();
        let mut s_objects = entry_objects(&s_journal, "reuseproof/pages");
        s_objects.extend(entry_objects(&s_journal, "reuseproof/files"));
        let saved_files: Vec<_> = std::fs::read_dir(&s_dir).unwrap().map(|entry| {
            let path = entry.unwrap().path();
            (path.file_name().unwrap().to_owned(), std::fs::read(&path).unwrap())
        }).collect();
        drop(local);
        db.execute("UPDATE t SET v=randomblob(400)", []).unwrap();
        db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)").unwrap();
        std::fs::write(source.join("files/payload"), vec![0x72;90_000]).unwrap();
        // Repack unchanged SQLite metadata pages too, so no A slab is kept
        // alive only for a few internal pages while its file data is replaced.
        // The old payload minimum after repack is 5 objects. B also seals as
        // many fresh pieces as S did for the same group, counted from S's
        // journal rather than hard-coded.
        let s_piece_count_for_limit: usize = s_journal
            .publication
            .as_ref()
            .expect("S must journal its publication plan")
            .declaration
            .closure
            .iter()
            .filter(|claim| {
                claim.object_type == engram_core::envelope::ObjectType::IndexPiece as u8
            })
            .count();
        let mut b_params = params.clone();
        b_params["testGenerationClosureLimit"] = json!(5 + s_piece_count_for_limit);
        let b_reply = rpc(&mut consumer, route, 14, "backup.run", b_params).await;
        assert_eq!(b_reply["result"]["published"], true);
        let b = only_staged_journal(&home.join("staging"), &keys, account);
        let mut current = entry_objects(&b, "reuseproof/pages");
        current.extend(entry_objects(&b, "reuseproof/files"));
        let b_pieces: std::collections::BTreeSet<String> = b
            .publication
            .as_ref()
            .expect("B must journal its publication plan")
            .declaration
            .closure
            .iter()
            .filter(|claim| {
                claim.object_type == engram_core::envelope::ObjectType::IndexPiece as u8
            })
            .map(|claim| hex(&claim.object_id))
            .collect();
        assert_eq!(b_pieces.len(), 1, "reuseproof group shares one fresh piece");
        let a_pieces: std::collections::BTreeSet<String> = a
            .publication
            .as_ref()
            .expect("A must journal its publication plan")
            .declaration
            .closure
            .iter()
            .filter(|claim| {
                claim.object_type == engram_core::envelope::ObjectType::IndexPiece as u8
            })
            .map(|claim| hex(&claim.object_id))
            .collect();
        assert_eq!(a_pieces.len(), 1, "A must seal one shared piece");
        let mut old_only: BTreeSet<_> = old.keys().filter(|id| !current.contains_key(*id)).cloned().collect();
        old_only.extend(a_pieces.iter().filter(|id| !b_pieces.contains(*id)).cloned());
        let mut s_only: BTreeSet<_> = s_objects.keys().filter(|id| !current.contains_key(*id)).cloned().collect();
        s_only.insert(hex(&s_manifest));
        // Obsolete staged pieces must never be claimed either: S sealed one
        // shared piece for its two entries, all fresh relative to B.
        let s_pieces: std::collections::BTreeSet<String> = s_journal
            .publication
            .as_ref()
            .expect("S must journal its publication plan")
            .declaration
            .closure
            .iter()
            .filter(|claim| {
                claim.object_type == engram_core::envelope::ObjectType::IndexPiece as u8
            })
            .map(|claim| hex(&claim.object_id))
            .collect();
        assert_eq!(s_pieces.len(), 1, "S must seal one shared piece");
        for id in &s_pieces {
            assert!(!b_pieces.contains(id), "B must seal fresh pieces when its base is obsolete");
        }
        s_only.extend(s_pieces.iter().cloned());
        // Repack with the lowered limit obsoletes A's metadata slabs, so the
        // reclaimed set must contain both a slab and the changed file's pack,
        // alongside the obsolete pieces checked above.
        assert!(old_only.iter().any(|id| old_pages.get(id) == Some(&engram_core::envelope::ObjectType::Slab)));
        assert!(old_only.iter().any(|id| old_packs.contains_key(id)));
        rpc(&mut consumer, route, 15, "engram.retention_set", json!({"keepGenerations":1,"workerUrl":proxy.url(),"accountJwt":jwt})).await;
        tokio::task::block_in_place(|| {
            reclaim_v3_objects(&client,account,&old_only,&current.keys().cloned().collect());
            let retained=worker.account_rows(account,"SELECT COUNT(*) FROM v3_generations WHERE state=0").unwrap();
            assert_eq!(retained,vec![vec![Some("1".into())]],"only B remains retained");
        });
        // Restore only the client-side delayed plan, modeling interrupted cleanup.
        let local = rusqlite::Connection::open(&store_path).unwrap();
        let placeholders = (1..=saved.len()).map(|i|format!("?{i}")).collect::<Vec<_>>().join(",");
        local.execute("DELETE FROM generation_retirement_tombstones WHERE device_seq=?1", [s]).unwrap();
        local.execute(&format!("INSERT INTO generations VALUES ({placeholders})"), rusqlite::params_from_iter(saved)).unwrap();
        drop(local);
        std::fs::create_dir_all(&s_dir).unwrap();
        for (name,bytes) in saved_files { std::fs::write(s_dir.join(name),bytes).unwrap(); }
        db.execute("UPDATE t SET v=zeroblob(400)", []).unwrap();
        db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)").unwrap();
        let expected_db = std::fs::read(source.join("pages.db")).unwrap();
        std::fs::write(source.join("files/payload"), &original).unwrap();
        proxy.take_requests();
        let mut publish = params.clone(); publish["generation"] = json!(s);
        let frame = route_request_with(&mut consumer, route, 16, json!({"method":"backup.publish","params":publish}), CLOUD_WORK_TIMEOUT).await;
        let requests = proxy.take_requests();
        let old_claims = forwarded_claim_batches(&requests).iter().filter(|(_,ids)|!ids.is_disjoint(&s_only)).count();
        let old_puts = forwarded_put_ids(&requests).iter().filter(|id|s_only.contains(*id)).count();
        assert_eq!((old_claims,old_puts),(0,0),"obsolete S-only ids must receive zero ClaimBatch/PUT requests");
        assert_eq!(frame.header.ty, FrameType::Response, "obsolete base must recapture once: {}", String::from_utf8_lossy(&frame.body));
        let repaired: Value = serde_json::from_slice(&frame.body).unwrap();
        assert_eq!(repaired["result"]["published"],true,"{repaired}");
        let commits = requests.iter().filter(|request| !request.refused && request.json_body.as_ref().is_some_and(|body|body["request"]["op"]=="v3.commit")).count();
        assert_eq!(commits,1,"one replacement generation must publish");
        let local = rusqlite::Connection::open(&store_path).unwrap();
        let c: u64 = local.query_row("SELECT MAX(device_seq) FROM generations",[],|row|row.get(0)).unwrap();
        assert_eq!(c,s+2,"only one replacement capture is allocated");
        let strikes: u64 = local.query_row("SELECT consecutive_failures FROM capture_attempt_latch WHERE id=1",[],|row|row.get(0)).unwrap();
        assert_eq!(strikes,0,"obsolete staged base must not spend a capture strike");
        drop(local);
        std::fs::rename(home.join("staging"),home.join("staging-hidden")).unwrap();
        std::fs::rename(home.join("page-map-cache"),home.join("page-map-cache-hidden")).unwrap();
        let target = daemon.temp_dir.join("repaired-restore");
        rpc(&mut consumer, route,17,"restore.run",json!({"generation":c,"targetRoot":target,"workerUrl":proxy.url(),"accountJwt":jwt})).await;
        assert_eq!(std::fs::read(target.join("reuseproof_files/payload")).unwrap(),original);
        assert_eq!(std::fs::read(target.join("reuseproof_pages/reuseproof/pages")).unwrap(),expected_db);
    });
}

/// An unavailable capture-time head read must not prevent local staging. Cloud
/// publication still reads the head before claiming any staged or reused piece.
#[test]
fn unavailable_capture_head_read_stages_locally_then_publishes_after_reconnect() {
    if crate::support::run_as_ckdev_test() {
        return;
    }
    let _kdf_slot = crate::support::kdf();
    let _serial = serial();
    let wrangler = required_runtime().expect("required Worker runtime");
    let worker = WorkerHarness::start(wrangler, &[]).unwrap();
    let client = worker.client_for_account([0xB8; 16]).unwrap();
    let jwt = client.account_jwt().to_string();
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();
    runtime.block_on(async {
        let (daemon, _module, mut consumer, route, log) =
            open_engram_route_with_storage_logged().await;
        let enrolled = rpc(&mut consumer, route, 10, "engram.enroll", json!({
            "accountJwt": jwt, "quotaBytes": 1024_u64 * 1024 * 1024
        })).await;
        rpc(&mut consumer, route, 11, "engram.recovery_confirm", json!({
            "recoveryCode": enrolled["result"]["recoveryCode"]
        })).await;
        let source = daemon.temp_dir.join("offline-capture-source");
        std::fs::create_dir_all(source.join("tree")).unwrap();
        std::fs::write(source.join("tree/data.bin"), vec![0x31; 96_000]).unwrap();
        let descriptor = daemon.temp_dir.join("offline-capture-catalog.json");
        std::fs::write(&descriptor, r#"{"schema_version":1,"module_id":"offline","entries":[{"entry_id":"offline/tree","class":"portable","mechanism":"filetree","path":"tree"}]}"#).unwrap();
        let params = json!({
            "descriptorPath": descriptor, "sourceRoot": source,
            "workerUrl": proxy.url(), "accountJwt": jwt
        });
        rpc(&mut consumer, route, 12, "backup.run", params.clone()).await;
        let home = daemon.temp_dir.join("data/cortexkit/engram");
        let mut last_generation = 1;
        for (index, transport) in [false, true].into_iter().enumerate() {
            let expected = vec![0x41 + index as u8; 96_000];
            std::fs::write(source.join("tree/data.bin"), &expected).unwrap();
            proxy.take_requests();
            if transport {
                proxy.set_fault(Some(Box::new(|request| {
                    (request.method == "GET" && request.path.ends_with("/state"))
                        .then_some(ProxyFault::DropRequest)
                })));
            } else {
                proxy.set_refusal(Some(Box::new(|request| {
                    request.method == "GET" && request.path.ends_with("/state")
                })));
            }
            let line_start = log.lines().len();
            let error = rpc_error(&mut consumer, route, 20 + index as u64 * 3,
                "backup.run", params.clone()).await;
            let local = rusqlite::Connection::open(home.join("store.db")).unwrap();
            let generation: u64 = local.query_row(
                "SELECT MAX(device_seq) FROM generations", [], |row| row.get(0)
            ).unwrap();
            assert_eq!(generation, last_generation + 1,
                "head read failure must still stage a local generation: {error}");
            let (published, pub_id): (bool, Vec<u8>) = local.query_row(
                "SELECT published,pub_id FROM generations WHERE device_seq=?1", [generation],
                |row| Ok((row.get(0)?,row.get(1)?))
            ).unwrap();
            assert!(!published, "the unavailable cloud cannot publish this generation");
            assert!(home.join("staging").join(hex(&pub_id)).join("journal.bin").is_file());
            assert_eq!(error["code"], "publish_cloud_head_read_failed", "{error}");
            let lines = log.lines();
            let warnings: Vec<_> = lines[line_start..].iter().filter(|line| {
                line.starts_with("engram: capture head reconciliation unavailable (")
            }).collect();
            assert_eq!(warnings.len(), 1, "one capture fallback diagnostic: {lines:#?}");
            assert!(warnings[0].contains(if transport { "Http(" } else { "Rejected(503," }),
                "the diagnostic must name the head-read error: {}", warnings[0]);
            let offline_requests = proxy.take_requests();
            assert!(offline_requests.iter().any(|request| {
                request.method == "GET" && request.path.ends_with("/state")
                    && (request.refused || request.fault == Some(ProxyFault::DropRequest))
            }));
            assert!(forwarded_claim_batches(&offline_requests).is_empty(),
                "publish admission must not claim while its head read is unavailable");
            assert!(forwarded_put_ids(&offline_requests).is_empty());

            proxy.set_refusal(None);
            proxy.set_fault(None);
            let mut publish = params.clone();
            publish["generation"] = json!(generation);
            let resumed = rpc(&mut consumer, route, 21 + index as u64 * 3,
                "backup.publish", publish).await;
            assert_eq!(resumed["result"]["generation"], generation,
                "reconnect must publish the locally staged generation, not recapture");
            assert_eq!(resumed["result"]["published"], true);
            let requests = proxy.take_requests();
            let head_read = requests.iter().position(|request| {
                request.method == "GET" && request.path.ends_with("/state") && !request.refused
            }).expect("publication must read the head again after reconnect");
            let claim = requests.iter().position(|request| claim_batch_seq(request).is_some())
                .expect("reconnected publication must claim its staged uploads");
            assert!(head_read < claim, "publication admission must precede claims");
            assert!(!forwarded_put_ids(&requests).is_empty());
            assert_eq!(local.query_row::<u64,_,_>(
                "SELECT MAX(device_seq) FROM generations", [], |row| row.get(0)
            ).unwrap(), generation);
            drop(local);
            last_generation = generation;
        }
        std::fs::rename(home.join("staging"), home.join("staging-hidden")).unwrap();
        let restored = daemon.temp_dir.join("reconnected-restore");
        rpc(&mut consumer, route, 40, "restore.run", json!({
            "generation": last_generation, "targetRoot": restored,
            "workerUrl": proxy.url(), "accountJwt": jwt
        })).await;
        assert_eq!(std::fs::read(restored.join("offline_tree/data.bin")).unwrap(),
            vec![0x42; 96_000]);
    });
}

/// The tables the excluded-table fixture's entry declares in `exclude_tables`.
const EXCLUDED_TABLES: [&str; 2] = ["log", "seen"];

/// A WAL page-db source with automatic checkpoints off, so captures read most
/// rows through the pager from the log. `state` is kept (some rows spill into
/// overflow pages). `log` (a foreign key into `state`, two explicit indexes,
/// overflow rows in the table and in an index) and `seen` (WITHOUT ROWID, a
/// secondary index, overflow keys) are excluded.
fn excluded_table_fixture(path: &std::path::Path) -> rusqlite::Connection {
    let db = rusqlite::Connection::open(path).unwrap();
    db.execute_batch(
        "PRAGMA page_size=4096;
         PRAGMA journal_mode=WAL;
         PRAGMA wal_autocheckpoint=0;
         CREATE TABLE state(id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, body BLOB);
         CREATE TABLE log(id INTEGER PRIMARY KEY, state_id INTEGER REFERENCES state(id),
                          at INTEGER, msg TEXT);
         CREATE INDEX log_at ON log(at);
         CREATE INDEX log_msg ON log(msg);
         CREATE TABLE seen(key TEXT PRIMARY KEY, n INTEGER) WITHOUT ROWID;
         CREATE INDEX seen_n ON seen(n);",
    )
    .unwrap();
    let tx = db.unchecked_transaction().unwrap();
    for id in 0..300i64 {
        let body = if id % 15 == 0 {
            vec![id as u8; 9_000]
        } else {
            vec![id as u8; 40]
        };
        tx.execute(
            "INSERT INTO state(id, name, body) VALUES (?1, ?2, ?3)",
            (id, format!("state-{id}"), body),
        )
        .unwrap();
    }
    for id in 0..20_000i64 {
        let msg = if id % 700 == 0 {
            format!("{id}-{}", "m".repeat(6_000))
        } else {
            format!("log line {id} of a module that writes a lot of them")
        };
        tx.execute(
            "INSERT INTO log(id, state_id, at, msg) VALUES (?1, ?2, ?3, ?4)",
            (id, id % 300, id * 7, msg),
        )
        .unwrap();
    }
    for n in 0..3_000i64 {
        let key = if n % 300 == 0 {
            format!("{n}-{}", "k".repeat(5_000))
        } else {
            format!("seen-key-{n:08}")
        };
        tx.execute("INSERT INTO seen(key, n) VALUES (?1, ?2)", (key, n))
            .unwrap();
    }
    tx.commit().unwrap();
    db
}

type KeptRow = (i64, String, Option<Vec<u8>>);

fn kept_rows(db: &rusqlite::Connection) -> Vec<KeptRow> {
    let mut statement = db
        .prepare("SELECT id, name, body FROM state NOT INDEXED ORDER BY id")
        .unwrap();
    let rows = statement
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    rows
}

fn source_pages(db: &rusqlite::Connection) -> Vec<Vec<u8>> {
    let mut statement = db
        .prepare("SELECT data FROM sqlite_dbpage ORDER BY pgno")
        .unwrap();
    let pages = statement
        .query_map([], |row| row.get::<_, Vec<u8>>(0))
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    pages
}

/// Page numbers `dbstat` places in any b-tree not named in `excluded_trees`:
/// the kept tables, their indexes, and the schema.
fn kept_pages(db: &rusqlite::Connection, excluded_trees: &[&str]) -> BTreeSet<u32> {
    let mut statement = db
        .prepare("SELECT DISTINCT pageno, name FROM dbstat")
        .unwrap();
    let pages = statement
        .query_map([], |row| {
            Ok((row.get::<_, u32>(0)?, row.get::<_, String>(1)?))
        })
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    pages
        .into_iter()
        .filter(|(_, name)| !excluded_trees.contains(&name.as_str()))
        .map(|(page, _)| page)
        .collect()
}

fn integrity(db: &rusqlite::Connection) -> Vec<String> {
    let mut statement = db.prepare("PRAGMA integrity_check").unwrap();
    let rows = statement
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<Vec<String>, _>>()
        .unwrap();
    rows
}

/// A module declares `exclude_tables` on its page-db entry, end to end through
/// a real Worker. Generation 1 publishes the database with the excluded
/// tables emptied. Generation 2 follows heavy churn in the excluded tables
/// (and an index added to one of them) and light churn in the kept table: the
/// slab pages its publication uploads are the kept churn plus at most a few
/// rewritten freelist pages. Restored from the cloud alone into a fresh
/// directory, the file is a normal SQLite database: integrity_check ok, no
/// foreign key violations, the excluded tables empty and writable, the kept
/// table identical row for row. Generation 3 meets a kept table with a foreign
/// key into an excluded one: that entry alone is skipped with a named reason
/// and carried forward, while the module's other entry publishes.
#[test]
fn pagedb_excluded_tables_upload_only_kept_churn_and_restore_empty_from_the_cloud() {
    if crate::support::run_as_ckdev_test() {
        return;
    }
    let _kdf_slot = crate::support::kdf();
    let _serial = serial();
    let Some(wrangler) = required_runtime() else {
        return;
    };
    let worker = WorkerHarness::start(wrangler, &[]).expect("start real Worker");
    let account_id = [0xE7; 16];
    let worker_client = worker
        .client_for_account(account_id)
        .expect("account client");
    let proxy = RecordingProxy::start(worker.base_url()).expect("start recording proxy");
    let proxy_url = proxy.url();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();
    runtime.block_on(async {
        let (daemon, _module, mut consumer, route) = open_engram_route_with_storage().await;
        let enrolled = rpc(
            &mut consumer,
            route,
            10,
            "engram.enroll",
            json!({
                "accountJwt": worker_client.account_jwt(),
                "quotaBytes": 96_u64 * 1024 * 1024 * 1024,
            }),
        )
        .await;
        let recovery_code = enrolled["result"]["recoveryCode"].as_str().unwrap();
        rpc(
            &mut consumer,
            route,
            11,
            "engram.recovery_confirm",
            json!({ "recoveryCode": recovery_code }),
        )
        .await;

        let source = daemon.temp_dir.join("source");
        std::fs::create_dir_all(source.join("tree")).unwrap();
        let db = excluded_table_fixture(&source.join("pages.db"));
        std::fs::write(source.join("tree/f.bin"), vec![0x11; 96_000]).unwrap();
        let descriptor = daemon.temp_dir.join("engram-catalog.json");
        std::fs::write(
            &descriptor,
            r#"{"schema_version":1,"module_id":"xt","entries":[
                {"entry_id":"xt/pages","class":"portable","mechanism":"page-db","path":"pages.db","writer_interaction":"read-transaction-live","exclude_tables":["log","seen"]},
                {"entry_id":"xt/file","class":"portable","mechanism":"filetree","path":"tree"}
            ]}"#,
        )
        .unwrap();
        let params = json!({
            "descriptorPath": descriptor,
            "sourceRoot": source,
            "workerUrl": proxy_url,
            "accountJwt": worker_client.account_jwt(),
        });

        let first = rpc(&mut consumer, route, 12, "backup.run", params.clone()).await;
        assert_eq!(first["result"]["published"], true, "{first}");
        let reported = &first["result"]["pageDb"][0];
        assert_eq!(reported["capture"], "base", "{first}");
        assert_eq!(reported["excludeTables"]["tables"], json!(EXCLUDED_TABLES));
        let mut trees: Vec<String> =
            serde_json::from_value(reported["excludeTables"]["trees"].clone()).unwrap();
        trees.sort();
        assert_eq!(trees, ["log", "log_at", "log_msg", "seen", "seen_n"], "{first}");
        assert_eq!(reported["excludeTables"]["warnings"], json!([]), "{first}");

        // Heavy churn in the excluded tables, an index added to one of them,
        // and two small updates to the kept table.
        let pages_before = source_pages(&db);
        db.execute_batch(
            "UPDATE log SET msg = msg || ' (rewritten)' WHERE id % 2 = 0;
             INSERT INTO log(state_id, at, msg)
               SELECT id % 300, id, 'more log ' || id FROM log WHERE id < 3000;
             DELETE FROM seen WHERE n % 3 = 0;
             CREATE INDEX log_state ON log(state_id);
             UPDATE state SET body = x'0102' WHERE id IN (7, 151);",
        )
        .unwrap();
        let pages_after = source_pages(&db);
        let changed = |pages: &BTreeSet<u32>| {
            pages
                .iter()
                .filter(|&&page| {
                    pages_before.get(page as usize - 1) != pages_after.get(page as usize - 1)
                })
                .count()
        };
        let raw_changed = changed(&(1..=pages_after.len() as u32).collect());
        let kept_changed = changed(&kept_pages(
            &db,
            &["log", "log_at", "log_msg", "log_state", "seen", "seen_n"],
        ));
        assert!(
            raw_changed > 200,
            "the churn must rewrite many pages for the comparison to mean anything: {raw_changed}"
        );
        let expected_kept = kept_rows(&db);

        proxy.take_requests();
        let second = rpc(&mut consumer, route, 13, "backup.run", params.clone()).await;
        assert_eq!(second["result"]["published"], true, "{second}");
        let second_generation = second["result"]["generation"].as_u64().unwrap();
        let requests = proxy.take_requests();

        // Upload accounting at the wire: every slab of the entry the Worker
        // received a PUT for, counted in pages.
        let data_dir = daemon.temp_dir.join("data/cortexkit/engram");
        let staging_root = data_dir.join("staging");
        let keys: Value =
            serde_json::from_slice(&std::fs::read(data_dir.join("keystore.json")).unwrap())
                .unwrap();
        let journal = only_staged_journal(&staging_root, &keys, account_id);
        let put_ids: BTreeSet<String> = forwarded_put_ids(&requests).into_iter().collect();
        let uploaded_pages: u64 = engram_core::staging::entry_closure(&journal.entries["xt/pages"])
            .filter(|reference| reference.object_type == engram_core::envelope::ObjectType::Slab)
            .filter(|reference| put_ids.contains(&hex(&reference.object_id)))
            .map(|reference| reference.raw_len.div_ceil(4096))
            .sum();
        eprintln!(
            "excluded-table churn: uploaded {uploaded_pages} slab pages for {kept_changed} changed \
             kept pages ({raw_changed} pages changed in the raw file)"
        );
        // The kept churn, plus page 1 and the freelist trunks whose buckets
        // gained or lost free pages.
        assert!(
            uploaded_pages as usize <= kept_changed + 6,
            "generation 2 uploaded {uploaded_pages} slab pages for {kept_changed} changed kept \
             pages: pages for the excluded-table churn were uploaded ({raw_changed} pages \
             changed in the raw file)"
        );

        let reported = &second["result"]["pageDb"][0];
        assert_eq!(reported["capture"], "patch", "{second}");
        let mut trees: Vec<String> =
            serde_json::from_value(reported["excludeTables"]["trees"].clone()).unwrap();
        trees.sort();
        assert_eq!(
            trees,
            ["log", "log_at", "log_msg", "log_state", "seen", "seen_n"],
            "the new index is emptied without being declared: {second}"
        );

        // Restore generation 2 with nothing local to lean on.
        let staging_aside = daemon.temp_dir.join("staging-moved-aside");
        let cache_dir = data_dir.join("page-map-cache");
        let cache_aside = daemon.temp_dir.join("cache-moved-aside");
        std::fs::rename(&staging_root, &staging_aside).unwrap();
        if cache_dir.exists() {
            std::fs::rename(&cache_dir, &cache_aside).unwrap();
        }
        let restored_dir = daemon.temp_dir.join("restored-excluded");
        let restore = rpc(
            &mut consumer,
            route,
            14,
            "restore.run",
            json!({
                "generation": second_generation,
                "targetRoot": restored_dir,
                "workerUrl": proxy_url,
                "accountJwt": worker_client.account_jwt(),
            }),
        )
        .await;
        assert!(
            restore["result"]["restored"]
                .as_array()
                .unwrap()
                .contains(&json!("xt/pages")),
            "{restore}"
        );
        let restored = rusqlite::Connection::open(restored_dir.join("xt_pages/xt/pages")).unwrap();
        assert_eq!(integrity(&restored), ["ok"]);
        let violations: i64 = restored
            .query_row("SELECT COUNT(*) FROM pragma_foreign_key_check", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert_eq!(violations, 0);
        for table in EXCLUDED_TABLES {
            let rows: i64 = restored
                .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
                    row.get(0)
                })
                .unwrap();
            assert_eq!(rows, 0, "excluded table {table} restored with rows");
        }
        assert!(
            kept_rows(&restored) == expected_kept,
            "the kept table differs from the source"
        );
        restored
            .execute_batch(
                "INSERT INTO log(state_id, at, msg) VALUES (1, 1, 'after restore');
                 INSERT INTO seen(key, n) VALUES ('after restore', 1);",
            )
            .unwrap();
        assert_eq!(integrity(&restored), ["ok"], "writes after the restore");
        drop(restored);
        std::fs::rename(&staging_aside, &staging_root).unwrap();
        if cache_aside.exists() {
            std::fs::rename(&cache_aside, &cache_dir).unwrap();
        }

        // A kept table gains a foreign key into an excluded one: that entry
        // cannot be masked, so it alone is skipped and carried forward while
        // the module's filetree entry publishes its new bytes.
        db.execute_batch(
            "CREATE TABLE pinned(id INTEGER PRIMARY KEY, log_id INTEGER REFERENCES log(id));",
        )
        .unwrap();
        std::fs::write(source.join("tree/f.bin"), vec![0x22; 96_000]).unwrap();
        let third = rpc(&mut consumer, route, 15, "backup.run", params.clone()).await;
        assert_eq!(third["result"]["published"], true, "{third}");
        assert_eq!(third["result"]["pageDb"], json!([]), "{third}");
        let status = rpc(&mut consumer, route, 16, "backup.status", params.clone()).await;
        let last = &status["result"]["lastGeneration"];
        let skips: Vec<&Value> = last["skips"]
            .as_array()
            .expect("skips")
            .iter()
            .filter(|skip| skip["entryId"] == "xt/pages")
            .collect();
        assert_eq!(skips.len(), 1, "{last}");
        assert_eq!(skips[0]["cause"], "page_db_exclusion_refused");
        let reason = skips[0]["reason"].as_str().unwrap();
        assert!(
            reason.contains("foreign key into excluded table \"log\"")
                && reason.contains(&format!(
                    "last good copy carried unchanged from generation {second_generation}"
                )),
            "{reason}"
        );
        let entries = last["entries"].as_array().expect("entries");
        let entry = |id: &str| {
            entries
                .iter()
                .find(|entry| entry["entryId"] == id)
                .unwrap_or_else(|| panic!("{id} in {last}"))
                .clone()
        };
        // The carried PageDb entry counts only its own payload, which is
        // none; the shared xt group piece is counted once on its own line.
        assert_eq!(entry("xt/pages")["newObjects"], json!(0), "carried: {last}");
        assert_eq!(entry("xt/pages")["newBytes"], json!(0), "carried: {last}");
        assert!(entry("xt/file")["newObjects"].as_u64().unwrap() > 0, "{last}");
        drop(db);
    });
}

#[test]
fn cut_reads_use_published_bytes_after_two_device_divergence_real_worker() {
    if crate::support::run_as_ckdev_test() {
        return;
    }
    let _kdf_slot = support::kdf();
    let _serial = serial();
    let Some(wrangler) = required_runtime() else {
        return;
    };
    let worker = WorkerHarness::start(wrangler, &[]).unwrap();
    let account = [0xE5; 16];
    let mut client = worker.client_for_account(account).unwrap();
    let jwt = client.account_jwt().to_owned();
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let url = proxy.url();
    tokio::runtime::Builder::new_multi_thread().enable_all().worker_threads(2).build().unwrap().block_on(async {
        let (a,a_module,mut operator,a_route,a_handle)=open_supervised_engram_for_door().await;
        let (code,_)=enroll_and_publish_for_old_plan_sessions(&worker,&mut operator,a_route,&a.temp_dir,&url,&jwt).await;
        configure_door_cloud(&a,&url,&jwt);
        let (a_mc,mut a_stream,a_stream_route)=open_door_participant(&a,&a_handle,"mc").await;
        let (b,b_module,mut b_operator,b_route,b_handle)=open_supervised_engram_for_door().await;
        let b_url=worker.base_url().to_owned();
        recover_on_fresh_machine(&mut b_operator,b_route,&b_url,&jwt,account,&code).await;
        configure_door_cloud(&b,&b_url,&jwt);
        let (b_mc,mut b_stream,b_stream_route)=open_door_participant(&b,&b_handle,"mc").await;
        let (b_ent,mut b_cut,b_cut_route)=open_door_participant(&b,&b_handle,"entorhinal").await;
        let _diagnostics=CutModuleDiagnostics(vec![a_module.clone(),b_module.clone()]);
        let session=[0x81;16];let cut=[0x82;16];
        rpc(&mut a_stream,a_stream_route,10,"session.admit",json!({"sessionRef":hex(&session),"fromOffset":0,"bytes":hex(b"abc")})).await;
        let deadline=tokio::time::Instant::now()+std::time::Duration::from_secs(90);
        loop {
            let covered=rpc(&mut a_stream,a_stream_route,11,"session.cover",json!({"sessionRef":hex(&session)})).await;
            if covered["result"]["cloudOffset"]==3 {break;}
            assert!(tokio::time::Instant::now()<deadline,"prefix not covered: {covered}");
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        // With no upload running, session.offsets reports what session.cover
        // reports, through the same participant route.
        let covered=rpc(&mut a_stream,a_stream_route,110,"session.cover",json!({"sessionRef":hex(&session)})).await;
        let offsets=rpc(&mut a_stream,a_stream_route,111,"session.offsets",json!({"sessionRef":hex(&session)})).await;
        assert_eq!(offsets["result"],covered["result"]);
        assert_eq!(offsets["result"],json!({"durableOffset":3,"cloudOffset":3}));
        // A keeps an offline suffix while B replaces the writer from the shared prefix.
        proxy.set_refusal(Some(Box::new(|_|true)));
        rpc(&mut a_stream,a_stream_route,12,"session.admit",json!({"sessionRef":hex(&session),"fromOffset":3,"bytes":hex(b"XXXX")})).await;
        let cloud=json!({"sessionRef":hex(&session),"workerUrl":b_url,"accountJwt":jwt,"confirm":true});
        rpc(&mut b_operator,b_route,13,"session.register",cloud.clone()).await;
        assert_eq!(rpc(&mut b_operator,b_route,14,"session.force_take",cloud).await["result"]["leaseState"],"active");
        rpc(&mut b_stream,b_stream_route,15,"session.admit",json!({"sessionRef":hex(&session),"fromOffset":3,"bytes":hex(b"YYYY")})).await;
        rpc(&mut b_cut,b_cut_route,16,"cut.seal",json!({"cutId":hex(&cut),"items":[cut_item(session,"reserved:mc",b"abcYYYY")]})).await;
        await_cut(&mut b_cut,b_cut_route,cut,"state","published").await;
        proxy.set_refusal(None);
        let params=json!({"sessionRef":hex(&session),"fromOffset":3,"limit":4,"cutId":hex(&cut)});
        let read=rpc(&mut a_stream,a_stream_route,17,"session.read",params).await;
        assert_eq!(read["result"]["bytes"],hex(b"YYYY"),"a cut read must not relabel A's divergent offline suffix as B's bytes");
        assert_eq!(read["result"]["digest"],cut_item(session,"reserved:mc",b"abcYYYY")["digest"],"cut-bound reads must carry the sealed stream digest");
        // Release the seal fence, then extend B's live end without extending the cut.
        rpc(&mut b_cut,b_cut_route,18,"cut.abort",json!({"cutId":hex(&cut)})).await;
        rpc(&mut b_stream,b_stream_route,19,"session.admit",json!({"sessionRef":hex(&session),"fromOffset":7,"bytes":hex(b"ZZ")})).await;
        let deadline=tokio::time::Instant::now()+std::time::Duration::from_secs(90);
        loop {
            let covered=rpc(&mut b_stream,b_stream_route,191,"session.cover",json!({"sessionRef":hex(&session)})).await;
            if covered["result"]["cloudOffset"]==9 {break;}
            assert!(tokio::time::Instant::now()<deadline,"live suffix not covered: {covered}");
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        let live=rpc(&mut b_stream,b_stream_route,192,"session.read",json!({"sessionRef":hex(&session),"fromOffset":1,"limit":8})).await;
        assert_eq!(live["result"]["bytes"],hex(b"bcYYYYZZ"));
        assert!(live["result"].get("digest").is_none());
        for (stream,route) in [(&mut a_stream,a_stream_route),(&mut b_stream,b_stream_route)] {
            let read=rpc(stream,route,20,"session.read",json!({"sessionRef":hex(&session),"fromOffset":1,"limit":8,"cutId":hex(&cut)})).await;
            assert_eq!(read["result"]["bytes"],hex(b"bcYYYY"),"cut-bound reads must stop at the manifest end");
            assert_eq!(read["result"]["streamEnd"],7);
            assert_eq!(rpc_error(stream,route,21,"session.read",json!({"sessionRef":hex(&session),"fromOffset":8,"limit":1,"cutId":hex(&cut)})).await["code"],"offset_out_of_range");
        }
        // A valid signature authenticates the claim, not the stream bytes it names.
        let wrong_cut=[0x83;16];
        let b_keys:Value=serde_json::from_slice(&std::fs::read(b.temp_dir.join("data/cortexkit/engram/keystore.json")).unwrap()).unwrap();
        let mut wrong_item=cut_item(session,"reserved:mc",b"abcYYYY");wrong_item["digest"]=json!("00".repeat(32));
        tokio::task::block_in_place(|| {
            client.mint_worker_token(account,&SigningKey::from_bytes(&bytes::<32>(&b_keys,"device_seed")),bytes::<32>(&b_keys,"control_head"),b_keys["account_generation"].as_u64().unwrap() as u32).unwrap();
            let reply=reqwest::blocking::Client::builder().pool_max_idle_per_host(0).build().unwrap()
                .put(format!("{}/a/{}/cut/{}",worker.base_url(),hex(&account),hex(&wrong_cut)))
                .bearer_auth(client.worker_token().unwrap()).body(cut_wire(&b_keys,wrong_cut,wrong_item)).send().unwrap();
            assert_eq!(reply.status(),200);
        });
        for (from,limit) in [(3,4),(7,0)] {
            assert_eq!(rpc_error(&mut a_stream,a_stream_route,22,"session.read",json!({"sessionRef":hex(&session),"fromOffset":from,"limit":limit,"cutId":hex(&wrong_cut)})).await["code"],"unavailable","cloud bytes must match the cut even for an empty range");
        }
        drop((a_module,b_module,a_mc,b_mc,b_ent));
    });
}
