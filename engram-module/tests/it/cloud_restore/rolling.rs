use super::{bytes, open_engram_route_with_storage, read_keystore, required_runtime, rpc, serial};
use engram_core::staging::Staging;
use engram_worker_harness::{
    hex,
    proxy::{ProxiedRequest, RecordingProxy},
    WorkerHarness,
};
use serde_json::json;
use std::{
    collections::BTreeSet,
    path::Path,
    sync::mpsc,
    time::{Duration, Instant},
};

const READ_WIDTH: usize = 8;
// Leave headroom before the cloud client's 120 s HTTP request deadline, so
// even on timeout the restore can finish without retrying the held GET.
const HOLD_TIMEOUT: Duration = Duration::from_secs(90);

fn object_read(request: &ProxiedRequest) -> bool {
    request.method == "GET" && request.path.starts_with("/o/")
}

type Release = (Result<(), mpsc::RecvTimeoutError>, Duration);

fn hold_until_next_window(
    proxy: &RecordingProxy,
    paths: &BTreeSet<String>,
    slow_path: Option<String>,
) -> mpsc::Receiver<Release> {
    let (release, wait_for_ninth) = mpsc::channel();
    let (report, outcome) = mpsc::channel();
    let mut hold = Some((wait_for_ninth, report));
    let mut remaining = paths.clone();
    let total = remaining.len();
    proxy.hold_responses(Box::new(move |request| {
        if !object_read(request) || !remaining.remove(&request.path) {
            return None;
        }
        let arrived = total - remaining.len();
        if arrived == READ_WIDTH + 1 {
            // After a timeout, the next window can arrive but can no longer
            // change how the hold ended.
            let _ = release.send(());
        }
        if !slow_path
            .as_ref()
            .map_or(arrived == 1, |path| path == &request.path)
        {
            return None;
        }
        let (wait_for_ninth, report) = hold.take().expect("only one read is held");
        let started = Instant::now();
        Some(Box::new(move || {
            let result =
                wait_for_ninth.recv_timeout(HOLD_TIMEOUT.saturating_sub(started.elapsed()));
            let _ = report.send((result, started.elapsed()));
        }))
    }));
    outcome
}

fn assert_rolling_restore(
    proxy: &RecordingProxy,
    paths: &BTreeSet<String>,
    outcome: mpsc::Receiver<Release>,
    elapsed: Duration,
) {
    let reads: Vec<_> = proxy
        .take_requests()
        .into_iter()
        .filter(|request| object_read(request) && paths.contains(&request.path))
        .map(|request| request.path)
        .collect();
    assert_eq!(
        reads.len(),
        paths.len(),
        "the restore must fetch each object once"
    );
    assert_eq!(&reads.into_iter().collect::<BTreeSet<_>>(), paths);
    let (released, held) = outcome.try_recv().expect("the proxy held a response");
    eprintln!(
        "{} object reads, slow response held for {:.3} s ({released:?}), restore took {:.3} s",
        paths.len(),
        held.as_secs_f64(),
        elapsed.as_secs_f64()
    );
    assert_eq!(released, Ok(()), "no read beyond the first window arrived before the slow response hold timed out after {held:?}");
}

fn filetree_chunk_paths(temp_dir: &Path, staging: &Path, account_id: [u8; 16]) -> Vec<String> {
    let dir = staging
        .read_dir()
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .find(|path| path.join("journal.bin").is_file())
        .expect("the fixture staged one generation");
    let keys = read_keystore(temp_dir);
    let bmk = bytes::<32>(&json!({"bmk": keys["bmks"][0][1]}), "bmk");
    let journal = Staging {
        dir,
        account_id,
        keyset_id: bytes(&keys, "keyset_id"),
        bmk: &bmk,
        chunker_bmk_epoch0: &bmk,
        key_epoch: 0,
    }
    .resume()
    .unwrap();
    let [file] = journal.entries["configs/tree"].as_slice() else {
        panic!("the fixture must capture exactly one file");
    };
    file.chunks
        .iter()
        .map(|chunk| format!("/o/{}", hex(&chunk.object_id)))
        .collect()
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
        assert!(slabs.len() > READ_WIDTH, "the fixture must exceed the concurrency limit");
        let outcome = hold_until_next_window(&proxy, &slabs, None);
        let target = daemon.temp_dir.join("restored");
        let started = Instant::now();
        rpc(&mut stream, route, 5, "restore.run", params(target.clone())).await;
        let elapsed = started.elapsed();
        assert_eq!(std::fs::read(target.join("configs_pages/configs/pages")).unwrap(), expected);
        assert_rolling_restore(&proxy, &slabs, outcome, elapsed);
    });
}

/// A chunked file restored from the cloud with one slow object GET. With
/// barrier windows the reads queued behind the slow one could not start until
/// its whole window had arrived and been written; a rolling queue keeps
/// dispatching as earlier chunks are written.
#[test]
fn chunked_filetree_restore_keeps_reading_while_one_get_is_slow() {
    if crate::support::run_as_ckdev_test() {
        return;
    }
    let _serial = serial();
    let Some(wrangler) = required_runtime() else {
        return;
    };
    let worker = WorkerHarness::start(wrangler, &[]).expect("start local Worker");
    let account = [0xD7; 16];
    let client = worker.client_for_account(account).unwrap();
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
        std::fs::create_dir_all(source.join("tree")).unwrap();
        // Incompressible content, so content-defined chunking yields many
        // separate chunk objects for the one file.
        let mut content = vec![0u8; 32 * 1024 * 1024];
        blake3::Hasher::new().update(b"rolling filetree fixture").finalize_xof().fill(&mut content);
        std::fs::write(source.join("tree/large.bin"), &content).unwrap();
        let descriptor = daemon.temp_dir.join("engram-catalog.json");
        std::fs::write(&descriptor, r#"{"schema_version":1,"module_id":"configs","entries":[{"entry_id":"configs/tree","class":"portable","mechanism":"filetree","path":"tree"}]}"#).unwrap();
        let backup = rpc(&mut stream, route, 3, "backup.run", json!({"descriptorPath":descriptor,"sourceRoot":source,"workerUrl":proxy.url(),"accountJwt":client.account_jwt()})).await;
        assert_eq!(backup["result"]["published"], true, "{backup}");
        let staging = daemon.temp_dir.join("data/cortexkit/engram/staging");
        let chunk_plan = filetree_chunk_paths(&daemon.temp_dir, &staging, account);
        // The writer consumes chunks in plan order, not request-arrival order.
        // Hold the second so the first can free a slot on a rolling queue.
        let slow_path = chunk_plan[1].clone();
        let chunks = chunk_plan.into_iter().collect::<BTreeSet<_>>();
        assert!(chunks.len() > 2 * READ_WIDTH, "the fixture must span more than two read windows: {}", chunks.len());
        std::fs::remove_dir_all(staging).unwrap();

        let params = |target| json!({"generation":backup["result"]["generation"],"targetRoot":target,"workerUrl":proxy.url(),"accountJwt":client.account_jwt()});
        proxy.take_requests();
        let outcome = hold_until_next_window(&proxy, &chunks, Some(slow_path));
        let target = daemon.temp_dir.join("restored");
        let started = Instant::now();
        rpc(&mut stream, route, 4, "restore.run", params(target.clone())).await;
        let elapsed = started.elapsed();
        assert_eq!(std::fs::read(target.join("configs_tree/large.bin")).unwrap(), content);
        assert_rolling_restore(&proxy, &chunks, outcome, elapsed);
    });
}
