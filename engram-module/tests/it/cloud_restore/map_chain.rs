use super::*;
use engram_core::{
    capture_db::{PageMap, PageMapHeader},
    envelope::{open, parse_header, ObjectContext, ObjectType},
};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

const PATCHES: u64 = 12;
const RTT: Duration = Duration::from_millis(86);

fn staged_objects(
    staging: &Path,
    keys: &serde_json::Value,
    account: [u8; 16],
) -> (BTreeMap<String, (PathBuf, PageMapHeader)>, BTreeSet<String>) {
    let bmk = bytes::<32>(&json!({"bmk": keys["bmks"][0][1]}), "bmk");
    let mut maps = BTreeMap::new();
    let mut index = BTreeSet::new();
    for generation in std::fs::read_dir(staging).unwrap() {
        let generation = generation.unwrap().path();
        if !generation.is_dir() {
            continue;
        }
        for file in std::fs::read_dir(generation).unwrap() {
            let file = file.unwrap();
            let name = file.file_name().into_string().unwrap();
            if name.len() != 32 || !name.bytes().all(|c| c.is_ascii_hexdigit()) {
                continue;
            }
            let wire = std::fs::read(file.path()).unwrap();
            let header = parse_header(&wire).unwrap();
            match header.object_type {
                ObjectType::Manifest | ObjectType::IndexPiece => {
                    index.insert(name);
                }
                ObjectType::PageMap => {
                    let mut object_id = [0; 16];
                    for (i, byte) in object_id.iter_mut().enumerate() {
                        *byte = u8::from_str_radix(&name[2 * i..2 * i + 2], 16).unwrap();
                    }
                    let context = ObjectContext {
                        account_id: account,
                        keyset_id: bytes(keys, "keyset_id"),
                        object_id,
                        object_type: ObjectType::PageMap,
                        key_epoch: header.key_epoch,
                        encoding: header.encoding,
                    };
                    let map = PageMap::decode(&open(&bmk, &context, &wire).unwrap()).unwrap();
                    maps.insert(name, (file.path(), map.header));
                }
                _ => {}
            }
        }
    }
    (maps, index)
}

#[derive(Default)]
struct MapPhase {
    requests: Vec<Instant>,
    first_slab: Option<Instant>,
}

#[test]
fn long_page_map_chain_to_first_cloud_slab() {
    if crate::support::run_as_ckdev_test() {
        return;
    }
    let _serial = serial();
    let Some(wrangler) = required_runtime() else {
        return;
    };
    let mut worker = WorkerHarness::start(wrangler, &[]).expect("start real Worker");
    let account = [0xDD; 16];
    let client = worker.client_for_account(account).unwrap();
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();
    runtime.block_on(async {
        // Older builds closed every leaf at 2,048 rows, so their maps have more
        // objects, and an index level, for the same pages. Those maps are in
        // published backups and must stay restorable from the cloud.
        let mut daemon = crate::support::start_daemon_with_storage().await;
        daemon.write_page_maps_like_older_builds();
        let (daemon, _module, mut stream, route) = crate::support::open_route_on(daemon).await;
        let enrolled = rpc(&mut stream, route, 1, "engram.enroll", json!({"accountJwt": client.account_jwt(), "quotaBytes": 8_u64 << 30})).await;
        crate::support::assert_vault_enrolled(&enrolled);

        let source = daemon.temp_dir.join("source");
        std::fs::create_dir(&source).unwrap();
        let db_path = source.join("pages.db");
        let db = rusqlite::Connection::open(&db_path).unwrap();
        // More than 64 × 2,048 pages forces an index level above the base's
        // leaves at that leaf size.
        // Small, mostly compressible pages keep publication and slab transfer cheap.
        db.execute_batch(
            "PRAGMA page_size=512; PRAGMA journal_mode=WAL; CREATE TABLE t(id INTEGER PRIMARY KEY, v BLOB); \
             WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<140000) \
             INSERT INTO t SELECT x, CAST(zeroblob(416)||randomblob(24) AS BLOB) FROM n;",
        ).unwrap();
        let descriptor = daemon.temp_dir.join("engram-catalog.json");
        std::fs::write(&descriptor, r#"{"schema_version":1,"module_id":"configs","entries":[{"entry_id":"configs/pages","class":"portable","mechanism":"page-db","path":"pages.db","writer_interaction":"read-transaction-live"}]}"#).unwrap();
        let backup_params = json!({"descriptorPath": descriptor, "sourceRoot": source, "workerUrl": proxy.url(), "accountJwt": client.account_jwt()});
        let mut generation = json!(null);
        let staging = daemon.temp_dir.join("data/cortexkit/engram/staging");
        let keys = read_keystore(&daemon.temp_dir);
        let mut maps = BTreeMap::new();
        let mut index = BTreeSet::new();
        for patch in 0..=PATCHES {
            if patch != 0 {
                // Touch enough adjacent pages to split each patch, without
                // invalidating most of the database's slab references.
                let first = 4000 * i64::try_from(patch - 1).unwrap() + 1;
                db.execute("UPDATE t SET v=CAST(zeroblob(416)||randomblob(24) AS BLOB) WHERE id>=?1 AND id<?2", [first, first + 4000]).unwrap();
            }
            db.execute_batch("PRAGMA wal_checkpoint(TRUNCATE)").unwrap();
            let backup = rpc(&mut stream, route, 10 + patch, "backup.run", backup_params.clone()).await;
            assert_eq!(backup["result"]["published"], true, "{backup}");
            assert_eq!(backup["result"]["pageDb"][0]["capture"], if patch == 0 { "base" } else { "patch" }, "{backup}");
            generation = backup["result"]["generation"].clone();
            // Publication may remove older staging directories. Record the
            // authenticated references while each generation is still present.
            // Its slabs are already gone from staging, so what is neither a map
            // nor part of the index is a slab.
            let (staged_maps, staged_index) = staged_objects(&staging, &keys, account);
            maps.extend(staged_maps);
            index.extend(staged_index);
        }
        let expected = std::fs::read(db_path).unwrap();
        let children: BTreeSet<_> = maps.values().flat_map(|(_, header)| {
            header.chunks.iter().map(|reference| engram_worker_harness::hex(&reference.object_id))
        }).collect();
        let roots = maps.len() - children.len();
        assert_eq!(roots as u64, PATCHES + 1);
        assert!(children.iter().any(|id| !maps[id].1.chunks.is_empty()), "the fixture must contain an interior chunk node");
        let windows: usize = maps.values().map(|(_, header)| header.chunks.len().div_ceil(8)).sum();
        let fanouts: Vec<_> = maps.values().filter_map(|(_, header)| (!header.chunks.is_empty()).then_some(header.chunks.len())).collect();
        let (corrupt_id, (path, _)) = maps.iter().find(|(id, (_, header))| children.contains(*id) && header.chunks.is_empty() && u64::from(header.seq) == PATCHES).unwrap();
        let mut corrupt = std::fs::read(path).unwrap();
        *corrupt.last_mut().unwrap() ^= 1;
        std::fs::remove_dir_all(staging).unwrap();
        proxy.take_requests();

        let map_ids: BTreeSet<_> = maps.keys().cloned().collect();
        let phase = Arc::new(Mutex::new(MapPhase::default()));
        let observed = phase.clone();
        proxy.set_fault(Some(Box::new(move |r| {
            if !object_read(r) {
                return None;
            }
            let id = r.path.strip_prefix("/o/").unwrap();
            let mut phase = observed.lock().unwrap();
            if map_ids.contains(id) {
                phase.requests.push(Instant::now());
            } else if !index.contains(id) {
                phase.first_slab.get_or_insert_with(Instant::now);
            }
            Some(ProxyFault::DelayResponse(RTT))
        })));
        let target = daemon.temp_dir.join("restored");
        let start = Instant::now();
        rpc(&mut stream, route, 30, "restore.run", json!({"generation": generation, "targetRoot": target, "workerUrl": proxy.url(), "accountJwt": client.account_jwt()})).await;
        let restore_time = start.elapsed();
        assert!(std::fs::read(target.join("configs_pages/configs/pages")).unwrap() == expected);

        {
            let phase = phase.lock().unwrap();
            let first_slab = phase.first_slab.expect("cloud restore fetches slabs");
            assert_eq!(phase.requests.len(), maps.len(), "every map object must be fetched once");
            let map_elapsed = first_slab.duration_since(phase.requests[0]);
            eprintln!("PageDb {} pages: {roots} root GETs + {} row-chunk GETs, fan-outs {fanouts:?}, {windows} width-eight sibling windows; map GET to first slab {map_elapsed:.3?}; RPC to first slab {:.3?}; restore {restore_time:.3?}", expected.len() / 512, children.len(), first_slab.duration_since(start));
            assert!(phase.requests.windows(2).any(|pair| pair[1].duration_since(pair[0]) < RTT), "independent map reads should overlap the injected latency");
        }

        proxy.set_fault(None);
        let key = format!("{}/{corrupt_id}", engram_worker_harness::hex(&account));
        tokio::task::block_in_place(|| worker.put_r2_fixture(&key, &corrupt).unwrap());
        let failed_target = daemon.temp_dir.join("corrupt-restore");
        std::fs::create_dir(&failed_target).unwrap();
        let error = rpc_error(&mut stream, route, 31, "restore.run", json!({"generation": generation, "targetRoot": failed_target, "workerUrl": proxy.url(), "accountJwt": client.account_jwt()})).await;
        assert_eq!(error["code"], "restore_failed", "{error}");
        assert!(error["message"].as_str().unwrap().contains("ObjectCorrupt"), "{error}");
        assert!(names(&failed_target).is_empty(), "a corrupted chunk must not install a database");
    });
}
