use super::{integrity, only_staged_journal, required_runtime, rpc, serial, source_pages};
use crate::support;
use engram_core::staging::Journal;
use engram_worker_harness::WorkerHarness;
use rusqlite::{Connection, OpenFlags};
use serde_json::{json, Value};
use std::{
    fs,
    path::{Path, PathBuf},
};

const ENTRY: &str = "switchdb/store";
const ACCOUNT: [u8; 16] = [0xD4; 16];

/// Every object id an entry's staged items name, by object type, as hex.
pub(super) fn entry_objects(
    journal: &Journal,
    entry_id: &str,
) -> std::collections::BTreeMap<String, engram_core::envelope::ObjectType> {
    engram_core::staging::entry_closure(&journal.entries[entry_id])
        .map(|reference| {
            (
                engram_worker_harness::hex(&reference.object_id),
                reference.object_type,
            )
        })
        .collect()
}

fn catalog(source: &Path, page_db: bool) {
    catalog_for(source, page_db, "store.db");
}

fn catalog_for(source: &Path, page_db: bool, file: &str) {
    let (mechanism, writer) = if page_db {
        ("page-db", "read-transaction-live")
    } else {
        ("whole-db", "backup-api-live")
    };
    fs::write(
        source.join("engram-catalog.json"),
        json!({
            "schema_version": 1, "module_id": "switchdb", "entries": [
                {"entry_id": ENTRY, "class": "portable", "mechanism": mechanism,
                 "writer_interaction": writer, "path": file},
                {"entry_id": "switchdb/marker", "class": "portable", "mechanism": "filetree",
                 "path": "marker"}
            ]
        })
        .to_string(),
    )
    .unwrap();
}

fn database(path: &Path) -> Connection {
    let db = Connection::open(path).unwrap();
    db.execute_batch(
        "PRAGMA page_size=512; PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0;
         CREATE TABLE t(id INTEGER PRIMARY KEY, v BLOB NOT NULL);",
    )
    .unwrap();
    // A row per page, with incompressible payloads so uploading the full
    // database cannot pass as a small patch just because it compresses well.
    db.execute_batch(
        "WITH RECURSIVE n(id) AS (VALUES(1) UNION ALL SELECT id+1 FROM n WHERE id < 6000)
         INSERT INTO t SELECT id, randomblob(400) FROM n;",
    )
    .unwrap();
    db
}

fn rows(db: &Connection) -> Vec<(i64, Vec<u8>)> {
    db.prepare("SELECT id, v FROM t ORDER BY id")
        .unwrap()
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

struct Image {
    rows: Vec<(i64, Vec<u8>)>,
    pages: Vec<Vec<u8>>,
}

impl Image {
    fn read(db: &Connection) -> Self {
        Self {
            rows: rows(db),
            pages: source_pages(db),
        }
    }

    fn assert_restored(&self, path: &Path, generation: u64, whole_db: bool) {
        for suffix in ["-wal", "-shm"] {
            let mut companion = path.as_os_str().to_owned();
            companion.push(suffix);
            assert!(
                !Path::new(&companion).exists(),
                "generation {generation} left {suffix}"
            );
        }
        let mut uri = reqwest::Url::from_file_path(path).unwrap();
        uri.set_query(Some("immutable=1"));
        let db = Connection::open_with_flags(
            uri.as_str(),
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
        )
        .unwrap();
        assert_eq!(integrity(&db), ["ok"], "generation {generation}");
        assert!(
            rows(&db) == self.rows,
            "generation {generation} has different rows"
        );
        let pages = source_pages(&db);
        assert_eq!(
            pages.len(),
            self.pages.len(),
            "generation {generation} page count"
        );
        for (index, (actual, expected)) in pages.iter().zip(&self.pages).enumerate() {
            // SQLite's backup API can change the database header (for example,
            // journal mode and change counter). Compare all b-tree bytes.
            let start = if whole_db && index == 0 { 100 } else { 0 };
            assert!(
                actual[start..] == expected[start..],
                "generation {generation} differs on page {}",
                index + 1
            );
        }
    }
}

struct Cloud {
    stream: tokio::net::TcpStream,
    route: (u16, u32),
    params: Value,
    data: PathBuf,
    corr: u64,
}

impl Cloud {
    async fn call(&mut self, method: &str, extra: Value) -> Value {
        let mut params = self.params.clone();
        params
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        self.corr += 1;
        rpc(&mut self.stream, self.route, self.corr, method, params).await["result"].clone()
    }

    async fn publish(&mut self) -> (Value, Journal) {
        let result = self.call("backup.run", json!({})).await;
        assert_eq!(result["published"], true, "{result}");
        let keys =
            serde_json::from_slice(&support::keystore_bytes(&self.data.join("keystore.json")))
                .unwrap();
        (
            result,
            only_staged_journal(&self.data.join("staging"), &keys, ACCOUNT),
        )
    }
}

fn assert_base(run: &Value, journal: &Journal) {
    let report = &run["pageDb"][0];
    assert_eq!(report["entry"], ENTRY, "{run}");
    assert_eq!(report["capture"], "base", "{run}");
    assert_eq!(report["mapSeq"], 0, "{run}");
    assert_eq!(report["headMapSource"], Value::Null, "{run}");
    assert_eq!(report["slabsReused"], 0, "{run}");
    assert!(report["slabsWritten"].as_u64().unwrap() > 0, "{run}");
    assert!(
        journal.entries[ENTRY][0].is_db,
        "a PageDb Base publishes a Db item"
    );
}

fn assert_whole(run: &Value, journal: &Journal) {
    assert_eq!(run["pageDb"], json!([]), "{run}");
    assert!(
        !journal.entries[ENTRY][0].is_db,
        "WholeDb publishes a File item"
    );
}

#[test]
fn database_mechanism_switches_restore_every_published_generation() {
    if support::run_as_ckdev_test() {
        return;
    }
    let _serial = serial();
    let Some(wrangler) = required_runtime() else {
        return;
    };
    let worker = WorkerHarness::start(wrangler, &[]).expect("start real Worker");
    let client = worker.client_for_account(ACCOUNT).unwrap();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap();
    runtime.block_on(async {
        let (daemon, _module, stream, route) = support::open_engram_route_with_storage().await;
        let data_home = daemon.temp_dir.join("data/cortexkit");
        let source = data_home.join("switchdb");
        let mut cloud = Cloud {
            stream,
            route,
            corr: 10,
            data: data_home.join("engram"),
            params: json!({"workerUrl": worker.base_url(), "accountJwt": client.account_jwt()}),
        };
        let enrolled = rpc(
            &mut cloud.stream,
            route,
            10,
            "engram.enroll",
            json!({
                "accountJwt": client.account_jwt(), "quotaBytes": 64_u64 * 1024 * 1024 * 1024,
            }),
        )
        .await;
        support::assert_vault_enrolled(&enrolled);
        fs::create_dir(&source).unwrap();
        fs::write(source.join("marker"), b"initial").unwrap();
        let db = database(&source.join("store.db"));

        catalog(&source, false);
        let whole_image = Image::read(&db);
        let (whole, whole_journal) = cloud.publish().await;
        assert_whole(&whole, &whole_journal);

        catalog(&source, true);
        let (base, base_journal) = cloud.publish().await;
        assert_base(&base, &base_journal);
        let whole_objects = entry_objects(&whole_journal, ENTRY);
        assert!(
            entry_objects(&base_journal, ENTRY)
                .keys()
                .all(|id| !whole_objects.contains_key(id)),
            "a PageDb Base cannot reuse the WholeDb predecessor's content objects"
        );

        db.execute(
            "UPDATE t SET v = randomblob(400) WHERE id IN (17, 2003, 3997, 5990)",
            [],
        )
        .unwrap();
        let patch_image = Image::read(&db);
        let (patch, patch_journal) = cloud.publish().await;
        let report = &patch["pageDb"][0];
        assert_eq!(report["capture"], "patch", "{patch}");
        assert_eq!(report["mapSeq"], 1, "{patch}");
        assert_eq!(report["headMapSource"], "cache", "{patch}");
        assert!(report["slabsReused"].as_u64().unwrap() > 0, "{patch}");
        let base_tip = base_journal.entries[ENTRY][0].chunks[0].object_id;
        assert!(
            patch_journal.entries[ENTRY][0]
                .closure_only
                .iter()
                .any(|r| r.object_id == base_tip),
            "the Patch closure must include the preceding Base map"
        );
        let uploaded = |run: &Value| run["cloud"]["uploadedBytes"].as_u64().unwrap();
        assert!(
            uploaded(&patch) * 10 < uploaded(&base),
            "four changed pages must upload less than a tenth of the Base: {} vs {} bytes",
            uploaded(&patch),
            uploaded(&base)
        );

        let cache_dir = cloud.data.join("page-map-cache");
        let map_files: Vec<_> = fs::read_dir(cache_dir)
            .unwrap()
            .map(|file| file.unwrap().path())
            .filter(|file| file.extension().is_some_and(|ext| ext == "pagemap"))
            .collect();
        assert_eq!(
            map_files.len(),
            1,
            "the PageDb predecessor must leave a cached map"
        );
        let old_cache_file = &map_files[0];
        let old_cache = fs::read(old_cache_file).unwrap();
        assert!(!old_cache.is_empty());
        eprintln!("cached PageDb map: {} bytes", old_cache.len());

        let mode = |mode: &str| {
            db.query_row(&format!("PRAGMA journal_mode={mode}"), [], |row| {
                row.get::<_, String>(0)
            })
            .unwrap()
        };
        assert_eq!(mode("DELETE"), "delete");
        db.execute("UPDATE t SET v = randomblob(400) WHERE id IN (18, 19)", [])
            .unwrap();
        let rollback_image = Image::read(&db);
        catalog(&source, false);
        let (rollback, rollback_journal) = cloud.publish().await;
        assert_whole(&rollback, &rollback_journal);

        // The new catalog needs WAL, but this connection is still in rollback
        // journal mode. Change the marker so the backup has new data to publish.
        catalog(&source, true);
        fs::write(
            source.join("marker"),
            b"captured while the database was unreadable",
        )
        .unwrap();
        let (miss, miss_journal) = cloud.publish().await;
        assert_whole(&miss, &miss_journal);
        assert_eq!(
            entry_objects(&miss_journal, ENTRY),
            entry_objects(&rollback_journal, ENTRY),
            "the unreadable entry must carry the WholeDb predecessor's content objects"
        );
        assert_eq!(
            miss_journal.entries[ENTRY][0].digest, rollback_journal.entries[ENTRY][0].digest,
            "carry-forward must preserve the predecessor's whole database image"
        );
        let status = cloud.call("backup.status", json!({})).await;
        let last = &status["lastGeneration"];
        let skips: Vec<_> = last["skips"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|skip| skip["entryId"] == ENTRY)
            .collect();
        assert_eq!(skips.len(), 1, "{last}");
        assert_eq!(skips[0]["cause"], "portable_source_unreadable", "{last}");
        let rollback_gen = rollback["generation"].as_u64().unwrap();
        assert!(
            skips[0]["reason"].as_str().unwrap().contains(&format!(
                "last good copy carried unchanged from generation {rollback_gen}"
            )),
            "{last}"
        );

        assert_eq!(mode("WAL"), "wal");
        db.execute("INSERT INTO t VALUES (6001, randomblob(400))", [])
            .unwrap();
        let recovered_image = Image::read(&db);
        assert!(
            fs::read(old_cache_file).unwrap() == old_cache,
            "the stale PageDb cache must still be present when recapture begins"
        );
        let (recovered, recovered_journal) = cloud.publish().await;
        assert_base(&recovered, &recovered_journal);
        let old_page_objects = entry_objects(&patch_journal, ENTRY);
        assert!(
            entry_objects(&recovered_journal, ENTRY)
                .keys()
                .all(|id| !old_page_objects.contains_key(id)),
            "a Base after a WholeDb predecessor must not use the older cached PageDb's objects"
        );

        // A module may replace its database by another, smaller file with other pages
        // and keep the entry's id. Nothing of the old file stays in the backup then.
        let compact = Connection::open(source.join("compact.db")).unwrap();
        compact
            .execute_batch(
                "PRAGMA page_size=4096; PRAGMA journal_mode=WAL;
                 CREATE TABLE t(id INTEGER PRIMARY KEY, v BLOB NOT NULL);
                 WITH RECURSIVE n(id) AS (VALUES(1) UNION ALL SELECT id+1 FROM n WHERE id < 900)
                 INSERT INTO t SELECT id, randomblob(400) FROM n;",
            )
            .unwrap();
        let compact_image = Image::read(&compact);
        catalog_for(&source, true, "compact.db");
        let (replaced, replaced_journal) = cloud.publish().await;
        let recovered_objects = entry_objects(&recovered_journal, ENTRY);
        assert!(
            entry_objects(&replaced_journal, ENTRY)
                .keys()
                .all(|id| !recovered_objects.contains_key(id)),
            "{replaced}"
        );

        // Restore only the database of each generation, after all switches are
        // done, without any local staged content or cached maps to fall back on.
        for dir in ["staging", "page-map-cache"] {
            fs::rename(
                cloud.data.join(dir),
                daemon.temp_dir.join(format!("{dir}-aside")),
            )
            .unwrap();
        }
        for (run, image, whole_db) in [
            (&whole, &whole_image, true),
            (&base, &whole_image, false),
            (&patch, &patch_image, false),
            (&rollback, &rollback_image, true),
            (&miss, &rollback_image, true),
            (&recovered, &recovered_image, false),
            (&replaced, &compact_image, false),
        ] {
            let generation = run["generation"].as_u64().unwrap();
            let target = daemon.temp_dir.join(format!("restore-{generation}"));
            let result = cloud
                .call(
                    "restore.run",
                    json!({
                        "generation": generation, "paths": [ENTRY], "targetRoot": target,
                    }),
                )
                .await;
            assert_eq!(
                result["restored"],
                // Today's catalog names the file, also for an older backup. The
                // module has to tell its two files apart by their contents.
                json!(["switchdb/store/compact.db"]),
                "generation {generation}: {result}"
            );
            image.assert_restored(
                &target.join("switchdb_store/compact.db"),
                generation,
                whole_db,
            );
        }
    });
}
