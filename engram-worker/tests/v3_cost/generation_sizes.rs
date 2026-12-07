use super::*;
use engram_core::cloud::rows::GENERATIONS_PAGE_ROWS;
use engram_core::cloud::v3::publish_wire::MAX_ENTRIES;

fn reservation_scan(sql: &str) -> bool {
    sql.starts_with(
        "SELECT pub_id FROM v3_reservations INDEXED BY v3_reservations_state_expires_at",
    )
}

fn generation_page(acct: &Acct, after: Option<&str>, expected: usize) -> (Value, Cell) {
    let page = measure(acct, "generation list", || {
        let mut get = acct.http.get(acct.url("generations"));
        if let Some(after) = after {
            get = get.query(&[("after", after)]);
        }
        get.bearer_auth(acct.token()).send().unwrap()
    });
    assert!(page.read_present && page.write_present);
    assert_eq!(page.rows_written, 0, "listing must not update any SQL rows");
    // The cursor seek bills one boundary row in addition to the page rows.
    let scan_rows = expected as u64 + u64::from(after.is_some());
    assert_eq!(
        statement_reads(&page, |sql| sql.starts_with("SELECT")
            && sql.contains("FROM v3_generations")),
        (1, scan_rows),
        "one scan must not read past the cursor boundary and requested page"
    );
    assert_eq!(statement_reads(&page, reservation_scan).0, 1);
    let body: Value = serde_json::from_str(&page.body).unwrap();
    assert_eq!(body["rows"].as_array().unwrap().len(), expected);
    (body, page)
}

#[test]
fn v3_cost_generation_sizes_use_the_bounded_listing() {
    let mut h = WorkerHarness::start(
        runtime_or_skip().expect("generation listing costs require workerd"),
        &[],
    )
    .unwrap();
    let mut acct = open(&h, [0x67; 16], [0x67; 32]);
    let entry = id_at(1_000);
    seed_floor_head(&acct, &[entry]);

    // Reopen a populated database in the shape an older Worker left behind.
    h.with_worker_stopped(|persist| {
        let (db, _) = engram_worker_harness::open_account_do(persist, acct.id)?;
        db.execute_batch("ALTER TABLE v3_generations DROP COLUMN new_bytes; ALTER TABLE v3_generations DROP COLUMN size_bytes")
            .map_err(|error| error.to_string())
    })
    .unwrap();
    acct.base = h.base_url();
    let response = acct.hook(json!({"operation":"manual_alarms", "paused":true}));
    assert_eq!(response.status(), 200, "{}", response.text().unwrap());

    // The rank-2 generation contains the reused object and one new manifest.
    let logical_size = 60_000;
    let response = acct.publish(stage_floor_commit(&acct, entry, Some(logical_size)));
    assert_eq!(response.status(), 200, "{}", response.text().unwrap());
    acct.fixture(json!({"action":"sql", "sql":format!(
        "WITH RECURSIVE n(rank) AS (SELECT 3 UNION ALL SELECT rank+1 FROM n WHERE rank<{last})
         INSERT INTO v3_generations(device,rank,manifest_id,head_hash,state,object_count,payload)
         SELECT device,n.rank,manifest_id,head_hash,2,object_count,payload
         FROM n CROSS JOIN v3_generations WHERE v3_generations.rank=1",
        last = GENERATIONS_PAGE_ROWS + 1,
    )}));

    let (first, cost) = generation_page(&acct, None, GENERATIONS_PAGE_ROWS);
    // There are no open reservations or legacy entries in this fixture.
    // Allow four keyed eligibility reads per row, besides the scan and request overhead.
    assert!(cost.rows_read <= 5 * GENERATIONS_PAGE_ROWS as u64 + 13);
    let old = &first["rows"][0];
    assert_eq!(old["rank"], 1);
    assert!(old.get("object_count").is_none());
    assert!(old.get("new_bytes").is_none());
    assert!(old.get("size_bytes").is_none());
    let new = &first["rows"][1];
    assert_eq!(new["rank"], 2);
    assert_eq!(new["object_count"], 2);
    assert_eq!(new["new_bytes"], WIRE);
    assert_eq!(new["size_bytes"], logical_size);

    let (second, cost) = generation_page(&acct, Some(first["next"].as_str().unwrap()), 1);
    assert!(cost.rows_read <= 2 + 4 + 13);
    assert_eq!(second["rows"][0]["rank"], GENERATIONS_PAGE_ROWS + 1);
    assert!(second["next"].is_null());
}

#[test]
fn v3_cost_generation_blockers_scan_reservations_once_and_batch_legacy_floors() {
    const RESERVATIONS: u64 = 32;
    const FLOOR_BATCH: u64 = 32;
    let mut h = WorkerHarness::start(
        runtime_or_skip().expect("generation listing costs require workerd"),
        &[],
    )
    .unwrap();
    let mut acct = open(&h, [0x68; 16], [0x68; 32]);
    floor_fixture(
        &acct,
        json!({"action":"metadata_pages", "device":acct.device}),
    );

    // Each synthetic device has a rank with a full legacy floor block. Its
    // released rows mask every legacy entry, forcing all batches to be read.
    let mut legacy = 1u32.to_le_bytes().to_vec();
    legacy.extend((MAX_ENTRIES as u32).to_le_bytes());
    for entry in 1..=MAX_ENTRIES {
        legacy.extend(format!("{entry:016x}").as_bytes());
        legacy.extend(1u64.to_le_bytes());
        legacy.extend(0u64.to_le_bytes());
    }
    assert_ne!(acct.device[..12], [0; 12], "synthetic devices sort first");
    h.with_worker_stopped(|persist| {
        let (mut db, _) = engram_worker_harness::open_account_do(persist, acct.id)?;
        let mut seed = || -> rusqlite::Result<()> {
            let tx = db.transaction()?;
            tx.execute_batch(&format!(
                "CREATE TEMP TABLE fixture_devices AS
                 WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<{GENERATIONS_PAGE_ROWS})
                 SELECT CAST(zeroblob(12)||printf('%04x',i) AS BLOB) AS device FROM n;
                 INSERT INTO v3_generations(device,rank,manifest_id,head_hash,state,object_count,payload)
                 SELECT device,1,zeroblob(16),zeroblob(32),2,0,x'' FROM fixture_devices;
                 INSERT INTO v3_entry_floors(device,entry,rank,released)
                 WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i<{MAX_ENTRIES})
                 SELECT device,CAST(printf('%016x',i) AS BLOB),1,1 FROM fixture_devices CROSS JOIN n;"
            ))?;
            tx.execute(
                "INSERT INTO v3_floors(device,floors,head) SELECT device,?,? FROM fixture_devices",
                rusqlite::params![legacy, [1u8; 16]],
            )?;
            tx.commit()
        };
        seed().map_err(|error| error.to_string())
    })
    .unwrap();
    acct.base = h.base_url();
    let response = acct.hook(json!({"operation":"manual_alarms", "paused":true}));
    assert_eq!(response.status(), 200, "{}", response.text().unwrap());

    let (page, cost) = generation_page(&acct, None, GENERATIONS_PAGE_ROWS);
    for row in page["rows"].as_array().unwrap() {
        assert_eq!(row["state"], "retired");
        assert_eq!(row.get("blocked"), Some(&Value::Null));
    }
    let rows = GENERATIONS_PAGE_ROWS as u64;
    assert_eq!(statement_reads(&cost, reservation_scan), (1, RESERVATIONS));
    let payload_read = |sql: &str| sql == "SELECT payload FROM v3_reservations WHERE pub_id=?";
    assert_eq!(
        statement_reads(&cost, payload_read),
        (RESERVATIONS, RESERVATIONS)
    );
    for probe in [
        "SELECT head FROM v3_floors",
        "SELECT 1 FROM v2_pins",
        "SELECT 1 FROM v3_entry_floors",
        "SELECT floors FROM v3_floors",
    ] {
        let (calls, read) = statement_reads(&cost, |sql| sql.starts_with(probe));
        assert_eq!(calls, rows, "one {probe} probe per rank");
        assert!(read <= rows, "{probe} read {read} rows for {rows} ranks");
    }
    let (calls, read) = statement_reads(&cost, |sql| {
        sql.starts_with("SELECT entry,rank AS captured,released FROM v3_entry_floors")
    });
    assert_eq!(calls, rows * MAX_ENTRIES.div_ceil(FLOOR_BATCH));
    // SQLite meters the IN-list key and the matching table row separately.
    assert!(
        read <= 2 * rows * MAX_ENTRIES,
        "unrelated legacy floors were read"
    );

    floor_fixture(
        &acct,
        json!({"action":"legacy_sources", "device":acct.device, "rank":3, "expires_at":now_ms()+3_600_000}),
    );
    let (page, cost) = generation_page(&acct, None, GENERATIONS_PAGE_ROWS);
    assert!(page["rows"]
        .as_array()
        .unwrap()
        .iter()
        .all(|row| row["blocked"] == "in_use"));
    assert_eq!(
        statement_reads(&cost, reservation_scan),
        (1, RESERVATIONS + 1)
    );
    assert_eq!(statement_reads(&cost, payload_read), (0, 0));
    assert_eq!(
        statement_reads(&cost, |sql| sql.contains("FROM v3_entry_floors")),
        (0, 0)
    );
}

#[test]
fn v3_cost_delete_generations_scans_reservations_once_and_batches_legacy_floors() {
    const RESERVATIONS: u64 = 32;
    const FLOOR_BATCH: u64 = 32;
    // The full-page case can spread 256 × 4,096 entries across devices. The
    // act targets one device, whose entire legacy block must fit in one SQL
    // row (2 MB). Leave room for the row header, device, head and block header.
    const LEGACY_ENTRIES: usize = (2_000_000 - 256) / 32;
    const MAX_PER_RANK: usize = MAX_ENTRIES as usize;
    let mut h = WorkerHarness::start(
        runtime_or_skip().expect("generation deletion costs require workerd"),
        &[],
    )
    .unwrap();
    let mut acct = open(&h, [0x69; 16], [0x69; 32]);
    floor_fixture(
        &acct,
        json!({"action":"metadata_pages", "device":acct.device}),
    );

    // The fixture names ranks 2 and 3 as sources and rank 257 as head.
    let targets: Vec<_> = (1u32..=259).filter(|r| !matches!(r, 2 | 3 | 257)).collect();
    assert_eq!(targets.len(), 256);
    let legacy_counts: Vec<_> = (0..targets.len())
        .map(|i| {
            let remaining = LEGACY_ENTRIES - MAX_PER_RANK;
            let tail = targets.len() - 1;
            if i == 0 {
                MAX_PER_RANK
            } else {
                remaining / tail + usize::from(i <= remaining % tail)
            }
        })
        .collect();
    assert_eq!(legacy_counts.iter().sum::<usize>(), LEGACY_ENTRIES);
    h.with_worker_stopped(|persist| {
        let (mut db, _) = engram_worker_harness::open_account_do(persist, acct.id)?;
        let mut seed = || -> rusqlite::Result<()> {
            let tx = db.transaction()?;
            for rank in [258, 259] {
                tx.execute(
                    "INSERT INTO v3_generations(device,rank,manifest_id,head_hash,state,object_count,payload)
                     VALUES(?,?,?,zeroblob(32),2,0,x'')",
                    rusqlite::params![acct.device, rank, id_at(rank)],
                )?;
            }
            let mut legacy = 1u32.to_le_bytes().to_vec();
            legacy.extend((LEGACY_ENTRIES as u32).to_le_bytes());
            {
                let mut release = tx.prepare("INSERT INTO v3_entry_floors(device,entry,rank,released) VALUES(?1,?2,?3,?3)")?;
                let mut entry = 0;
                for (&rank, &count) in targets.iter().zip(&legacy_counts) {
                    for _ in 0..count {
                        entry += 1;
                        let name = id_at(entry);
                        legacy.extend(name);
                        legacy.extend(u64::from(rank).to_le_bytes());
                        legacy.extend(0u64.to_le_bytes());
                        release.execute(rusqlite::params![acct.device, name, rank])?;
                    }
                }
            }
            tx.execute("UPDATE v3_floors SET floors=? WHERE device=?", rusqlite::params![legacy, acct.device])?;
            tx.execute("INSERT INTO v2_control_readers VALUES(?,1)", [acct.key.verifying_key().as_bytes()])?;
            tx.commit()
        };
        seed().map_err(|error| error.to_string())
    }).unwrap();
    acct.base = h.base_url();
    assert_eq!(
        acct.hook(json!({"operation":"manual_alarms", "paused":true}))
            .status(),
        200
    );

    let record = control::sign_record(
        acct.head,
        1,
        &acct.key,
        RecordBody::Lifecycle(control::LifecycleAct::DeleteGenerations {
            device: acct.device,
            ranks: targets
                .iter()
                .map(|rank| (u64::from(*rank), id_at(*rank)))
                .collect(),
        }),
    );
    let cost = measure(&acct, "delete generations", || {
        acct.post_json(
            "lifecycle",
            &json!({"operation":"signed_act","record":control::record_to_bytes(&record)}),
        )
    });
    assert_eq!(statement_reads(&cost, reservation_scan), (1, RESERVATIONS));
    assert_eq!(
        statement_reads(&cost, |sql| sql
            == "SELECT payload FROM v3_reservations WHERE pub_id=?"),
        (RESERVATIONS, RESERVATIONS)
    );
    for probe in [
        "SELECT manifest_id,state,quarantined_at FROM v3_generations",
        "SELECT head FROM v3_floors",
        "SELECT 1 FROM v2_pins",
        "SELECT 1 FROM v3_entry_floors",
    ] {
        let (calls, read) = statement_reads(&cost, |sql| sql.starts_with(probe));
        assert_eq!(calls, 256, "one {probe} probe per rank");
        assert!(read <= 256, "{probe} read {read} rows for 256 ranks");
    }
    assert_eq!(
        statement_reads(&cost, |sql| sql.starts_with("SELECT floors FROM v3_floors")),
        (1, 1)
    );
    let (batches, read) = statement_reads(&cost, |sql| {
        sql.starts_with("SELECT entry,rank AS captured,released FROM v3_entry_floors")
    });
    assert_eq!(
        batches,
        legacy_counts
            .iter()
            .map(|&n| (n as u64).div_ceil(FLOOR_BATCH))
            .sum::<u64>()
    );
    assert!(
        read <= 2 * LEGACY_ENTRIES as u64,
        "unrelated legacy floors were read"
    );
    // Include independent auth, chain and scheduler reads in the ceiling.
    assert!(cost.rows_read <= 2 * LEGACY_ENTRIES as u64 + 5 * 256 + 2 * RESERVATIONS + 128);
    for table in ["v2_control_meta", "v2_control_chain"] {
        let statement = format!("INSERT OR REPLACE INTO {table} ");
        assert_eq!(
            cost.trace["writes"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|hit| hit["statement"].as_str().unwrap().starts_with(&statement))
                .count(),
            1,
        );
    }
    let rows = acct.fixture(json!({"action":"query", "sql":"SELECT COUNT(*) AS removing FROM v3_generations WHERE state=3"}));
    assert_eq!(rows[0]["removing"], 256);
}
