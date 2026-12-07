use super::*;
use engram_core::cloud::rows::GENERATIONS_PAGE_ROWS;

fn generation_page(acct: &Acct, after: Option<&str>, expected: usize) -> Value {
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
    assert!(
        page.rows_read <= scan_rows + 13,
        "listing read {} rows; expected at most {scan_rows} for the page plus 13 for request overhead",
        page.rows_read
    );
    let body: Value = serde_json::from_str(&page.body).unwrap();
    assert_eq!(body["rows"].as_array().unwrap().len(), expected);
    body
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
        db.execute_batch("ALTER TABLE v3_generations DROP COLUMN new_bytes")
            .map_err(|error| error.to_string())
    })
    .unwrap();
    acct.base = h.base_url();
    let response = acct.hook(json!({"operation":"manual_alarms", "paused":true}));
    assert_eq!(response.status(), 200, "{}", response.text().unwrap());

    // The rank-2 generation contains the reused object and one new manifest.
    let response = acct.publish(stage_floor_commit(&acct, entry));
    assert_eq!(response.status(), 200, "{}", response.text().unwrap());
    acct.fixture(json!({"action":"sql", "sql":format!(
        "WITH RECURSIVE n(rank) AS (SELECT 3 UNION ALL SELECT rank+1 FROM n WHERE rank<{last})
         INSERT INTO v3_generations(device,rank,manifest_id,head_hash,state,object_count,payload)
         SELECT device,n.rank,manifest_id,head_hash,2,object_count,payload
         FROM n CROSS JOIN v3_generations WHERE v3_generations.rank=1",
        last = GENERATIONS_PAGE_ROWS + 1,
    )}));

    let first = generation_page(&acct, None, GENERATIONS_PAGE_ROWS);
    let old = &first["rows"][0];
    assert_eq!(old["rank"], 1);
    assert!(old.get("object_count").is_none());
    assert!(old.get("new_bytes").is_none());
    let new = &first["rows"][1];
    assert_eq!(new["rank"], 2);
    assert_eq!(new["object_count"], 2);
    assert_eq!(new["new_bytes"], WIRE);

    let second = generation_page(&acct, Some(first["next"].as_str().unwrap()), 1);
    assert_eq!(second["rows"][0]["rank"], GENERATIONS_PAGE_ROWS + 1);
    assert!(second["next"].is_null());
}
