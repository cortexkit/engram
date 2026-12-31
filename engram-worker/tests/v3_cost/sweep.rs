use super::*;
use std::collections::BTreeMap;

const LIVE: u32 = 100_000;
const NEW: u32 = 5_000;
const START: u32 = 1_000_000;
const MARK_BYTES: u64 = 25 + 16 * LIVE as u64;
type Cost = [u64; 7];

fn wake(acct: &Acct) -> Cost {
    let response = acct.run("Sweep");
    assert_eq!(response.status(), 200, "{}", response.text().unwrap());
    let Some(header) = response.headers().get("x-engram-test-sweep-cost") else {
        panic!("expected a due sweep step: {}", response.text().unwrap());
    };
    serde_json::from_str(header.to_str().unwrap()).unwrap()
}

fn at_sweep_deadline(acct: &Acct) {
    let tasks = acct
        .fixture(json!({"action":"query","sql":"SELECT deadline FROM v2_tasks WHERE kind=110"}));
    freeze_alarm_clock(acct, tasks[0]["deadline"].as_u64().unwrap());
}

fn sum(costs: &[Cost]) -> Cost {
    std::array::from_fn(|i| costs.iter().map(|c| c[i]).sum())
}

fn report(shape: &str, phase: &str, costs: &[Cost]) {
    let [read, written, chunk_bytes, sql, mark_bytes, lists, heads] = sum(costs);
    say(format!("SWEEP_COST {shape} {phase} wakes={} rows_read={read} rows_written={written} chunk_bytes={chunk_bytes} sql={sql} mark_bytes={mark_bytes} lists={lists} heads={heads}", costs.len()));
}

fn attributed_wake(acct: &Acct, totals: &mut BTreeMap<String, u64>) -> Cost {
    acct.fixture(json!({"action":"trace_clear"}));
    let response = acct.run("Sweep");
    assert_eq!(response.status(), 200, "{}", response.text().unwrap());
    let cost: Cost = serde_json::from_str(
        response.headers()["x-engram-test-sweep-cost"]
            .to_str()
            .unwrap(),
    )
    .unwrap();
    let request = header_u64(&response, "x-engram-v3-trace-id").unwrap();
    let trace = acct.fixture(json!({"action":"trace"}));
    let mut total = 0;
    for hit in trace["writes"].as_array().unwrap() {
        if hit["request"].as_u64() == Some(request) {
            let rows = hit["written"].as_u64().unwrap();
            *totals
                .entry(hit["table"].as_str().unwrap().into())
                .or_default() += rows;
            total += rows;
        }
    }
    assert_eq!(
        total,
        header_u64(&response, "x-engram-rows-written").unwrap(),
        "every billed write must be attributed to its table"
    );
    cost
}

#[test]
fn daily_sweep_writes_per_thousand_objects() {
    let h =
        WorkerHarness::start(runtime_or_skip().expect("cost gates require workerd"), &[]).unwrap();
    let acct = open(&h, [0xcd; 16], [0xcd; 32]);
    acct.fixture(json!({"action":"init"}));
    acct.fixture(json!({"action":"committed_session_batches","count":250}));
    acct.fixture(json!({"action":"verify_batch","count":1000}));
    at_sweep_deadline(&acct);
    wake(&acct); // Mark.
    wake(&acct); // List.

    let mut history = BTreeMap::new();
    let mut heads = 0;
    let mut wakes = 0;
    while acct.fixture(json!({"action":"stats"}))["members"] != 0 {
        assert!(wakes < 70, "verification did not finish");
        heads += attributed_wake(&acct, &mut history)[6];
        wakes += 1;
    }
    assert_eq!(heads, 1000);
    say(format!(
        "SWEEP_WRITES history wakes={wakes} {}",
        json!(history)
    ));

    let mut complete = BTreeMap::new();
    attributed_wake(&acct, &mut complete);
    assert_eq!(
        acct.fixture(json!({"action":"inspect"}))["progress"]["phase"],
        "Delete"
    );
    assert_eq!(
        acct.fixture(json!({"action":"query","sql":"SELECT COUNT(*) AS n FROM v3_claim_batches"}))
            [0]["n"],
        0
    );
    say(format!("SWEEP_WRITES complete {}", json!(complete)));
    assert_eq!(wakes, 4, "no extra wake to finish the deletion batch");
}

#[test]
fn daily_sweep_cost() {
    let h =
        WorkerHarness::start(runtime_or_skip().expect("cost gates require workerd"), &[]).unwrap();
    let mut history_mark_bytes = 0;
    for (byte, new, history) in [
        (0xc2, 0, false),
        (0xc3, NEW, false),
        (0xc4, 0, true),
        (0xc5, NEW, true),
    ] {
        let acct = open(&h, [byte; 16], [byte; 32]);
        let shape = format!("new={new},history={history}");
        acct.fixture(json!({"action":"init"}));
        acct.fixture(json!({"action":"seed_retained","device":hex_of(&acct.device),"rank":1,"start":START,"count":LIVE}));
        acct.fixture(json!({"action":"list_fixture","start":START,"count":LIVE+new}));
        acct.fixture(json!({"action":"sql","sql":format!("UPDATE v2_registers SET used_bytes={} WHERE id=1", 7*(LIVE+new))}));
        if history {
            acct.fixture(json!({"action":"verify_batch","count":1000}));
        }
        at_sweep_deadline(&acct);
        let mut costs = Vec::new();
        let mut history_wakes = Vec::new();
        let mut listings = Vec::new();
        let mut other = Vec::new();
        for _ in 0..200 {
            let cost = wake(&acct);
            costs.push(cost);
            if cost[6] != 0 {
                history_wakes.push(cost);
            } else if cost[4] != 0 && cost[5] == 1 {
                listings.push(cost);
            } else {
                other.push(cost);
            }
            let progress = &acct.fixture(json!({"action":"inspect"}))["progress"];
            if progress["finished"] == true {
                break;
            }
        }
        report(&shape, "total", &costs);
        report(&shape, "listing", &listings);
        report(&shape, "history-heads", &history_wakes);
        report(&shape, "other", &other);
        assert!(costs.len() < 200, "sweep should finish");
        assert_eq!(
            sum(&listings)[4],
            MARK_BYTES * u64::from((LIVE + new) / 1000)
        );
        assert_eq!(sum(&history_wakes)[6], if history { 1000 } else { 0 });
        history_mark_bytes += sum(&history_wakes)[4];
        let stats = acct.fixture(json!({"action":"stats"}));
        assert_eq!(stats["candidates"], new);
        assert_eq!(stats["members"], 0);
    }
    assert_eq!(
        history_mark_bytes, 0,
        "verifying deletion history without candidates does not read the mark"
    );
}

#[test]
fn history_heads_do_not_reclassify_the_last_candidate_range() {
    let mut h =
        WorkerHarness::start(runtime_or_skip().expect("cost gates require workerd"), &[]).unwrap();
    let mut acct = open(&h, [0xcb; 16], [0xcb; 32]);
    let now = acct.fixture(json!({"action":"inspect"}))["now"]
        .as_u64()
        .unwrap();
    let id = id_at(START);
    acct.fixture(json!({"action":"init"}));
    acct.fixture(json!({"action":"list_fixture","start":START,"count":1}));
    acct.fixture(json!({"action":"candidate","id":id,"bytes":7,"first_seen":now}));
    acct.fixture(json!({"action":"verify_batch","count":500}));
    at_sweep_deadline(&acct);
    wake(&acct); // Publish the sweep's live-object mark.
    wake(&acct); // List the earlier candidate; it is not missing.
    let first = wake(&acct);
    assert!(first[4] > 0);
    assert_eq!(first[6], 250);
    h.restart().unwrap();
    acct.base = h.base_url();
    at_sweep_deadline(&acct);
    let second = wake(&acct);
    assert_eq!(second[6], 250);
    assert_eq!(
        second[4], 0,
        "the prior wake already classified the final range"
    );
}

#[test]
fn quiet_scan_still_checks_the_mark_digest_before_promotion() {
    let h =
        WorkerHarness::start(runtime_or_skip().expect("sweep tests require workerd"), &[]).unwrap();
    let acct = open(&h, [0xcc; 16], [0xcc; 32]);
    acct.fixture(json!({"action":"init"}));
    acct.fixture(json!({"action":"seed_retained","device":hex_of(&acct.device),"rank":1,"start":START,"count":1}));
    acct.fixture(json!({"action":"list_fixture","start":START,"count":1}));
    at_sweep_deadline(&acct);
    wake(&acct);
    wake(&acct);

    // Change the final mark id without changing its encoding or length.
    acct.fixture(json!({"action":"sql","sql":"UPDATE v3_set_chunks SET bytes=CAST(substr(bytes,1,length(bytes)-1)||x'ff' AS BLOB) WHERE substr(owner_key,1,1)=x'04'"}));
    let response = acct.run("Sweep");
    assert_eq!(response.status(), 409);
    let response: Value = serde_json::from_str(&response.text().unwrap()).unwrap();
    assert_eq!(response["reason"], "set_corrupt");
}
