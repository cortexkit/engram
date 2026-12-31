use super::*;

fn session_costs(harness: &WorkerHarness) -> Vec<Value> {
    harness
        .logs()
        .lines()
        .filter(|l| l.contains("\"engram_do_rows\"") && l.contains("\"route\":\"session\""))
        .map(|line| serde_json::from_str(&line[line.find('{').unwrap()..]).unwrap())
        .collect()
}

/// Unlike the route counters, the invocation summary includes schema
/// activation and usage bookkeeping. The log can arrive after the response.
pub(super) fn logged_session_cost(harness: &WorkerHarness, request: impl FnOnce()) -> Value {
    let before = session_costs(harness).len();
    request();
    for _ in 0..100 {
        let mut lines = session_costs(harness);
        if lines.len() > before {
            assert_eq!(lines.len(), before + 1, "one session invocation");
            return lines.pop().unwrap();
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    panic!("the Worker logged no session invocation");
}

#[test]
fn v3_cost_store_schema_is_prepared_once_per_object_start() {
    let mut h = WorkerHarness::start(
        runtime_or_skip().expect("schema costs require workerd"),
        &[],
    )
    .unwrap();
    let mut acct = open(&h, [0x5c; 16], [0x6c; 32]);
    let schema_calls = |acct: &Acct| -> u64 {
        acct.fixture(json!({"action":"trace"}))["reads_by_statement_calls_rows"]
            .as_object()
            .unwrap()
            .values()
            .map(|by_sql| {
                by_sql
                    .as_object()
                    .unwrap()
                    .iter()
                    .filter(|(sql, _)| sql.starts_with("CREATE TABLE IF NOT EXISTS v3_candidates "))
                    .map(|(_, counts)| counts[0].as_u64().unwrap())
                    .sum::<u64>()
            })
            .sum()
    };
    assert_eq!(
        schema_calls(&acct),
        1,
        "genesis already installed the store schema"
    );
    assert_eq!(
        schema_calls(&acct),
        0,
        "repeat construction must not execute DDL"
    );
    acct.fixture(json!({"action":"sql","sql":"DROP TABLE v3_candidates"}));
    h.restart().unwrap();
    acct.base = h.base_url();
    assert_eq!(
        schema_calls(&acct),
        0,
        "cold activation prepares the schema before constructing the store"
    );
    assert_eq!(
        acct.fixture(json!({"action":"query","sql":"SELECT COUNT(*) AS n FROM v3_candidates"})),
        json!([{"n":0}]),
        "a new object startup repaired the missing table"
    );
    assert_eq!(
        schema_calls(&acct),
        0,
        "the readiness belongs to the new object"
    );
}

/// A device lease renews every two minutes, so an idle account object is
/// often evicted between renewals and activates again on the next one.
/// Activation must not scan the schema catalog: `sqlite_master` has no index,
/// so each probe of it read every table, index and trigger row, about 600 rows
/// per renewal on a production account.
#[test]
fn v3_cost_cold_activation_reads_do_not_grow_with_the_schema() {
    let mut h = WorkerHarness::start(
        runtime_or_skip().expect("activation costs require workerd"),
        &[],
    )
    .unwrap();
    let mut acct = open(&h, [0x58; 16], [0x68; 32]);
    let instance = hex_of(&[0x47; 16]);
    let renew = |acct: &Acct| {
        let response = acct.post_json(
            "session",
            &json!({"operation":"v3.device_lease_renew","term":1,"instance_id":instance}),
        );
        assert_eq!(response.status(), 200, "{}", response.text().unwrap());
    };
    let acquired = acct.post_json(
        "session",
        &json!({"operation":"v3.device_lease","instance_id":instance}),
    );
    assert_eq!(acquired.status(), 200, "{}", acquired.text().unwrap());
    let mut cold = Vec::new();
    let mut activated = Vec::new();
    for extra in [0, 200] {
        for n in 0..extra {
            acct.fixture(json!({"action":"sql",
                "sql":format!("CREATE TABLE IF NOT EXISTS cost_probe_{n} (id INTEGER PRIMARY KEY)")}));
        }
        h.restart().unwrap();
        acct.base = h.base_url();
        // The first request after a restart activates a new object instance.
        let reads = || {
            let cost = logged_session_cost(&h, || renew(&acct));
            assert_eq!(cost["writes"], 1, "renewal invocation: {cost}");
            (
                cost["reads"].as_u64().unwrap(),
                cost["stmts"].as_u64().unwrap(),
            )
        };
        let first = reads();
        let warm = reads();
        say(format!(
            "cold renewal with {extra} extra tables: reads={} stmts={}, warm reads={} stmts={}",
            first.0, first.1, warm.0, warm.1
        ));
        cold.push(first.0);
        activated.push(first.1 > warm.1);
    }
    assert_eq!(
        cold[0], cold[1],
        "schema objects must not add activation reads: {cold:?}"
    );
    assert!(cold[0] <= 40, "cold renewal read {} rows", cold[0]);
    assert_eq!(
        activated,
        [true, true],
        "each first renewal after a restart must have activated"
    );
}

#[test]
fn v3_cost_explicit_lease_renewal_writes_exactly_one_row() {
    let h =
        WorkerHarness::start(runtime_or_skip().expect("lease cost requires workerd"), &[]).unwrap();
    let acct = open(&h, [0x59; 16], [0x69; 32]);
    let instance = hex_of(&[0x47; 16]);
    let at = now_ms();
    let ok = |response: Response| {
        assert_eq!(response.status(), 200, "{}", response.text().unwrap());
    };
    ok(acct.hook(json!({"operation":"freeze_clock","now":at})));
    logged_session_cost(&h, || {
        let grant = acct.post_json(
            "session",
            &json!({"operation":"v3.device_lease","instance_id":instance}),
        );
        assert_eq!(grant.status(), 200, "{}", grant.text().unwrap());
    });
    // Exercise renewal with no pending usage drain, so the invocation budget
    // includes the task insert if renewal accidentally takes the metered path.
    ok(acct.hook(json!({"operation":"freeze_clock","now":at + 1})));
    ok(acct.post_json(
        "test-v3?quiet_wipe=1",
        &json!({"operation":"sweep_fixture", "data":{
            "action":"sql", "sql":"DELETE FROM v2_tasks WHERE kind=20"
        }}),
    ));
    let cost = logged_session_cost(&h, || {
        let response = acct.post_json(
            "session",
            &json!({"operation":"v3.device_lease_renew","term":1,"instance_id":instance}),
        );
        assert_eq!(response.status(), 200, "{}", response.text().unwrap());
        let reply: Value = serde_json::from_str(&response.text().unwrap()).unwrap();
        assert_eq!(reply["renewed_at"], (at + 1).to_string());
    });
    assert_eq!(cost["writes"], 1, "renewal invocation: {cost}");
}
