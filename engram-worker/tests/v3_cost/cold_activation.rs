use super::*;

fn session_reads(harness: &WorkerHarness) -> Vec<(u64, u64)> {
    harness
        .logs()
        .lines()
        .filter(|l| l.contains("\"engram_do_rows\"") && l.contains("\"route\":\"session\""))
        .map(|line| {
            let value: Value = serde_json::from_str(&line[line.find('{').unwrap()..]).unwrap();
            (
                value["reads"].as_u64().unwrap(),
                value["stmts"].as_u64().unwrap(),
            )
        })
        .collect()
}

/// Run `request` and return the `engram_do_rows` summary (rows read,
/// statements) the Worker logs for it: every SQL row the invocation read,
/// including activation work that the metered `x-engram-rows-read` header
/// leaves out. The log line can arrive after the response, so wait for it.
fn logged_session_reads(harness: &WorkerHarness, request: impl FnOnce()) -> (u64, u64) {
    let before = session_reads(harness).len();
    request();
    for _ in 0..100 {
        let lines = session_reads(harness);
        if lines.len() > before {
            assert_eq!(lines.len(), before + 1, "one session invocation");
            return lines[before];
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    panic!("the Worker logged no session invocation");
}

/// A device lease renews every 20 seconds, so an idle account object is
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
        let first = logged_session_reads(&h, || renew(&acct));
        let warm = logged_session_reads(&h, || renew(&acct));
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
