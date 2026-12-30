use super::*;
use std::collections::BTreeMap;

fn invoke(harness: &WorkerHarness, acct: &Acct, label: &str, body: &Value) -> (u16, Value) {
    acct.fixture(json!({"action":"trace_clear"}));
    let mut response = None;
    let physical = cold_activation::logged_session_cost(harness, || {
        response = Some(acct.post_json("session", body));
    });
    let response = response.unwrap();
    let status = response.status().as_u16();
    let route_reads = header_u64(&response, "x-engram-rows-read").unwrap();
    let route_writes = header_u64(&response, "x-engram-rows-written").unwrap();
    let trace_id = header_u64(&response, "x-engram-v3-trace-id").unwrap();
    let reply: Value = serde_json::from_str(&response.text().unwrap()).unwrap();
    let trace = acct.fixture(json!({"action":"trace"}));
    let writes: Vec<_> = trace["writes"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|hit| hit["request"].as_u64() == Some(trace_id))
        .map(|hit| json!([hit["table"], hit["written"], hit["statement"]]))
        .collect();
    assert_eq!(
        writes
            .iter()
            .map(|hit| hit[1].as_u64().unwrap())
            .sum::<u64>(),
        route_writes,
        "every route write in {label} must have a SQL statement"
    );
    say(format!("CHAT_OP {label} status={status} route_W={route_writes} route_R={route_reads} physical_W={} physical_R={} code={} writes={}", physical["writes"], physical["reads"], reply["code"], json!(writes)));
    (status, reply)
}

#[test]
#[ignore = "cold Worker build exceeds two minutes; run with --ignored --nocapture"]
fn cloud_writes_session_operations() {
    let h = WorkerHarness::start(runtime_or_skip().expect("workerd required"), &[]).unwrap();
    let acct = open(&h, [0x81; 16], [0x91; 32]);
    acct.fixture(json!({"action":"init"}));
    let instance = hex_of(&CANDIDATE_INSTANCE);
    let session = hex_of(&CANDIDATE_SESSION);
    let acquire = json!({"operation":"v3.device_lease","instance_id":instance});
    let renew = json!({"operation":"v3.device_lease_renew","instance_id":instance,"term":1});
    let bind = json!({"operation":"v3.container_bind","session_ref":session,"term":1,
        "instance_id":instance,"expected_bind_gen":0,"expected_head":{
            "seq":0,"token_object_id":null,"token_digest":null,"header_hash":null}});
    let release = json!({"operation":"v3.container_release","session_ref":session,"term":1,
        "instance_id":instance,"expected_seq":0,"expected_bind_gen":1});
    for (name, body) in [
        ("acquire", acquire),
        ("renew", renew.clone()),
        ("bind", bind),
        ("release", release),
    ] {
        assert_eq!(invoke(&h, &acct, name, &body).0, 200);
        invoke(&h, &acct, &format!("{name}-retry"), &body);
    }
    let mut refused = renew;
    refused["term"] = 0.into();
    assert_eq!(invoke(&h, &acct, "renew-refused", &refused).0, 409);

    let acct = open(&h, [0x82; 16], [0x92; 32]);
    let (_, cas) = session_candidate_observed(&acct, 100, |claim| {
        let mut cell = None;
        let physical = cold_activation::logged_session_cost(&h, || {
            cell = Some(measure(&acct, "chat claim", || {
                acct.post_json("session", claim)
            }));
        });
        say(format!("CHAT_CLAIM physical={physical}"));
        assert_eq!(invoke(&h, &acct, "claim-retry", claim).0, 200);
        cell.unwrap()
    });
    assert_eq!(invoke(&h, &acct, "save", &cas).0, 200);
    assert_eq!(invoke(&h, &acct, "save-retry", &cas).0, 409);
    let read = acct.post_json(
        "session",
        &json!({"operation":"v3.container_read","session_ref":session}),
    );
    let head: Value = serde_json::from_str(&read.text().unwrap()).unwrap();
    let remove = json!({"operation":"v3.container_remove","session_ref":session,"term":1,
        "instance_id":instance,"expected_head":head["container"]["head"],"expected_bind_gen":1});
    assert_eq!(invoke(&h, &acct, "remove", &remove).0, 200);
    assert_eq!(invoke(&h, &acct, "remove-retry", &remove).0, 200);
}

fn cleanup_group(acct: &Acct, label: &str, phase: &Value, next: &Value) -> &'static str {
    match (phase["phase"].as_str(), next["phase"].as_str()) {
        (None, _) | (Some("Verify"), Some("Scan")) => "mark",
        (Some("Scan"), _) if phase["listed_end"] == false => "list",
        (Some("Scan"), Some("Delete")) => "scan-complete",
        (Some("Scan"), _) if phase["verified_members"] != next["verified_members"] => {
            if next["verified_members"].as_array().unwrap().is_empty() {
                "history-confirm"
            } else {
                "history-heads"
            }
        }
        (Some("Scan"), _) => "candidate-check",
        (Some("Delete"), Some("Verify")) => "delete-complete",
        (Some("Delete"), _) if phase["batches"] != next["batches"] => "delete-claim",
        (Some("Delete"), _) if phase["cursor"] != next["cursor"] => "delete-candidate-range",
        (Some("Delete"), _) => label_to_delete_step(acct, label),
        (Some("Verify"), _) => "orphan-intent-list",
        _ => panic!("unknown sweep phase: {phase} -> {next}"),
    }
}

fn label_to_delete_step(acct: &Acct, label: &str) -> &'static str {
    let rows = acct.fixture(json!({"action":"query","sql":"SELECT state FROM v3_deletion_batches ORDER BY epoch DESC,seq DESC LIMIT 1"}));
    match rows[0]["state"].as_u64() {
        Some(1) => "intent-put",
        Some(2) => "r2-delete-and-confirm",
        _ => panic!("unknown deletion state in {label}: {rows}"),
    }
}

fn sweep_invocations(harness: &WorkerHarness) -> BTreeMap<String, [u64; 3]> {
    let mut total = BTreeMap::<String, [u64; 3]>::new();
    for line in harness
        .logs()
        .lines()
        .filter(|line| line.contains("\"engram_do_rows\"") && line.contains("\"route\":\"sweep-"))
    {
        let entry: Value = serde_json::from_str(&line[line.find('{').unwrap()..]).unwrap();
        let count = total
            .entry(entry["route"].as_str().unwrap().into())
            .or_default();
        count[0] += 1;
        count[1] += entry["reads"].as_u64().unwrap();
        count[2] += entry["writes"].as_u64().unwrap();
    }
    total
}

fn measure_cleanup_day(harness: &WorkerHarness, acct: &Acct, label: &str) -> (u64, Value) {
    let mut phase = acct.fixture(json!({"action":"inspect"}))["progress"].clone();
    let mut sums = BTreeMap::<&str, [u64; 6]>::new();
    let mut attribution = BTreeMap::<String, u64>::new();
    let before = sweep_invocations(harness);
    let mut mark = Value::Null;
    for step in 0..96 {
        let cell = measure(acct, &format!("cleanup {label}/{step}"), || {
            acct.run("Sweep")
        });
        assert_ne!(cell.body, "sweep not due", "{label}/{step}");
        let inspect = acct.fixture(json!({"action":"inspect"}));
        let next = &inspect["progress"];
        let group = cleanup_group(acct, label, &phase, next);
        if group == "mark" {
            mark = acct.fixture(json!({"action":"query","sql":
                "SELECT hex(owner_key) AS owner, chunk, hex(bytes) AS bytes FROM v3_set_chunks WHERE substr(owner_key,1,1)=x'04' ORDER BY owner_key,chunk"}));
            assert!(
                !mark.as_array().unwrap().is_empty(),
                "mark for retained inventory"
            );
        }
        let count = sums.entry(group).or_default();
        for (total, n) in count.iter_mut().zip([
            1,
            cell.rows_read,
            cell.rows_written,
            cell.do_requests as u64,
            cell.class_a as u64,
            cell.class_b as u64,
        ]) {
            *total += n;
        }
        for hit in cell.trace["writes"].as_array().unwrap() {
            let key = format!(
                "{group}/{}/{}",
                hit["table"].as_str().unwrap(),
                hit["kind"].as_str().unwrap()
            );
            *attribution.entry(key).or_default() += hit["written"].as_u64().unwrap();
        }
        assert_eq!(
            inspect["registers"][0]["halted"], 0,
            "{label}/{step}: {next}"
        );
        if next["finished"] == true {
            let mut invocations = sweep_invocations(harness);
            invocations.retain(|route, count| {
                for (n, old) in count.iter_mut().zip(before.get(route).unwrap_or(&[0; 3])) {
                    *n -= *old;
                }
                count[0] != 0
            });
            say(format!(
                "CLEANUP_DAY {label} listed_bytes={} phases={} writes={} physical={}",
                next["listed"],
                json!(sums),
                json!(attribution),
                json!(invocations)
            ));
            return (next["listed"].as_u64().unwrap(), mark);
        }
        phase = next.clone();
    }
    panic!("sweep did not finish: {label}: {phase}");
}

#[test]
#[ignore = "R2 inventory seed and three passes; run with --ignored --nocapture"]
fn cloud_writes_cleanup_inventory() {
    let h = WorkerHarness::start(runtime_or_skip().expect("workerd required"), &[]).unwrap();
    for (offset, count) in [1_320_u32, 3_320, 6_320].into_iter().enumerate() {
        let acct = open(&h, [0x83 + offset as u8; 16], [0x93 + offset as u8; 32]);
        acct.fixture(json!({"action":"init"}));
        acct.fixture(json!({"action":"objects","count":count}));
        acct.fixture(json!({"action":"seed_retained","device":hex_of(&acct.device),"rank":1,"start":32,"count":count-32}));
        acct.fixture(json!({"action":"candidates","count":32,"bytes":7}));
        acct.fixture(json!({"action":"sql","sql":format!("UPDATE v2_registers SET used_bytes={},claimed_bytes=224,claimed_objects=32,abandoned_kept_bytes=224,abandoned_kept_objects=32 WHERE id=1", u64::from(count)*7)}));
        acct.offset(2 * 86_400_000);
        let (listed, _) = measure_cleanup_day(&h, &acct, &format!("{count}/delete"));
        assert_eq!(listed, u64::from(count) * 7);
        acct.offset(4 * 86_400_000);
        let (listed, history_mark) = measure_cleanup_day(&h, &acct, &format!("{count}/history"));
        assert_eq!(listed, u64::from(count - 32) * 7);
        acct.offset(6 * 86_400_000);
        let (listed, unchanged_mark) =
            measure_cleanup_day(&h, &acct, &format!("{count}/unchanged"));
        assert_eq!(listed, u64::from(count - 32) * 7);
        let history = history_mark.as_array().unwrap();
        let unchanged = unchanged_mark.as_array().unwrap();
        assert_eq!(history.len(), unchanged.len());
        let mut identical = 0;
        for (old, new) in history.iter().zip(unchanged) {
            assert_eq!(old["owner"], new["owner"]);
            assert_eq!(old["chunk"], new["chunk"]);
            let chunk = old["chunk"].as_u64().unwrap();
            let old = old["bytes"].as_str().unwrap();
            let new = new["bytes"].as_str().unwrap();
            identical += usize::from(old == new);
            if old != new {
                // The first mark chunk has a one-byte tag and an eight-byte sweep start time.
                assert_eq!(chunk, 0);
                assert_eq!(&old[..2], &new[..2]);
                assert_eq!(&old[18..], &new[18..]);
            }
        }
        say(format!(
            "CLEANUP_REPEAT {count} equal_membership_pages={} byte_identical_pages={identical}",
            unchanged.len()
        ));
    }
}
