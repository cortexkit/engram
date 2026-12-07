use super::*;
use std::collections::BTreeMap;

const SOURCE_RANK: u64 = 12;
const NEXT_RANK: u64 = SOURCE_RANK + 1;
const OTHER_DEVICE: [u8; 16] = [0x73; 16];
const PUBLICATION: u8 = 0x74;
const PUBLISH_EXPIRY: i64 = 101;
const RESOLUTION: i64 = 102;
const SWEEP: i64 = 110;
const DAY: u64 = 86_400_000;

fn expect_ok(response: Response) -> String {
    let status = response.status();
    let body = response.text().unwrap();
    assert_eq!(status, 200, "{body}");
    body
}

fn sql(acct: &Acct, statement: impl AsRef<str>) {
    acct.fixture(json!({"action": "sql", "sql": statement.as_ref()}));
}

fn query(acct: &Acct, statement: impl AsRef<str>) -> Value {
    acct.fixture(json!({"action": "query", "sql": statement.as_ref()}))
}

fn freeze(acct: &Acct, now: u64) {
    expect_ok(acct.hook(json!({"operation": "freeze_clock", "now": now})));
}

fn seed_generations(acct: &Acct, history: bool, now: u64) {
    let first_rank = if history { 1 } else { SOURCE_RANK };
    for (device, manifest_start, reused) in [(acct.device, 100, 700), (OTHER_DEVICE, 200, 710)] {
        for rank in first_rank..=SOURCE_RANK {
            let manifest = id_at(manifest_start + rank as u32);
            let entries = [id_at(11), id_at(12), id_at(13)];
            expect_ok(acct.hook(json!({
                "operation": "retention_fixture",
                "data": {
                    "action": "seed", "device": device, "rank": rank, "manifest": manifest,
                    "full": [manifest, id_at(reused), id_at(reused + 1)],
                    "generation_section": [manifest],
                    "sections": [(entries[0], vec![id_at(reused)]), (entries[1], vec![id_at(reused + 1)]), (entries[2], Vec::<[u8; 16]>::new())],
                    "state": 0, "published_at": now - DAY, "head": rank == SOURCE_RANK,
                    "captured": entries,
                }
            })));
        }
    }
    assert_eq!(
        query(
            acct,
            "SELECT COUNT(*) AS n FROM v3_generations WHERE state=0 GROUP BY device"
        ),
        json!([{"n": if history {12} else {1}}, {"n": if history {12} else {1}}])
    );
}

fn assert_floor_owners(acct: &Acct, overlap_rank: u64) {
    let entries = [id_at(11), id_at(12), id_at(13)];
    let owners = |device| -> BTreeMap<[u8; 16], u64> {
        let body = expect_ok(acct.hook(json!({
            "operation": "request_cost_floor_owners", "device": device, "entries": entries,
        })));
        serde_json::from_str::<Vec<_>>(&body)
            .unwrap()
            .into_iter()
            .collect()
    };
    assert_eq!(
        owners(acct.device),
        BTreeMap::from([
            (entries[0], overlap_rank),
            (entries[1], SOURCE_RANK),
            (entries[2], SOURCE_RANK),
        ])
    );
    assert_eq!(
        owners(OTHER_DEVICE),
        BTreeMap::from(entries.map(|entry| (entry, SOURCE_RANK)))
    );
}

fn forbid_displaced_chunk_writes(acct: &Acct) {
    let owner = idset::OwnerKey::generation(acct.device, SOURCE_RANK, 0);
    let record = idset::OwnerKey {
        kind: owner.kind | 128,
        ..owner
    };
    let keys = format!(
        "(x'{}',x'{}')",
        hex_of(&owner.encode()),
        hex_of(&record.encode())
    );
    for (op, condition) in [
        ("INSERT", format!("new.owner_key IN {keys}")),
        (
            "UPDATE",
            format!("old.owner_key IN {keys} OR new.owner_key IN {keys}"),
        ),
        ("DELETE", format!("old.owner_key IN {keys}")),
    ] {
        sql(acct, format!("CREATE TRIGGER protect_displaced_{op} BEFORE {op} ON v3_set_chunks \
            WHEN {condition} BEGIN SELECT RAISE(ABORT,'commit touched a displaced closure chunk'); END"));
    }
}

fn assert_seed_partitions(acct: &Acct, history: bool, now: u64) {
    let expired = if history { 4_000 } else { 1 };
    assert_eq!(
        query(
            acct,
            format!(
                "SELECT state, expires_at < {} AS old, COUNT(*) AS n \
        FROM v3_reservations GROUP BY state, old ORDER BY state, old",
                now - 7 * DAY
            )
        ),
        json!([
            {"state": 0, "old": 0, "n": 1},
            {"state": 1, "old": 0, "n": 1}, {"state": 1, "old": 1, "n": expired},
            {"state": 2, "old": 0, "n": 1}, {"state": 2, "old": 1, "n": expired},
        ])
    );
    assert_eq!(
        query(
            acct,
            "SELECT state,domain,COUNT(*) AS n FROM v3_claim_batches \
        GROUP BY state,domain ORDER BY state,domain"
        ),
        if history {
            json!([
                {"state": 0, "domain": 0, "n": 1}, {"state": 0, "domain": 1, "n": 1},
                {"state": 2, "domain": 0, "n": 1}, {"state": 2, "domain": 1, "n": 1},
                {"state": 3, "domain": 0, "n": 29}, {"state": 3, "domain": 1, "n": 29},
            ])
        } else {
            json!([
                {"state": 0, "domain": 0, "n": 1}, {"state": 0, "domain": 1, "n": 1},
                {"state": 2, "domain": 0, "n": 1}, {"state": 2, "domain": 1, "n": 1},
            ])
        }
    );
    assert_eq!(
        query(acct, "SELECT COUNT(*) AS n FROM v3_uncharged"),
        json!([{"n": if history {4} else {1}}])
    );
}

fn task_deadline(acct: &Acct, kind: i64, at: u64) {
    assert_eq!(
        query(
            acct,
            format!("SELECT deadline FROM v2_tasks WHERE kind={kind} AND task_key='v3'")
        ),
        json!([{"deadline": at}]),
        "task {kind}"
    );
}

fn measured(name: &str, response: Response) -> (u64, Value) {
    let rows = header_u64(&response, "x-engram-test-route-sql-rows-read");
    let trace = header_u64(&response, "x-engram-v3-trace-id");
    let body = expect_ok(response);
    assert!(
        trace.is_some_and(|id| id > 0),
        "{name}: missing active trace"
    );
    let rows = rows.unwrap_or_else(|| panic!("{name}: missing DO route read delta"));
    assert!(rows > 0, "{name}: no DO SQL rows read");
    (rows, serde_json::from_str(&body).unwrap())
}

fn measured_publish(
    acct: &Acct,
    name: &str,
    request: Request,
    now: u64,
    minimum: u64,
) -> (u64, Reply) {
    // A previously armed task can mask a missing or later re-arm. Start each
    // request with neither task and check what that request persists by itself.
    sql(
        acct,
        format!(
            "DELETE FROM v2_tasks WHERE kind IN ({PUBLISH_EXPIRY},{RESOLUTION}) AND task_key='v3'"
        ),
    );
    let (rows, body) = measured(name, acct.publish(request));
    task_deadline(acct, PUBLISH_EXPIRY, now);
    task_deadline(acct, RESOLUTION, minimum);
    (rows, serde_json::from_value(body).unwrap())
}

fn stage_commit(acct: &Acct, pub_id: Hex<16>, ids: &[u32], manifest: u32) -> Request {
    let declaration = Declaration {
        entries: vec![Entry {
            pseudonym: id_at(11),
            disposition: 0,
            members: [700, 710]
                .into_iter()
                .chain(ids.iter().copied().filter(|id| *id != manifest))
                .map(id_at)
                .collect(),
        }],
        uploads: receipt_batch(acct, PUBLICATION, 1, ids, manifest),
    };
    let counts = Counts {
        entries: 1,
        members: declaration.entries[0].members.len() as u64,
        uploads: ids.len() as u64,
    };
    let page = Page {
        pub_id: pub_id.0,
        page_index: 0,
        control_head: acct.head,
        payload: declaration.encode().unwrap(),
    }
    .encode()
    .unwrap();
    let manifest_id = Hex(id_at(manifest));
    let head_hash = Hex([0x75; 32]);
    expect_ok(
        acct.publish(Request::CommitBegin(Begin {
            size_bytes: None,
            pub_id,
            device: Hex(acct.device),
            rank: NEXT_RANK,
            manifest_id,
            expected_manifest_id: Some(Hex(id_at(100 + SOURCE_RANK as u32))),
            head_hash,
            entry_count: counts.entries,
            member_count: counts.members,
            upload_count: counts.uploads,
            page_count: 1,
            commitment: Hex(publication::commitment(
                pub_id.0,
                acct.device,
                NEXT_RANK,
                counts,
                acct.head,
                std::slice::from_ref(&page),
            )
            .unwrap()),
        })),
    );
    expect_ok(acct.page(page));
    Request::Commit {
        pub_id,
        device: Hex(acct.device),
        rank: NEXT_RANK,
        manifest_id,
        head_hash,
    }
}

fn measure_fixture(acct: &Acct, history: bool, now: u64) -> [u64; 4] {
    let minimum = now + 10_000;
    let successor = now + 20_000;
    freeze(acct, now);
    seed_generations(acct, history, now);
    expect_ok(acct.hook(json!({
        "operation": "seed_request_cost", "history": history, "device": acct.device,
        "minimum": minimum, "successor": successor,
    })));
    assert_seed_partitions(acct, history, now);
    assert_floor_owners(acct, SOURCE_RANK);

    let pub_id = Hex([PUBLICATION; 16]);
    let expires_at = now + 3_600_000;
    // One id seeks below the chunk; both odd ids seek into it but miss.
    let ids = [900, 1_001, 1_003];
    let manifest = ids[1];
    let (reserve, reply) = measured_publish(
        acct,
        "reserve",
        Request::Reserve {
            pub_id,
            bytes: (ids.len() as u64 + 1) * WIRE,
            expires_at,
            sources: [acct.device, OTHER_DEVICE]
                .into_iter()
                .map(|device| Source {
                    device: Hex(device),
                    rank: SOURCE_RANK,
                })
                .collect(),
        },
        now,
        minimum,
    );
    assert_eq!(reply, Reply::Reserved { pub_id });
    // The claim's bounded per-reservation count must see an existing Open
    // batch, in addition to the unrelated Open Publish and Session batches.
    expect_ok(acct.publish(Request::ClaimBatch {
        pub_id,
        batch_seq: 0,
        claims: claims(&[1_005], manifest),
    }));
    let (claim, reply) = measured_publish(
        acct,
        "claim",
        Request::ClaimBatch {
            pub_id,
            batch_seq: 1,
            claims: claims(&ids, manifest),
        },
        now,
        minimum,
    );
    let Reply::Claimed {
        expires_at: claimed_until,
        receipts,
        ..
    } = reply
    else {
        panic!("unexpected claim reply: {reply:?}");
    };
    assert_eq!(claimed_until, expires_at);
    assert_eq!(receipts.len(), ids.len());

    let commit_request = stage_commit(acct, pub_id, &ids, manifest);
    forbid_displaced_chunk_writes(acct);
    // An alarm can arm the daily sweep before test alarms are paused. Clear
    // that row so the baseline and history fixtures measure the same upsert path.
    sql(
        acct,
        format!("DELETE FROM v2_tasks WHERE kind={SWEEP} AND task_key=''"),
    );
    let (commit, reply) = measured_publish(acct, "commit", commit_request, now, minimum);
    assert_eq!(
        query(
            acct,
            format!("SELECT kind FROM v2_tasks WHERE kind={SWEEP} AND task_key=''")
        ),
        json!([{"kind": SWEEP}]),
        "commit arms the daily sweep"
    );
    assert_eq!(
        reply,
        Reply::HeadCasCommitted {
            manifest_id: Hex(id_at(manifest)),
            rank: NEXT_RANK
        }
    );
    assert_floor_owners(acct, NEXT_RANK);

    // Run the actual resolution task with only the first uncharged deadline
    // due. Its next arm must use the successor, even across a chunk boundary.
    freeze(acct, minimum);
    let (remove_minimum, reply) = measured("remove minimum", acct.run("ResolveAbandoned"));
    assert_eq!(reply, json!({"heads": 0}));
    task_deadline(acct, RESOLUTION, successor);
    assert_eq!(
        query(
            acct,
            "SELECT uncharged_deadline FROM v2_registers WHERE id=1"
        ),
        json!([{"uncharged_deadline": successor}])
    );
    assert_eq!(
        query(
            acct,
            "SELECT chunk AS n FROM v3_uncharged ORDER BY min_deadline LIMIT 1"
        ),
        json!([{"n": if history {1} else {0}}])
    );
    [reserve, claim, commit, remove_minimum]
}

#[test]
fn v3_cost_requests_and_uncharged_minimum_do_not_read_history() {
    let harness = WorkerHarness::start(
        runtime_or_skip().expect("request cost gate requires workerd"),
        &[],
    )
    .unwrap();
    let now = now_ms();
    let baseline = measure_fixture(&open(&harness, [0x76; 16], [0x78; 32]), false, now);
    let history = measure_fixture(&open(&harness, [0x77; 16], [0x78; 32]), true, now);
    for (name, (baseline, history)) in ["reserve", "claim", "commit", "remove minimum"]
        .into_iter()
        .zip(baseline.into_iter().zip(history))
    {
        eprintln!("DO_ROUTE_COST {name}: baseline={baseline}, history={history}");
        assert_eq!(
            baseline, history,
            "{name}: retained history changed DO SQL rows read"
        );
    }
}
