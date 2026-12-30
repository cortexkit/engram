use super::{with_test_clock, EngramState};
use crate::management::{dispatch_management_op, BACKUP_COMPUTERS_OP, BACKUP_LIST_OP};
use engram_core::cloud::v3::decide::QUARANTINE_GRACE_MS;
use engram_core::control::{record_hash, record_to_bytes, sign_record, RecordBody};
use engram_worker_harness::{
    proxy::{ProxyFault, RecordingProxy},
    V2Credential, WorkerHarness,
};
use serde_json::{json, Value};

const CAPTURED: u64 = 2_208_988_800_000;
const ADDED_MICROS: u64 = (CAPTURED - 60_000) * 1000 + 987;
const PEER: [u8; 16] = [0x00; 16];

fn enroll_peer(worker: &WorkerHarness, state: &EngramState) {
    let ks = state.enrollment().unwrap();
    let own_key = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed);
    let peer = ed25519_dalek::SigningKey::from_bytes(&[0x87; 32]);
    let mut client = worker.client_for_account(ks.account_id).unwrap();
    client
        .mint_worker_token(
            ks.account_id,
            &own_key,
            ks.control_head,
            ks.account_generation,
        )
        .unwrap();
    let record = sign_record(
        ks.control_head,
        ks.control_seq + 1,
        &own_key,
        RecordBody::RosterAdd {
            new_pubkey: peer.verifying_key().to_bytes(),
            device_pseudonym: PEER,
            ts: ADDED_MICROS,
        },
    );
    let reply = client.post_v2(ks.account_id, "roster", &json!({
        "operation": "control_head_cas", "expected_head": ks.control_head,
        "new_head": record_hash(&record), "seq": record.seq, "record": record_to_bytes(&record),
        "devices": [ks.device_pseudonym, PEER],
    }), V2Credential::WorkerToken).unwrap();
    assert_eq!(reply.status, 200, "{}", reply.text());
    let target = crate::cloud::CloudTarget::new(worker.base_url(), String::new(), None);
    crate::enrollment::sync_chain(&target, &ks, state.keystore.as_ref().unwrap()).unwrap();
}

fn assert_one_page(proxy: &RecordingProxy, reads_roster: bool) -> Option<String> {
    let requests = proxy.take_requests();
    let expected: &[(&str, &str)] = if reads_roster {
        &[("POST", "auth"), ("GET", "roster"), ("GET", "generations")]
    } else {
        &[("POST", "auth"), ("GET", "generations")]
    };
    assert_eq!(requests.len(), expected.len(), "{requests:?}");
    for (request, &(method, route)) in requests.iter().zip(expected) {
        assert_eq!(request.method, method);
        assert_eq!(
            request.path.split('?').next().unwrap().rsplit('/').next(),
            Some(route)
        );
    }
    let url =
        reqwest::Url::parse(&format!("http://local{}", requests.last().unwrap().path)).unwrap();
    assert!(url.path().ends_with("/generations"));
    let query: Vec<_> = url.query_pairs().into_owned().collect();
    match query.as_slice() {
        [] => None,
        [(key, cursor)] if key == "after" => Some(cursor.clone()),
        _ => panic!("unexpected generation page query: {query:?}"),
    }
}

#[test]
fn list_computers_reads_one_worker_page_and_joins_only_local_metadata() {
    const QUARANTINED_AT: u64 = CAPTURED + 60_000;
    const OWN_NAME: &str = "Fixtures desk computer";
    let _kdf = crate::test_support::kdf();
    let (worker, path, state, params) = crate::test_support::upload_retry_fixture([0x96; 16])
        .expect("backup list paging and costs require a real Worker");
    assert_eq!(
        state.backup_run_management(&params).unwrap()["published"],
        true
    );
    crate::test_support::count_generations_as_full(&state);
    enroll_peer(&worker, &state);
    let ks = state.enrollment().unwrap();
    let own = crate::hex16(&ks.device_pseudonym);
    let other = crate::hex16(&PEER);
    let target = crate::cloud::CloudTarget::new(worker.base_url(), String::new(), None);
    target.ensure_worker_token(&ks).unwrap();
    let epoch = ks.verified_key_epoch.unwrap();
    let name = engram_core::device_name::seal(
        ks.bmk_ref_for_epoch(epoch).unwrap(),
        &ks.keyset_id,
        &ks.account_id,
        ks.device_pseudonym,
        epoch,
        OWN_NAME,
    )
    .unwrap();
    target.put_device_name(&ks.account_id, &name).unwrap();
    let store = state.store.as_ref().unwrap();
    let local = store.newest_published_generation().unwrap().unwrap();
    let rank = local.device_seq;
    let mut client = worker.client_for_account(ks.account_id).unwrap();
    client
        .mint_worker_token(
            ks.account_id,
            &ed25519_dalek::SigningKey::from_bytes(&ks.device_seed),
            ks.control_head,
            ks.account_generation,
        )
        .unwrap();
    let hook = |request| {
        let response = client
            .post_v2(
                ks.account_id,
                "test-v3",
                &request,
                V2Credential::WorkerToken,
            )
            .unwrap();
        assert_eq!(response.status, 200, "{}", response.text());
        serde_json::from_slice::<Value>(&response.body).unwrap_or(Value::Null)
    };
    let fixture = |data| hook(json!({"operation":"sweep_fixture", "data":data}));
    hook(json!({"operation":"manual_alarms", "paused":true}));
    let sql = |sql: String| fixture(json!({"action":"sql", "sql":sql}));
    let seed_peer = |rank: u64, status: u8| {
        sql(format!("INSERT INTO v3_generations(device,rank,manifest_id,head_hash,published_at,state,quarantined_at,object_count,payload)
            SELECT X'{other}',{rank},manifest_id,head_hash,{CAPTURED},{status},CASE WHEN {status}=1 THEN {QUARANTINED_AT} END,object_count,payload
            FROM v3_generations WHERE device=X'{own}' AND rank={}", local.device_seq));
    };
    sql(format!(
        "UPDATE v3_generations SET published_at={CAPTURED} WHERE device=X'{own}' AND rank={rank}"
    ));
    seed_peer(1, 0);

    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let read = |method, mut query: Value| {
        query["workerUrl"] = json!(proxy.url());
        dispatch_management_op(&state, method, &query)
    };
    let _guard = crate::RunGuard::acquire(&state, crate::RunKind::Backup).unwrap();
    let first = read(BACKUP_LIST_OP, json!({"limit":1})).unwrap();
    assert_eq!(assert_one_page(&proxy, false), None);
    assert_eq!(first["items"].as_array().unwrap().len(), 1);
    assert_eq!(first["items"][0]["computer"], other);
    assert_eq!(first["items"][0]["capturedAt"], CAPTURED);
    assert!(first["items"][0].get("objects").is_none());
    assert!(first["items"][0].get("newBytes").is_none());
    let cursor = &first["nextCursor"];
    for changed in [
        json!({"limit":2, "cursor":cursor}),
        json!({"limit":1, "computer":own, "cursor":cursor}),
    ] {
        assert_eq!(
            read(BACKUP_LIST_OP, changed).unwrap_err().0,
            "invalid_cursor"
        );
    }
    assert!(proxy.take_requests().is_empty());
    let second = read(BACKUP_LIST_OP, json!({"limit":1,"cursor":cursor})).unwrap();
    assert_eq!(
        assert_one_page(&proxy, false),
        Some(format!("{other}{:016x}", 1))
    );
    assert!(second.get("nextCursor").is_none());
    assert_eq!(second["items"].as_array().unwrap().len(), 1);
    let row = &second["items"][0];
    assert_eq!(row["computer"], own);
    assert_eq!(row["capturedAt"], CAPTURED);
    assert_eq!(row["state"], "kept");
    assert_eq!(row["stagedBytes"], local.staged_bytes);
    assert_eq!(row["uploadedBytes"], local.uploaded_bytes.unwrap());
    assert_eq!(row["entries"], 1);
    assert_eq!(row["kind"], "manual");
    assert_eq!(row["covers"], json!(["configs/tree"]));
    assert!(row["objects"].as_u64().unwrap() > 0);

    // Older Workers omit the new size fields. The daemon still knows the
    // capture measurement for its own row, without substituting it for an
    // available Worker measurement of new bytes at publication.
    assert_eq!(row["newBytes"], local.uploaded_bytes.unwrap());
    sql(format!(
        "UPDATE v3_generations SET new_bytes=NULL WHERE device=X'{own}' AND rank={rank}"
    ));
    let older = read(BACKUP_LIST_OP, json!({"computer":own,"limit":1})).unwrap();
    assert_eq!(
        assert_one_page(&proxy, false),
        Some(format!("{own}{:016x}", 0))
    );
    assert_eq!(older["items"][0]["newBytes"], local.new_bytes.unwrap());
    assert!(older["items"][0].get("objects").is_none());
    assert!(older.get("nextCursor").is_none());

    // Model a pre-upgrade own row whose per-entry measurements existed before
    // the daemon began recording how the capture was triggered.
    rusqlite::Connection::open(path.join("store.db"))
        .unwrap()
        .execute(
            "UPDATE generations SET trigger=NULL,new_bytes=NULL,published_at=?1",
            [i64::try_from(CAPTURED / 1000).unwrap()],
        )
        .unwrap();
    sql(format!(
        "UPDATE v3_generations SET state=3 WHERE device=X'{own}' AND rank={rank}"
    ));
    seed_peer(2, 1);
    seed_peer(3, 2);
    fixture(json!({"action":"trace_clear"}));
    let listed = read(BACKUP_LIST_OP, json!({})).unwrap();
    assert_eq!(assert_one_page(&proxy, false), None);
    assert_page_sql_rows(&fixture, 4);
    assert_eq!(
        listed["items"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| {
                // A retired peer row and a Removing own row have the same
                // display state, but the Worker only blocks deletion of the latter.
                if row["thisComputer"] == true {
                    assert_eq!(row["deletableReason"], "removing");
                    assert_eq!(row["deletable"], false);
                } else {
                    assert!(row["deletableReason"].is_null());
                    assert_eq!(row["deletable"], true);
                }
                if row["state"] == "restorable_until" {
                    assert_eq!(row["restorableUntil"], QUARANTINED_AT + QUARANTINE_GRACE_MS);
                } else {
                    assert!(row.get("restorableUntil").is_none());
                }
                row["state"].as_str().unwrap()
            })
            .collect::<Vec<_>>(),
        ["kept", "restorable_until", "removing", "removing"]
    );
    let old = &listed["items"][3];
    for field in ["kind", "covers", "objects", "newBytes"] {
        assert!(old.get(field).is_none(), "{field}: {old}");
    }
    for peer in &listed["items"].as_array().unwrap()[..3] {
        for field in [
            "name",
            "kind",
            "covers",
            "stagedBytes",
            "uploadedBytes",
            "entries",
        ] {
            assert!(peer.get(field).is_none(), "{field}: {peer}");
        }
    }

    fixture(json!({"action":"trace_clear"}));
    let computers = with_test_clock(CAPTURED, || read(BACKUP_COMPUTERS_OP, json!({}))).unwrap();
    assert_eq!(assert_one_page(&proxy, true), None);
    assert_page_sql_rows(&fixture, 4);
    assert_eq!(
        computers["items"][0],
        json!({"computer":other,"thisComputer":false,"machine":null,"leavesWithAccount":false,
        "addedAt":CAPTURED-60_000,"restorePoints":1,"lastBackupAt":CAPTURED,
        "lastGeneration":3,"state":"up_to_date"})
    );
    let computer = &computers["items"][1];
    assert_eq!(computer["computer"], own);
    assert_eq!(computer["thisComputer"], true);
    assert_eq!(computer["name"], OWN_NAME);
    assert_eq!(computer.get("machine"), Some(&Value::Null));
    assert!(computer["addedAt"].is_u64());
    assert_eq!(computer["lastGeneration"], rank);
    assert_eq!(computer["lastBackupAt"], CAPTURED);
    assert_eq!(
        computer["restorePoints"], 0,
        "this computer's only generation is being removed"
    );
    sql(format!(
        "UPDATE v3_generations SET state=0 WHERE device=X'{own}' AND rank={rank}"
    ));
    let computers = with_test_clock(CAPTURED, || read(BACKUP_COMPUTERS_OP, json!({}))).unwrap();
    assert_eq!(assert_one_page(&proxy, true), None);
    assert_eq!(computers["items"][1]["restorePoints"], 1);

    sql(format!("WITH RECURSIVE n(rank) AS (SELECT 4 UNION ALL SELECT rank+1 FROM n WHERE rank<=256)
        INSERT INTO v3_generations(device,rank,manifest_id,head_hash,published_at,state,object_count,payload)
        SELECT device,n.rank,manifest_id,head_hash,published_at,2,object_count,payload
        FROM n CROSS JOIN v3_generations WHERE device=X'{other}' AND v3_generations.rank=1"));
    fixture(json!({"action":"trace_clear"}));
    let computers = with_test_clock(CAPTURED, || read(BACKUP_COMPUTERS_OP, json!({}))).unwrap();
    assert_eq!(assert_one_page(&proxy, true), None);
    assert_page_sql_rows(&fixture, 256);
    assert_eq!(
        computers["items"][0],
        json!({"computer":other,"thisComputer":false,"machine":null,"leavesWithAccount":false,"addedAt":CAPTURED-60_000})
    );
    let mut uncounted = computer.clone();
    uncounted.as_object_mut().unwrap().remove("restorePoints");
    assert_eq!(
        computers["items"][1], uncounted,
        "the page ended before this computer's rows, so its count is unknown"
    );

    proxy.set_fault(Some(Box::new(|request| {
        request
            .path
            .ends_with("/generations")
            .then_some(ProxyFault::DropResponse)
    })));
    assert_eq!(
        read(BACKUP_LIST_OP, json!({})).unwrap_err().0,
        "cloud_read_error"
    );
    assert_eq!(assert_one_page(&proxy, false), None);
    let computers = with_test_clock(CAPTURED, || read(BACKUP_COMPUTERS_OP, json!({}))).unwrap();
    assert_eq!(computers["items"][1], uncounted);

    drop(_guard);
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

pub(super) fn assert_page_sql_rows(fixture: &impl Fn(Value) -> Value, expected: u64) {
    let trace = fixture(json!({"action": "trace"}));
    let scans: Vec<_> = trace["reads_by_statement_calls_rows"]
        .as_object()
        .unwrap()
        .values()
        .flat_map(|invocation| invocation.as_object().unwrap())
        .filter(|(statement, _)| {
            statement.starts_with("SELECT") && statement.contains("FROM v3_generations")
        })
        .map(|(_, counts)| counts.clone())
        .collect();
    assert_eq!(
        scans,
        vec![json!([1, expected])],
        "one query at the page bound"
    );
}
