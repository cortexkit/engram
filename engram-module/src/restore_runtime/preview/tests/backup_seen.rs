use super::*;
use crate::backup_join::ports::computers_test_transport::Computers;
use engram_core::backup_source::{self, BackupSource};
use subc_protocol::machine_id::MachineId;

const HERE: [u8; 16] = [0x9a; 16];
const SOURCE: [u8; 16] = [0xbc; 16];
const FINGERPRINT: [u8; 16] = [0xde; 16];

fn seed_source(worker: &WorkerHarness, fixture: &R2Fixture, source: &str) {
    let response = worker::local_http_client()
        .build()
        .unwrap()
        .put(format!(
            "{}/__read-analytics-test/seed-object",
            worker.base_url()
        ))
        .query(&[("key", &fixture.key)])
        .header(
            "x-test-r2-custom-metadata",
            json!({
                (backup_source::METADATA_KEY): source,
            })
            .to_string(),
        )
        .body(fixture.bytes.clone())
        .send()
        .unwrap();
    assert!(
        response.status().is_success(),
        "{}",
        response.text().unwrap()
    );
}

fn recorded_exchange(service: &PreviewService, request: &Value) -> Value {
    let [exchange]: [Value; 1] = service.take_exchanges().try_into().unwrap();
    assert_eq!(&exchange["request"], request);
    exchange
}

fn report(backup: &Value) -> Value {
    let mut report = backup.clone();
    report["op"] = json!("restore.backup_seen");
    report
}

#[test]
fn restore_preview_backup_seen_reports_only_authenticated_inventory_pages() {
    let Some(wrangler) = worker::runtime_or_skip() else {
        return;
    };
    let recorded = RecordedVault::new();
    let (genesis, signer, device) = genesis();
    let head = control::record_hash(&genesis);
    let mut fixtures = vec![wrapper_fixture(&recorded, head)];
    let mut backups = Vec::new();
    let mut sources = Vec::new();
    for (index, (damage, stamp)) in [
        (None, NOW_US),
        (None, NOW_US),
        (None, NOW_US),
        (None, 0),
        (Some("signature"), NOW_US),
        (Some("piece"), NOW_US),
    ]
    .into_iter()
    .enumerate()
    {
        let rank = u8::try_from(index + 1).unwrap();
        let (backup, objects, commit) =
            make_backup(&signer, device, head, rank, rank, damage, stamp);
        if matches!(rank, 2 | 3) {
            let id = [rank; 16];
            let source = backup_source::seal(
                &BMK,
                account_id(),
                KEYSET,
                id,
                &commit,
                &signer,
                &BackupSource {
                    machine_id: SOURCE,
                    account_fingerprint: (rank == 2).then_some(FINGERPRINT),
                },
            )
            .unwrap();
            sources.push((
                object_fixture(id, Vec::new()).key,
                backup_source::encode_transport(&source),
            ));
        }
        fixtures.extend(objects);
        backups.push(backup);
    }
    let mut worker = WorkerHarness::start(wrangler, &fixtures).unwrap();
    for marker in ["restore-preview-enabled", "read-analytics-test"] {
        std::fs::write(worker.persist_dir().join(marker), []).unwrap();
    }
    worker.restart().unwrap();
    publish_fixtures(&mut worker, &genesis, device, &backups);
    for (key, source) in sources {
        let fixture = fixtures.iter().find(|fixture| fixture.key == key).unwrap();
        seed_source(&worker, fixture, &source);
    }

    let (home, mut state) = crate::test_support::ceremony_test_state();
    let _cleanup = crate::ProvisionalDirectory::new(home);
    let here = crate::hex16(&HERE);
    state.keystore.as_mut().unwrap().machine = MachineId::parse(&here).ok();
    assert!(state.keystore.as_ref().unwrap().machine.is_some());
    let computers = Computers::install();
    computers.answer(
        json!({"self":{"machine_id":here,"fingerprint":crate::hex16(&[0x87; 16])},"computers":[]}),
    );
    state.settings.test_cloud_url(&worker.base_url());
    state.restore_preview.enabled = true;
    state.restore_preview.recorded_vault = Some(recorded);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (state, service) = rt.block_on(async { PreviewService::connect(state) });
    let call =
        |method, params| rt.block_on(dispatch(&state, binding(Principal::Direct), method, params));

    // Neither the newest backup nor the history list is a selection.
    for params in [json!({}), json!({"device":backups[0].device})] {
        assert_eq!(call(SOURCES, params).0, FrameType::Response);
        assert!(service.take_exchanges().is_empty());
    }
    for backup in &backups[4..] {
        let (ty, reply) = call(INVENTORY, json!(backup));
        assert_eq!(ty, FrameType::Error);
        assert_eq!(reply["code"], "object_corrupt");
        assert!(
            service.take_exchanges().is_empty(),
            "a damaged backup was reported"
        );
    }
    let (ty, undated) = call(INVENTORY, json!(backups[3]));
    assert_eq!(ty, FrameType::Response);
    assert!(undated["result"]["backup"].get("made_at_ms").is_none());
    assert_eq!(undated["result"]["entries"][0]["id"], "example/unit-00");
    assert!(service.take_exchanges().is_empty());

    let first_params = json!(backups[1]);
    let (ty, first) = call(INVENTORY, first_params.clone());
    assert_eq!(ty, FrameType::Response, "{first}");
    let mut with_source = report(&first["result"]["backup"]);
    with_source["machine_id"] = json!(crate::hex16(&SOURCE));
    with_source["fingerprint"] = json!(crate::hex16(&FINGERPRINT));
    assert_eq!(with_source["made_at_ms"], NOW_US / 1_000 + 50);
    let mut samples = vec![json!({"service":recorded_exchange(&service, &with_source)})];
    let mut second_params = first_params;
    second_params["cursor"] = first["result"]["next_cursor"].clone();
    assert_eq!(call(INVENTORY, second_params).0, FrameType::Response);
    recorded_exchange(&service, &with_source);

    let (ty, machine_only) = call(INVENTORY, json!(backups[2]));
    assert_eq!(ty, FrameType::Response, "{machine_only}");
    let mut request = report(&machine_only["result"]["backup"]);
    request["machine_id"] = json!(crate::hex16(&SOURCE));
    samples.push(json!({"service":recorded_exchange(&service, &request)}));
    let params = json!(backups[0]);
    let (ty, no_source) = call(INVENTORY, params.clone());
    assert_eq!(ty, FrameType::Response, "{no_source}");
    let request = report(&no_source["result"]["backup"]);
    samples.push(json!({"service":recorded_exchange(&service, &request)}));
    assert_eq!(
        computers.calls(),
        0,
        "inventory must not look up the current computer"
    );

    service.reply_to_backup_seen(FrameType::Error, json!({"code":"unknown_control_op"}));
    let older = call(INVENTORY, params.clone());
    assert_eq!(older, (FrameType::Response, no_source.clone()));
    samples.push(json!({"service":recorded_exchange(&service, &request),"reply":older.1}));

    let opened = || {
        state
            .restore_preview
            .slot
            .lock()
            .unwrap()
            .opened
            .clone()
            .unwrap()
    };
    let session = opened();
    for (ty, service_reply, code, message) in [
        (
            FrameType::Response,
            json!({"op":"restore.active"}),
            "restore_service_unavailable",
            "CortexKit didn't answer. Try again.",
        ),
        (
            FrameType::Error,
            json!({"code":"busy"}),
            "restore_service_unavailable",
            "CortexKit didn't answer. Try again.",
        ),
        (
            FrameType::Error,
            json!({"code":"restore_unavailable"}),
            "restore_unavailable",
            "Backups wait because this computer can't tell whether a restore is finished.",
        ),
    ] {
        service.reply_to_backup_seen(ty, service_reply);
        let reply = call(INVENTORY, params.clone());
        assert_eq!(
            reply,
            (FrameType::Error, json!({"code":code,"message":message}))
        );
        assert!(Arc::ptr_eq(&session, &opened()));
        samples.push(json!({"service":recorded_exchange(&service, &request),"reply":reply.1}));
    }
    assert_eq!(call(INVENTORY, params), (FrameType::Response, no_source));
    recorded_exchange(&service, &request);
    call_vectors("backup-seen", &json!(samples));
}
