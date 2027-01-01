use super::*;
use commit::{DataRef, Entry, Item, ItemKind, ObjRef};
use envelope::{Encoding, ObjectContext, ObjectType};
use worker::proxy::{ProxyFault, RecordingProxy};

fn fact(module: &str, object: u8, kind: ObjectType, contents: &[u8]) -> (Entry, R2Fixture) {
    let context = ObjectContext {
        account_id: account_id(),
        keyset_id: KEYSET,
        object_id: [object; 16],
        object_type: kind,
        key_epoch: 0,
        encoding: Encoding::Zstd,
    };
    let wire = envelope::seal(&BMK, &context, &[object; 24], contents).unwrap();
    let digest = *blake3::hash(contents).as_bytes();
    let raw_len = contents.len() as u64;
    let reference = ObjRef {
        object_id: context.object_id,
        wire_len: wire.len() as u64,
        key_epoch: 0,
        digest,
        raw_len,
        encoding_id: context.encoding as u8,
        wire_b3: *blake3::hash(&wire).as_bytes(),
    };
    let data = match kind {
        ObjectType::Slab => DataRef::Slice {
            slab: reference,
            offset: 0,
            len: raw_len,
        },
        ObjectType::Chunk => DataRef::Whole { obj: reference },
        _ => unreachable!(),
    };
    (
        Entry {
            entry_id: format!("{module}/plan-facts"),
            adapter_version: 1,
            class: 0,
            capture_stamp: NOW_US,
            cursor_authority: 0,
            items: vec![Item {
                path: "plan-facts.json".into(),
                kind: ItemKind::File,
                mode: 0o644,
                raw_len,
                digest,
                data: vec![data],
                symlink_target: String::new(),
            }],
        },
        object_fixture(context.object_id, wire),
    )
}

#[test]
fn inventory_plan_facts_are_verified_optional_and_first_page_only() {
    let runtime = worker::runtime_or_skip().expect("plan facts need a real local Worker");
    let recorded = RecordedVault::new();
    let (genesis, signer, device) = genesis();
    let head = control::record_hash(&genesis);
    let original = json!({"format":3,"supports":["blue",false,null]});
    let (good, payload) = fact(
        "example",
        0x31,
        ObjectType::Slab,
        original.to_string().as_bytes(),
    );
    let expected = json!({"example":original,"legacy":{"legacy":true}});
    let oversized = json!({"v":"x".repeat(1_017)}).to_string();
    assert_eq!(oversized.len(), 1_025);
    let (large, large_payload) = fact("huge", 0x32, ObjectType::Slab, oversized.as_bytes());
    let (array, array_payload) = fact("array", 0x33, ObjectType::Slab, b"[1,2]");
    let (mut wrong, wrong_payload) = fact("damaged", 0x34, ObjectType::Slab, b"{\"ok\":true}");
    wrong.items[0].digest = [0x44; 32];
    let (mut two, two_payload) = fact("second", 0x35, ObjectType::Slab, b"{\"ok\":true}");
    let mut second = two.items[0].clone();
    second.path = "second.json".into();
    two.items.push(second);
    let (mut wrong_path, wrong_path_payload) = fact("nested", 0x36, ObjectType::Slab, b"{}");
    wrong_path.items[0].path = "nested/plan-facts.json".into();
    let (missing, _) = fact("missing", 0x37, ObjectType::Slab, b"{}");
    let (legacy, legacy_payload) = fact("legacy", 0x38, ObjectType::Chunk, b"{\"legacy\":true}");

    let mut backups = Vec::new();
    let paths = [payload.key.clone(), legacy_payload.key.clone()]
        .map(|key| key.rsplit_once('/').unwrap().1.to_owned());
    let mut fixtures = vec![
        wrapper_fixture(&recorded, head),
        payload,
        large_payload,
        array_payload,
        wrong_payload,
        two_payload,
        wrong_path_payload,
        legacy_payload,
    ];
    for rank in [1, 2, 3] {
        let mut entries = example_entries(rank, NOW_US);
        if rank < 3 {
            entries.extend([
                good.clone(),
                large.clone(),
                array.clone(),
                wrong.clone(),
                two.clone(),
                wrong_path.clone(),
                missing.clone(),
                legacy.clone(),
            ]);
        }
        entries.sort_by(|a, b| a.entry_id.cmp(&b.entry_id));
        let (backup, objects, _) =
            make_backup_with_entries(&signer, device, head, rank, rank, None, entries);
        backups.push(backup);
        fixtures.extend(objects);
    }
    let mut worker = WorkerHarness::start(runtime, &fixtures).unwrap();
    std::fs::write(worker.persist_dir().join("restore-preview-enabled"), []).unwrap();
    worker.restart().unwrap();
    publish_fixtures(&mut worker, &genesis, device, &backups);
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let (home, mut state) = crate::test_support::ceremony_test_state();
    let _cleanup = crate::ProvisionalDirectory::new(home);
    state.restore_preview.enabled = true;
    state.restore_preview.recorded_vault = Some(recorded);
    state.restore_preview.read_deadline = Some(Duration::from_secs(5));
    state.settings.test_cloud_url(&proxy.url());
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (state, _service) = rt.block_on(async { PreviewService::connect(state) });
    let call = |params| {
        let (kind, reply) = rt.block_on(dispatch(
            &state,
            binding(Principal::Direct),
            INVENTORY,
            params,
        ));
        assert_eq!(kind, FrameType::Response, "{reply}");
        reply
    };

    let baseline = call(json!(backups[2]));
    let full = call(json!(backups[0]));
    assert_eq!(full["result"]["plan_facts"], expected);
    let result = &full["result"];
    assert_eq!(result["entries"], baseline["result"]["entries"]);
    assert_eq!(result["disk_bytes"], 0);
    assert_eq!(
        result["download_bytes"],
        baseline["result"]["download_bytes"]
    );
    call_vectors(
        "plan-facts",
        &json!([{"op":INVENTORY,"params":backups[0],"reply":full}]),
    );

    let mut next = json!(backups[1]);
    let first = call(next.clone());
    assert_eq!(first["result"]["plan_facts"], expected);
    next["cursor"] = first["result"]["next_cursor"].clone();
    proxy.take_requests();
    let later = call(next);
    assert_eq!(later["result"]["entries"].as_array().unwrap().len(), 1);
    assert!(later["result"].get("plan_facts").is_none());
    assert!(!proxy
        .take_requests()
        .iter()
        .any(|request| paths.iter().any(|id| request.path.ends_with(id))));

    for fault in [
        ProxyFault::Status(404),
        ProxyFault::Status(429),
        ProxyFault::DropResponse,
        ProxyFault::DelayResponse(Duration::from_secs(8)),
    ] {
        let ids = paths.clone();
        proxy.set_fault(Some(Box::new(move |req| {
            ids.iter().any(|id| req.path.ends_with(id)).then_some(fault)
        })));
        let start = std::time::Instant::now();
        let partial = call(json!(backups[0]));
        assert!(partial["result"].get("plan_facts").is_none(), "{fault:?}");
        assert_eq!(partial["result"]["entries"], result["entries"], "{fault:?}");
        assert!(start.elapsed() < Duration::from_secs(7), "{fault:?}");
    }
}
