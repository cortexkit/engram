use super::*;
use engram_worker_harness::proxy::{ProxyFault, RecordingProxy};
use engram_worker_harness::{RuntimeAvailability, WorkerHarness};

fn start() -> Option<(Local, WorkerHarness, CloudTarget)> {
    let runtime = match engram_worker_harness::runtime_availability() {
        RuntimeAvailability::Available(path) => path,
        RuntimeAvailability::Missing(reason) => {
            assert!(
                !engram_worker_harness::worker_runtime_required(),
                "{reason}"
            );
            eprintln!("SKIP recovery lock: {reason}");
            return None;
        }
    };
    let worker = WorkerHarness::start(runtime, &[]).unwrap();
    let local = Local::format_two();
    let ks = local.ks();
    let client = worker.client_for_account(ks.account_id).unwrap();
    let target = CloudTarget::new(worker.base_url(), client.account_jwt().into(), None);
    target
        .put_wrapper(&ks.wrapper_locator, &ks.wrapper_wire)
        .unwrap();
    crate::cloud::publish_genesis_blocking(
        &target,
        ks.account_id,
        ks.device_seed,
        ks.genesis_wire.clone(),
        10_000_000,
    )
    .unwrap();
    target.ensure_worker_token(&local.ks()).unwrap();
    Some((local, worker, target))
}

fn add_peer(first: &Local, target: &CloudTarget) -> (Local, CloudTarget) {
    let mut ks = first.ks();
    let signer = SigningKey::from_bytes(&ks.device_seed);
    let signer_b = SigningKey::from_bytes(&[0x97; 32]);
    let pubkey = signer_b.verifying_key().to_bytes();
    let device = engram_core::cloud::sync::device_pseudonym(&pubkey);
    let record = control::sign_record(
        ks.control_head,
        1,
        &signer,
        RecordBody::RosterAdd {
            new_pubkey: pubkey,
            device_pseudonym: device,
            ts: crate::now_micros(),
        },
    );
    target
        .control_append(
            ks.account_id,
            &signer,
            ks.control_head,
            control::record_to_bytes(&record),
        )
        .unwrap();
    let chain = super::super::read_revoke_chain(target, &ks).unwrap().0;
    let roster = control::verify_chain(&chain).unwrap();
    first.kf().advance_verified_roster(&roster, None).unwrap();
    first.remember(&chain);
    target.ensure_worker_token(&first.ks()).unwrap();
    ks = first.ks();
    ks.device_seed = signer_b.to_bytes();
    ks.device_pseudonym = device;
    let peer = Local::new();
    peer.kf().install(&ks).unwrap();
    peer.remember(&chain);
    let target_b = CloudTarget::new(target.base_url.clone(), String::new(), None);
    target_b.ensure_worker_token(&peer.ks()).unwrap();
    (peer, target_b)
}

fn is_append(request: &engram_worker_harness::proxy::ProxiedRequest) -> bool {
    request.method == "POST" && request.path.ends_with("/roster")
}

#[test]
fn recovery_lock_racing_devices_submit_once_and_both_see_the_winner_real_worker() {
    let Some((first, worker, first_target)) = start() else {
        return;
    };
    let (second, _) = add_peer(&first, &first_target);
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let target_a = CloudTarget::new(proxy.url(), String::new(), None);
    let target_b = CloudTarget::new(proxy.url(), String::new(), None);
    let (a_here, await_a) = std::sync::mpsc::channel();
    let (b_here, await_b) = std::sync::mpsc::channel();
    std::thread::scope(|scope| {
        let run = |device: &Local,
                   target: &CloudTarget,
                   add,
                   here: std::sync::mpsc::Sender<()>,
                   other: std::sync::mpsc::Receiver<()>| {
            let mut calls = 0;
            assert!(with_adds(true, || device.run(target, true, |wire| {
                let request: Value = serde_json::from_slice(&wire).unwrap();
                calls += 1;
                let entries = request["params"]["entries"].as_array().unwrap();
                if calls == 1 {
                    // The two processes each got permission to add at the old
                    // head and wait here before their vault supplies an entry.
                    here.send(()).unwrap();
                    other
                        .recv_timeout(std::time::Duration::from_secs(30))
                        .unwrap();
                    assert_eq!(request["params"]["can_add"], true);
                    assert!(entries.is_empty());
                    answer(add)
                } else {
                    assert_eq!(entries.len(), 1);
                    assert!(
                        entries[0] == fixture("add")["result"]["add"]
                            || entries[0] == fixture("other_add")["result"]["add"]
                    );
                    answer("covered")
                }
            })));
            assert_eq!(calls, 2);
            assert_eq!(
                device
                    .ks()
                    .persisted()
                    .completed_recovery_lock()
                    .unwrap()
                    .state,
                LockState::Covered
            );
        };
        let first = &first;
        let a = scope.spawn(move || run(first, &target_a, "add", a_here, await_b));
        run(&second, &target_b, "other_add", b_here, await_a);
        a.join().unwrap();
    });
    let current = super::super::read_revoke_chain(&first_target, &first.ks()).unwrap();
    assert_eq!(current.0.len(), 3);
    assert_eq!(first.ks().control_head, current.1.head);
    assert_eq!(second.ks().control_head, current.1.head);
    assert_eq!(
        control::recovery_lock_entries(&current.0)
            .map(|(number, _)| number)
            .collect::<Vec<_>>(),
        [1]
    );
    assert_eq!(
        proxy
            .take_requests()
            .iter()
            .filter(|r| is_append(r) && r.upstream_status == Some(200))
            .count(),
        1
    );
    first.close();
    second.close();
}

#[test]
fn recovery_lock_lost_append_reply_is_settled_from_the_exact_record_real_worker() {
    let Some((local, worker, _)) = start() else {
        return;
    };
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let mut first = true;
    proxy.set_fault(Some(Box::new(move |r| {
        (is_append(r) && std::mem::take(&mut first)).then_some(ProxyFault::DropResponse)
    })));
    let target = CloudTarget::new(proxy.url(), String::new(), None);
    let mut calls = 0;
    assert!(with_adds(true, || local.run(&target, true, |wire| {
        let request: Value = serde_json::from_slice(&wire).unwrap();
        calls += 1;
        assert_eq!(request["params"]["can_add"], true);
        if calls == 1 {
            answer("other_add")
        } else {
            assert_eq!(
                request["params"]["entries"],
                json!([fixture("other_add")["result"]["add"]])
            );
            answer("covered")
        }
    })));
    assert_eq!(calls, 2);
    let sent: Vec<_> = proxy
        .take_requests()
        .into_iter()
        .filter(is_append)
        .collect();
    assert_eq!(sent.len(), 1, "the landed record is not sent again");
    assert_eq!(sent[0].fault, Some(ProxyFault::DropResponse));
    assert_eq!(sent[0].upstream_status, Some(200));
    assert_eq!(local.ks().control_seq, 1);
    local.close();
}

fn report_older_reader(worker: &WorkerHarness, device: &Keystore) {
    use engram_core::signed_req::{req_to_bytes, sign_req, Operation};
    let mut client = worker.client_for_account(device.account_id).unwrap();
    let nonce = client.next_nonce();
    let mut resource = [0; 32];
    resource[..17].copy_from_slice(b"controlReader\x02\0\0\0");
    let body = b"\x0dengram-worker\x84\x02\0\0";
    let signed = req_to_bytes(&sign_req(
        &SigningKey::from_bytes(&device.device_seed),
        device.account_id,
        Operation::DeviceAuth,
        resource,
        body,
        nonce[..16].try_into().unwrap(),
        nonce,
        crate::backup_app::now_ms() + 120_000,
        device.control_head,
        device.account_generation,
    ));
    let mut wire = (signed.len() as u32).to_le_bytes().to_vec();
    wire.extend_from_slice(&signed);
    wire.extend_from_slice(body);
    let response = client.post_device_auth(device.account_id, wire).unwrap();
    assert_eq!(response.status, 200, "{}", response.text());
}

#[test]
fn recovery_lock_readers_not_ready_after_a_yes_gate_discards_the_add_real_worker() {
    let Some((local, worker, target)) = start() else {
        return;
    };
    let (peer, _) = add_peer(&local, &target);
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let target = CloudTarget::new(proxy.url(), String::new(), None);
    let mut calls = 0;
    assert!(with_adds(true, || local.run(&target, true, |wire| {
        calls += 1;
        let request: Value = serde_json::from_slice(&wire).unwrap();
        assert_eq!(request["params"]["can_add"], true);
        report_older_reader(&worker, &peer.ks());
        answer("add")
    })));
    assert_eq!(calls, 1);
    let sent = proxy.take_requests();
    assert!(sent
        .iter()
        .any(|r| is_append(r) && r.upstream_status == Some(409)));
    assert!(
        sent.iter().filter(|r| r.path.contains("/chain")).count() > 1,
        "re-read the history after the append refusal"
    );
    assert_eq!(local.ks().control_seq, 1);
    assert!(!local.run(&target, false, |_| panic!(
        "a refusal is not an immediate retry"
    )));
    assert!(with_adds(true, || local.run(&target, true, |wire| {
        let request: Value = serde_json::from_slice(&wire).unwrap();
        assert_eq!(request["params"]["can_add"], false);
        assert_eq!(request["params"]["entries"], json!([]));
        answer("waiting")
    })));
    assert!(proxy.take_requests().iter().all(|r| !is_append(r)));
    local.close();
    peer.close();
}

#[test]
fn recovery_lock_full_history_and_disabled_writer_do_not_fetch_the_gate_real_worker() {
    let Some((local, worker, _)) = start() else {
        return;
    };
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let target = CloudTarget::new(proxy.url(), String::new(), None);
    let never_add = |wire: Vec<u8>| {
        let request: Value = serde_json::from_slice(&wire).unwrap();
        assert_eq!(request["params"]["can_add"], false);
        answer("add")
    };
    assert!(local.run(&target, true, never_add));
    assert!(proxy.take_requests().is_empty());
    // The verified snapshot normally counts every record, not just locks.
    // Set the count here without filling thousands of Worker slots.
    let mut snapshot = local.kf().recovery_lock.history.lock().unwrap();
    Arc::get_mut(snapshot.as_mut().unwrap()).unwrap().count = ORDINARY_CONTROL_LIMIT;
    drop(snapshot);
    assert!(with_adds(true, || local.run(&target, true, never_add)));
    assert!(proxy.take_requests().is_empty());
    assert_eq!(local.ks().control_seq, 0);
    local.close();
}

#[test]
fn recovery_lock_stops_after_three_rounds_even_if_the_vault_keeps_offering_entries_real_worker() {
    let Some((local, _worker, target)) = start() else {
        return;
    };
    let mut calls = 0;
    assert!(with_adds(true, || local.run(&target, true, |wire| {
        let request: Value = serde_json::from_slice(&wire).unwrap();
        assert_eq!(
            request["params"]["entries"].as_array().unwrap().len(),
            calls
        );
        calls += 1;
        answer("add")
    })));
    assert_eq!(calls, 3);
    assert_eq!(local.ks().control_seq, 3);
    local.close();
}
