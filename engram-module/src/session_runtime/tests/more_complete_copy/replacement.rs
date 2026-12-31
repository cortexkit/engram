use super::*;
use engram_worker_harness::proxy::ProxiedRequest;
use serde_json::Value;

mod followup;

const START: &str = "v3.container_replace";
const FINISH: &str = "v3.container_replaced";

pub(super) fn is_replace(request: &ProxiedRequest) -> bool {
    operation(request) == Some(START)
}

pub(super) fn is_replacement_read(request: &ProxiedRequest) -> bool {
    operation(request) == Some("v3.container_read")
        && request.json_body.as_ref().unwrap()["with_replacement"] == true
}

fn prepare(rig: &mut Rig, second: &mut Computer) -> usize {
    rig.on_both(second);
    rig.wipes(&second.state);
    let short = rig.makes_a_short_copy(second);
    rig.switch(second);
    short
}

fn observe(rig: &mut Rig, other: &mut Computer, from: usize, to: usize) {
    rig.switch(other);
    let mut empty = rig.copy(None);
    rig.switch(&mut empty);
    let read = rig.door(
        "session.read",
        json!({"fromOffset":from * LEN,"limit":(to - from) * LEN}),
    );
    assert_eq!(read["bytes"], hex_bytes(&said(from, to)), "{read}");
    rig.switch(&mut empty);
    empty.close();
    rig.switch(other);
}

fn rows(rig: &Rig) -> (u64, u64) {
    let tables = engram_store::test_history_tables();
    rusqlite::Connection::open(rig.path.join("store.db"))
        .unwrap()
        .query_row(
            &format!(
                "SELECT (SELECT count(*) FROM {} WHERE session_ref=?1),
                    (SELECT count(*) FROM {} WHERE session_ref=?1)",
                tables.records, tables.index
            ),
            [rig.id],
            |row| Ok((row.get::<_, i64>(0)? as u64, row.get::<_, i64>(1)? as u64)),
        )
        .unwrap()
}

#[test]
fn replacement_survives_each_interruption_and_keeps_a_whole_cloud_copy_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let _folds = SmallFolds::new();
    let _clock = RecoveryClock;
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Stop {
        StartRequest,
        StartAnswer,
        BeforeUpload,
        AfterUpload,
        BeforeFinish,
        FinishAnswer,
    }
    for (n, stop) in [
        Stop::StartRequest,
        Stop::StartAnswer,
        Stop::BeforeUpload,
        Stop::AfterUpload,
        Stop::BeforeFinish,
        Stop::FinishAnswer,
    ]
    .into_iter()
    .enumerate()
    {
        let mut id = *b"replacement----0";
        id[15] += n as u8;
        let started = session_wall_now_ms();
        cloud::SESSION_TEST_NOW_MS.set(Some(started));
        session::device_lease::TEST_INSTANCE_ID.set(Some([0x71; 16]));
        let (mut rig, mut second) = computers!(id);
        let short = prepare(&mut rig, &mut second);
        let mut sent = false;
        let fault: FaultRule = Box::new(move |request| {
            let op = operation(request);
            let owning_op = match stop {
                Stop::StartRequest | Stop::StartAnswer => Some(START),
                Stop::BeforeUpload => Some("v3.session_claim_batch"),
                Stop::AfterUpload => None,
                Stop::BeforeFinish | Stop::FinishAnswer => Some(FINISH),
            };
            if owning_op.is_some() && op == owning_op {
                sent = true;
                return Some(match stop {
                    Stop::StartAnswer | Stop::FinishAnswer => ProxyFault::DropResponse,
                    _ => ProxyFault::DropRequest,
                });
            }
            (sent
                && matches!(stop, Stop::StartAnswer | Stop::FinishAnswer)
                && is_replacement_read(request))
            .then_some(ProxyFault::DropRequest)
        });
        rig.proxy.set_fault(Some(fault));
        rig.ticks_until(|| rig.replacement_intent().is_some());
        match stop {
            Stop::BeforeUpload => rig.bound(),
            Stop::AfterUpload => {
                rig.bound();
                rig.settle();
                assert!(rig
                    .replacement_intent()
                    .is_some_and(|intent| intent.finish.is_none()));
            }
            Stop::BeforeFinish | Stop::FinishAnswer => {
                rig.bound();
                rig.settle();
                rig.ticks_until(|| {
                    rig.replacement_intent()
                        .is_some_and(|intent| intent.finish.is_some())
                });
            }
            _ => {}
        }
        rig.proxy.set_fault(None);
        assert!(rig.replacement_intent().is_some(), "{stop:?}");
        assert_eq!(rows(&rig), (OLD as u64, OLD as u64), "{stop:?}");
        rig.assert_whole(OLD);
        let visible_floor = if stop == Stop::FinishAnswer { 0 } else { short };
        observe(&mut rig, &mut second, visible_floor, OLD);
        rig.sweep(1);
        rig.reset_sweep_clock();
        observe(&mut rig, &mut second, visible_floor, OLD);

        session::device_lease::TEST_INSTANCE_ID.set(Some([0x72; 16]));
        cloud::SESSION_TEST_NOW_MS.set(Some(started + LEASE_TTL_MS + 60_000));
        let mut ended = rig.copy(Some(&rig.snapshot()));
        rig.switch(&mut ended);
        rig.assert_whole(OLD);
        rig.bound();
        if rig
            .replacement_intent()
            .is_some_and(|intent| intent.finish.is_none())
        {
            rig.settle();
        }
        rig.ticks_until(|| rig.replacement_intent().is_none());
        rig.goes_on(OLD, OLD + 2);
        assert!(rows(&rig).0 < OLD as u64, "{stop:?}");
        observe(&mut rig, &mut second, 0, OLD + 2);
        ended.close();
        second.close();
        rig.close();
    }
}

#[test]
fn provisional_fold_does_not_cover_prune_trim_or_handoff_and_waits_for_upload_gates_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let _folds = SmallFolds::new();
    let _clock = RecoveryClock;
    cloud::SESSION_TEST_NOW_MS.set(Some(session_wall_now_ms()));
    let (mut rig, mut second) = computers!(*b"repl-gates------");
    let short = prepare(&mut rig, &mut second);
    rig.proxy.set_fault(Some(Box::new(|request| {
        (operation(request) == Some("v3.session_cas")).then_some(ProxyFault::DropRequest)
    })));
    rig.bound();
    assert!(rig
        .replacement_intent()
        .is_some_and(|intent| intent.started));
    rig.admit(OLD * LEN, &said(OLD, OLD + 1));
    rig.proxy.set_fault(None);
    rig.settle();
    assert!(rig.container().unwrap().head.seq > 0);
    assert_eq!(rows(&rig), ((OLD + 1) as u64, (OLD + 1) as u64));
    assert_eq!(rig.door("session.offsets", json!({}))["cloudOffset"], 0);
    assert_eq!(rig.door("session.cover", json!({}))["cloudOffset"], 0);
    assert_eq!(
        rig.door("session.checkpoint", json!({"start":LEN,"end":OLD * LEN}))["error"],
        Value::Null
    );
    assert_eq!(
        rig.door("session.trim", json!({"floor":LEN}))["error"],
        "trim_checkpoint_uncovered"
    );
    let error = rig
        .state
        .session_handoff(&json!({"sessionRef":hex16(&rig.id)}))
        .unwrap_err();
    assert_eq!(error.0, "handoff_not_covered");
    seal_and_cancel_local_move(&rig);

    rig.pause(true);
    let sent = rig.requests(|| rig.tick());
    assert!(!sent
        .iter()
        .any(|request| operation(request) == Some(FINISH)));
    rig.pause(false);
    *rig.state.signals.test_network.lock().unwrap() = Some(Box::new(|| signals::Network::Metered));
    rig.state.signals.last.lock().unwrap().take();
    let sent = rig.requests(|| rig.tick());
    assert!(!sent
        .iter()
        .any(|request| operation(request) == Some(FINISH)));
    *rig.state.signals.test_network.lock().unwrap() =
        Some(Box::new(|| signals::Network::Unmetered));
    rig.state.signals.last.lock().unwrap().take();
    observe(&mut rig, &mut second, short, OLD);

    rig.ticks_until(|| rig.replacement_intent().is_none());
    assert_eq!(
        rig.door("session.offsets", json!({}))["cloudOffset"],
        (OLD + 1) * LEN
    );
    assert!(rows(&rig).0 < (OLD + 1) as u64);
    observe(&mut rig, &mut second, 0, OLD + 1);
    second.close();
    rig.close();
}

fn seal_and_cancel_local_move(rig: &Rig) {
    use sha2::{Digest, Sha256};
    let cut = [0x79; 16];
    let bytes = said(0, OLD + 1);
    let params = json!({
        "cutId": hex16(&cut), "receiver": hex16(&[0x76; 16]),
        "items": [{"sessionRef": hex16(&rig.id), "stream": "reserved:mc",
                   "endOffset": bytes.len(), "digest": hex_bytes(&Sha256::digest(&bytes))}],
    });
    let execute = |method, params: &Value| {
        crate::cut_ops::execute_with_identity(
            &rig.state,
            "reserved:entorhinal",
            method,
            params,
            || Ok([0x75; 16]),
        )
        .unwrap()
    };
    assert_eq!(execute("cut.seal", &params)["state"], "pending");
    assert_eq!(rig.door("session.offsets", json!({}))["cloudOffset"], 0);
    assert_eq!(rows(rig), ((OLD + 1) as u64, (OLD + 1) as u64));
    execute("cut.abort", &params);
}

#[test]
fn a_hub_move_transfers_all_local_records_while_the_old_copy_stays_readable_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let _folds = SmallFolds::new();
    let _clock = RecoveryClock;
    let (mut rig, mut second) = computers!(*b"repl-hub-move---");
    let short = prepare(&mut rig, &mut second);
    assert!(prefix_proof::lookup_note(&rig).is_string());
    let old_head = rig.container().unwrap().head;
    let mut return_to = a_computer_with_the_early_records(&rig, &second);
    rig.switch(&mut second);
    let mut receiver = rig.copy(None);
    rig.switch(&mut second);
    rig.bound();
    rig.settle();
    assert!(rig
        .replacement_intent()
        .is_some_and(|intent| intent.started));
    assert!(rig.container().unwrap().head.seq > 0);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(
        crate::hub_cut_jobs::takeover::accept_open_replacement_move_for_test(
            &rig.state,
            (&receiver.state, &receiver.path),
            rig.id,
            "reserved:mc",
            &said(0, OLD),
        ),
    );
    assert_eq!(rows(&rig), (OLD as u64, OLD as u64));
    assert_eq!(rig.door("session.offsets", json!({}))["cloudOffset"], 0);
    observe(&mut rig, &mut second, short, OLD);
    assert!(crate::hub_cut_jobs::test_handoff_pass(&rig.state, rig.store()).unwrap());
    rig.switch(&mut receiver);
    // The set-aside copy retains its original binding in ordinary reads. A
    // hub receiver waits out that binding before taking the old head.
    let expiry = rig.container().unwrap().holder_lease_expires_at;
    cloud::SESSION_TEST_NOW_MS.set(Some(expiry + 1_000));
    let receiver_device = rig.ks().device_pseudonym;
    rig.proxy.set_fault(Some(Box::new(|request| {
        (is_replace(request) || operation(request) == Some("v3.session_cas"))
            .then_some(ProxyFault::DropRequest)
    })));
    let sent = rig.requests(|| {
        for _ in 0..8 {
            rig.tick();
            if rig.lease() == Some(engram_store::LeaseState::Active) {
                break;
            }
        }
    });
    assert!(
        sent.iter()
            .any(|request| operation(request) == Some("v3.container_take")),
        "{sent:?}"
    );
    let taken = rig.container().unwrap();
    assert_eq!(taken.holder_device.0, receiver_device);
    assert_eq!(taken.head, old_head);
    rig.proxy.set_fault(None);
    rig.switch(&mut receiver);
    rig.ticks_until(|| rig.replacement_intent().is_none());
    assert_moved_source(&rig);
    let mut rig = rig.restart();
    assert_moved_source(&rig);
    rig.switch(&mut receiver);
    assert_receiver_has_local_records(&rig);
    let mut rig = rig.restart();
    assert_receiver_has_local_records(&rig);
    rig.goes_on(OLD, OLD + 1);
    // The short copy was made after payload loss, so its proof lets the
    // receiver replace it with the whole conversation from the move.
    assert_eq!(rig.signed_floor(), 0);
    let handed = rig
        .state
        .session_handoff(&json!({
            "sessionRef":hex16(&rig.id), "workerUrl":rig.proxy.url(), "accountJwt":rig.target.jwt,
        }))
        .unwrap();
    assert_eq!(handed["leaseState"], "inactive", "{handed}");
    observe(&mut rig, &mut second, 0, OLD + 1);

    // A computer that had never taken the short copy sees the whole one now.
    rig.switch(&mut return_to);
    let sent = rig.requests(|| rig.goes_on(OLD + 1, OLD + 2));
    assert!(!sent.iter().any(is_replace));
    assert_eq!(rig.signed_floor(), 0);
    observe(&mut rig, &mut second, 0, OLD + 2);
    return_to.close();
    receiver.close();
    second.close();
    rig.close();
}

#[test]
fn a_hub_move_without_proof_keeps_the_earlier_records_readable_only_here_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let _folds = SmallFolds::new();
    let (mut rig, mut second) = computers!(*b"repl-move-legacy");
    rig.on_both(&mut second);
    rig.wipes(&second.state);
    let short = rig.makes_a_short_copy(&second);
    let end = OLD + 2;
    crate::session::lease_driver::prefix::LEGACY_WITHOUT_NOTE.set(true);
    rig.goes_on(OLD, end);
    crate::session::lease_driver::prefix::LEGACY_WITHOUT_NOTE.set(false);
    assert!(prefix_proof::lookup_note(&rig).is_null());
    rig.released();

    rig.switch(&mut second);
    staged_return::staged_receive(&rig, 0);
    let sent = rig.requests(|| {
        for _ in 0..8 {
            rig.tick();
            if rig.lease() == Some(engram_store::LeaseState::Active) {
                break;
            }
        }
        assert_eq!(rig.lease(), Some(engram_store::LeaseState::Active));
        rig.goes_on(end, end + 1);
    });
    assert!(!sent.iter().any(is_replace));
    assert_eq!((rig.floor(), rig.signed_floor()), (0, short));
    rig.assert_whole(end + 1);
    assert_eq!(rig.read_from_cloud(0)["error"], "below_floor");
    second.close();
    rig.close();
}

fn a_computer_with_the_early_records(rig: &Rig, second: &Computer) -> Computer {
    let keys = super::super::fold::fold_scale_worker::add_device_with_seed(
        &rig.worker,
        &rig.state,
        [0xC8; 32],
    );
    second
        .state
        .keystore
        .as_ref()
        .unwrap()
        .advance_control_root_with_roster(
            keys.control_head,
            keys.control_seq,
            keys.roster_devices.clone(),
        )
        .unwrap();
    let (path, state) = ceremony_test_state();
    state
        .keystore
        .as_ref()
        .unwrap()
        .write_legacy_for_test(&keys);
    let store = state.store.as_ref().unwrap();
    for n in 0..OLD {
        store
            .append_session_local_record(
                rig.id,
                "reserved:mc",
                (n * LEN) as u64,
                LEN as u64,
                |offset| {
                    session::records::encode(&session::records::Record {
                        stream: "reserved:mc".into(),
                        offset,
                        bytes: said(n, n + 1),
                    })
                },
            )
            .unwrap();
    }
    rig.computer(path, state)
}

fn assert_receiver_has_local_records(rig: &Rig) {
    for n in 0..OLD {
        let frame = rig
            .store()
            .read_held_session_wal(rig.id, n as u64 + 1)
            .unwrap()
            .unwrap();
        let record = engram_core::session_index::parse_record_frame(&frame).unwrap();
        assert_eq!(record.payload, said(n, n + 1));
    }
    rig.assert_whole(OLD);
}

fn assert_moved_source(rig: &Rig) {
    assert!(matches!(
        rig.store().session_cut_fence(rig.id).unwrap(),
        Some((_, true))
    ));
    assert_eq!(
        rig.store().session_cloud_writer_refusal(rig.id).unwrap(),
        Some("container_handed_off")
    );
    assert_eq!(
        door_admit(&rig.state, rig.id, (OLD * LEN) as u64, b"!").unwrap_err()["error"],
        "container_handed_off"
    );
}

#[test]
fn readback_mismatch_retries_with_a_fresh_attempt_and_never_drops_the_old_copy_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let _folds = SmallFolds::new();
    let _clock = RecoveryClock;
    let started = session_wall_now_ms();
    cloud::SESSION_TEST_NOW_MS.set(Some(started));
    let (mut rig, mut second) = computers!(*b"repl-mismatch---");
    let short = prepare(&mut rig, &mut second);
    rig.bound();
    rig.settle();
    let sql = rusqlite::Connection::open(rig.path.join("store.db")).unwrap();
    let index = engram_store::test_history_tables().index;
    let original: Vec<u8> = sql
        .query_row(
            &format!("SELECT sha_tail FROM {index} WHERE session_ref=?1 AND seq=1"),
            [rig.id],
            |row| row.get(0),
        )
        .unwrap();
    let write = |tail: &[u8]| {
        sql.execute(
            &format!("UPDATE {index} SET sha_tail=?2 WHERE session_ref=?1 AND seq=1"),
            rusqlite::params![rig.id, tail],
        )
        .unwrap()
    };
    let mut different = original.clone();
    different[0] ^= 1;
    write(&different);
    let sent = rig.requests(|| rig.tick());
    assert!(sent
        .iter()
        .any(|request| request.method == "GET" && request.path.starts_with("/o/")));
    assert!(!sent
        .iter()
        .any(|request| operation(request) == Some(FINISH)));
    let intent = rig.replacement_intent().unwrap();
    assert_eq!(
        intent.failure.as_deref(),
        Some("replacement record or running hash differs from local history")
    );
    assert_eq!(intent.failures, 1);
    assert!(rig
        .state
        .health_report()
        .1
        .contains("could not be read back"));
    let status = rig
        .state
        .session_status(&json!({"sessionRef":hex16(&rig.id)}))
        .unwrap();
    assert_eq!(
        status["sessions"][0]["writerError"]["message"],
        intent.failure.as_deref().unwrap()
    );
    assert_eq!(rows(&rig), (OLD as u64, OLD as u64));
    write(&original);
    drop(sql);
    observe(&mut rig, &mut second, short, OLD);

    cloud::SESSION_TEST_NOW_MS.set(Some(intent.retry_at_ms - 1));
    let sent = rig.requests(|| rig.tick());
    assert!(!sent.iter().any(is_replace));
    // Such a deadline can only come from a clock that was set far ahead.
    let mut before_jump = intent.clone();
    before_jump.retry_at_ms += 25 * 60 * 60 * 1000;
    assert!(rig
        .store()
        .update_session_replacement(rig.id, &intent, &before_jump, false)
        .unwrap());
    let sent = rig.requests(|| {
        rig.ticks_until(|| {
            rig.replacement_intent()
                .is_some_and(|next| next.attempt != intent.attempt && next.started)
        })
    });
    assert!(sent.iter().any(|request| is_replace(request)
        && request.json_body.as_ref().unwrap()["previous_attempt"] == hex16(&intent.attempt)));
    observe(&mut rig, &mut second, short, OLD);
    rig.bound();
    rig.settle();
    rig.ticks_until(|| rig.replacement_intent().is_none());
    observe(&mut rig, &mut second, 0, OLD);
    second.close();
    rig.close();
}

#[test]
fn lost_discard_answer_during_replacement_removes_both_copies_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let _folds = SmallFolds::new();
    let (mut rig, mut second) = computers!(*b"repl-discard----");
    let short = prepare(&mut rig, &mut second);
    rig.proxy.set_fault(Some(Box::new(|request| {
        if operation(request) == Some("v3.session_claim_batch") {
            Some(ProxyFault::DropRequest)
        } else {
            is_remove(request).then_some(ProxyFault::DropResponse)
        }
    })));
    rig.bound();
    assert_eq!(rig.container().unwrap().head.seq, 0);
    observe(&mut rig, &mut second, short, OLD);
    assert_eq!(rig.door("session.discard", json!({}))["floor"], OLD * LEN);
    let sent = rig.requests(|| rig.ticks_until(|| rig.replacement_intent().is_none()));
    assert!(sent
        .iter()
        .any(|request| is_remove(request) && request.fault == Some(ProxyFault::DropResponse)));
    assert!(!sent
        .iter()
        .any(|request| operation(request) == Some("v3.container_remove")));
    assert!(rig.container().is_none());
    rig.tick();
    assert!(rig.container().is_none());
    rig.switch(&mut second);
    assert!(rig.container().is_none());
    second.close();
    rig.close();
}

#[test]
fn a_take_halfway_returns_the_old_copy_and_both_orders_keep_the_messages_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let _folds = SmallFolds::new();
    for replacer_first in [false, true] {
        let mut id = *b"repl-taken-----0";
        id[15] += u8::from(replacer_first);
        let (mut rig, mut second) = computers!(id);
        let short = prepare(&mut rig, &mut second);
        rig.bound();
        rig.settle();
        assert!(rig.container().unwrap().head.seq > 0);
        assert!(rig
            .replacement_intent()
            .is_some_and(|intent| intent.started));
        if replacer_first {
            rig.admit(OLD * LEN, &said(OLD, OLD + 1));
        }
        rig.switch(&mut second);
        let taken = rig
            .state
            .session_force_take(&json!({"sessionRef":hex16(&id),"confirm":true}))
            .unwrap();
        assert_eq!(taken["leaseState"], "active", "{taken}");
        assert_eq!(rig.signed_floor(), short);
        if !replacer_first {
            rig.goes_on(OLD, OLD + 1);
        } else {
            session_fix_pub(&rig.state, rig.id, engram_store::LeasePubOk::Ok);
            rig.settle();
        }
        rig.released();
        rig.switch(&mut second);
        rig.tick();
        assert_whole_local(&rig, OLD + usize::from(replacer_first));
        rig.goes_on(OLD + 1, OLD + 2);
        observe(&mut rig, &mut second, 0, OLD + 2);
        rig.assert_stays_whole(&mut second, OLD + 2);
        second.close();
        rig.close();
    }
}

fn assert_whole_local(rig: &Rig, records: usize) {
    assert!(rows(rig).0 >= records as u64);
    rig.assert_whole(records);
}

#[test]
fn a_storage_limit_during_the_first_upload_keeps_the_old_backup_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let _folds = SmallFolds::new();
    let Some(mut rig) = Rig::with_credit(*b"repl-limit------") else {
        return;
    };
    let mut second = rig.second_computer();
    let short = prepare(&mut rig, &mut second);
    rig.proxy.set_fault(Some(Box::new(|request| {
        (operation(request) == Some("v3.session_claim_batch")).then_some(ProxyFault::DropRequest)
    })));
    rig.bound();
    assert!(rig
        .replacement_intent()
        .is_some_and(|intent| intent.started));
    rig.limit(rig.used());
    rig.proxy.set_fault(None);
    let _ = rig
        .state
        .drive_session_writer(&rig.target, &rig.ks(), rig.id, true);
    rig.tick();
    assert_eq!(rig.container().unwrap().head.seq, 0);
    assert_eq!(rows(&rig), (OLD as u64, OLD as u64));
    observe(&mut rig, &mut second, short, OLD);
    rig.limit(1_000_000_000);
    rig.settle();
    rig.ticks_until(|| rig.replacement_intent().is_none());
    observe(&mut rig, &mut second, 0, OLD);
    second.close();
    rig.close();
}
