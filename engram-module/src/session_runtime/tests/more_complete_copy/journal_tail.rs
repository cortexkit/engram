use super::*;
use engram_core::{
    cloud::v3::{
        claim::{ClaimHeader, CLAIM_HEADER},
        journal::{
            encode_signed, BaseHead, Endpoint, EntryBase, EntryDraft, JournalHeader, StreamSpan,
            TrustedBase,
        },
        journal_wire::{AppendEntry, JournalObject, JournalRequest, TailView},
        session::{Hex, Uploaded},
        session_wire::Reply,
    },
    envelope::{self, Encoding, ObjectContext, ObjectType},
    session_index::{encode_record_frame, RunningSha256},
};

fn endpoint(state: &RunningSha256) -> Endpoint {
    Endpoint {
        offset: state.len(),
        digest: state.finish(),
    }
}

fn append_fixture_journal(rig: &Rig) -> [u8; 16] {
    let (object, append) = prepare_fixture_journal(rig);
    append();
    object
}

fn prepare_fixture_journal(rig: &Rig) -> ([u8; 16], impl FnOnce() + Send + 'static) {
    prepare_fixture_journal_as(rig, None, None, 1)
}

fn prepare_fixture_journal_as(
    rig: &Rig,
    journal_seed: Option<[u8; 32]>,
    journal_control_head: Option<[u8; 32]>,
    main_records: usize,
) -> ([u8; 16], impl FnOnce() + Send + 'static) {
    let ks = rig.ks();
    let container = rig.container().unwrap();
    let status = rig.target.session_status(ks.account_id, rig.id).unwrap();
    let row: TailView = serde_json::from_value(status["tail"].clone()).unwrap();
    let signing = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed);
    let mut client = rig.worker.client_for_account(ks.account_id).unwrap();
    let generation = ks.account_generation;
    client
        .mint_worker_token(ks.account_id, &signing, ks.control_head, generation)
        .unwrap();
    rig.change_cloud(
        "INSERT OR REPLACE INTO v2_control_readers SELECT pubkey,4 FROM v2_roster_keys",
    );
    let head = container
        .head
        .token_object_id
        .map_or(BaseHead::Empty, |token| BaseHead::Saved {
            seq: container.head.seq,
            token_object_id: token.0,
            header_hash: container.head.header_hash.unwrap().0,
        });
    let saved_records = if head == BaseHead::Empty {
        0
    } else {
        rig.store()
            .writer_uploaded_through(rig.id)
            .unwrap()
            .unwrap() as usize
    };
    let base = EntryBase {
        session_ref: rig.id,
        copy_id: row.copy_id.map(|copy| copy.0),
        head,
        last_seq: saved_records as u64,
    };
    let mut before = RunningSha256::new();
    before.update(&said(0, saved_records));
    let mut after = before.clone();
    let suffix = said(saved_records, saved_records + main_records);
    after.update(&suffix);
    let mut second_after = RunningSha256::new();
    second_after.update(b"second stream");
    let mut frames = Vec::new();
    for (index, record) in suffix.as_chunks::<LEN>().0.iter().enumerate() {
        frames.extend(
            encode_record_frame("reserved:mc", before.len() + (index * LEN) as u64, record)
                .unwrap(),
        );
    }
    frames.extend(encode_record_frame("reserved:other", 0, b"second stream").unwrap());
    let draft = EntryDraft {
        base,
        first_seq: base.last_seq + 1,
        last_seq: base.last_seq + main_records as u64 + 1,
        streams: [
            (
                "reserved:mc".into(),
                StreamSpan {
                    before: endpoint(&before),
                    after: endpoint(&after),
                },
            ),
            (
                "reserved:other".into(),
                StreamSpan {
                    before: endpoint(&RunningSha256::new()),
                    after: endpoint(&second_after),
                },
            ),
        ]
        .into(),
        records: &frames,
    };
    let term = container.holder_term;
    let instance = container.holder_instance_id.0;
    let journal_signing = journal_seed.map_or_else(
        || signing.clone(),
        |seed| ed25519_dalek::SigningKey::from_bytes(&seed),
    );
    let plaintext = encode_signed(
        JournalHeader {
            account: ks.account_id,
            device: engram_core::cloud::sync::device_pseudonym(
                &journal_signing.verifying_key().to_bytes(),
            ),
            term,
            instance,
            account_generation: generation,
            control_head: journal_control_head.unwrap_or(ks.control_head),
            time_ms: session_wall_now_ms(),
        },
        &[(
            &draft,
            &TrustedBase {
                base,
                streams: &[("reserved:mc".into(), before)].into(),
            },
        )],
        &journal_signing,
    )
    .unwrap();
    let (key_epoch, key) = ks.write_key().unwrap();
    let object_id = [0x61; 16];
    let wire = envelope::seal(
        &key,
        &ObjectContext {
            account_id: ks.account_id,
            keyset_id: ks.keyset_id,
            key_epoch,
            object_type: ObjectType::Slab,
            object_id,
            encoding: Encoding::Zstd,
        },
        &[0x38; 24],
        &plaintext,
    )
    .unwrap();
    let object = JournalObject {
        object_id: Hex(object_id),
        wire_len: wire.len() as u64,
        wire_b3: Hex(*blake3::hash(&wire).as_bytes()),
        key_epoch,
        encoding: Encoding::Zstd as u8,
    };
    let account = ks.account_id;
    let send = move |client: &engram_worker_harness::WorkerClient, request| {
        let response = client
            .post_v2(
                account,
                "session",
                &serde_json::to_value(request).unwrap(),
                V2Credential::WorkerToken,
            )
            .unwrap();
        assert_eq!(response.status, 200, "{}", response.text());
        response.json().unwrap()
    };
    let claimed = send(
        &client,
        JournalRequest::Claim {
            term,
            instance_id: Hex(instance),
            control_head: Hex(ks.control_head),
            account_generation: generation,
            client_key: Hex([0x39; 16]),
            claim: object.binding(),
        },
    );
    let Reply::Claimed {
        batch_id,
        expires_at,
        receipts,
    } = serde_json::from_value(claimed).unwrap()
    else {
        panic!("expected a journal claim");
    };
    let binding = ClaimHeader {
        batch_id: batch_id.0,
        object_type: ObjectType::Slab as u8,
        wire_len: object.wire_len,
        wire_b3: object.wire_b3.0,
        expires_at,
        mac: receipts[0].0,
    };
    let uploaded = engram_worker_harness::local_http_client()
        .build()
        .unwrap()
        .put(format!("{}/o/{}", rig.worker.base_url(), hex16(&object_id)))
        .bearer_auth(client.worker_token().unwrap())
        .header(CLAIM_HEADER, binding.encode())
        .body(wire)
        .send()
        .unwrap()
        .error_for_status()
        .unwrap()
        .text()
        .unwrap();
    let uploaded: serde_json::Value = serde_json::from_str(&uploaded).unwrap();
    let receipt = Uploaded {
        batch_id,
        object_id: Hex(object_id),
        receipt: serde_json::from_value(uploaded["receipt"].clone()).unwrap(),
    };
    let append = JournalRequest::Append {
        term,
        instance_id: Hex(instance),
        control_head: Hex(ks.control_head),
        account_generation: generation,
        object,
        receipt,
        entries: vec![AppendEntry {
            session_ref: Hex(rig.id),
            copy_id: row.copy_id,
            bind_gen: container.bind_gen,
            head: container.head,
            previous: None,
            base_last_seq: base.last_seq,
            last_seq: draft.last_seq,
            tail_read: None,
        }],
    };
    let session = rig.id;
    (object_id, move || {
        assert_eq!(
            send(&client, append),
            json!({"ok":"tail_appended", "accepted":[hex16(&session)]})
        );
    })
}

#[test]
fn journal_tail_takeover_keeps_two_streams_through_sweep_and_saves_them_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let _clock = RecoveryClock;
    let (mut rig, mut second) = computers!(*b"journal-takeover");
    session_fix_acquire(&rig.state, &rig.target, rig.id);
    session_fix_pub(&rig.state, rig.id, engram_store::LeasePubOk::Ok);
    rig.goes_on(0, 1);
    let object = append_fixture_journal(&rig);
    rig.sweep(1);
    rig.reset_sweep_clock();
    let read = rig
        .state
        .session_read(&json!({
            "sessionRef":hex16(&rig.id), "workerUrl":rig.proxy.url(), "accountJwt":rig.target.jwt,
        }))
        .unwrap();
    assert_eq!(
        read["durableOffsets"],
        json!({"reserved:mc":2 * LEN, "reserved:other":13})
    );
    assert_eq!(read["records"].as_array().unwrap().len(), 3);
    let expiry = rig.container().unwrap().holder_lease_expires_at;
    cloud::SESSION_TEST_NOW_MS.set(Some(expiry + 1_000));
    rig.switch(&mut second);
    let successor = rig.ks();
    let store = rig.store();
    let mut driver = session::lease_driver::LeaseDriver::load(
        store,
        rig.id,
        session::lease_driver::CloudLeaseTransport {
            target: rig.target.clone(),
            account_id: successor.account_id,
            session_ref: rig.id,
            holder: successor.device_pseudonym,
        },
    )
    .unwrap();
    driver.acquire(false).unwrap();
    drop(driver);
    for fault in [
        ProxyFault::DropRequest,
        ProxyFault::Status(500),
        ProxyFault::Status(404),
    ] {
        let journal_path = format!("/o/{}", hex16(&object));
        rig.proxy.set_fault(Some(Box::new(move |request| {
            (request.method == "GET" && request.path == journal_path).then_some(fault)
        })));
        let result = rig
            .state
            .complete_takeover_verify(&rig.target, &successor, rig.id);
        assert!(matches!(result, Err((refusal, _)) if refusal == "lease_acquiring"));
        assert_eq!(rig.lease(), Some(engram_store::LeaseState::TakeoverVerify));
        assert!(store.pending_journal_loss(rig.id).unwrap().is_none());
    }
    rig.proxy.set_fault(None);
    assert!(rig.proxy.take_requests().iter().all(|request| {
        request
            .json_body
            .as_ref()
            .is_none_or(|body| body.get("tail_given_up").is_none())
    }));
    use crate::session_runtime::{session_tail, token};
    let checked = token::read_verified_session_head(
        &rig.target,
        &successor,
        rig.id,
        Some(store),
        None,
        ObjectReadCaller::LeaseVerify,
    )
    .unwrap();
    let tail: TailView = serde_json::from_value(checked.status["tail"].clone()).unwrap();
    let read = |selected, row| {
        session_tail::read(
            &rig.target,
            &successor,
            None,
            selected,
            row,
            &checked,
            None,
            ObjectReadCaller::LeaseVerify,
        )
    };
    // Only the backup service itself can say that an object is gone.
    rig.proxy.set_fault(Some(Box::new(|request| {
        (request.method == "GET" && request.path.starts_with("/o/"))
            .then_some(ProxyFault::Status(404))
    })));
    assert!(matches!(
        read(rig.id, tail),
        Err(session_tail::TailReadError::Unavailable(_))
    ));
    rig.proxy.set_fault(None);
    let original = tail.object.unwrap();
    let truncated = TailView {
        object: Some(JournalObject {
            wire_len: original.wire_len + 1,
            ..original
        }),
        ..tail
    };
    assert!(matches!(
        read(rig.id, truncated),
        Err(session_tail::TailReadError::Unavailable(_))
    ));
    let missing_key = TailView {
        object: Some(JournalObject {
            key_epoch: original.key_epoch + 1,
            ..original
        }),
        ..tail
    };
    assert!(matches!(
        read(rig.id, missing_key),
        Err(session_tail::TailReadError::Unavailable(_))
    ));
    assert!(matches!(
        read(
            rig.id,
            TailView {
                copy_id: Some(Hex([0xf1; 16])),
                ..tail
            }
        ),
        Err(session_tail::TailReadError::Unauthenticated(_))
    ));
    assert!(matches!(
        read([0xf3; 16], tail),
        Err(session_tail::TailReadError::Unauthenticated(_))
    ));
    rig.state
        .complete_takeover_verify(&rig.target, &successor, rig.id)
        .unwrap();
    assert_eq!(
        rig.store().session_stream_offsets(rig.id).unwrap()["reserved:other"],
        13
    );
    rig.assert_whole(2);
    assert_eq!(
        rig.store().writer_uploaded_through(rig.id).unwrap(),
        Some(1)
    );
    assert_eq!(
        rig.target
            .session_status(rig.ks().account_id, rig.id)
            .unwrap()["tail"]["object"]["object_id"],
        hex16(&object)
    );
    session_fix_pub(&rig.state, rig.id, engram_store::LeasePubOk::Ok);
    rig.settle();
    assert!(rig
        .target
        .session_status(rig.ks().account_id, rig.id)
        .unwrap()["tail"]["object"]
        .is_null());
    rig.assert_whole(2);
    second.close();
    rig.close();
}

#[test]
fn journal_tail_old_worker_refuses_opt_in_once_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let Some(rig) = Rig::new(*b"old-tail-worker-") else {
        return;
    };
    let account = rig.ks().account_id;
    rig.proxy.set_fault(Some(Box::new(|request| {
        request
            .json_body
            .as_ref()
            .is_some_and(|body| {
                body["operation"] == "v3.container_read" && body["with_tail"] == true
            })
            .then_some(ProxyFault::UnknownMember)
    })));
    for _ in 0..2 {
        let status = rig.target.session_status(account, rig.id).unwrap();
        assert!(status["tail"].is_null());
    }
    let reads = rig
        .proxy
        .take_requests()
        .into_iter()
        .filter_map(|request| request.json_body)
        .filter(|body| body["operation"] == "v3.container_read")
        .collect::<Vec<_>>();
    assert_eq!(reads.len(), 3);
    assert_eq!(
        reads
            .iter()
            .filter(|body| body["with_tail"] == true)
            .count(),
        1
    );
    rig.close();
}

#[test]
fn journal_tail_continues_from_a_signed_floor_after_a_partial_save_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let _clock = RecoveryClock;
    let _folds = SmallFolds::new();
    let (mut rig, mut successor) = computers!(*b"tail-signedfloor");
    session_fix_acquire(&rig.state, &rig.target, rig.id);
    session_fix_pub(&rig.state, rig.id, engram_store::LeasePubOk::Ok);
    rig.goes_on(0, 1);
    let (object, append) = prepare_fixture_journal_as(&rig, None, None, 3);
    append();
    rig.goes_on(1, 4);
    let checkpoint = rig.door("session.checkpoint", json!({"start":3 * LEN,"end":4 * LEN}));
    assert!(checkpoint["error"].is_null(), "{checkpoint}");
    assert_eq!(
        rig.door("session.trim", json!({"floor":3 * LEN}))["requestedFloor"],
        3 * LEN
    );
    rig.settle();
    assert_eq!(rig.signed_floor(), 3);
    assert_eq!(
        rig.target
            .session_status(rig.ks().account_id, rig.id)
            .unwrap()["tail"]["object"]["object_id"],
        hex16(&object)
    );
    rig.sweep(1);
    rig.reset_sweep_clock();
    let expiry = rig.container().unwrap().holder_lease_expires_at;
    cloud::SESSION_TEST_NOW_MS.set(Some(expiry + 1_000));
    rig.switch(&mut successor);
    session_fix_acquire(&rig.state, &rig.target, rig.id);
    assert_eq!(
        rig.store()
            .session_wal_page(rig.id, 1, 10)
            .unwrap()
            .iter()
            .map(|(seq, _)| *seq)
            .collect::<Vec<_>>(),
        [4, 5]
    );
    assert_eq!(
        rig.door("session.read", json!({"fromOffset":0,"limit":4 * LEN}))["error"],
        "below_floor"
    );
    assert_eq!(
        rig.door("session.read", json!({"fromOffset":3 * LEN,"limit":LEN}))["bytes"],
        hex_bytes(&said(3, 4))
    );
    assert_eq!(
        rig.store().session_stream_offsets(rig.id).unwrap()["reserved:other"],
        13
    );
    assert_eq!(
        rig.store().writer_uploaded_through(rig.id).unwrap(),
        Some(4)
    );
    session_fix_pub(&rig.state, rig.id, engram_store::LeasePubOk::Ok);
    rig.settle();
    let status = rig
        .target
        .session_status(rig.ks().account_id, rig.id)
        .unwrap();
    assert!(status["tail"]["object"].is_null());
    successor.close();
    rig.close();
}

#[test]
fn journal_tail_participates_in_replacement_and_survives_it_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let _folds = SmallFolds::new();
    for replace in [false, true] {
        let id = if replace {
            *b"replace-withtail"
        } else {
            *b"keep-withtail---"
        };
        let (mut rig, mut second) = computers!(id);
        rig.on_both(&mut second);
        if replace {
            rig.wipes(&second.state);
            rig.makes_a_short_copy(&second);
        }
        rig.bound();
        let object = append_fixture_journal(&rig);
        assert_eq!(
            rig.target.session_status(rig.ks().account_id, id).unwrap()["tail"]["object"]
                ["object_id"],
            hex16(&object)
        );
        rig.released();
        rig.switch(&mut second);
        let mut requests = rig.requests(|| rig.bound());
        let had_replacement =
            rig.replacement_intent().is_some() || requests.iter().any(replacement::is_replace);
        assert_eq!(had_replacement, replace);
        rig.assert_whole(OLD + 1);
        assert_eq!(
            rig.store().session_stream_offsets(id).unwrap()["reserved:other"],
            13
        );
        if replace {
            requests.extend(rig.requests(|| rig.goes_on(OLD + 1, OLD + 2)));
            assert!(requests.iter().any(|request| {
                operation(request) == Some("v3.container_replace")
                    && request
                        .json_body
                        .as_ref()
                        .is_some_and(|body| body["tail"] == hex16(&object))
            }));
            rig.assert_whole(OLD + 2);
            assert_eq!(
                rig.store().session_stream_offsets(id).unwrap()["reserved:other"],
                13
            );
            assert!(rig.replacement_intent().is_none());
        }
        second.close();
        rig.close();
    }
}

#[test]
fn journal_tail_owner_rebind_compares_local_history_before_import_real_worker() {
    use session::lease_driver::{CloudLeaseTransport, LeaseDriver};
    let _kdf = kdf();
    let _serial = serial();
    let _clock = RecoveryClock;
    let Some(mut rig) = Rig::new(*b"tail-own-rebind-") else {
        return;
    };
    session_fix_acquire(&rig.state, &rig.target, rig.id);
    session_fix_pub(&rig.state, rig.id, engram_store::LeasePubOk::Ok);
    rig.goes_on(0, 1);
    let older = rig.path.join("before-tail.db");
    snapshot_sqlite_db(&rig.path.join("store.db"), &older);
    let object = append_fixture_journal(&rig);
    let complete = rig.path.join("matching-tail.db");
    rig.admit(LEN, &said(1, 2));
    session_door::execute(
        &rig.state,
        "reserved:other",
        "session.admit",
        &json!({"sessionRef":hex16(&rig.id), "fromOffset":0, "bytes":hex_bytes(b"second stream")}),
    )
    .unwrap();
    snapshot_sqlite_db(&rig.path.join("store.db"), &complete);
    let fork = rig.path.join("different-tail.db");
    {
        let branch = rig.copy(Some(&older));
        let mut record = said(1, 2);
        record[0] ^= 1;
        branch
            .state
            .store
            .as_ref()
            .unwrap()
            .append_session_record(
                rig.id,
                "reserved:mc",
                Some(LEN as u64),
                record.len() as u64,
                |offset| {
                    encode_record_frame("reserved:mc", offset, &record)
                        .map_err(|error| error.to_string())
                },
            )
            .unwrap();
        snapshot_sqlite_db(&branch.path.join("store.db"), &fork);
        branch.close();
    }
    for (round, snapshot) in [complete, older, fork].into_iter().enumerate() {
        let account = rig.ks().account_id;
        let cloud = rig.target.session_status(account, rig.id).unwrap();
        cloud::SESSION_TEST_NOW_MS.set(Some(cloud["expiryDoMs"].as_u64().unwrap() + 1_000));
        session::device_lease::TEST_INSTANCE_ID.set(Some([0x61 + round as u8; 16]));
        let mut restarted = rig.copy(Some(&snapshot));
        rig.switch(&mut restarted);
        let ks = rig.ks();
        let transport = CloudLeaseTransport {
            target: rig.target.clone(),
            account_id: account,
            session_ref: rig.id,
            holder: ks.device_pseudonym,
        };
        LeaseDriver::load(rig.store(), rig.id, transport)
            .unwrap()
            .recover_binding()
            .unwrap();
        let result = rig.state.complete_takeover_verify(&rig.target, &ks, rig.id);
        if round == 2 {
            assert!(
                matches!(result, Err((code, message)) if code == "takeover_verification_failed"
                    && message.contains("journal record disagrees with the local"))
            );
            assert_ne!(rig.lease(), Some(engram_store::LeaseState::Active));
            assert!(rig
                .store()
                .session_journal_losses(rig.id)
                .unwrap()
                .is_empty());
        } else {
            result.unwrap();
            rig.assert_whole(2);
            assert_eq!(rig.store().session_wal_page(rig.id, 1, 4).unwrap().len(), 3);
            assert_eq!(
                rig.store().session_stream_offsets(rig.id).unwrap()["reserved:other"],
                13
            );
            assert_eq!(
                rig.store().writer_uploaded_through(rig.id).unwrap(),
                Some(1)
            );
        }
        assert_eq!(
            rig.target.session_status(account, rig.id).unwrap()["tail"]["object"]["object_id"],
            hex16(&object)
        );
        rig.switch(&mut restarted);
        restarted.close();
    }
    rig.close();
}

#[test]
fn journal_tail_requires_historic_signer_and_order_and_can_give_up_bad_bytes_real_worker() {
    use crate::session_runtime::{session_tail, token};
    let _kdf = kdf();
    let _serial = serial();
    for older in [false, true] {
        let id = if older {
            *b"old-tail-control"
        } else {
            *b"unknown-tail-key"
        };
        let Some(rig) = Rig::new(id) else {
            return;
        };
        let old_head = rig.ks().control_head;
        let second = rig.second_computer();
        session_fix_acquire(&rig.state, &rig.target, rig.id);
        session_fix_pub(&rig.state, rig.id, engram_store::LeasePubOk::Ok);
        rig.goes_on(0, 1);
        let (object, append) = prepare_fixture_journal_as(
            &rig,
            (!older).then_some([0x96; 32]),
            older.then_some(old_head),
            1,
        );
        append();
        let ks = rig.ks();
        let cache = crate::session_door::read_cache(&rig.state, &ks, id).unwrap();
        let mut checked = token::read_verified_session_head(
            &rig.target,
            &ks,
            id,
            Some(rig.store()),
            Some(&cache),
            ObjectReadCaller::LeaseVerify,
        )
        .unwrap();
        let row: TailView = serde_json::from_value(checked.status["tail"].clone()).unwrap();
        let expected = if older {
            "journal control head precedes its base token"
        } else {
            "journal signer was not active at its control head"
        };
        assert!(matches!(
            session_tail::read(&rig.target, &ks, None, id, row, &checked, Some(&cache), ObjectReadCaller::LeaseVerify),
            Err(session_tail::TailReadError::Unauthenticated(message)) if message == expected,
        ));
        assert!(
            session_tail::recover(&rig.target, &ks, rig.store(), id, &mut checked, &cache)
                .unwrap()
                .is_none()
        );
        assert!(checked.status["tail"]["object"].is_null());
        let losses = rig.store().session_journal_losses(id).unwrap();
        assert_eq!(losses.len(), 1);
        assert_eq!(losses[0].object_id, object);
        assert_eq!(
            losses[0].reason,
            engram_store::JournalLossReason::Unauthenticated
        );
        assert_eq!(rig.store().session_wal_page(id, 1, 4).unwrap().len(), 1);
        second.close();
        rig.close();
    }
}

#[test]
fn journal_tail_changed_during_take_is_read_again_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let (mut rig, mut first) = computers!(*b"tail-changes----");
    session_fix_acquire(&rig.state, &rig.target, rig.id);
    session_fix_pub(&rig.state, rig.id, engram_store::LeasePubOk::Ok);
    rig.goes_on(0, 1);
    let (object, append) = prepare_fixture_journal(&rig);
    let mut append = Some(append);
    rig.proxy.set_fault(Some(Box::new(move |request| {
        if operation(request) == Some("v3.container_take") {
            if let Some(append) = append.take() {
                append();
            }
        }
        None
    })));
    rig.switch(&mut first);
    let ks = rig.ks();
    let transport = session::lease_driver::CloudLeaseTransport {
        target: rig.target.clone(),
        account_id: ks.account_id,
        session_ref: rig.id,
        holder: ks.device_pseudonym,
    };
    session::lease_driver::LeaseDriver::load(rig.store(), rig.id, transport)
        .unwrap()
        .acquire_takeover(true)
        .unwrap();
    rig.proxy.set_fault(None);
    let attempts = rig
        .proxy
        .take_requests()
        .into_iter()
        .filter(|request| operation(request) == Some("v3.container_take"))
        .collect::<Vec<_>>();
    assert_eq!(attempts.len(), 2);
    assert_eq!(
        attempts[0].json_body.as_ref().unwrap().get("tail"),
        Some(&serde_json::Value::Null)
    );
    assert_eq!(attempts[0].upstream_status, Some(409));
    assert_eq!(
        attempts[1].json_body.as_ref().unwrap()["tail"],
        hex16(&object)
    );
    assert_eq!(attempts[1].upstream_status, Some(200));
    rig.state
        .complete_takeover_verify(&rig.target, &ks, rig.id)
        .unwrap();
    rig.assert_whole(2);
    first.close();
    rig.close();
}

#[test]
fn journal_tail_takeover_restarts_after_take_download_and_import_real_worker() {
    use crate::session_runtime::takeover::TAKEOVER_VERIFY_BEFORE_ACTIVATE;
    use session::lease_driver::{CloudLeaseTransport, LeaseDriver};
    let _kdf = kdf();
    let _serial = serial();
    let _clock = RecoveryClock;
    let (mut rig, mut first) = computers!(*b"tail-restart----");
    let started = session_wall_now_ms();
    cloud::SESSION_TEST_NOW_MS.set(Some(started));
    session::device_lease::TEST_INSTANCE_ID.set(Some([0x51; 16]));
    session_fix_acquire(&rig.state, &rig.target, rig.id);
    session_fix_pub(&rig.state, rig.id, engram_store::LeasePubOk::Ok);
    rig.goes_on(0, 1);
    let object = append_fixture_journal(&rig);
    cloud::SESSION_TEST_NOW_MS.set(Some(started + LEASE_TTL_MS + 1_000));
    rig.switch(&mut first);

    let load_driver = |rig: &Rig| {
        let ks = rig.ks();
        CloudLeaseTransport {
            target: rig.target.clone(),
            account_id: ks.account_id,
            session_ref: rig.id,
            holder: ks.device_pseudonym,
        }
    };
    LeaseDriver::load(rig.store(), rig.id, load_driver(&rig))
        .unwrap()
        .acquire(false)
        .unwrap();
    let store_path = rig.path.join("store.db");
    let after_take = rig.path.join("after-take.db");
    snapshot_sqlite_db(&store_path, &after_take);
    let after_download = rig.path.join("after-download.db");
    let capture = after_download.clone();
    TAKEOVER_VERIFY_BEFORE_ACTIVATE.with(|hook| {
        *hook.borrow_mut() = Some(Box::new(move || snapshot_sqlite_db(&store_path, &capture)));
    });
    let verified = rig
        .state
        .complete_takeover_verify(&rig.target, &rig.ks(), rig.id);
    TAKEOVER_VERIFY_BEFORE_ACTIVATE.with(|hook| hook.borrow_mut().take());
    verified.unwrap();
    let after_import = rig.snapshot();

    for (round, snapshot) in [after_take, after_download, after_import]
        .into_iter()
        .enumerate()
    {
        let ks = rig.ks();
        let status = rig.target.session_status(ks.account_id, rig.id).unwrap();
        assert_eq!(status["tail"]["object"]["object_id"], hex16(&object));
        cloud::SESSION_TEST_NOW_MS.set(Some(status["expiryDoMs"].as_u64().unwrap() + 1_000));
        session::device_lease::TEST_INSTANCE_ID.set(Some([0x52 + round as u8; 16]));
        let mut restarted = rig.copy(Some(&snapshot));
        rig.switch(&mut restarted);
        LeaseDriver::load(rig.store(), rig.id, load_driver(&rig))
            .unwrap()
            .recover_binding()
            .unwrap();
        rig.state
            .complete_takeover_verify(&rig.target, &rig.ks(), rig.id)
            .unwrap();
        assert_eq!(
            rig.store()
                .session_wal_page(rig.id, 1, 4)
                .unwrap()
                .iter()
                .map(|(seq, _)| *seq)
                .collect::<Vec<_>>(),
            [1, 2, 3]
        );
        assert_eq!(
            rig.store().writer_uploaded_through(rig.id).unwrap(),
            Some(1)
        );
        assert_eq!(
            rig.store().session_stream_offsets(rig.id).unwrap()["reserved:other"],
            13
        );
        rig.assert_whole(2);
        // The three snapshots all live on the first successor's disk. Keep
        // it until the last of them has been used.
        rig.switch(&mut restarted);
        restarted.close();
    }
    first.close();
    rig.close();
}

#[test]
fn journal_tail_only_discard_covers_no_payload_and_finishes_after_restart_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let _clock = RecoveryClock;
    for takeover in [false, true] {
        let id = if takeover {
            *b"discard-tail-new"
        } else {
            *b"discard-tail-own"
        };
        let Some(mut rig) = Rig::new(id) else {
            return;
        };
        let mut original = takeover.then(|| rig.second_computer());
        let started = session_wall_now_ms();
        cloud::SESSION_TEST_NOW_MS.set(Some(started));
        session::device_lease::TEST_INSTANCE_ID.set(Some([0x71; 16]));
        session_fix_acquire(&rig.state, &rig.target, rig.id);
        session_fix_pub(&rig.state, rig.id, engram_store::LeasePubOk::Ok);
        if !takeover {
            rig.admit(0, &said(0, 1));
            session_door::execute(
                &rig.state, "reserved:other", "session.admit",
                &json!({"sessionRef":hex16(&id), "fromOffset":0, "bytes":hex_bytes(b"second stream")}),
            ).unwrap();
        }
        append_fixture_journal(&rig);
        if let Some(original) = &mut original {
            cloud::SESSION_TEST_NOW_MS.set(Some(started + LEASE_TTL_MS + 1_000));
            rig.switch(original);
            session_fix_acquire(&rig.state, &rig.target, rig.id);
            session_fix_pub(&rig.state, rig.id, engram_store::LeasePubOk::Ok);
        }
        assert_eq!(rig.container().unwrap().head.seq, 0);
        assert_eq!(rig.store().session_wal_page(id, 1, 3).unwrap().len(), 2);
        for (stream, end) in [("reserved:mc", LEN), ("reserved:other", 13)] {
            let reply = session_door::execute(
                &rig.state,
                stream,
                "session.discard",
                &json!({"sessionRef":hex16(&id)}),
            )
            .unwrap();
            assert_eq!(reply, json!({"floor":end}));
        }
        rig.settle();
        let ks = rig.ks();
        let checked = crate::session_runtime::token::read_verified_session_head(
            &rig.target,
            &ks,
            id,
            Some(rig.store()),
            None,
            ObjectReadCaller::LeaseVerify,
        )
        .unwrap();
        assert!(checked.status["tail"]["object"].is_null());
        let (_, token) = checked.token.expect("the discard cover was saved");
        assert_eq!(token.body.last_seq, 2);
        assert!(token.body.tails.is_empty());
        let closure = {
            let (db, _) =
                engram_worker_harness::open_account_do(rig.worker.persist_dir(), ks.account_id)
                    .unwrap();
            super::super::fold::fold_scale_worker::stored_closure(&db, id)
        };
        for object in closure {
            let wire = rig
                .target
                .get_object(&object, ObjectReadCaller::LeaseVerify)
                .unwrap()
                .unwrap();
            let header = envelope::parse_header(&wire).unwrap();
            if header.object_type == ObjectType::Slab {
                // Fold commits and indexes use the record slab's envelope type.
                let context = ObjectContext {
                    account_id: ks.account_id,
                    keyset_id: ks.keyset_id,
                    key_epoch: header.key_epoch,
                    object_type: header.object_type,
                    object_id: object,
                    encoding: header.encoding,
                };
                let plaintext = envelope::open(
                    &ks.bmk_for_epoch(header.key_epoch).unwrap(),
                    &context,
                    &wire,
                )
                .unwrap();
                assert!(
                    session::records::decode(&plaintext).is_err(),
                    "a discard cover must not retain any record slab"
                );
            }
        }

        if takeover {
            let expiry = checked.status["expiryDoMs"].as_u64().unwrap();
            let term = rig
                .store()
                .get_lease_state(id)
                .unwrap()
                .unwrap()
                .classification_term
                .unwrap();
            assert!(rig
                .store()
                .begin_container_removal(id, engram_store::LeaseState::Active, term)
                .unwrap());
            assert!(rig.removal_pending());
            // The cloud removes a copy only if the request names its tail.
            rig.change_cloud(&format!(
                "UPDATE v3_chat_tails SET object_id=X'{}',wire_len=99,wire_b3=X'{}',
                     key_epoch=1,encoding=1,last_seq=9",
                hex16(&[0x63; 16]),
                crate::hex32(&[0x63; 32]),
            ));
            session::device_lease::TEST_INSTANCE_ID.set(Some([0x72; 16]));
            cloud::SESSION_TEST_NOW_MS.set(Some(expiry + 1_000));
            rig = rig.restart();
            rig.tick();
        } else {
            assert_eq!(rig.idle_pass().unwrap(), IdleSessionRelease::Released);
        }
        assert!(rig.container().is_none());
        assert!(!rig.removal_pending());
        {
            let (db, _) =
                engram_worker_harness::open_account_do(rig.worker.persist_dir(), ks.account_id)
                    .unwrap();
            let count: i64 = db
                .query_row("SELECT COUNT(*) FROM v3_chat_tails", [], |row| row.get(0))
                .unwrap();
            assert_eq!(count, 0);
        }
        for _ in 0..2 {
            rig.tick();
        }
        assert!(rig.store().session_wal_page(id, 1, 3).unwrap().is_empty());
        assert!(rig.container().is_none());
        for stream in ["reserved:mc", "reserved:other"] {
            let reply = session_door::execute(
                &rig.state,
                stream,
                "session.read",
                &json!({"sessionRef":hex16(&id), "fromOffset":0, "limit":LEN}),
            )
            .unwrap_err();
            assert_eq!(reply["error"], "below_floor");
        }
        if let Some(original) = original {
            original.close();
        }
        rig.close();
    }
}

#[test]
fn journal_tail_missing_waits_and_a_lost_give_up_reply_is_recorded_once_real_worker() {
    a_tail_that_cannot_be_read_waits_a_day(engram_store::JournalLossReason::Missing);
}

/// A proxy can change bytes on the way, so one bad reply proves nothing either.
#[test]
fn journal_tail_with_altered_bytes_waits_a_day_before_it_is_given_up_real_worker() {
    a_tail_that_cannot_be_read_waits_a_day(engram_store::JournalLossReason::Unauthenticated);
}

fn a_tail_that_cannot_be_read_waits_a_day(reason: engram_store::JournalLossReason) {
    use crate::session_runtime::session_tail::TailReadError;
    let missing = reason == engram_store::JournalLossReason::Missing;
    let _kdf = kdf();
    let _serial = serial();
    let _clock = RecoveryClock;
    let Some(mut rig) = Rig::new(*b"lost-journal----") else {
        return;
    };
    session_fix_acquire(&rig.state, &rig.target, rig.id);
    session_fix_pub(&rig.state, rig.id, engram_store::LeasePubOk::Ok);
    rig.goes_on(0, 1);
    let mut object = append_fixture_journal(&rig);
    if missing {
        object = [0x62; 16];
        rig.change_cloud(&format!(
            "UPDATE v3_chat_tails SET object_id=X'{}'",
            hex16(&object)
        ));
    } else {
        rig.change_cloud(&format!(
            "UPDATE v3_chat_tails SET wire_b3=X'{}'",
            crate::hex32(&[0x62; 32])
        ));
    }

    fn check(
        rig: &Rig,
    ) -> Result<
        Option<crate::session_runtime::session_tail::ReadTail>,
        crate::session_runtime::session_tail::TailReadError,
    > {
        use crate::session_runtime::{session_tail, token};
        let ks = rig.ks();
        let cache = crate::session_door::read_cache(&rig.state, &ks, rig.id).unwrap();
        let mut head = token::read_verified_session_head(
            &rig.target,
            &ks,
            rig.id,
            Some(rig.store()),
            Some(&cache),
            ObjectReadCaller::LeaseVerify,
        )
        .unwrap();
        session_tail::recover(&rig.target, &ks, rig.store(), rig.id, &mut head, &cache)
    }

    let account = rig.ks().account_id;
    let observed_ms = rig.target.session_status(account, rig.id).unwrap()["nowDoMs"]
        .as_u64()
        .unwrap();
    cloud::SESSION_TEST_NOW_MS.set(Some(observed_ms));
    assert!(matches!(
        (check(&rig), missing),
        (Err(TailReadError::Missing), true) | (Err(TailReadError::Altered), false)
    ));
    assert!(rig
        .store()
        .session_journal_losses(rig.id)
        .unwrap()
        .is_empty());
    assert!(rig.store().pending_journal_loss(rig.id).unwrap().is_none());

    let snapshot = rig.snapshot();
    let mut before = rig.copy(Some(&snapshot));
    rig.switch(&mut before);
    cloud::SESSION_TEST_NOW_MS.set(Some(observed_ms + 86_400_000));
    let runtime = rig.target.session_runtime(account).unwrap();
    {
        let mut runtime = runtime.lock().unwrap();
        runtime.expire_for_test();
        runtime
            .bind(
                &rig.target,
                account,
                rig.id,
                [0x59; 16],
                session::device_lease::BindMode::RecoverOwn,
            )
            .unwrap();
    }
    rig.proxy.set_fault(Some(Box::new(|request| {
        request
            .json_body
            .as_ref()
            .is_some_and(|body| body.get("tail_given_up").is_some())
            .then_some(ProxyFault::DropResponse)
    })));
    assert!(matches!(check(&rig), Err(TailReadError::Unavailable(_))));
    rig.proxy.set_fault(None);
    assert!(rig.store().pending_journal_loss(rig.id).unwrap().is_some());
    assert!(rig
        .store()
        .session_journal_losses(rig.id)
        .unwrap()
        .is_empty());
    assert!(rig.target.session_status(account, rig.id).unwrap()["tail"]["object"].is_null());

    let snapshot = rig.snapshot();
    let mut after = rig.copy(Some(&snapshot));
    rig.switch(&mut after);
    for _ in 0..2 {
        assert!(check(&rig).unwrap().is_none());
        let losses = rig.store().session_journal_losses(rig.id).unwrap();
        assert_eq!(losses.len(), 1);
        assert_eq!(
            (losses[0].object_id, losses[0].first_seq, losses[0].last_seq),
            (object, 2, 3)
        );
        assert_eq!(losses[0].reason, reason);
    }

    // A head that has moved on since covered the tail, so nothing was lost.
    let covered = engram_store::JournalLoss {
        object_id: [0x64; 16],
        head_hash: Some([0x64; 32]),
        ..rig
            .store()
            .session_journal_losses(rig.id)
            .unwrap()
            .remove(0)
    };
    rig.store().stage_journal_loss(rig.id, &covered).unwrap();
    assert!(check(&rig).unwrap().is_none());
    assert!(rig.store().pending_journal_loss(rig.id).unwrap().is_none());
    assert_eq!(rig.store().session_journal_losses(rig.id).unwrap().len(), 1);
    before.close();
    after.close();
    rig.close();
}
