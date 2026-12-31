use crate::test_support::*;
use crate::*;
use engram_core::cloud::session_lease::LEASE_TTL_MS;

#[test]
fn session_v3_f1_competing_creators_expired_takeover_and_delayed_release_real_worker() {
    use engram_core::cloud::v3::session::{Hex, SessionRequest};
    use session::lease_driver::{CloudLeaseTransport, LeaseTransport, TransportError};
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let session = [0xd4; 16];
    let Some((worker, _path, state, target, params)) = session_v3_worker(session) else {
        return;
    };
    let ks = state.enrollment().unwrap();
    target.ensure_worker_token(&ks).unwrap();
    let mut first = CloudLeaseTransport {
        target: target.clone(),
        account_id: ks.account_id,
        session_ref: session,
        holder: ks.device_pseudonym,
    };
    let acquired = first.acquire(session, [1; 16], false).unwrap();
    let release = SessionRequest::ContainerRelease {
        session_ref: Hex(session),
        term: acquired.term,
        instance_id: Hex(session::device_lease::instance_id()),
        expected_seq: 0,
        expected_bind_gen: 1,
        moved: false,
    };
    first
        .release_bound(session, acquired.term, Some(1))
        .unwrap();
    first.acquire(session, [2; 16], false).unwrap();
    assert!(session::device_lease::send(&target, ks.account_id, release).is_err());
    let (_, container) = session::device_lease::read(&target, ks.account_id, session).unwrap();
    let container = container.unwrap();
    assert_eq!(container.bind_gen, 3);
    assert!(!container.released);
    let other = fold_scale_worker::second_device(&worker, &state);
    let next = cloud::CloudTarget::new(
        worker.base_url(),
        params["accountJwt"].as_str().unwrap().to_owned(),
        None,
    );
    next.ensure_worker_token(&other).unwrap();
    let mut second = CloudLeaseTransport {
        target: next.clone(),
        account_id: other.account_id,
        session_ref: session,
        holder: other.device_pseudonym,
    };
    assert_eq!(
        second.acquire(session, [3; 16], false).unwrap_err(),
        TransportError::ForeignHolder
    );
    let ks = state.enrollment().unwrap();
    let current = cloud::CloudTarget::new(
        worker.base_url(),
        params["accountJwt"].as_str().unwrap().to_owned(),
        None,
    );
    current.ensure_worker_token(&ks).unwrap();
    current
        .v3_session_request(
            ks.account_id,
            &json!({"operation":"v3.container_read","session_ref":Hex(session)}),
        )
        .unwrap();
    let mut client = worker.client_for_account(ks.account_id).unwrap();
    client
        .mint_worker_token(
            ks.account_id,
            &ed25519_dalek::SigningKey::from_bytes(&ks.device_seed),
            ks.control_head,
            ks.account_generation,
        )
        .unwrap();
    struct SessionClock(Option<u64>);
    impl Drop for SessionClock {
        fn drop(&mut self) {
            cloud::SESSION_TEST_NOW_MS.with(|clock| clock.set(self.0));
        }
    }
    let _clock = SessionClock(
        cloud::SESSION_TEST_NOW_MS
            .with(|clock| clock.replace(Some(session_wall_now_ms() + LEASE_TTL_MS + 1_000))),
    );
    next.session_runtime(ks.account_id)
        .unwrap()
        .lock()
        .unwrap()
        .expire_for_test();
    second.acquire(session, [4; 16], false).unwrap();
    let (_, container) = session::device_lease::read(&next, ks.account_id, session).unwrap();
    assert_eq!(container.unwrap().holder_device.0, other.device_pseudonym);
    current
        .session_runtime(ks.account_id)
        .unwrap()
        .lock()
        .unwrap()
        .expire_for_test();
    // It never wrote to the session, so it only asks for the lease if it goes on
    // for the other computer.
    goes_on_for(&state, other.device_pseudonym);
    let refused = session_door::require_writable_lease(&state, session, Some(current)).unwrap_err();
    assert_eq!(refused["error"], "lease_held_elsewhere", "{refused}");
    assert_eq!(
        state.session_force_take(&params).unwrap_err().0,
        "confirmation_required"
    );
    let mut forced = params.clone();
    forced["confirm"] = json!(true);
    let taken = state.session_force_take(&forced).unwrap();
    assert_eq!(taken["leaseState"], "active");
    let (_, taken) = session::device_lease::read(&next, ks.account_id, session).unwrap();
    assert_eq!(taken.unwrap().holder_device.0, ks.device_pseudonym);
    let store = state.store.as_ref().unwrap();
    let mut row = store.get_lease_state(session).unwrap().unwrap();
    row.state = engram_store::LeaseState::Parked;
    store.put_lease_state(&row).unwrap();
    let mut retry = params.clone();
    retry["retryGeneration"] = json!(1);
    assert_eq!(
        state.session_park_repair(&retry).unwrap()["leaseState"],
        "active"
    );
    assert_eq!(
        state
            .store
            .as_ref()
            .unwrap()
            .session_wal_watermark(session)
            .unwrap(),
        0
    );
}

// These fixtures use the real account and session Durable Objects. Only the
// planner's layout limits are reduced; sealing, membership, persistence,
// publication, reconciliation and replay use the production implementations.
pub(crate) mod fold_scale_worker {
    use super::*;
    mod session_discard {
        include!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/src/session_runtime/tests/discard.rs"
        ));
    }
    mod session_retention {
        include!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/src/tests/fold_scale_worker/session_retention.rs"
        ));
    }
    use engram_core::commit::{SessionIndexChildKind as Kind, SessionIndexLevel as Level};
    use engram_worker_harness::proxy::{ProxiedRequest, RecordingProxy};
    use session::state::{FoldLimits, IncrementalFoldPlan};
    use session::writer::{StoreWalSource, TailUpload, TailUploader, UploadError, WriterLoop};
    use std::collections::BTreeSet;

    struct NoTail;
    impl TailUploader for NoTail {
        fn put_tail(&mut self, _: TailUpload) -> Result<(), UploadError> {
            panic!("scaled planner fixture does not upload tails")
        }
    }

    fn sealed_size(ks: &keystore::Keystore, size: usize) -> u64 {
        let (epoch, key) = ks.write_key().unwrap();
        engram_core::envelope::seal(
            &key,
            &engram_core::envelope::ObjectContext {
                account_id: ks.account_id,
                keyset_id: ks.keyset_id,
                object_id: [0; 16],
                object_type: engram_core::envelope::ObjectType::Slab,
                key_epoch: epoch,
                encoding: engram_core::envelope::Encoding::Raw,
            },
            &[0; 24],
            &vec![0; size],
        )
        .unwrap()
        .len() as u64
    }

    fn transfer(
        requests: &[ProxiedRequest],
        ks: &keystore::Keystore,
        plan: &IncrementalFoldPlan,
        slab_ids: &BTreeSet<String>,
        budget: usize,
        allowed_downloads: &BTreeSet<String>,
    ) {
        let new_slabs: Vec<_> = plan
            .indexes
            .iter()
            .flat_map(|(_, i)| &i.entries)
            .filter(|e| e.kind == Kind::Slab)
            .map(|e| &e.obj)
            .chain(plan.state.open_slab.iter())
            .filter(|r| plan.uploads.iter().any(|u| u.object_id == r.object_id))
            .collect();
        let allowance: u64 = new_slabs
            .iter()
            .filter(|r| plan.state.open_slab.as_ref() != Some(*r))
            .map(|r| sealed_size(ks, r.raw_len as usize))
            .sum::<u64>()
            + sealed_size(ks, budget);
        let expected_members: std::collections::BTreeMap<_, Vec<_>> = plan
            .indexes
            .iter()
            .map(|(id, index)| {
                let mut members: Vec<_> = index
                    .entries
                    .iter()
                    .map(|e| hex16(&e.obj.object_id))
                    .collect();
                members.sort();
                (hex16(&id.object_id), members)
            })
            .collect();
        let mut sent_members = std::collections::BTreeMap::<String, Vec<String>>::new();
        let mut slab_put = 0;
        let mut metadata = 0;
        let mut control = 0;
        let mut chunks = 0;
        let mut claims = 0;
        let mut metadata_get = 0;
        let mut downloaded = BTreeSet::new();
        let written: BTreeSet<_> = requests
            .iter()
            .filter(|r| r.method == "PUT")
            .map(|r| r.path.clone())
            .collect();
        for r in requests {
            if r.json_body
                .as_ref()
                .is_some_and(|body| body["operation"] == "v3.device_lease_renew")
            {
                continue;
            }
            assert!(
                !r.refused && r.fault.is_none(),
                "unexpected recovery traffic: {r:?}"
            );
            assert!(
                r.response_body_bytes.is_some(),
                "incomplete response: {r:?}"
            );
            if r.method == "PUT" {
                if slab_ids.contains(r.path.trim_start_matches("/o/")) {
                    slab_put += r.request_body_bytes;
                } else {
                    metadata += r.request_body_bytes;
                }
            } else if r.method == "GET" && r.path.starts_with("/o/") {
                let id = r.path.trim_start_matches("/o/");
                if slab_ids.contains(id) {
                    assert!(
                        allowed_downloads.contains(id),
                        "slab payload downloaded: {r:?}"
                    );
                    downloaded.insert(id.to_owned());
                } else {
                    metadata_get += r.response_body_bytes.unwrap();
                }
                assert!(!written.contains(&r.path), "post-PUT readback: {r:?}");
            } else if let Some(body) = r
                .json_body
                .as_ref()
                .filter(|b| b["operation"] == "v3.index_chunk")
            {
                chunks += r.request_body_bytes;
                sent_members
                    .entry(body["index_id"].as_str().unwrap().into())
                    .or_default()
                    .extend(
                        body["members"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .map(|id| id.as_str().unwrap().to_owned()),
                    );
            } else if !r
                .json_body
                .as_ref()
                .is_some_and(|b| b["operation"] == "v3.device_lease_renew")
            {
                control += r.request_body_bytes;
                if r.json_body
                    .as_ref()
                    .is_some_and(|b| b["operation"] == "v3.session_claim_batch")
                {
                    claims += 1;
                    if new_slabs.len() == 257 && plan.indexes.len() == 2 {
                        assert!(
                            r.json_body.as_ref().unwrap()["claims"]
                                .as_array()
                                .unwrap()
                                .len()
                                >= 262
                        );
                    }
                }
                if r.json_body
                    .as_ref()
                    .is_some_and(|b| b["operation"] == "v3.index_declare")
                {
                    assert!(r.request_body_bytes <= 512);
                }
            }
        }
        assert_eq!(
            &downloaded, allowed_downloads,
            "fallback fetches exactly the open slab and current tails"
        );
        assert_eq!(
            sent_members, expected_members,
            "register every index member exactly once"
        );
        metadata += chunks;
        assert_eq!(
            claims, 1,
            "one batched claim for the first successful execution"
        );
        assert!(slab_put <= allowance, "slab PUT {slab_put} > {allowance}");
        assert!(metadata <= 196_608, "metadata {metadata}");
        assert!(
            control <= 65_536 + 512 * new_slabs.len() as u64,
            "control {control}"
        );
        assert!(
            metadata_get <= 196_608,
            "commit and open-index download {metadata_get}"
        );
        assert!(plan.indexes.len() <= 2);
        eprintln!("fold transfer: {} slabs, {slab_put} slab bytes, {metadata} metadata, {control} control", new_slabs.len());
    }

    fn settle_now(
        state: &EngramState,
        target: &cloud::CloudTarget,
        ks: &keystore::Keystore,
        id: [u8; 16],
        seq: u64,
    ) {
        let _ = (state, id);
        assert_session_settled(target, ks, id, seq);
    }

    fn renew(
        state: &EngramState,
        target: &cloud::CloudTarget,
        ks: &keystore::Keystore,
        id: [u8; 16],
    ) {
        target.ensure_worker_token(ks).unwrap();
        session::device_lease::alias_fixture(target, ks.account_id, ks.device_pseudonym);
        target
            .session_runtime(ks.account_id)
            .unwrap()
            .lock()
            .unwrap()
            .renew(target, ks.account_id)
            .unwrap();
        // Algorithm fixtures may explicitly drive the next cycle, but must
        // still wait out the native 250-ms minimum before preparing tails.
        if let Some((retry_at, _)) = state.store.as_ref().unwrap().writer_schedule(id).unwrap() {
            let wait = retry_at.saturating_sub(session_wall_now_ms());
            assert!(
                wait <= 5_000,
                "unexpected non-spacing retry in a scale fixture: {wait}"
            );
            std::thread::sleep(std::time::Duration::from_millis(wait + 1));
        }
    }

    fn append(
        state: &EngramState,
        id: [u8; 16],
        stream: &str,
        payload: Vec<u8>,
    ) -> session::records::Record {
        let store = state.store.as_ref().unwrap();
        let mut record = session::records::Record {
            stream: stream.into(),
            offset: 0,
            bytes: payload,
        };
        let appended = store
            .append_session_record(id, stream, None, record.bytes.len() as u64, |offset| {
                let mut framed = record.clone();
                framed.offset = offset;
                session::records::encode(&framed)
            })
            .unwrap();
        let engram_store::SessionRecordAppend::Appended { offset, .. } = appended else {
            panic!("unexpected offset mismatch");
        };
        record.offset = offset;
        record
    }

    // Persist and execute a small-cap plan exactly as the normal publisher
    // does. The WAL's durable suffix replaces tails only in this planner
    // fixture; the fixed-cap integration fixture covers the tail uploader.
    fn fold(
        state: &EngramState,
        target: &cloud::CloudTarget,
        ks: &keystore::Keystore,
        id: [u8; 16],
        limits: FoldLimits,
        proxy: &RecordingProxy,
        protected_slabs: &mut BTreeSet<String>,
    ) -> IncrementalFoldPlan {
        fold_with_downloads(
            state,
            target,
            ks,
            id,
            limits,
            proxy,
            protected_slabs,
            &BTreeSet::new(),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn fold_with_downloads(
        state: &EngramState,
        target: &cloud::CloudTarget,
        ks: &keystore::Keystore,
        id: [u8; 16],
        limits: FoldLimits,
        proxy: &RecordingProxy,
        protected_slabs: &mut BTreeSet<String>,
        allowed_downloads: &BTreeSet<String>,
    ) -> IncrementalFoldPlan {
        let store = state.store.as_ref().unwrap();
        renew(state, target, ks, id);
        let status = target.session_status(ks.account_id, id).unwrap();
        let (old_blob, old) =
            read_current_session_token(target, ks, id, crate::ObjectReadCaller::Other)
                .unwrap()
                .unwrap();
        let mut body = old.body;
        protected_slabs.extend(body.tails.iter().map(|r| hex16(&r.object_id)));
        body.predecessor_token_hash = body.plaintext_hash().unwrap();
        body.token_seq += 1;
        if body.tails.is_empty() {
            let previous = body.last_seq;
            body.last_seq = body.last_seq.max(store.session_wal_watermark(id).unwrap());
            if previous < body.last_seq {
                // The upload path records each new WAL range as a token tail
                // whose length and digest the fold planner checks local
                // records against. This planner-only fixture uploads
                // nothing, so it builds that tail reference from the WAL
                // bytes directly.
                let raw = store
                    .read_session_wal(id, previous + 1, body.last_seq)
                    .unwrap();
                body.tails.push(engram_core::cloud::token::ObjRef {
                    object_id: [0x77; 16],
                    digest: *blake3::hash(&raw).as_bytes(),
                    raw_len: raw.len() as u64,
                    encoding_id: 0,
                    key_epoch: 0,
                    wire_len: 0,
                    wire_b3: [0; 32],
                });
            }
        }
        body.term = status["term"].as_u64().unwrap();
        body.holder = ks.device_pseudonym;
        body.control_head = ks.control_head;
        body.account_generation = ks.account_generation;
        let header_hash = hex_to_32(status["currentHeaderHash"].as_str().unwrap()).unwrap();
        let mut writer = WriterLoop::new_with_claim_seq(
            id,
            StoreWalSource::new(store, id),
            NoTail,
            std::time::Instant::now(),
            store.writer_claim_seq(id).unwrap().unwrap_or(0),
        );
        let (epoch, bmk) = ks.write_key().unwrap();
        let interval = read_session_header_interval(target, ks.account_id, id).unwrap();
        assert!(!interval.is_empty());
        proxy.take_requests();
        let (archive, archive_ref) = prepare_header_archive_upload(
            ks.account_id,
            ks.keyset_id,
            epoch,
            bmk,
            id,
            writer.consume_claim_seq(),
            &engram_core::cloud::token::encode_header_archive(&interval),
        )
        .unwrap();
        let plan = session::state::plan_incremental_fold(
            target,
            ks,
            &body,
            &mut writer,
            store,
            std::slice::from_ref(&archive_ref),
            limits,
            session::state::FoldInput::UploadedTails,
        )
        .unwrap();
        let commit_plaintext = engram_core::commit::SignedSessionCommit::build(
            plan.state.clone(),
            &ed25519_dalek::SigningKey::from_bytes(&ks.device_seed),
        )
        .unwrap()
        .to_plaintext()
        .unwrap();
        assert!(
            commit_plaintext.len() < 16_352,
            "stream cardinality must not expand the commit"
        );
        body.folded_commit = Some(plan.commit_ref.clone());
        body.tails.clear();
        let marker = engram_core::cloud::token::FoldMarker::new(
            archive_ref.clone(),
            vec![archive_ref.clone()],
        )
        .unwrap();
        let token = session::writer::build_fold_token_v3(
            &session::writer::TokenBuildContext {
                account_id: ks.account_id,
                keyset_id: ks.keyset_id,
                key_epoch: epoch,
                bmk,
                predecessor_header_hash: header_hash,
            },
            body,
            &ed25519_dalek::SigningKey::from_bytes(&ks.device_seed),
            Some(&marker),
        )
        .unwrap();
        let mut union = engram_core::cloud::session_gateway::TokenCasRequest::protected_union_for(
            &token.body,
            Some(&marker),
        )
        .unwrap();
        union.extend(
            session::state::commit_roots(&plan.state)
                .iter()
                .map(|r| r.object_id),
        );
        union.push(token.blob.object_id);
        union.sort_unstable();
        union.dedup();
        assert!(union.len() <= 451);
        assert!(marker.cumulative_index.len() <= 62);
        let request = session::writer::token_cas_request(
            status["term"].as_u64().unwrap(),
            old_blob.object_b3(),
            token,
            Some(marker),
            union,
        );
        let token_claim = writer.consume_claim_seq();
        writer.persist_claim_seq(store).unwrap();
        let (saved, fallback) =
            persistable_writer_fold(ks, &plan, Some(&archive), &request, token_claim).unwrap();
        let mut indexes: Vec<_> = plan
            .state
            .closed_super_indexes
            .iter()
            .chain(plan.state.open_super_index.iter())
            .chain(plan.state.open_leaf.iter())
            .map(|r| r.object_id)
            .collect();
        indexes.sort_unstable();
        let mut payload = request.encode_with_index_ids(&indexes).unwrap();
        payload.extend_from_slice(
            &store
                .get_lease_state(id)
                .unwrap()
                .unwrap()
                .ack_through_seq
                .to_le_bytes(),
        );
        let mut journal = read_fold_journal(store, id).unwrap();
        journal.publications.push(FoldPublication {
            plan: saved.clone(),
            cas_payload: payload,
        });
        write_fold_journal(store, id, &journal).unwrap();
        store.put_writer_fold_plan(id, &saved, &fallback).unwrap();
        let result = resume_writer_fold(
            store,
            target,
            ks,
            id,
            &saved,
            crate::ObjectReadCaller::Other,
        );
        if result
            .as_ref()
            .is_err_and(|(code, _)| code == "batch_floor")
        {
            let retry_at = store.writer_schedule(id).unwrap().unwrap().0;
            std::thread::sleep(std::time::Duration::from_millis(
                retry_at.saturating_sub(session_wall_now_ms()) + 1,
            ));
            resume_writer_fold(
                store,
                target,
                ks,
                id,
                &saved,
                crate::ObjectReadCaller::Other,
            )
            .unwrap();
        } else {
            result.unwrap();
        }
        for (_, index) in &plan.indexes {
            for entry in &index.entries {
                if entry.kind == Kind::Slab {
                    protected_slabs.insert(hex16(&entry.obj.object_id));
                }
            }
        }
        if let Some(r) = &plan.state.open_slab {
            protected_slabs.insert(hex16(&r.object_id));
        }
        transfer(
            &proxy.take_requests(),
            ks,
            &plan,
            protected_slabs,
            limits.tail_byte_budget,
            allowed_downloads,
        );
        settle_now(state, target, ks, id, saved.token_seq);
        store
            .put_session_root(&engram_store::SessionRootRow {
                session_ref: id,
                token_seq: saved.token_seq,
                last_verified_token_hash: read_current_session_token(
                    target,
                    ks,
                    id,
                    crate::ObjectReadCaller::Other,
                )
                .unwrap()
                .unwrap()
                .1
                .body
                .plaintext_hash()
                .unwrap(),
            })
            .unwrap();
        let status = target.session_status(ks.account_id, id).unwrap();
        assert!(status["cumulativeArchiveIndex"].as_array().unwrap().len() <= 62);
        // Reopen the published archive after the attempt's confirmation.
        // Exact preservation of the previous interval, plus verification of
        // each signed link, proves ancestry inductively after every fold
        // without repeatedly downloading the entire growing archive graph.
        // The final takeover independently walks that graph end to end.
        let archive_bytes = session::state::read_reference(
            target,
            ks,
            &archive_ref,
            engram_core::envelope::ObjectType::TokenHeaderArchive,
            crate::ObjectReadCaller::Other,
        )
        .unwrap();
        let archived = engram_core::cloud::token::decode_header_archive(&archive_bytes).unwrap();
        assert_eq!(
            archived, interval,
            "the published archive must retain every previous signed header"
        );
        for encoded in archived {
            let header = engram_core::cloud::token::AncestryHeader::decode(&encoded).unwrap();
            assert!(ks
                .roster_devices
                .iter()
                .any(|(key, _)| ed25519_dalek::VerifyingKey::from_bytes(key)
                    .is_ok_and(|key| header.verify(&key))));
        }
        assert_eq!(
            verified_session_headers(
                target,
                ks,
                id,
                &status,
                Some(saved.token_header_hash),
                crate::ObjectReadCaller::Other
            )
            .unwrap()
            .len(),
            1
        );
        plan
    }

    pub(crate) fn second_device(
        worker: &engram_worker_harness::WorkerHarness,
        state: &EngramState,
    ) -> keystore::Keystore {
        add_device_with_seed(worker, state, [0xB7; 32])
    }

    pub(crate) fn add_device_with_seed(
        worker: &engram_worker_harness::WorkerHarness,
        state: &EngramState,
        seed: [u8; 32],
    ) -> keystore::Keystore {
        use engram_worker_harness::V2Credential;
        let ks = state.enrollment().unwrap();
        let first = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed);
        let second = ed25519_dalek::SigningKey::from_bytes(&seed);
        let holder = engram_core::cloud::sync::device_pseudonym(&second.verifying_key().to_bytes());
        let mut client = worker.client_for_account(ks.account_id).unwrap();
        client
            .mint_worker_token(
                ks.account_id,
                &first,
                ks.control_head,
                ks.account_generation,
            )
            .unwrap();
        let record = engram_core::control::sign_record(
            ks.control_head,
            ks.control_seq + 1,
            &first,
            engram_core::control::RecordBody::RosterAdd {
                new_pubkey: second.verifying_key().to_bytes(),
                device_pseudonym: holder,
                ts: session_wall_now_ms(),
            },
        );
        let head = engram_core::control::record_hash(&record);
        let mut roster = ks.roster_devices.clone();
        if !roster
            .iter()
            .any(|(_, device)| *device == ks.device_pseudonym)
        {
            roster.push((first.verifying_key().to_bytes(), ks.device_pseudonym));
        }
        roster.push((second.verifying_key().to_bytes(), holder));
        let devices: Vec<_> = roster.iter().map(|(_, device)| *device).collect();
        let reply = client.post_v2(ks.account_id, "roster", &json!({"operation": "control_head_cas", "expected_head": ks.control_head,
                "new_head": head, "seq": ks.control_seq + 1, "record": engram_core::control::record_to_bytes(&record),
                 "devices": devices}), V2Credential::WorkerToken).unwrap();
        assert_eq!(reply.status, 200, "{}", reply.text());
        state
            .keystore
            .as_ref()
            .unwrap()
            .advance_control_root_with_roster(head, ks.control_seq + 1, roster.clone())
            .unwrap();
        let mut other = ks;
        other.device_seed = second.to_bytes();
        other.device_pseudonym = holder;
        other.control_head = head;
        other.control_seq += 1;
        other.roster_devices = roster;
        other
    }

    fn stored_set(
        db: &rusqlite::Connection,
        owner: engram_core::cloud::v3::idset::OwnerKey,
    ) -> Vec<[u8; 16]> {
        let mut query = db
            .prepare("SELECT bytes FROM v3_set_chunks WHERE owner_key=?1 ORDER BY chunk")
            .unwrap();
        let chunks: Vec<Vec<u8>> = query
            .query_map([owner.encode().as_slice()], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        let digest = chunks[0][76..92].try_into().unwrap();
        engram_core::cloud::v3::idset::read(owner, 0, chunks.len() as u32, digest, |chunk| {
            chunks.get(chunk as usize).cloned()
        })
        .unwrap()
    }

    pub(crate) fn stored_closure(db: &rusqlite::Connection, id: [u8; 16]) -> BTreeSet<[u8; 16]> {
        use engram_core::cloud::v3::{
            closure::{self, Index, IndexKind},
            idset::{self, OwnerKey},
        };
        use rusqlite::OptionalExtension;
        let (token, version, digest): (Vec<u8>, u32, Vec<u8>) = db.query_row("SELECT token_object_id,set_version,closure_digest FROM v3_containers WHERE session_ref=?1", [id.as_slice()], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).unwrap();
        let roots = stored_set(db, OwnerKey::container(id, version));
        let closure = closure::closure(id, &roots, token.try_into().unwrap(), |index| {
            let meta: Option<(Vec<u8>, u8, bool)> = db
                .query_row(
                    "SELECT session_ref,kind,finalized FROM v3_index_sets WHERE index_id=?1",
                    [index.as_slice()],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()
                .unwrap();
            meta.map(|(session, kind, finalized)| Index {
                session_ref: session.try_into().unwrap(),
                kind: if kind == 0 {
                    IndexKind::Leaf
                } else {
                    assert_eq!(kind, 1);
                    IndexKind::Super
                },
                finalized,
                members: stored_set(db, OwnerKey::index(*index)),
            })
        })
        .unwrap();
        assert_eq!(
            idset::content_digest(&closure).as_slice(),
            digest.as_slice(),
            "stored closure matches the committed digest"
        );
        closure.into_iter().collect()
    }

    fn assert_memberships(
        worker: &engram_worker_harness::WorkerHarness,
        ks: &keystore::Keystore,
        plan: &IncrementalFoldPlan,
        children: &mut BTreeSet<[u8; 16]>,
    ) {
        let (db, _) =
            engram_worker_harness::open_account_do(worker.persist_dir(), ks.account_id).unwrap();
        for (reference, index) in &plan.indexes {
            let (finalized, count): (bool, i64) = db
                .query_row(
                    "SELECT finalized,expected_count FROM v3_index_sets WHERE index_id=?1",
                    [reference.object_id.as_slice()],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .unwrap();
            assert!(finalized);
            assert_eq!(count, i64::try_from(index.entries.len()).unwrap());
            let mut expected: Vec<_> = index.entries.iter().map(|e| e.obj.object_id).collect();
            expected.sort_unstable();
            assert_eq!(
                stored_set(
                    &db,
                    engram_core::cloud::v3::idset::OwnerKey::index(reference.object_id)
                ),
                expected
            );
            if index.level == Level::Leaf {
                children.extend(expected);
            }
        }
        let mut query = db.prepare("SELECT session_ref FROM v3_containers").unwrap();
        let sessions: Vec<Vec<u8>> = query
            .query_map([], |r| r.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        let protected: BTreeSet<_> = sessions
            .into_iter()
            .flat_map(|id| stored_closure(&db, id.try_into().unwrap()))
            .collect();
        for id in children.iter() {
            assert!(
                protected.contains(id),
                "lost indexed child protection: {}",
                hex16(id)
            );
        }
    }

    fn replay(
        target: &cloud::CloudTarget,
        ks: &keystore::Keystore,
        id: [u8; 16],
    ) -> Vec<session::records::Record> {
        let (_, token) = read_current_session_token(target, ks, id, crate::ObjectReadCaller::Other)
            .unwrap()
            .unwrap();
        session::state::read_records(target, ks, &token.body, crate::ObjectReadCaller::Other)
            .unwrap()
            .0
    }

    fn seed_object(
        state: &EngramState,
        ks: &keystore::Keystore,
        id: [u8; 16],
        raw: &[u8],
    ) -> (TailUpload, engram_core::commit::ObjRef) {
        let store = state.store.as_ref().unwrap();
        let seq = store.writer_claim_seq(id).unwrap().unwrap_or(0) + 1;
        store.put_writer_claim_seq(id, seq).unwrap();
        let object_id = blake3::hash(&[id.as_slice(), &seq.to_le_bytes(), b"fixture"].concat())
            .as_bytes()[..16]
            .try_into()
            .unwrap();
        let (epoch, bmk) = ks.write_key().unwrap();
        let wire = engram_core::envelope::seal(
            &bmk,
            &engram_core::envelope::ObjectContext {
                account_id: ks.account_id,
                keyset_id: ks.keyset_id,
                object_id,
                object_type: engram_core::envelope::ObjectType::Slab,
                key_epoch: epoch,
                encoding: engram_core::envelope::Encoding::Raw,
            },
            &[0; 24],
            raw,
        )
        .unwrap();
        let reference = engram_core::commit::ObjRef {
            object_id,
            digest: *blake3::hash(raw).as_bytes(),
            encoding_id: 0,
            key_epoch: epoch,
            raw_len: raw.len() as u64,
            wire_len: wire.len() as u64,
            wire_b3: *blake3::hash(&wire).as_bytes(),
        };
        (
            TailUpload {
                object_id,
                session_ref: id,
                claim_seq: seq,
                first_seq: 0,
                last_seq: 0,
                bytes: wire,
            },
            reference,
        )
    }

    fn checkpoint(
        state: &EngramState,
        target: &cloud::CloudTarget,
        ks: &keystore::Keystore,
        id: [u8; 16],
        commit: engram_core::commit::CommitRef,
        tails: Vec<engram_core::commit::ObjRef>,
        last_seq: u64,
    ) {
        renew(state, target, ks, id);
        let status = target.session_status(ks.account_id, id).unwrap();
        let (blob, token) =
            read_current_session_token(target, ks, id, crate::ObjectReadCaller::Other)
                .unwrap()
                .unwrap();
        let mut body = token.body;
        body.predecessor_token_hash = body.plaintext_hash().unwrap();
        body.token_seq += 1;
        body.folded_commit = Some(commit.clone());
        body.tails = tails;
        body.last_seq = last_seq;
        let (epoch, bmk) = ks.write_key().unwrap();
        let built = session::writer::build_fold_token_v3(
            &session::writer::TokenBuildContext {
                account_id: ks.account_id,
                keyset_id: ks.keyset_id,
                key_epoch: epoch,
                bmk,
                predecessor_header_hash: hex_to_32(status["currentHeaderHash"].as_str().unwrap())
                    .unwrap(),
            },
            body,
            &ed25519_dalek::SigningKey::from_bytes(&ks.device_seed),
            None,
        )
        .unwrap();
        let commit_state =
            session::state::read_commit(target, ks, &commit, crate::ObjectReadCaller::Other)
                .unwrap();
        let mut union = engram_core::cloud::session_gateway::TokenCasRequest::protected_union_for(
            &built.body,
            None,
        )
        .unwrap();
        union.extend(
            session::state::commit_roots(&commit_state)
                .iter()
                .map(|r| r.object_id),
        );
        union.push(built.blob.object_id);
        union.sort_unstable();
        union.dedup();
        let request = session::writer::token_cas_request(
            status["term"].as_u64().unwrap(),
            blob.object_b3(),
            built,
            None,
            union,
        );
        let store = state.store.as_ref().unwrap();
        let seq = store.writer_claim_seq(id).unwrap().unwrap() + 1;
        store.put_writer_claim_seq(id, seq).unwrap();
        use session::writer::TokenCasPublisher;
        let mut publisher = session::lease_driver::CloudTokenCasPublisher {
            object_read_caller: crate::ObjectReadCaller::Other,
            keystore: ks,
            token_claim_seq: seq,
            store,
            target: target.clone(),
            account_id: ks.account_id,
            session_ref: id,
            account_generation: ks.account_generation,
        };
        publisher.cas(request).unwrap();
        settle_now(
            state,
            target,
            ks,
            id,
            status["tokenSeq"].as_u64().unwrap() + 1,
        );
    }

    fn seed_layout(
        state: &EngramState,
        target: &cloud::CloudTarget,
        ks: &keystore::Keystore,
        id: [u8; 16],
        leaf_children: usize,
        super_leaves: usize,
        open: Option<&session::records::Record>,
    ) -> engram_core::commit::CommitRef {
        use engram_core::commit::{
            CommitRef, SessionCommit, SessionIndex, SessionIndexEntry, SignedSessionCommit,
        };
        let mut uploads = Vec::new();
        let mut indexes = Vec::new();
        let mut entries = Vec::new();
        for _ in 0..leaf_children {
            // Empty record streams make a large valid metadata layout
            // inexpensive. Each immutable child has a real, distinct claim.
            let (upload, obj) = seed_object(state, ks, id, &[]);
            uploads.push(upload);
            entries.push(SessionIndexEntry {
                kind: Kind::Slab,
                obj,
            });
        }
        let leaf = SessionIndex {
            level: Level::Leaf,
            entries,
        };
        let (upload, leaf_ref) = seed_object(state, ks, id, &leaf.encode().unwrap());
        uploads.push(upload);
        indexes.push((leaf_ref.clone(), leaf));
        let mut leaves = Vec::new();
        for _ in 0..super_leaves {
            let leaf = SessionIndex {
                level: Level::Leaf,
                entries: vec![],
            };
            let (upload, obj) = seed_object(state, ks, id, &leaf.encode().unwrap());
            uploads.push(upload);
            indexes.push((obj.clone(), leaf));
            leaves.push(SessionIndexEntry {
                kind: Kind::LeafIndex,
                obj,
            });
        }
        let super_index = SessionIndex {
            level: Level::Super,
            entries: leaves,
        };
        let super_ref = if super_leaves == 0 {
            None
        } else {
            let (upload, obj) = seed_object(state, ks, id, &super_index.encode().unwrap());
            uploads.push(upload);
            indexes.push((obj.clone(), super_index));
            Some(obj)
        };
        let open_slab = open.map(|r| {
            let (mut upload, obj) =
                seed_object(state, ks, id, &session::records::encode(r).unwrap());
            upload.first_seq = 1;
            upload.last_seq = 1;
            uploads.push(upload);
            obj
        });
        let signed = SignedSessionCommit::build(
            SessionCommit {
                folded_seq: u64::from(open.is_some()),
                retention_floor: 1,
                closed_super_indexes: vec![],
                open_super_index: super_ref,
                open_leaf: Some(leaf_ref),
                open_slab,
            },
            &ed25519_dalek::SigningKey::from_bytes(&ks.device_seed),
        )
        .unwrap();
        let (upload, obj) = seed_object(state, ks, id, &signed.to_plaintext().unwrap());
        uploads.push(upload);
        for chunk in uploads.chunks(100) {
            renew(state, target, ks, id);
            target
                .put_session_fold_batch(ks.account_id, ks.account_generation, chunk)
                .unwrap();
        }
        for (at, (r, i)) in indexes.iter().enumerate() {
            if at % 30 == 0 {
                renew(state, target, ks, id);
            }
            target
                .publish_session_index(ks, id, r.object_id, i)
                .unwrap();
        }
        let reference = CommitRef {
            object_id: obj.object_id,
            commit_hash: signed.commit_hash().unwrap(),
            key_epoch: obj.key_epoch,
            encoding_id: obj.encoding_id,
        };
        checkpoint(
            state,
            target,
            ks,
            id,
            reference.clone(),
            vec![],
            u64::from(open.is_some()),
        );
        reference
    }

    #[test]
    fn backlog_257_slabs_stops_at_256_tails_drains_successive_folds_and_handoff_real_worker() {
        let _kdf_slot = crate::test_support::kdf();
        let _serial = SESSION_FIX_TESTS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let id = *b"fold-backlog257!";
        let Some((worker, path, state, target, params)) = session_fix_worker(id) else {
            return;
        };
        session_fix_acquire(&state, &target, id);
        session_fix_pub(&state, id, engram_store::LeasePubOk::Ok);
        let ks = state.enrollment().unwrap();
        state.drive_session_writer(&target, &ks, id, true).unwrap();
        let proxy = RecordingProxy::start(target.base_url.clone()).unwrap();
        let target = cloud::CloudTarget::new(proxy.url(), target.jwt.clone(), None);
        target.ensure_worker_token(&ks).unwrap();
        let mut expected = Vec::new();
        let overhead = session::records::encode(&session::records::Record {
            stream: "host".into(),
            offset: 0,
            bytes: vec![],
        })
        .unwrap()
        .len();
        // One more record than the 256-tail token cap forces a second
        // upload/fold round; every encoded record fills one 512-byte slab.
        for at in 0..257 {
            expected.push(append(&state, id, "host", vec![at as u8; 512 - overhead]));
        }
        let store = state.store.as_ref().unwrap();
        assert_eq!(store.session_wal_watermark(id).unwrap(), 257);
        let (epoch, bmk) = ks.write_key().unwrap();
        let mut rounds = 0;
        let mut slabs = BTreeSet::new();
        let mut children = BTreeSet::new();
        for expected_count in [256, 1] {
            renew(&state, &target, &ks, id);
            let (_, token) =
                read_current_session_token(&target, &ks, id, crate::ObjectReadCaller::Other)
                    .unwrap()
                    .unwrap();
            let mut writer = WriterLoop::new_with_fold_state(
                id,
                StoreWalSource::new(store, id),
                session::lease_driver::CycleTailUploader {
                    inner: session::lease_driver::CloudTailUploader {
                        target: target.clone(),
                        account_id: ks.account_id,
                        account_generation: ks.account_generation,
                        keyset_id: ks.keyset_id,
                        key_epoch: epoch,
                        bmk,
                    },
                },
                std::time::Instant::now(),
                store.writer_claim_seq(id).unwrap().unwrap(),
                token.body.last_seq,
                session::writer::PersistedFoldState {
                    barrier_count: 0,
                    tail_bytes: 0,
                    last_fold_unix_ms: session_wall_now_ms(),
                },
                512,
            );
            writer
                .begin_lease_term(store, token.body.last_seq, token.body.tails.len())
                .unwrap();
            writer.barrier().unwrap();
            proxy.take_requests();
            assert_eq!(
                writer
                    .upload_after_barrier(store, std::time::Instant::now())
                    .unwrap(),
                expected_count
            );
            assert_eq!(writer.durable_watermark(), 257);
            let completed = writer.take_completed_uploads();
            assert_eq!(completed.len(), expected_count);
            let through = completed.last().unwrap().last_seq;
            let mut body = token.body.clone();
            writer.extend_checkpoint(&mut body, &completed, epoch);
            assert!(body.tails.len() <= 256);
            // Claim the prepared tails together, as the checkpoint writer does.
            // One claim batch per tail would exhaust the open-batch limit before CAS.
            upload_prepared_tails_v3(store, &target, &ks, id, token.body.last_seq).unwrap();
            let claims = proxy.take_requests();
            let batches: Vec<_> = claims
                .iter()
                .filter_map(|r| r.json_body.as_ref())
                .filter(|b| b["operation"] == "v3.session_claim_batch")
                .collect();
            assert_eq!(batches.len(), 1, "all tails share one claim batch");
            assert_eq!(
                batches[0]["claims"].as_array().unwrap().len(),
                expected_count
            );
            checkpoint(
                &state,
                &target,
                &ks,
                id,
                token.body.folded_commit.unwrap(),
                body.tails,
                through,
            );
            let plan = fold(
                &state,
                &target,
                &ks,
                id,
                FoldLimits {
                    tail_byte_budget: 512,
                    ..FoldLimits::production()
                },
                &proxy,
                &mut slabs,
            );
            assert_eq!(plan.state.folded_seq, through);
            assert!(
                plan.indexes
                    .iter()
                    .flat_map(|(_, i)| &i.entries)
                    .filter(|e| e.kind == Kind::Slab
                        && plan.uploads.iter().any(|u| u.object_id == e.obj.object_id))
                    .count()
                    <= 257
            );
            assert_memberships(&worker, &ks, &plan, &mut children);
            rounds += 1;
        }
        assert_eq!(rounds, 2);
        assert_eq!(
            store
                .writer_fold_watermarks(id)
                .unwrap()
                .unwrap()
                .covered_through,
            257
        );
        assert_eq!(
            state.session_handoff(&params).unwrap()["leaseState"],
            "inactive"
        );
        assert_eq!(replay(&target, &ks, id), expected);
        close_state_and_remove_dir(state, &path);
    }

    #[test]
    fn empty_wal_second_device_fallback_fetches_only_open_slab_and_tails_real_worker() {
        let _kdf_slot = crate::test_support::kdf();
        let _serial = SESSION_FIX_TESTS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let id = *b"fold-fallback!!!";
        let Some((worker, path, state, target, params)) = session_fix_worker(id) else {
            return;
        };
        session_fix_acquire(&state, &target, id);
        session_fix_pub(&state, id, engram_store::LeasePubOk::Ok);
        let ks = state.enrollment().unwrap();
        state.drive_session_writer(&target, &ks, id, true).unwrap();
        let proxy = RecordingProxy::start(target.base_url.clone()).unwrap();
        let target = cloud::CloudTarget::new(proxy.url(), target.jwt.clone(), None);
        target.ensure_worker_token(&ks).unwrap();
        let limits = FoldLimits {
            tail_byte_budget: 512,
            ..FoldLimits::production()
        };
        let mut expected = Vec::new();
        let mut slabs = BTreeSet::new();
        // Two 321-byte encoded records exceed the 512-byte slab budget,
        // leaving one closed slab that fallback must not download.
        for _ in 0..2 {
            expected.push(append(&state, id, "host", vec![0xA5; 300]));
        }
        let plan = fold(&state, &target, &ks, id, limits, &proxy, &mut slabs);
        assert_eq!(
            plan.indexes
                .iter()
                .flat_map(|(_, index)| &index.entries)
                .filter(|entry| entry.kind == Kind::Slab)
                .count(),
            1,
            "fallback requires a closed slab to exclude"
        );
        assert!(plan.state.open_slab.is_some());
        for _ in 0..2 {
            expected.push(append(&state, id, "host", vec![0xB7; 20]));
            state.drive_session_writer(&target, &ks, id, false).unwrap();
        }
        let (_, token) =
            read_current_session_token(&target, &ks, id, crate::ObjectReadCaller::Other)
                .unwrap()
                .unwrap();
        assert_eq!(token.body.tails.len(), 2);
        let allowed: BTreeSet<_> = token
            .body
            .tails
            .iter()
            .chain(plan.state.open_slab.iter())
            .map(|r| hex16(&r.object_id))
            .collect();
        slabs.extend(allowed.iter().cloned());
        let other_ks = second_device(&worker, &state);
        let (other_path, other) = ceremony_test_state();
        other
            .keystore
            .as_ref()
            .unwrap()
            .store_recovered(&other_ks)
            .unwrap();
        other.session_register(&params).unwrap();
        let other_target = cloud::CloudTarget::new(proxy.url(), target.jwt.clone(), None);
        other_target.ensure_worker_token(&other_ks).unwrap();
        let transport = session::lease_driver::CloudLeaseTransport {
            target: other_target.clone(),
            account_id: other_ks.account_id,
            session_ref: id,
            holder: other_ks.device_pseudonym,
        };
        session::lease_driver::LeaseDriver::load(other.store.as_ref().unwrap(), id, transport)
            .unwrap()
            .acquire(true)
            .unwrap();
        other
            .complete_takeover_verify(&other_target, &other_ks, id)
            .unwrap();
        session_fix_pub(&other, id, engram_store::LeasePubOk::Ok);
        // A device may have verified the cloud head without retaining any
        // payload cache. Remove only this fixture's local WAL; keep the
        // verified coverage and imported producer offsets.
        let db = rusqlite::Connection::open(other_path.join("store.db")).unwrap();
        db.execute(
            &format!(
                "DELETE FROM {records} WHERE session_ref=?1",
                records = engram_store::test_history_tables().records
            ),
            rusqlite::params![id.as_slice()],
        )
        .unwrap();
        assert!(other
            .store
            .as_ref()
            .unwrap()
            .read_session_wal(id, 1, 4)
            .is_err());
        fold_with_downloads(
            &other,
            &other_target,
            &other_ks,
            id,
            limits,
            &proxy,
            &mut slabs,
            &allowed,
        );
        assert_eq!(replay(&other_target, &other_ks, id), expected);
        drop(db);
        close_state_and_remove_dir(other, &other_path);
        close_state_and_remove_dir(state, &path);
    }

    #[test]
    #[ignore = "scale proof: production 448-child leaf/super indexes, 64 ancestry headers and maximum 256-tail input"]
    fn full_open_leaf_and_maximum_input_metadata_and_control_worst_cases_real_worker() {
        full_leaf_and_input_metadata_and_control(FoldLimits::production(), 64, 256);
    }

    #[test]
    fn small_full_leaf_and_input_metadata_and_control_real_worker() {
        // Three children plus an archive exactly fill a four-child leaf.
        // A full leaf and three-child super then roll over with an open
        // slab plus three tails, filling both replacement indexes exactly.
        full_leaf_and_input_metadata_and_control(
            FoldLimits {
                tail_byte_budget: 3 * 1024 * 1024,
                fanout: 4,
                slots: 1,
            },
            4,
            3,
        );
    }

    fn full_leaf_and_input_metadata_and_control(
        limits: FoldLimits,
        headers: usize,
        tail_count: u64,
    ) {
        let _kdf_slot = crate::test_support::kdf();
        let _serial = SESSION_FIX_TESTS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let id = *b"fold-worst-cases";
        let Some((worker, path, state, target, _params)) = session_fix_worker(id) else {
            return;
        };
        session_fix_acquire(&state, &target, id);
        session_fix_pub(&state, id, engram_store::LeasePubOk::Ok);
        let ks = state.enrollment().unwrap();
        state.drive_session_writer(&target, &ks, id, true).unwrap();
        let proxy = RecordingProxy::start(target.base_url.clone()).unwrap();
        let target = cloud::CloudTarget::new(proxy.url(), target.jwt.clone(), None);
        target.ensure_worker_token(&ks).unwrap();
        let full_leaf_commit = seed_layout(&state, &target, &ks, id, limits.fanout - 1, 0, None);
        let interval_count = read_session_header_interval(&target, ks.account_id, id)
            .unwrap()
            .len();
        for _ in interval_count..headers {
            checkpoint(
                &state,
                &target,
                &ks,
                id,
                full_leaf_commit.clone(),
                vec![],
                0,
            );
        }
        assert_eq!(
            read_session_header_interval(&target, ks.account_id, id)
                .unwrap()
                .len(),
            headers
        );
        let mut slabs = BTreeSet::new();
        let full = fold(&state, &target, &ks, id, limits, &proxy, &mut slabs);
        assert_eq!(full.indexes.len(), 1);
        assert_eq!(full.indexes[0].1.entries.len(), limits.fanout);
        // The next synthetic layout replaces all commit children. Use a
        // fresh bound container rather than deleting the first layout's
        // archived ancestry while keeping its signed predecessor chain.
        let id = *b"fold-worst-next!";
        let params =
            json!({"sessionRef":hex16(&id),"workerUrl":target.base_url,"accountJwt":target.jwt});
        state.session_register(&params).unwrap();
        session_fix_acquire(&state, &target, id);
        session_fix_pub(&state, id, engram_store::LeasePubOk::Ok);
        state.drive_session_writer(&target, &ks, id, true).unwrap();
        let overhead = session::records::encode(&session::records::Record {
            stream: "host".into(),
            offset: 0,
            bytes: vec![],
        })
        .unwrap()
        .len();
        let open = append(&state, id, "host", vec![0; 512 - overhead]);
        let commit = seed_layout(
            &state,
            &target,
            &ks,
            id,
            limits.fanout,
            limits.fanout - 1,
            Some(&open),
        );
        // Fill the preceding interval before adding the tail input.
        // One final checkpoint supplies the last header and all tails;
        // repeatedly attesting those same tails is not part of this fixture.
        let interval_count = read_session_header_interval(&target, ks.account_id, id)
            .unwrap()
            .len();
        for _ in interval_count..headers - 1 {
            checkpoint(&state, &target, &ks, id, commit.clone(), vec![], 1);
        }
        let mut uploads = Vec::new();
        let mut tails = Vec::new();
        let mut expected = vec![open];
        for at in 0..tail_count {
            let record = append(&state, id, "host", vec![at as u8; 512 - overhead]);
            let (mut upload, reference) =
                seed_object(&state, &ks, id, &session::records::encode(&record).unwrap());
            upload.first_seq = at + 2;
            upload.last_seq = at + 2;
            uploads.push(upload);
            tails.push(reference);
            expected.push(record);
        }
        for chunk in uploads.chunks(64) {
            renew(&state, &target, &ks, id);
            target
                .put_session_fold_batch(ks.account_id, ks.account_generation, chunk)
                .unwrap();
        }
        // The final signed header includes every input tail. The preceding
        // checkpoints create no new slab.
        checkpoint(
            &state,
            &target,
            &ks,
            id,
            commit.clone(),
            tails,
            tail_count + 1,
        );
        assert_eq!(
            read_session_header_interval(&target, ks.account_id, id)
                .unwrap()
                .len(),
            headers
        );
        let plan = fold(
            &state,
            &target,
            &ks,
            id,
            FoldLimits {
                tail_byte_budget: 512,
                ..limits
            },
            &proxy,
            &mut slabs,
        );
        assert_eq!(plan.indexes.len(), 2);
        assert!(plan
            .indexes
            .iter()
            .any(|(_, i)| i.level == Level::Leaf && i.entries.len() == tail_count as usize + 1));
        assert!(plan
            .indexes
            .iter()
            .any(|(_, i)| i.level == Level::Super && i.entries.len() == limits.fanout));
        let saved = read_fold_journal(state.store.as_ref().unwrap(), id).unwrap();
        assert!(
            saved.publications.is_empty(),
            "settled plan journal is retired"
        );
        assert_eq!(replay(&target, &ks, id), expected);
        let mut children = BTreeSet::new();
        assert_memberships(&worker, &ks, &plan, &mut children);
        close_state_and_remove_dir(state, &path);
    }

    fn prime_fold_timer(state: &EngramState, id: [u8; 16]) {
        state
            .store
            .as_ref()
            .unwrap()
            .put_writer_fold_state(&engram_store::WriterFoldState {
                session_ref: id,
                barrier_count: 0,
                tail_bytes: 0,
                last_fold_unix_ms: session_wall_now_ms(),
            })
            .unwrap();
    }

    fn measured_production_fold(
        state: &EngramState,
        target: &cloud::CloudTarget,
        ks: &keystore::Keystore,
        id: [u8; 16],
        proxy: &RecordingProxy,
    ) -> IncrementalFoldPlan {
        renew(state, target, ks, id);
        // Publish tails outside the fold-attempt window. Their retained WAL
        // records, not tail readback, must provide the subsequent fold input.
        let store = state.store.as_ref().unwrap();
        let durable = store.session_wal_watermark(id).unwrap();
        for _ in 0..3 {
            state.drive_session_writer(target, ks, id, false).unwrap();
            if let Some((_, token)) =
                read_current_session_token(target, ks, id, crate::ObjectReadCaller::Other).unwrap()
            {
                assert_session_settled(target, ks, id, token.body.token_seq);
                if token.body.last_seq == durable {
                    break;
                }
            }
        }
        assert_eq!(
            read_current_session_token(target, ks, id, crate::ObjectReadCaller::Other)
                .unwrap()
                .unwrap()
                .1
                .body
                .last_seq,
            durable
        );
        let old = read_current_session_token(target, ks, id, crate::ObjectReadCaller::Other)
            .unwrap()
            .and_then(|(_, t)| t.body.folded_commit)
            .map(|r| {
                session::state::read_commit(target, ks, &r, crate::ObjectReadCaller::Other).unwrap()
            });
        proxy.take_requests();
        WRITER_FOLD_CRASH.with(|point| point.set(Some("after_plan")));
        let error = state
            .drive_session_writer(target, ks, id, true)
            .err()
            .expect("native fold plan must be persisted before sending");
        WRITER_FOLD_CRASH.with(|point| point.set(None));
        assert!(error.1.contains("after_plan"), "{error:?}");
        // Native CAS completion immediately retires the journal. Capture
        // the persisted immutable plan before sending, then measure its
        // normal restart path through confirmation.
        let saved = store.pending_writer_fold_plan(id).unwrap().unwrap();
        state.drive_session_writer(target, ks, id, true).unwrap();
        let requests = proxy.take_requests();
        let (_, token) = read_current_session_token(target, ks, id, crate::ObjectReadCaller::Other)
            .unwrap()
            .unwrap();
        let commit_ref = token.body.folded_commit.unwrap();
        let plan = IncrementalFoldPlan {
            previous_folded_seq: saved.covered_through,
            state: session::state::read_commit(
                target,
                ks,
                &commit_ref,
                crate::ObjectReadCaller::Other,
            )
            .unwrap(),
            commit_ref,
            uploads: saved
                .objects
                .iter()
                .map(|o| TailUpload {
                    object_id: o.object_id,
                    session_ref: id,
                    claim_seq: o.claim_seq,
                    first_seq: o.first_seq,
                    last_seq: o.last_seq,
                    bytes: vec![],
                })
                .collect(),
            indexes: fold_plan_indexes(ks, &saved)
                .unwrap()
                .into_iter()
                .map(|(id, index)| {
                    let obj = saved.objects.iter().find(|o| o.object_id == id).unwrap();
                    (
                        engram_core::commit::ObjRef {
                            object_id: id,
                            digest: obj.raw_b3,
                            encoding_id: 0,
                            key_epoch: obj.key_epoch as u32,
                            raw_len: obj.raw_len,
                            wire_len: obj.wire_len,
                            wire_b3: obj.wire_b3,
                        },
                        index,
                    )
                })
                .collect(),
            input_first_seq: saved.retention_floor,
            sparse_sequences: None,
            input_records: vec![],
        };
        let mut slabs: BTreeSet<_> = plan
            .indexes
            .iter()
            .flat_map(|(_, i)| &i.entries)
            .filter(|e| e.kind == Kind::Slab)
            .map(|e| hex16(&e.obj.object_id))
            .collect();
        slabs.extend(plan.state.open_slab.iter().map(|r| hex16(&r.object_id)));
        slabs.extend(
            old.iter()
                .flat_map(|s| &s.open_slab)
                .map(|r| hex16(&r.object_id)),
        );
        transfer(
            &requests,
            ks,
            &plan,
            &slabs,
            session::writer::TAIL_BYTE_BUDGET,
            &BTreeSet::new(),
        );
        plan
    }

    #[test]
    fn near_limit_open_slab_uses_real_sealed_wire_allowance_real_worker() {
        let _kdf_slot = crate::test_support::kdf();
        let _serial = SESSION_FIX_TESTS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let id = *b"fold-open-limit!";
        let Some((_worker, path, state, target, _params)) = session_fix_worker(id) else {
            return;
        };
        session_fix_acquire(&state, &target, id);
        session_fix_pub(&state, id, engram_store::LeasePubOk::Ok);
        let ks = state.enrollment().unwrap();
        prime_fold_timer(&state, id);
        let proxy = RecordingProxy::start(target.base_url.clone()).unwrap();
        let target = cloud::CloudTarget::new(proxy.url(), target.jwt.clone(), None);
        target.ensure_worker_token(&ks).unwrap();
        session::device_lease::alias_fixture(&target, ks.account_id, ks.device_pseudonym);
        let overhead = session::records::encode(&session::records::Record {
            stream: "host".into(),
            offset: 0,
            bytes: vec![],
        })
        .unwrap()
        .len();
        let expected = append(
            &state,
            id,
            "host",
            vec![0xA5; session::writer::TAIL_BYTE_BUDGET - overhead],
        );
        let plan = measured_production_fold(&state, &target, &ks, id, &proxy);
        assert_eq!(
            plan.state.open_slab.as_ref().unwrap().raw_len as usize,
            session::writer::TAIL_BYTE_BUDGET
        );
        assert_eq!(replay(&target, &ks, id), vec![expected]);
        close_state_and_remove_dir(state, &path);
    }

    #[test]
    fn retention_after_cas_crash_keeps_open_records_and_next_fold_downloads_no_slab_real_worker() {
        let _kdf_slot = crate::test_support::kdf();
        let _serial = SESSION_FIX_TESTS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let id = *b"fold-retention!!";
        let Some((_worker, path, mut state, target, _params)) = session_fix_worker(id) else {
            return;
        };
        session_fix_acquire(&state, &target, id);
        session_fix_pub(&state, id, engram_store::LeasePubOk::Ok);
        let ks = state.enrollment().unwrap();
        prime_fold_timer(&state, id);
        let proxy = RecordingProxy::start(target.base_url.clone()).unwrap();
        let target = cloud::CloudTarget::new(proxy.url(), target.jwt.clone(), None);
        target.ensure_worker_token(&ks).unwrap();
        session::device_lease::alias_fixture(&target, ks.account_id, ks.device_pseudonym);
        let mut expected = Vec::new();
        // Two records make retention_floor < last_seq nontrivial while
        // still fitting in one open slab across the crash and restart.
        for at in 0..2 {
            expected.push(append(&state, id, "host", vec![at; 100]));
        }
        state.drive_session_writer(&target, &ks, id, false).unwrap();
        assert!(
            state
                .store
                .as_ref()
                .unwrap()
                .read_session_wal(id, 1, 2)
                .is_ok(),
            "tail upload must retain the WAL"
        );
        WRITER_FOLD_CRASH.with(|p| p.set(Some("after_v3_cas")));
        let error = state
            .drive_session_writer(&target, &ks, id, true)
            .err()
            .expect("injected crash must be reached");
        WRITER_FOLD_CRASH.with(|p| p.set(None));
        assert!(error.1.contains("after_v3_cas"), "{error:?}");
        let pending = state
            .store
            .as_ref()
            .unwrap()
            .pending_writer_fold_plan(id)
            .unwrap()
            .unwrap();
        assert_eq!(pending.last_seq, 2);
        assert!(pending.retention_floor < pending.last_seq);
        state.store.take();
        state.store = Some(
            engram_store::EngramStore::open(&ceremony_test_storage_descriptor(&path)).unwrap(),
        );
        reconcile_pending_fold(state.store.as_ref().unwrap(), &target, &ks, id).unwrap();
        let store = state.store.as_ref().unwrap();
        let marks = store.writer_fold_watermarks(id).unwrap().unwrap();
        assert_eq!(marks.covered_through, 2);
        assert_eq!(marks.retention_floor, pending.retention_floor);
        let retained = session::records::decode(
            &store
                .read_session_wal(id, marks.retention_floor, marks.covered_through)
                .unwrap(),
        )
        .unwrap();
        assert_eq!(retained, expected[(marks.retention_floor - 1) as usize..]);
        expected.push(append(&state, id, "host", vec![9; 100]));
        measured_production_fold(&state, &target, &ks, id, &proxy);
        assert_eq!(replay(&target, &ks, id), expected);
        close_state_and_remove_dir(state, &path);
    }

    #[test]
    fn upload_cursor_restart_uploads_only_new_suffix_with_retained_wal_real_worker() {
        let _kdf_slot = crate::test_support::kdf();
        let _serial = SESSION_FIX_TESTS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let id = *b"fold-upload-curs";
        let Some((_worker, path, mut state, target, _params)) = session_fix_worker(id) else {
            return;
        };
        session_fix_acquire(&state, &target, id);
        session_fix_pub(&state, id, engram_store::LeasePubOk::Ok);
        let ks = state.enrollment().unwrap();
        prime_fold_timer(&state, id);
        let proxy = RecordingProxy::start(target.base_url.clone()).unwrap();
        let target = cloud::CloudTarget::new(proxy.url(), target.jwt.clone(), None);
        target.ensure_worker_token(&ks).unwrap();
        session::device_lease::alias_fixture(&target, ks.account_id, ks.device_pseudonym);
        let mut expected = Vec::new();
        // Keep multiple retained tails so a restarted cursor must skip
        // both old uploads before publishing the one-record suffix.
        for at in 0..2 {
            expected.push(append(&state, id, "host", vec![at; 100]));
            state.drive_session_writer(&target, &ks, id, false).unwrap();
        }
        let (_, token) =
            read_current_session_token(&target, &ks, id, crate::ObjectReadCaller::Other)
                .unwrap()
                .unwrap();
        assert_eq!(token.body.tails.len(), 2);
        assert!(token.body.folded_commit.is_none());
        assert!(state
            .store
            .as_ref()
            .unwrap()
            .read_session_wal(id, 1, 2)
            .is_ok());
        state.store.take();
        state.store = Some(
            engram_store::EngramStore::open(&ceremony_test_storage_descriptor(&path)).unwrap(),
        );
        expected.push(append(&state, id, "host", vec![9; 100]));
        proxy.take_requests();
        state.drive_session_writer(&target, &ks, id, false).unwrap();
        let requests = proxy.take_requests();
        let claims: Vec<_> = requests
            .iter()
            .filter_map(|r| r.json_body.as_ref())
            .filter(|b| b["operation"] == "v3.session_claim_batch")
            .flat_map(|b| b["claims"].as_array().unwrap())
            .collect();
        // One tail claim and one token claim. The tail must cover only seq 3,
        // even though sequences 1..2 are still available in the local WAL.
        let put_ids: BTreeSet<_> = requests
            .iter()
            .filter(|r| r.method == "PUT")
            .map(|r| r.path.trim_start_matches("/o/").to_owned())
            .collect();
        for old in &token.body.tails {
            assert!(
                !put_ids.contains(&hex16(&old.object_id)),
                "retained tails must not upload again"
            );
        }
        let tail: Vec<_> = claims
            .iter()
            .filter(|c| {
                c["object_type"].as_u64() == Some(engram_core::envelope::ObjectType::Slab as u64)
                    && put_ids.contains(c["object_id"].as_str().unwrap())
            })
            .collect();
        assert_eq!(
            tail.iter()
                .map(|c| c["object_id"].as_str().unwrap())
                .collect::<BTreeSet<_>>()
                .len(),
            1
        );
        let (_, committed) =
            read_current_session_token(&target, &ks, id, crate::ObjectReadCaller::Other)
                .unwrap()
                .unwrap();
        assert_eq!(committed.body.last_seq, 3);
        let added = committed
            .body
            .tails
            .iter()
            .find(|r| {
                !token
                    .body
                    .tails
                    .iter()
                    .any(|old| old.object_id == r.object_id)
            })
            .unwrap();
        let raw = session::state::read_reference(
            &target,
            &ks,
            added,
            engram_core::envelope::ObjectType::Slab,
            crate::ObjectReadCaller::Other,
        )
        .unwrap();
        assert_eq!(
            session::records::decode(&raw).unwrap(),
            vec![expected[2].clone()],
            "the new tail contains only the new suffix, not retained WAL records"
        );
        let suffix_id = tail[0]["object_id"].as_str().unwrap();
        assert_eq!(
            requests
                .iter()
                .filter(|r| r.method == "PUT" && r.path == format!("/o/{suffix_id}"))
                .count(),
            1,
            "the tail's finalization re-claim must not upload its payload twice"
        );
        measured_production_fold(&state, &target, &ks, id, &proxy);
        assert_eq!(replay(&target, &ks, id), expected);
        close_state_and_remove_dir(state, &path);
    }

    #[test]
    #[ignore = "scale proof: more than 512 indexed slabs, 512 stream labels and 210 mixed folds across takeover"]
    fn scaled_513_slabs_200_folds_and_512_labels_replay_across_handoff_and_takeover_real_worker() {
        multi_stream_folds_replay_across_handoff_and_takeover(
            FoldLimits {
                tail_byte_budget: 512,
                fanout: 8,
                slots: 128,
            },
            18,
            210,
            512,
            512,
        );
    }

    #[test]
    fn small_fanout_multi_stream_rollover_replays_across_handoff_and_takeover_real_worker() {
        // Nine archive folds close two four-child leaves. Six mixed folds
        // then exceed sixteen indexed slabs and fill a four-child super
        // index, forcing a closed-super slot. Two recurring labels exercise
        // independent producer offsets before and after takeover.
        multi_stream_folds_replay_across_handoff_and_takeover(
            FoldLimits {
                tail_byte_budget: 512,
                fanout: 4,
                slots: 1,
            },
            9,
            6,
            2,
            16,
        );
    }

    fn multi_stream_folds_replay_across_handoff_and_takeover(
        limits: FoldLimits,
        archive_folds: usize,
        mixed_folds: u64,
        labels: u64,
        slab_boundary: usize,
    ) {
        let _kdf_slot = crate::test_support::kdf();
        let _serial = SESSION_FIX_TESTS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let id = *b"fold-scale-0513!";
        let Some((worker, path, state, target, params)) = session_fix_worker(id) else {
            return;
        };
        session_fix_acquire(&state, &target, id);
        session_fix_pub(&state, id, engram_store::LeasePubOk::Ok);
        let ks = state.enrollment().unwrap();
        state.drive_session_writer(&target, &ks, id, true).unwrap();
        let proxy = RecordingProxy::start(target.base_url.clone()).unwrap();
        let target = cloud::CloudTarget::new(proxy.url(), target.jwt.clone(), None);
        target.ensure_worker_token(&ks).unwrap();
        let mut slabs = BTreeSet::new();
        let mut children = BTreeSet::new();
        let mut expected = Vec::new();
        let mut rollover = false;
        for _ in 0..archive_folds {
            let plan = fold(&state, &target, &ks, id, limits, &proxy, &mut slabs);
            assert!(plan.state.open_slab.is_none());
            assert_memberships(&worker, &ks, &plan, &mut children);
        }
        let archive_only_state =
            read_current_session_token(&target, &ks, id, crate::ObjectReadCaller::Other)
                .unwrap()
                .unwrap()
                .1
                .body
                .folded_commit
                .unwrap();
        let archive_only_commit = session::state::read_commit(
            &target,
            &ks,
            &archive_only_state,
            crate::ObjectReadCaller::Other,
        )
        .unwrap();
        assert_eq!(
            session::state::read_index(
                &target,
                &ks,
                archive_only_commit.open_super_index.as_ref().unwrap(),
                Level::Super,
                crate::ObjectReadCaller::Other
            )
            .unwrap()
            .entries
            .len(),
            2,
            "scaled archive-only folds close leaves through the real planner"
        );
        for turn in 0..mixed_folds {
            for lane in 0..3u64 {
                let label =
                    hex32(blake3::hash(&((turn * 3 + lane) % labels).to_le_bytes()).as_bytes());
                expected.push(append(
                    &state,
                    id,
                    &label,
                    [turn.to_le_bytes().to_vec(), vec![lane as u8; 292]].concat(),
                ));
            }
            let plan = fold(&state, &target, &ks, id, limits, &proxy, &mut slabs);
            assert_memberships(&worker, &ks, &plan, &mut children);
            rollover |= !plan.state.closed_super_indexes.is_empty();
        }
        assert!(
            children
                .iter()
                .filter(|id| slabs.contains(&hex16(id)))
                .count()
                > slab_boundary,
            "indexed full slab ids, not record or replaced-open-slab count"
        );
        assert!(rollover, "super slot rollover must execute");
        assert!(
            expected
                .iter()
                .map(|r| &r.stream)
                .collect::<BTreeSet<_>>()
                .len()
                >= labels as usize
        );
        assert_eq!(replay(&target, &ks, id), expected);
        assert_eq!(
            state.session_handoff(&params).unwrap()["leaseState"],
            "inactive"
        );
        let status = target.session_status(ks.account_id, id).unwrap();
        assert!(
            verified_session_headers(
                &target,
                &ks,
                id,
                &status,
                None,
                crate::ObjectReadCaller::Other
            )
            .unwrap()
            .len()
                > mixed_folds as usize
        );
        // A fresh WAL exercises takeover decoding and imports every exact
        // per-stream offset, rather than relying on the original store.
        let other_ks = second_device(&worker, &state);
        let (other_path, other) = ceremony_test_state();
        other
            .keystore
            .as_ref()
            .unwrap()
            .store_recovered(&other_ks)
            .unwrap();
        let other_target =
            cloud::CloudTarget::new(target.base_url.clone(), target.jwt.clone(), None);
        other.session_register(&params).unwrap();
        session_fix_acquire(&other, &other_target, id);
        assert_ne!(ks.device_pseudonym, other_ks.device_pseudonym);
        assert_eq!(replay(&other_target, &other_ks, id), expected);
        let mut offsets = std::collections::BTreeMap::new();
        for record in &expected {
            let offset = offsets.entry(record.stream.clone()).or_insert(0u64);
            assert_eq!(
                record.offset, *offset,
                "producer offset advances exactly across folds"
            );
            *offset += record.bytes.len() as u64;
        }
        assert_eq!(
            other
                .store
                .as_ref()
                .unwrap()
                .session_stream_offsets(id)
                .unwrap(),
            offsets
        );
        close_state_and_remove_dir(other, &other_path);
        close_state_and_remove_dir(state, &path);
    }

    #[test]
    #[ignore = "scale proof: 1025 archive folds at production fanout 448, then 110 mixed folds and full history replay"]
    fn archive_only_1025_folds_close_two_full_fanout_leaves_then_mixed_rollover_real_worker() {
        archive_then_mixed_folds(FoldLimits::production(), 1025, 110);
    }

    #[test]
    fn archive_only_two_full_leaves_then_mixed_rollover_real_worker() {
        // At fanout four, folds five and nine close exactly two leaves.
        // Two three-record mixed folds fill and then cross the next leaf,
        // proving archives and slabs share the same child budget.
        archive_then_mixed_folds(
            FoldLimits {
                tail_byte_budget: 3 * 1024 * 1024,
                fanout: 4,
                slots: 1,
            },
            9,
            2,
        );
    }

    fn archive_then_mixed_folds(limits: FoldLimits, archive_folds: usize, mixed_folds: usize) {
        let _kdf_slot = crate::test_support::kdf();
        let _serial = SESSION_FIX_TESTS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let id = *b"fold-archive1025";
        let Some((worker, path, state, target, params)) = session_fix_worker(id) else {
            return;
        };
        session_fix_acquire(&state, &target, id);
        session_fix_pub(&state, id, engram_store::LeasePubOk::Ok);
        let ks = state.enrollment().unwrap();
        state.drive_session_writer(&target, &ks, id, true).unwrap();
        let proxy = RecordingProxy::start(target.base_url.clone()).unwrap();
        let target = cloud::CloudTarget::new(proxy.url(), target.jwt.clone(), None);
        target.ensure_worker_token(&ks).unwrap();
        let mut slabs = BTreeSet::new();
        let mut children = BTreeSet::new();
        let mut closed = 0;
        for _ in 0..archive_folds {
            let plan = fold(&state, &target, &ks, id, limits, &proxy, &mut slabs);
            assert_memberships(&worker, &ks, &plan, &mut children);
            assert!(plan.state.open_slab.is_none());
            assert!(plan
                .indexes
                .iter()
                .all(|(_, i)| i.entries.iter().all(|e| e.kind != Kind::Slab)));
            if plan.indexes.len() == 2 {
                closed += 1;
            }
        }
        assert_eq!(closed, 2);
        // Keep the same fanout while reducing the slab budget so archives
        // and slabs jointly close the next leaf.
        let limits = FoldLimits {
            tail_byte_budget: 128,
            ..limits
        };
        let mut expected = Vec::new();
        let mut mixed_closed = false;
        for _ in 0..mixed_folds {
            for _ in 0..3 {
                expected.push(append(&state, id, "host", vec![0xA5; 80]));
            }
            let plan = fold(&state, &target, &ks, id, limits, &proxy, &mut slabs);
            assert_memberships(&worker, &ks, &plan, &mut children);
            mixed_closed |= plan.indexes.len() == 2;
        }
        assert!(mixed_closed);
        assert_eq!(replay(&target, &ks, id), expected);
        assert_eq!(
            state.session_handoff(&params).unwrap()["leaseState"],
            "inactive"
        );
        let status = target.session_status(ks.account_id, id).unwrap();
        assert!(
            verified_session_headers(
                &target,
                &ks,
                id,
                &status,
                None,
                crate::ObjectReadCaller::Other
            )
            .unwrap()
            .len()
                > archive_folds + mixed_folds
        );
        close_state_and_remove_dir(state, &path);
    }
}
