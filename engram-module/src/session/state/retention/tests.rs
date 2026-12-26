use super::*;
use crate::cloud::object_test_server::Server;
use crate::session::records::{encode, Record};
use crate::session::state::tests::{body, keystore, store, NoUpload};
use crate::session::writer::StoreWalSource;

struct Fixture {
    server: Server,
    ks: Keystore,
    store: engram_store::EngramStore,
    _dir: crate::session::TestDirectory,
    body: engram_core::cloud::token::TokenBody,
    id: u64,
}

fn record(stream: &str, offset: u64, bytes: &[u8]) -> Record {
    Record {
        stream: stream.into(),
        offset,
        bytes: bytes.to_vec(),
    }
}

impl Fixture {
    fn new() -> Self {
        let (dir, store) = store();
        Self {
            server: Server::new(),
            ks: keystore(),
            store,
            _dir: dir,
            body: body(),
            id: 0,
        }
    }
    fn object(&mut self, raw: &[u8], kind: ObjectType) -> ObjRef {
        self.id += 1;
        let mut id = [71; 16];
        id[..8].copy_from_slice(&self.id.to_le_bytes());
        let context = ObjectContext {
            account_id: self.ks.account_id,
            keyset_id: self.ks.keyset_id,
            object_id: id,
            object_type: kind,
            key_epoch: 0,
            encoding: Encoding::Raw,
        };
        let wire = envelope::seal(&[9; 32], &context, &[self.id as u8; 24], raw).unwrap();
        self.server
            .objects
            .lock()
            .unwrap()
            .insert(path(&id), wire.clone());
        ObjRef {
            object_id: id,
            digest: *blake3::hash(raw).as_bytes(),
            encoding_id: 0,
            key_epoch: 0,
            raw_len: raw.len() as u64,
            wire_len: wire.len() as u64,
            wire_b3: *blake3::hash(&wire).as_bytes(),
        }
    }
    fn slab(
        &mut self,
        records: &[Record],
        first: Option<u64>,
        streams: &[SessionStream],
    ) -> SessionIndexEntryV2 {
        let raw = records
            .iter()
            .flat_map(|r| encode(r).unwrap())
            .collect::<Vec<_>>();
        SessionIndexEntryV2 {
            kind: ChildKind::Slab,
            obj: self.object(&raw, ObjectType::Slab),
            summary: first.map(|first| summarize(records, first, streams).unwrap()),
        }
    }
    fn leaf(&mut self, entries: Vec<SessionIndexEntryV2>, legacy: bool) -> ObjRef {
        let index = SessionIndexV2 {
            level: Level::Leaf,
            entries,
        };
        let raw = if legacy {
            membership(&index).encode().unwrap()
        } else {
            index.encode(3).unwrap()
        };
        self.object(&raw, ObjectType::Slab)
    }
    fn super_index(&mut self, leaves: Vec<ObjRef>) -> ObjRef {
        let index = SessionIndex {
            level: Level::Super,
            entries: leaves
                .into_iter()
                .map(|obj| SessionIndexEntry {
                    kind: ChildKind::LeafIndex,
                    obj,
                })
                .collect(),
        };
        self.object(&index.encode().unwrap(), ObjectType::Slab)
    }
    fn install(&mut self, state: &SessionCommitV2) {
        let signed = SignedSessionCommitV2::build(
            state.clone(),
            &ed25519_dalek::SigningKey::from_bytes(&self.ks.device_seed),
            3,
        )
        .unwrap();
        let obj = self.object(&signed.to_plaintext(3).unwrap(), ObjectType::Slab);
        self.body.folded_commit = Some(CommitRef {
            object_id: obj.object_id,
            commit_hash: signed.commit_hash().unwrap(),
            key_epoch: 0,
            encoding_id: 0,
        });
        self.body.last_seq = state.history.folded_seq;
    }
    fn writer(&self) -> WriterLoop<StoreWalSource<'_>, NoUpload> {
        WriterLoop::new_with_claim_seq(
            self.body.session_ref,
            StoreWalSource::new(&self.store, self.body.session_ref),
            NoUpload,
            std::time::Instant::now(),
            self.store
                .writer_claim_seq(self.body.session_ref)
                .unwrap()
                .unwrap_or(0),
        )
    }
    fn step(&self, request: &CompactionRequest, budget: u64) -> Option<CompactionStep> {
        plan_step(
            &self.server.target,
            &self.ks,
            &self.body,
            &mut self.writer(),
            &self.store,
            request,
            budget,
        )
        .unwrap()
    }
    fn land(&mut self, step: &CompactionStep) {
        for upload in &step.uploads {
            self.server
                .objects
                .lock()
                .unwrap()
                .insert(path(&upload.object_id), upload.bytes.clone());
        }
        if let Some(reference) = &step.commit_ref {
            self.body.folded_commit = Some(reference.clone());
        }
    }
    fn replay(&self) -> Result<Vec<(u64, Record)>, String> {
        let mut got = vec![];
        visit_records(
            &self.server.target,
            &self.ks,
            &self.body,
            None,
            crate::ObjectReadCaller::Other,
            |seq, r| {
                got.push((seq, r));
                Ok(())
            },
        )?;
        Ok(got)
    }
}

fn path(id: &[u8; 16]) -> String {
    format!(
        "/o/{}",
        id.iter().map(|b| format!("{b:02x}")).collect::<String>()
    )
}
fn state(streams: Vec<SessionStream>) -> SessionCommitV2 {
    SessionCommitV2 {
        history: empty_state(),
        streams,
        reservations: vec![],
    }
}
fn floor_stream(label: &str, floor: u64, end: u64) -> SessionStream {
    let mut hash = RunningSha256::new();
    hash.update(&vec![b'x'; floor as usize]);
    SessionStream {
        label: label.into(),
        floor,
        end,
        sha_chaining: hash.chaining_value(),
        sha_tail: hash.tail().to_vec(),
    }
}
fn request(cursor: Option<u64>) -> CompactionRequest {
    CompactionRequest {
        release_open: false,
        plane_version: 3,
        header_interval: 0,
        cursor,
        floors: vec![],
    }
}

#[test]
fn replay_keeps_original_sequences_across_legacy_entries_and_below_floor_records() {
    let mut f = Fixture::new();
    let mut s = state(vec![floor_stream("S", 2, 4), stream("T".into(), 2)]);
    let mixed = f.slab(
        &[record("S", 1, b"x"), record("T", 0, b"a")],
        Some(2),
        &s.streams,
    );
    let legacy = f.slab(&[record("S", 2, b"b")], None, &s.streams);
    s.history.open_leaf = Some(f.leaf(vec![mixed, legacy], false));
    s.history.open_slab = Some(
        f.slab(
            &[record("S", 3, b"c"), record("T", 1, b"d")],
            None,
            &s.streams,
        )
        .obj,
    );
    s.history.retention_floor = 5;
    s.history.folded_seq = 6;
    f.install(&s);
    let tail = f.slab(&[record("S", 4, b"e")], None, &s.streams).obj;
    f.body.tails.push(tail);
    f.body.last_seq = 7;
    let got = f.replay().unwrap();
    assert_eq!(
        got.iter().map(|(seq, _)| *seq).collect::<Vec<_>>(),
        [3, 4, 5, 6, 7],
        "original replay sequences"
    );
    assert_eq!(got[0].1.stream, "T");
    assert!(got.iter().all(|(_, r)| r.stream != "S" || r.offset >= 2));
    f.body.last_seq = 8;
    assert!(
        f.replay().is_err(),
        "token sequence must remain authenticated"
    );
}

#[test]
fn replay_checks_signed_ends_and_complete_stream_table() {
    let mut f = Fixture::new();
    let mut s = state(vec![stream("S".into(), 2), stream("T".into(), 1)]);
    let kept = f.slab(&[record("S", 0, b"x")], Some(1), &s.streams);
    s.history.open_leaf = Some(f.leaf(vec![kept], false));
    s.history.open_slab = Some(f.slab(&[record("T", 0, b"z")], None, &s.streams).obj);
    s.history.folded_seq = 3;
    s.history.retention_floor = 3;
    f.install(&s);
    assert_eq!(
        f.replay()
            .expect_err("missing stream suffix must fail signed-end check"),
        "session_stream_signed_end_mismatch",
        "missing stream suffix must fail signed-end check"
    );
    s.streams[0].end = 1;
    f.install(&s);
    assert_eq!(
        f.replay()
            .unwrap()
            .iter()
            .map(|(seq, _)| *seq)
            .collect::<Vec<_>>(),
        [1, 3]
    );
    s.streams.pop();
    f.install(&s);
    assert_eq!(f.replay().unwrap_err(), "session_stream_table_incomplete");
    s.streams.push(stream("T".into(), 1));
    s.history.open_leaf = Some(f.leaf(vec![], false));
    f.install(&s);
    assert_eq!(
        f.replay().unwrap_err(),
        "session_stream_signed_end_mismatch",
        "omitted kept slab must fail"
    );
}

#[test]
fn replay_sparse_fold_checks_middle_and_last_readable_records() {
    let mut f = Fixture::new();
    let mut s = state(vec![floor_stream("S", 1, 4), floor_stream("T", 2, 3)]);
    let first = f.slab(&[record("S", 1, b"a")], Some(2), &s.streams);
    let middle = f.slab(&[record("S", 2, b"b")], Some(4), &s.streams);
    let last = f.slab(
        &[record("T", 2, b"x"), record("S", 3, b"c")],
        Some(6),
        &s.streams,
    );
    s.history.folded_seq = 70;
    s.history.retention_floor = 71;
    s.history.open_leaf = Some(f.leaf(vec![first.clone(), middle.clone(), last.clone()], false));
    f.install(&s);
    f.body.tails = vec![f.slab(&[record("S", 4, b"d")], None, &s.streams).obj];
    f.body.last_seq = 71;
    assert_eq!(
        f.replay()
            .unwrap()
            .into_iter()
            .map(|(seq, _)| seq)
            .collect::<Vec<_>>(),
        [2, 4, 6, 7, 71]
    );
    f.body.tails.clear();

    s.history.open_leaf = Some(f.leaf(vec![first.clone(), last], false));
    f.install(&s);
    assert_eq!(
        f.replay().unwrap_err(),
        "session stream offset is discontinuous"
    );

    let s_only = f.slab(&[record("S", 3, b"c")], Some(7), &s.streams);
    s.history.open_leaf = Some(f.leaf(vec![first, middle, s_only], false));
    f.install(&s);
    assert_eq!(
        f.replay().unwrap_err(),
        "session_stream_signed_end_mismatch"
    );
}

#[test]
fn replay_esc1_still_rejects_a_fold_with_a_trailing_sequence_gap() {
    let mut f = Fixture::new();
    let mut history = empty_state();
    let slab = f.slab(&[record("S", 0, b"a")], None, &[]);
    history.open_leaf = Some(f.leaf(vec![slab], true));
    history.folded_seq = 3;
    history.retention_floor = 4;
    let signed = SignedSessionCommit::build(
        history,
        &ed25519_dalek::SigningKey::from_bytes(&f.ks.device_seed),
    )
    .unwrap();
    let object = f.object(&signed.to_plaintext().unwrap(), ObjectType::Slab);
    f.body.folded_commit = Some(CommitRef {
        object_id: object.object_id,
        commit_hash: signed.commit_hash().unwrap(),
        key_epoch: 0,
        encoding_id: 0,
    });
    f.body.last_seq = 3;
    assert_eq!(f.replay().unwrap_err(), "session_fold_record_count_invalid");
}

#[test]
fn replay_refuses_straddles_and_summary_or_open_slab_count_mismatches() {
    let mut f = Fixture::new();
    let mut s = state(vec![floor_stream("S", 2, 3)]);
    let mut entry = f.slab(&[record("S", 1, b"xx")], Some(1), &s.streams);
    s.history.open_leaf = Some(f.leaf(vec![entry.clone()], false));
    s.history.folded_seq = 1;
    s.history.retention_floor = 2;
    f.install(&s);
    assert_eq!(f.replay().unwrap_err(), "session_record_straddles_floor");
    entry.summary.as_mut().unwrap().last_seq = 2;
    s.history.open_leaf = Some(f.leaf(vec![entry], false));
    f.install(&s);
    assert_eq!(
        f.replay().unwrap_err(),
        "session_summary_record_count_invalid"
    );
    s.history.open_leaf = None;
    s.history.open_slab = Some(f.slab(&[record("S", 2, b"x")], None, &s.streams).obj);
    s.history.folded_seq = 4;
    s.history.retention_floor = 2;
    f.install(&s);
    assert_eq!(f.replay().unwrap_err(), "session_fold_record_count_invalid");
}

fn append(f: &Fixture, label: &str, bytes: &[u8]) {
    f.store
        .append_session_record(
            f.body.session_ref,
            label,
            None,
            bytes.len() as u64,
            |offset| encode(&record(label, offset, bytes)),
        )
        .unwrap();
}

fn fold(f: &Fixture, records: &[Record], plane: u64) -> RetentionFoldPlan {
    let raw = records
        .iter()
        .flat_map(|r| encode(r).unwrap())
        .collect::<Vec<_>>();
    let first = f.body.last_seq + 1 - records.len() as u64;
    plan_incremental_fold_with_plane(
        &f.server.target,
        &f.ks,
        &f.body,
        &mut f.writer(),
        &f.store,
        &[],
        FoldLimits {
            tail_byte_budget: 35,
            fanout: 1024,
            slots: 8,
        },
        FoldInput::LocalBacklog(crate::session::writer::SealedIncrement {
            first_seq: first,
            last_seq: f.body.last_seq,
            bytes: raw,
        }),
        plane,
    )
    .unwrap()
}

#[test]
fn signed_fold_excludes_pending_hub_cut_but_keeps_cloud_reservation() {
    let mut f = Fixture::new();
    let stream = "reserved:a";
    append(&f, stream, b"x");
    f.body.last_seq = 1;
    let item = engram_core::cut::CutItem {
        session_ref: f.body.session_ref,
        stream: stream.into(),
        end_offset: 1,
        digest: f
            .store
            .session_stream_digest(f.body.session_ref, stream, 1)
            .unwrap()
            .unwrap()
            .digest,
    };
    let hub = [12; 16];
    let cloud = [13; 16];
    assert!(matches!(
        f.store
            .seal_hub_session_cut(hub, std::slice::from_ref(&item), [14; 16], [15; 16])
            .unwrap()
            .outcome,
        engram_store::CutOutcome::Row(_)
    ));
    assert!(matches!(
        f.store.seal_session_cut(cloud, &[item], [14; 16]).unwrap(),
        engram_store::CutOutcome::Row(_)
    ));
    assert_eq!(
        f.store.session_reserving_cuts(f.body.session_ref).unwrap(),
        [hub, cloud].into()
    );
    let plan = fold(&f, &[record(stream, 0, b"x")], 3);
    for upload in &plan.uploads {
        f.server
            .objects
            .lock()
            .unwrap()
            .insert(path(&upload.object_id), upload.bytes.clone());
    }
    let DecodedSessionCommit::V2(signed) = read_authenticated_commit(
        &f.server.target,
        &f.ks,
        &plan.commit_ref,
        None,
        crate::ObjectReadCaller::Other,
    )
    .unwrap() else {
        panic!("expected a signed retention commit");
    };
    assert_eq!(
        signed.body.reservations,
        [engram_core::commit::SessionCutReservation { cut_id: cloud }]
    );
}

#[test]
fn first_esc2_fold_requires_every_index_and_signs_only_the_folded_end() {
    let mut f = Fixture::new();
    for _ in 0..4 {
        append(&f, "S", b"x");
    }
    f.body.last_seq = 2;
    let records = vec![record("S", 0, b"x"), record("S", 1, b"x")];
    let plan = fold(&f, &records, 3);
    assert_eq!(
        plan.retention.as_ref().unwrap().streams[0].end,
        2,
        "folded end, not durable end"
    );
    let leaf = plan
        .indexes
        .iter()
        .find(|(_, i)| i.level == Level::Leaf)
        .unwrap();
    let upload = plan
        .uploads
        .iter()
        .find(|u| u.object_id == leaf.0.object_id)
        .unwrap();
    f.server
        .objects
        .lock()
        .unwrap()
        .insert(path(&upload.object_id), upload.bytes.clone());
    let index = read_index_with_summaries(
        &f.server.target,
        &f.ks,
        &leaf.0,
        Level::Leaf,
        None,
        crate::ObjectReadCaller::Other,
    )
    .unwrap();
    assert_eq!(
        index.entries[0].summary.as_ref().unwrap().first_seq,
        1,
        "ESC2 folds fill held-record summaries"
    );
    f.store
        .import_session_stream_offsets(
            f.body.session_ref,
            &BTreeMap::from([("pre-index".into(), 50)]),
        )
        .unwrap();
    assert!(
        fold(&f, &records, 3).retention.is_none(),
        "a stream with no index rows must block ESC2"
    );
}

#[test]
fn first_esc2_fold_refuses_broken_index_chain_and_excess_reservations() {
    let mut f = Fixture::new();
    append(&f, "S", b"x");
    f.body.last_seq = 1;
    let records = [record("S", 0, b"x")];
    f.store
        .append_session_wal(
            f.body.session_ref,
            &encode(&record("S", 10, b"gap")).unwrap(),
        )
        .unwrap();
    f.store
        .import_session_stream_offsets(f.body.session_ref, &BTreeMap::from([("S".into(), 13)]))
        .unwrap();
    assert!(
        fold(&f, &records, 3).retention.is_none(),
        "broken durable index chain must keep ESC1"
    );

    let mut f = Fixture::new();
    append(&f, "S", b"x");
    f.body.last_seq = 1;
    let lease = |state| engram_store::LeaseRow {
        session_ref: f.body.session_ref,
        state,
        classification_term: Some(1),
        classification_token_hash: Some([0; 32]),
        classification_cloud_durable: Some(true),
        last_token_hash: None,
        acquire_id: None,
        pub_ok: engram_store::LeasePubOk::Ok,
        renewal_deadline_unix_ms: None,
        ack_through_seq: 0,
    };
    f.store
        .put_lease_state(&lease(engram_store::LeaseState::Active))
        .unwrap();
    let item = engram_core::cut::CutItem {
        session_ref: f.body.session_ref,
        stream: "S".into(),
        end_offset: 1,
        digest: f
            .store
            .session_stream_digest(f.body.session_ref, "S", 1)
            .unwrap()
            .unwrap()
            .digest,
    };
    for n in 0..16 {
        f.store
            .seal_session_cut([n; 16], std::slice::from_ref(&item), [99; 16])
            .unwrap();
    }
    f.store
        .put_lease_state(&lease(engram_store::LeaseState::TakeoverVerify))
        .unwrap();
    f.store
        .begin_takeover_import(
            f.body.session_ref,
            Some(&engram_store::SessionConfirmedState {
                last_seq: 1,
                streams: vec![stream("S".into(), 1)],
                reservations: vec![[254; 16]],
            }),
            &Default::default(),
        )
        .unwrap();
    f.store
        .put_lease_state(&lease(engram_store::LeaseState::Active))
        .unwrap();
    assert_eq!(
        f.store
            .session_reserving_cuts(f.body.session_ref)
            .unwrap()
            .len(),
        17
    );
    assert!(
        fold(&f, &records, 3).retention.is_none(),
        "excess reservations must keep ESC1"
    );
}

#[test]
fn plane_two_fold_writes_only_legacy_objects_and_compaction_refuses() {
    let mut f = Fixture::new();
    append(&f, "S", b"x");
    f.body.last_seq = 1;
    let plan = fold(&f, &[record("S", 0, b"x")], 2);
    assert!(plan.retention.is_none());
    for upload in &plan.uploads {
        let raw = envelope::open(
            &[9; 32],
            &ObjectContext {
                account_id: f.ks.account_id,
                keyset_id: f.ks.keyset_id,
                object_id: upload.object_id,
                object_type: ObjectType::Slab,
                key_epoch: 0,
                encoding: Encoding::Raw,
            },
            &upload.bytes,
        )
        .unwrap();
        assert!(!raw.starts_with(b"ESC2") && !raw.starts_with(b"ESI2"));
    }
    let mut req = request(Some(1));
    req.plane_version = 2;
    assert!(
        matches!(plan_compaction_step(&f.server.target, &f.ks, &f.body, &mut f.writer(), &f.store, &req), Err(FoldError::Invalid(e)) if e == "plane_version_unsupported")
    );
    assert!(
        matches!(f.store.request_session_trim(f.body.session_ref, "S", 0, 2), Err(engram_store::EngramStoreError::Conflict(e)) if e.reason == "plane_version_unsupported")
    );
}

#[test]
fn fold_appends_stream_slots_without_resorting_esi2_ranges() {
    let mut f = Fixture::new();
    let mut s = state(vec![stream("z".into(), 1)]);
    s.history.open_slab = Some(f.slab(&[record("z", 0, b"x")], None, &s.streams).obj);
    s.history.folded_seq = 1;
    s.history.retention_floor = 1;
    f.install(&s);
    f.body.last_seq = 4;
    let records = [
        record("z", 0, b"x"),
        record("a", 0, b"y"),
        record("a", 1, b"y"),
        record("z", 1, b"z"),
    ];
    let raw = records
        .iter()
        .flat_map(|r| encode(r).unwrap())
        .collect::<Vec<_>>();
    for r in &records {
        f.store
            .append_session_wal(f.body.session_ref, &encode(r).unwrap())
            .unwrap();
    }
    let plan = plan_incremental_fold_with_plane(
        &f.server.target,
        &f.ks,
        &f.body,
        &mut f.writer(),
        &f.store,
        &[],
        FoldLimits {
            tail_byte_budget: 35,
            fanout: 1024,
            slots: 8,
        },
        FoldInput::LocalBacklog(crate::session::writer::SealedIncrement {
            first_seq: 2,
            last_seq: 4,
            bytes: raw[encode(&records[0]).unwrap().len()..].to_vec(),
        }),
        3,
    )
    .unwrap();
    assert_eq!(
        plan.retention
            .as_ref()
            .unwrap()
            .streams
            .iter()
            .map(|s| s.label.as_str())
            .collect::<Vec<_>>(),
        ["z", "a"],
        "stream slots must stay append-only"
    );
    for upload in &plan.uploads {
        f.server
            .objects
            .lock()
            .unwrap()
            .insert(path(&upload.object_id), upload.bytes.clone());
    }
    f.body.folded_commit = Some(plan.commit_ref.clone());
    assert_eq!(f.replay().unwrap().len(), 4);
    let leaf = read_index_with_summaries(
        &f.server.target,
        &f.ks,
        plan.state.open_leaf.as_ref().unwrap(),
        Level::Leaf,
        None,
        crate::ObjectReadCaller::Other,
    )
    .unwrap();
    assert_eq!(
        leaf.entries[0].summary.as_ref().unwrap().ranges[0].stream_slot,
        0
    );
    let mut compactable = plan.retention.clone().unwrap();
    compactable.streams[1] = floor_stream("a", 1, 2);
    let closed_leaf = compactable.history.open_leaf.take().unwrap();
    compactable.history.open_super_index = Some(f.super_index(vec![closed_leaf]));
    f.install(&compactable);
    let step = f
        .step(&request(Some(1)), MAX_COMPACTION_VERIFY_BYTES)
        .unwrap();
    assert_eq!(
        step.dropped_entries.len(),
        1,
        "trimming the added stream must not drop old-stream ranges"
    );
    f.land(&step);
    assert_eq!(
        f.replay()
            .unwrap()
            .iter()
            .map(|(seq, _)| *seq)
            .collect::<Vec<_>>(),
        [1, 3, 4]
    );
}

#[test]
fn compaction_preserves_mixed_slabs_archives_open_history_and_exact_index_ids() {
    let mut f = Fixture::new();
    let mut s = state(vec![floor_stream("S", 3, 4), stream("T".into(), 1)]);
    let drop = f.slab(&[record("S", 0, b"x")], Some(1), &s.streams);
    let mixed = f.slab(
        &[record("S", 1, b"x"), record("T", 0, b"a")],
        None,
        &s.streams,
    );
    let archive = SessionIndexEntryV2 {
        kind: ChildKind::HeaderArchive,
        obj: f.object(b"signed headers", SESSION_ARCHIVE_OBJECT_TYPE),
        summary: None,
    };
    let archive2 = SessionIndexEntryV2 {
        obj: f.object(b"next signed interval", SESSION_ARCHIVE_OBJECT_TYPE),
        ..archive.clone()
    };
    let open_archive = SessionIndexEntryV2 {
        obj: f.object(b"open signed interval", SESSION_ARCHIVE_OBJECT_TYPE),
        ..archive.clone()
    };
    let drop2 = f.slab(&[record("S", 2, b"x")], Some(4), &s.streams);
    let closed = f.leaf(
        vec![
            archive.clone(),
            drop.clone(),
            mixed.clone(),
            archive2.clone(),
            drop2.clone(),
        ],
        true,
    );
    s.history
        .closed_super_indexes
        .push(f.super_index(vec![closed]));
    s.history.open_leaf = Some(f.leaf(vec![open_archive.clone()], false));
    s.history.open_slab = Some(f.slab(&[record("S", 3, b"b")], None, &s.streams).obj);
    s.history.retention_floor = 5;
    s.history.folded_seq = 5;
    f.install(&s);
    let step = f
        .step(&request(Some(1)), MAX_COMPACTION_VERIFY_BYTES)
        .unwrap();
    assert_eq!(
        step.dropped_entries
            .iter()
            .map(|e| e.obj.object_id)
            .collect::<Vec<_>>(),
        [drop.obj.object_id, drop2.obj.object_id],
        "mixed slabs must stay reachable"
    );
    assert!(step.bytes_verified.contains(&mixed.obj.object_id));
    assert_eq!(
        step.written_summaries.len(),
        3,
        "every verified legacy entry gets a summary"
    );
    assert_eq!(step.state.history.open_leaf, s.history.open_leaf);
    assert_eq!(step.state.history.open_slab, s.history.open_slab);
    assert_eq!(
        step.index_ids.iter().copied().collect::<BTreeSet<_>>(),
        BTreeSet::from([
            step.state.history.closed_super_indexes[0].object_id,
            s.history.open_leaf.as_ref().unwrap().object_id
        ]),
        "CAS index_ids must exactly name new top-level indexes"
    );
    assert!(
        step.index_ids
            .contains(&step.state.history.closed_super_indexes[0].object_id),
        "fresh super must be listed"
    );
    f.land(&step);
    assert_eq!(
        archive_refs(
            &f.server.target,
            &f.ks,
            f.body.folded_commit.as_ref().unwrap(),
            crate::ObjectReadCaller::Other
        )
        .unwrap(),
        [archive.obj, archive2.obj, open_archive.obj]
    );
    assert_eq!(
        f.replay()
            .unwrap()
            .iter()
            .map(|(seq, _)| *seq)
            .collect::<Vec<_>>(),
        [3, 5]
    );
    let sup = read_index_with_summaries(
        &f.server.target,
        &f.ks,
        &step.state.history.closed_super_indexes[0],
        Level::Super,
        None,
        crate::ObjectReadCaller::Other,
    )
    .unwrap();
    let leaf = read_index_with_summaries(
        &f.server.target,
        &f.ks,
        &sup.entries[0].obj,
        Level::Leaf,
        None,
        crate::ObjectReadCaller::Other,
    )
    .unwrap();
    assert_eq!(
        leaf.entries.iter().map(|e| e.kind).collect::<Vec<_>>(),
        [
            ChildKind::HeaderArchive,
            ChildKind::Slab,
            ChildKind::HeaderArchive
        ]
    );
}

#[test]
fn compaction_idle_sweep_crosses_sixty_four_steps_and_removes_empty_indexes() {
    let mut f = Fixture::new();
    let total = 270;
    let mut s = state(vec![floor_stream("S", total, total + 1)]);
    for group in 0..3 {
        let mut leaves = vec![];
        for at in 0..90 {
            let offset = group * 90 + at;
            let entry = f.slab(&[record("S", offset, b"x")], Some(offset + 1), &s.streams);
            leaves.push(f.leaf(vec![entry], false));
        }
        s.history.closed_super_indexes.push(f.super_index(leaves));
    }
    s.history.open_slab = Some(f.slab(&[record("S", total, b"y")], None, &s.streams).obj);
    s.history.retention_floor = total + 1;
    s.history.folded_seq = total + 1;
    f.install(&s);
    let mut cursor = Some(1);
    let mut steps = 0;
    let mut dropped = 0;
    while cursor.is_some() {
        let step = f
            .step(&request(cursor), MAX_COMPACTION_VERIFY_BYTES)
            .unwrap();
        assert!(step.decided_leaves <= 4, "compaction leaf cap");
        assert!(
            step.indexes
                .iter()
                .filter(|(_, i)| i.level == Level::Super)
                .count()
                <= 1,
            "one super per step"
        );
        assert!(
            step.indexes.iter().all(|(_, i)| !i.entries.is_empty()),
            "empty indexes must be removed"
        );
        assert_eq!(step.index_ids, index_ids(&step.state.history));
        dropped += step.dropped_entries.len();
        cursor = step.next_compaction_seq;
        f.land(&step);
        steps += 1;
        assert!(steps < 100, "idle cursor must make progress");
        if cursor.is_none() {
            assert!(
                step.state.history.closed_super_indexes.is_empty(),
                "empty supers must be removed"
            );
        }
    }
    assert!(steps > 64, "fixture must exceed one header interval");
    assert_eq!(
        dropped, total as usize,
        "idle sweep must reach all eligible slabs"
    );
    assert_eq!(
        f.replay()
            .unwrap()
            .iter()
            .map(|(seq, _)| *seq)
            .collect::<Vec<_>>(),
        [271]
    );
}

#[test]
fn compaction_partial_leaf_budget_and_discard_preserve_sequence_cursor_progress() {
    assert_eq!(
        MAX_COMPACTION_VERIFY_BYTES, 201_326_592,
        "production verification byte cap"
    );
    let mut f = Fixture::new();
    let mut s = state(vec![floor_stream("S", 8, 9), stream("T".into(), 1)]);
    let mixed = f.slab(
        &[record("S", 0, b"x"), record("T", 0, b"a")],
        Some(1),
        &s.streams,
    );
    let mut entries = vec![mixed];
    for offset in 1..8 {
        entries.push(f.slab(
            &[record("S", offset, b"x")],
            (offset >= 4).then_some(offset + 2),
            &s.streams,
        ));
    }
    let budget = entries[1].obj.wire_len * 2;
    let legacy_ids = entries[1..4]
        .iter()
        .map(|e| e.obj.object_id)
        .collect::<Vec<_>>();
    let leaf = f.leaf(entries, false);
    s.history.open_super_index = Some(f.super_index(vec![leaf]));
    s.history.open_slab = Some(f.slab(&[record("S", 8, b"y")], None, &s.streams).obj);
    s.history.retention_floor = 10;
    s.history.folded_seq = 10;
    f.install(&s);
    let first = f.step(&request(Some(1)), budget).unwrap();
    assert!(first.verified_bytes <= budget, "verification byte cap");
    assert_eq!(first.bytes_verified.len(), 2);
    assert!(
        !first
            .dropped_entries
            .iter()
            .any(|e| e.obj.object_id == legacy_ids[2]),
        "unverified legacy slab must stay reachable"
    );
    assert_eq!(
        first.next_compaction_seq,
        Some(4),
        "partial leaf must resume at an entry sequence, not the next leaf"
    );
    f.land(&first);
    let discarded = f.step(&request(first.next_compaction_seq), budget).unwrap();
    assert!(
        discarded.dropped_entries.len() >= 5,
        "later summarized slabs must be reached"
    );
    let retry = f.step(&request(first.next_compaction_seq), budget).unwrap();
    assert_eq!(
        retry.dropped_entries, discarded.dropped_entries,
        "discard must leave the cursor unchanged"
    );
    assert_eq!(
        retry.bytes_verified,
        BTreeSet::from([legacy_ids[2]]),
        "decided legacy slabs must not be downloaded again"
    );
    assert_eq!(retry.next_compaction_seq, None);
    f.land(&retry);
    assert_eq!(
        f.replay()
            .unwrap()
            .iter()
            .map(|(seq, _)| *seq)
            .collect::<Vec<_>>(),
        [2, 10]
    );
}

#[test]
fn compaction_defers_tail_only_checkpoint_and_respects_header_interval() {
    let mut f = Fixture::new();
    let mut s = state(vec![stream("S".into(), 2)]);
    s.history.open_slab = Some(
        f.slab(
            &[record("S", 0, b"x"), record("S", 1, b"x")],
            None,
            &s.streams,
        )
        .obj,
    );
    s.history.folded_seq = 2;
    s.history.retention_floor = 1;
    f.install(&s);
    let mid = floor_stream("S", 1, 2);
    let mut req = request(None);
    req.floors.push(FloorProposal {
        stream: "S".into(),
        floor: 1,
        checkpoint_end: 3,
        sha_chaining: mid.sha_chaining,
        sha_tail: mid.sha_tail,
    });
    assert!(
        f.step(&req, MAX_COMPACTION_VERIFY_BYTES).is_none(),
        "tail-only checkpoint must wait for an ordinary fold"
    );
    req.floors[0].checkpoint_end = 2;
    req.header_interval = engram_core::cloud::token::HEADER_INTERVAL_LIMIT;
    assert!(
        f.step(&req, MAX_COMPACTION_VERIFY_BYTES).is_none(),
        "full header interval must defer compaction"
    );
    req.header_interval -= 1;
    let step = f.step(&req, MAX_COMPACTION_VERIFY_BYTES).unwrap();
    assert_eq!(step.state.streams[0].floor, 1);
    assert!(
        step.commit_ref.is_some(),
        "raising a floor requires a CAS even without closed history"
    );
    assert_eq!(
        step.state.history, s.history,
        "floor-only plan must not touch open history"
    );
}

#[test]
fn compaction_cursor_only_step_downloads_no_summarized_slab() {
    let mut f = Fixture::new();
    let mut s = state(vec![stream("S".into(), 2)]);
    let entry = f.slab(&[record("S", 0, b"x")], Some(1), &s.streams);
    let leaf = f.leaf(vec![entry.clone()], false);
    s.history.open_super_index = Some(f.super_index(vec![leaf]));
    s.history.open_slab = Some(f.slab(&[record("S", 1, b"y")], None, &s.streams).obj);
    s.history.folded_seq = 2;
    s.history.retention_floor = 2;
    f.install(&s);
    f.server.requests.lock().unwrap().clear();
    let step = f
        .step(&request(Some(1)), MAX_COMPACTION_VERIFY_BYTES)
        .unwrap();
    assert!(step.commit_ref.is_none());
    assert!(step.uploads.is_empty());
    assert_eq!(step.next_compaction_seq, None);
    assert!(
        !f.server
            .requests
            .lock()
            .unwrap()
            .iter()
            .any(|(_, p, _)| p == &path(&entry.obj.object_id)),
        "summary evidence must avoid slab download"
    );
}

#[test]
fn compaction_keeps_gap_anchor_before_untouched_legacy_open_leaf() {
    let mut f = Fixture::new();
    let mut s = state(vec![floor_stream("S", 2, 3)]);
    let closed = f.slab(&[record("S", 0, b"x")], Some(1), &s.streams);
    let closed_leaf = f.leaf(vec![closed.clone()], false);
    s.history.open_super_index = Some(f.super_index(vec![closed_leaf]));
    let legacy = f.slab(&[record("S", 1, b"x")], None, &s.streams);
    s.history.open_leaf = Some(f.leaf(vec![legacy], true));
    s.history.open_slab = Some(f.slab(&[record("S", 2, b"y")], None, &s.streams).obj);
    s.history.retention_floor = 3;
    s.history.folded_seq = 3;
    f.install(&s);
    let step = f
        .step(&request(Some(1)), MAX_COMPACTION_VERIFY_BYTES)
        .unwrap();
    assert!(
        step.dropped_entries.is_empty(),
        "legacy successor needs a sequence anchor"
    );
    assert_eq!(step.state.history.open_leaf, s.history.open_leaf);
    assert!(step.commit_ref.is_none());
    assert_eq!(f.replay().unwrap()[0].0, 3);
}

#[test]
fn compaction_keeps_terminal_sequence_when_no_open_slab_can_anchor_it() {
    let mut f = Fixture::new();
    let mut s = state(vec![floor_stream("S", 1, 1)]);
    let entry = f.slab(&[record("S", 0, b"x")], Some(1), &s.streams);
    let leaf = f.leaf(vec![entry], false);
    s.history.open_super_index = Some(f.super_index(vec![leaf]));
    s.history.folded_seq = 1;
    s.history.retention_floor = 2;
    f.install(&s);
    let step = f
        .step(&request(Some(1)), MAX_COMPACTION_VERIFY_BYTES)
        .unwrap();
    assert!(
        step.dropped_entries.is_empty(),
        "last visited sequence needs a retained anchor"
    );
    assert!(step.commit_ref.is_none());
    assert!(f.replay().unwrap().is_empty());
}

/// Read a range the way a page does: the bytes and the stream's cloud end, and
/// how many objects had to be fetched for it.
fn read_stream(
    f: &Fixture,
    label: &str,
    range: std::ops::Range<u64>,
) -> (Result<(Vec<u8>, u64), String>, usize) {
    let commit = read_authenticated_commit(
        &f.server.target,
        &f.ks,
        f.body.folded_commit.as_ref().unwrap(),
        None,
        crate::ObjectReadCaller::Other,
    )
    .unwrap();
    f.server.requests.lock().unwrap().clear();
    let mut bytes = Vec::new();
    let end = visit_stream_range(
        &f.server.target,
        &f.ks,
        &f.body,
        Some(&commit),
        label,
        range.clone(),
        None,
        crate::ObjectReadCaller::Other,
        |r| {
            if r.stream == label {
                let at = |offset: u64| (offset.max(r.offset) - r.offset) as usize;
                bytes.extend_from_slice(
                    &r.bytes[at(range.start).min(r.bytes.len())..at(range.end).min(r.bytes.len())],
                );
            }
        },
    );
    (
        end.map(|end| (bytes, end)),
        f.server.requests.lock().unwrap().len(),
    )
}

#[test]
fn range_read_replays_only_for_bytes_in_slabs_without_summaries() {
    let mut f = Fixture::new();
    let mut s = state(vec![stream("S".into(), 6), stream("T".into(), 4)]);
    let legacy = [
        f.slab(&[record("S", 0, b"ab")], None, &s.streams),
        f.slab(&[record("T", 0, b"t")], None, &s.streams),
    ];
    let known = [
        f.slab(&[record("S", 2, b"cd")], Some(3), &s.streams),
        f.slab(&[record("S", 4, b"e")], Some(4), &s.streams),
    ];
    let closed = f.leaf(legacy.to_vec(), true);
    s.history.open_super_index = Some(f.super_index(vec![closed]));
    s.history.open_leaf = Some(f.leaf(known.to_vec(), false));
    s.history.open_slab = Some(
        f.slab(
            &[record("T", 1, b"uvw"), record("S", 5, b"f")],
            None,
            &s.streams,
        )
        .obj,
    );
    s.history.retention_floor = 5;
    s.history.folded_seq = 6;
    f.install(&s);
    let ok = |bytes: &[u8], end| Ok((bytes.to_vec(), end));
    // Three index objects, then the slabs.
    assert_eq!(read_stream(&f, "S", 2..4), (ok(b"cd", 6), 4));
    assert_eq!(read_stream(&f, "S", 3..5), (ok(b"de", 6), 5));
    assert_eq!(read_stream(&f, "S", 4..9), (ok(b"ef", 6), 5));
    // The empty range between two pages needs no slab at all.
    assert_eq!(read_stream(&f, "S", 3..3), (ok(b"", 6), 3));
    // Bytes in the old slabs, or a stream whose share of them is unknown, take
    // the commit, the index and every slab once more.
    assert_eq!(read_stream(&f, "S", 0..3), (ok(b"abc", 6), 3 + 9));
    assert_eq!(read_stream(&f, "T", 2..4), (ok(b"vw", 4), 3 + 9));
}

#[test]
fn range_read_refuses_what_a_replay_refuses() {
    let mut f = Fixture::new();
    let mut s = state(vec![stream("S".into(), 6), stream("T".into(), 1)]);
    let first = f.slab(&[record("S", 0, b"ab")], Some(1), &s.streams);
    let second = f.slab(&[record("S", 2, b"cd")], Some(2), &s.streams);
    let third = f.slab(
        &[record("S", 4, b"ef"), record("T", 0, b"t")],
        Some(3),
        &s.streams,
    );
    s.history.folded_seq = 4;
    s.history.retention_floor = 5;
    let mut check = |entries: Vec<SessionIndexEntryV2>, s: &SessionCommitV2, range, code: &str| {
        let mut s = s.clone();
        s.history.open_leaf = Some(f.leaf(entries, false));
        f.install(&s);
        assert_eq!(f.replay().unwrap_err(), code, "replay");
        assert_eq!(read_stream(&f, "S", range).0.unwrap_err(), code, "range");
    };
    check(
        vec![first.clone(), third.clone()],
        &s,
        0..1,
        "session stream offset is discontinuous",
    );
    check(
        vec![first.clone(), second.clone()],
        &s,
        0..1,
        "session_stream_signed_end_mismatch",
    );
    check(
        vec![second.clone(), first.clone(), third.clone()],
        &s,
        0..1,
        "session stream offset is discontinuous",
    );
    // An index can't vouch for a slab that holds something else.
    let mut lying = second.clone();
    lying.obj = f.slab(&[record("S", 2, b"c")], None, &s.streams).obj;
    let mut check = |entries: Vec<SessionIndexEntryV2>, range, code: &str| {
        s.history.open_leaf = Some(f.leaf(entries, false));
        f.install(&s);
        assert_eq!(f.replay().unwrap_err(), code, "replay");
        assert_eq!(read_stream(&f, "S", range).0.unwrap_err(), code, "range");
    };
    check(
        vec![first, lying, third],
        3..4,
        "session_summary_ranges_invalid",
    );
}
