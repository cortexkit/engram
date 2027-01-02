//! A store in which chats are in every state that one can be in, filled through the
//! calls that the program makes, and what they said.

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

use engram_core::{
    commit::SessionStream,
    cut::CutItem,
    session_index::{encode_record_frame, parse_record_frame, RunningSha256},
};

use crate::{
    hub_cuts::HubHandoffResult, tests::descriptor_at, ChunkPolicy, CutOutcome, DoorAppend,
    EngramStore, HubImportItem, HubManifestInstall, HubTakeoverRequest, LeaseLossCause, LeasePubOk,
    LeaseRow, LeaseState, PublicationAttemptRow, PublicationReservationRow, SessionConfirmedState,
    SessionRootRow, WriterFoldKind, WriterFoldPlan,
};

use super::*;

pub(super) const A: &str = "reserved:a";
pub(super) const B: &str = "reserved:b";
pub(super) const OWN: EnrolledComputer = EnrolledComputer {
    account_id: [0xac; 16],
    device: [0xde; 16],
};

/// What was written to a chat, stream by stream.
#[derive(Clone, Debug, Default)]
pub(super) struct Said {
    pub(super) streams: BTreeMap<String, Vec<u8>>,
    /// The cloud has records of it that may be gone here.
    pub(super) is_in_cloud: bool,
}

pub(super) struct Sample {
    pub(super) dir: PathBuf,
    pub(super) store: Option<EngramStore>,
    pub(super) chats: BTreeMap<Session, Said>,
    pub(super) published: u64,
    head: u64,
}

/// A chat's id. The ids aren't in the order of the numbers, as real ones aren't in the
/// order in which their chats began.
pub(super) fn chat(number: u8) -> Session {
    let mut id = [number.wrapping_mul(0x3b); 16];
    id[15] = number;
    id
}

/// Bytes that are different in every record.
pub(super) fn words(chat: Session, nth: usize, len: usize) -> Vec<u8> {
    (0..len)
        .map(|at| (at as u8) ^ chat[15].wrapping_mul(31) ^ (nth as u8).wrapping_mul(17))
        .collect()
}

pub(super) fn digest(bytes: &[u8]) -> RunningSha256 {
    let mut state = RunningSha256::new();
    state.update(bytes);
    state
}

/// The name of a file on the hub.
fn object_name(nth: u64) -> String {
    format!("{0}.{0}.{nth:022}", "01".repeat(16))
}

impl Drop for Sample {
    fn drop(&mut self) {
        self.store = None;
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Sample {
    pub(super) fn new() -> Self {
        let dir = crate::tests::store_dir();
        let store = EngramStore::open(&descriptor_at(&dir)).unwrap();
        Self {
            dir,
            store: Some(store),
            chats: BTreeMap::new(),
            published: 0,
            head: 0,
        }
    }

    pub(super) fn store(&self) -> &EngramStore {
        self.store.as_ref().unwrap()
    }

    pub(super) fn path(&self) -> PathBuf {
        self.dir.join("store.db")
    }

    pub(super) fn said(&self, chat: Session) -> &Said {
        &self.chats[&chat]
    }

    /// Write a record as the door does: with the lease if the chat has one, and with
    /// local authority otherwise.
    pub(super) fn say(&mut self, chat: Session, stream: &str, bytes: &[u8]) {
        let store = self.store.as_ref().unwrap();
        let said = self.chats.entry(chat).or_default();
        let whole = said.streams.entry(stream.to_owned()).or_default();
        let frame = |offset| encode_record_frame(stream, offset, bytes).map_err(|e| e.to_string());
        let (from, len) = (whole.len() as u64, bytes.len() as u64);
        let appended = if store.get_lease_state(chat).unwrap().is_some() {
            store.append_session_door_record(chat, stream, from, len, |_| true, frame)
        } else {
            store.append_session_local_record(chat, stream, from, len, frame)
        };
        assert!(
            matches!(
                appended.unwrap(),
                DoorAppend::Record(crate::SessionRecordAppend::Appended { .. })
            ),
            "a record of chat {} wasn't taken",
            chat[15]
        );
        whole.extend_from_slice(bytes);
    }

    /// Several records of a few hundred bytes.
    pub(super) fn talk(&mut self, chat: Session, stream: &str, records: usize) {
        let begun = self
            .chats
            .get(&chat)
            .and_then(|said| said.streams.get(stream))
            .map_or(0, Vec::len);
        for nth in 0..records {
            let bytes = words(chat, begun + nth, 180 + 37 * (nth % 5));
            self.say(chat, stream, &bytes);
        }
    }

    pub(super) fn lease(&self, chat: Session, state: LeaseState) {
        self.store()
            .put_lease_state(&LeaseRow {
                session_ref: chat,
                state,
                classification_term: Some(1),
                classification_token_hash: Some([1; 32]),
                classification_cloud_durable: Some(true),
                last_token_hash: None,
                acquire_id: None,
                pub_ok: LeasePubOk::Ok,
                renewal_deadline_unix_ms: None,
                ack_through_seq: 0,
            })
            .unwrap();
    }

    /// The cloud confirms a head with everything that was said, whose streams start at
    /// `floors`. Texts before the record `keep_from` are cleaned up here.
    pub(super) fn upload(&mut self, chat: Session, keep_from: u64, floors: &[(&str, u64)]) {
        self.head += 1;
        let head = self.head;
        let store = self.store.as_ref().unwrap();
        let said = self.chats.get_mut(&chat).unwrap();
        said.is_in_cloud = true;
        let streams = said
            .streams
            .iter()
            .map(|(label, whole)| {
                let floor = floors
                    .iter()
                    .find(|(floored, _)| floored == label)
                    .map_or(0, |(_, floor)| *floor);
                let state = digest(&whole[..floor as usize]);
                SessionStream {
                    label: label.clone(),
                    floor,
                    sha_chaining: state.chaining_value(),
                    sha_tail: state.tail().to_vec(),
                    end: whole.len() as u64,
                }
            })
            .collect();
        let last_seq = store.session_wal_watermark(chat).unwrap();
        let header_hash = digest(&head.to_be_bytes()).finish();
        store.clear_session_local_authority(chat).unwrap();
        store
            .put_session_root(&SessionRootRow {
                session_ref: chat,
                last_verified_token_hash: header_hash,
                token_seq: head,
            })
            .unwrap();
        store
            .put_writer_fold_plan(
                chat,
                &WriterFoldPlan {
                    kind: WriterFoldKind::Fold,
                    plane_version: 3,
                    confirmed_state: Some(SessionConfirmedState {
                        last_seq,
                        streams,
                        reservations: Vec::new(),
                    }),
                    dropped_entries: Vec::new(),
                    written_summaries: Vec::new(),
                    bytes_verified: Default::default(),
                    next_compaction_seq: None,
                    covered_through: last_seq,
                    last_seq,
                    retention_floor: keep_from,
                    lease_term: 1,
                    account_generation: 1,
                    token_seq: head,
                    token_header_hash: header_hash,
                    signed_token_header: vec![1],
                    objects: Vec::new(),
                    memberships: Vec::new(),
                },
                &[],
            )
            .unwrap();
        store.complete_writer_fold_plan(chat, header_hash).unwrap();
        store.put_writer_claim_seq(chat, head).unwrap();
        let token = header_hash[..16].try_into().unwrap();
        store
            .put_session_protected_union(chat, token, head, &[[head as u8; 16]])
            .unwrap();
    }

    fn append_cloud_tail(&mut self, chat: Session, base: engram_core::cloud::v3::session::Head) {
        let store = self.store.as_ref().unwrap();
        let said = self.chats.get_mut(&chat).unwrap();
        let object_id = [chat[15]; 16];
        store
            .stage_session_cloud_tail(
                chat,
                store.session_history_generation(chat).unwrap(),
                1,
                &crate::SessionCloudTail {
                    object_id,
                    copy_id: None,
                    base_head: base,
                    last_seq: store.session_wal_watermark(chat).unwrap(),
                    stream_ends: said
                        .streams
                        .iter()
                        .map(|(label, bytes)| (label.clone(), bytes.len() as u64))
                        .collect(),
                },
            )
            .unwrap();
        assert!(store
            .confirm_session_cloud_tail(chat, object_id, [1; 16])
            .unwrap());
        said.is_in_cloud = true;
    }

    fn item(&self, chat: Session, stream: &str) -> CutItem {
        let whole = &self.chats[&chat].streams[stream];
        CutItem {
            session_ref: chat,
            stream: stream.into(),
            end_offset: whole.len() as u64,
            digest: digest(whole).finish(),
        }
    }

    /// Seal a chat for another computer of this house.
    pub(super) fn seal(&self, chat: Session, cut: [u8; 16]) {
        let items: Vec<_> = self.chats[&chat]
            .streams
            .keys()
            .map(|stream| self.item(chat, stream))
            .collect();
        let sealed = self
            .store()
            .seal_hub_session_cut(cut, &items, [1; 16], [2; 16]);
        let outcome = sealed.unwrap().outcome;
        assert!(matches!(outcome, CutOutcome::Row(_)), "{outcome:?}");
    }

    /// Hand a sealed chat over, up to the end of the move if `is_finished`.
    pub(super) fn hand_over(&self, cut: [u8; 16], is_finished: bool) {
        let store = self.store();
        let objects = store.hub_source_cut(cut).unwrap().unwrap().object_count;
        for nth in 0..objects {
            let name = object_name(nth);
            assert!(store.record_hub_source_object(cut, &name).unwrap());
            assert!(store.record_hub_source_chunk(cut, &name, 1).unwrap());
            assert!(store.complete_hub_source_object(cut, &name).unwrap());
        }
        assert!(store
            .finish_hub_source_upload(cut, [2; 32], &[3; 81])
            .unwrap());
        let started = store.start_hub_source_handoff(cut, false).unwrap();
        assert!(matches!(started, CutOutcome::Row(_)), "{started:?}");
        if !is_finished {
            return;
        }
        for step in store.pending_hub_handoffs().unwrap() {
            store
                .record_hub_handoff_result(&step, HubHandoffResult::Released)
                .unwrap();
        }
        let released = store.release_hub_source(cut, false).unwrap();
        assert!(matches!(released, CutOutcome::Row(_)), "{released:?}");
    }

    /// Receive a chat from another computer of this house. `is_accepted` is whether
    /// the move came to its end.
    pub(super) fn receive(
        &mut self,
        chat: Session,
        cut: [u8; 16],
        records: usize,
        is_accepted: bool,
    ) {
        let store = self.store.as_ref().unwrap();
        store
            .start_hub_takeover(
                cut,
                &HubTakeoverRequest {
                    author: [2; 16],
                    manifest_sha256: [2; 32],
                    sealed_key: vec![3; 81],
                },
                [1; 16],
            )
            .unwrap();
        let mut whole = Vec::new();
        let mut ends = Vec::new();
        for nth in 0..records {
            whole.extend(words(chat, nth, 240));
            ends.push((nth as u64 + 1, whole.len() as u64));
        }
        let item = HubImportItem {
            index: 0,
            session_ref: chat,
            stream: A,
            end_offset: whole.len() as u64,
            digest: digest(&whole).finish(),
            floor: 0,
            chaining: RunningSha256::new().chaining_value(),
            tail: &[],
            records: &ends,
            seq_head: records as u64,
        };
        assert_eq!(
            store
                .install_hub_manifest(cut, std::slice::from_ref(&item), None)
                .unwrap(),
            HubManifestInstall::Ready
        );
        assert!(store
            .import_hub_takeover_stream(cut, &item, &object_name(9), 1024, || Ok(
                std::io::Cursor::new(whole.as_slice())
            ))
            .unwrap());
        store.finish_hub_takeover_parts(cut).unwrap();
        if is_accepted {
            store.accept_hub_takeover(cut).unwrap();
            store.release_hub_takeover(cut).unwrap();
            assert_eq!(store.session_cut_fence(chat).unwrap(), None);
        }
        let said = self.chats.entry(chat).or_default();
        said.streams.insert(A.into(), whole);
    }

    /// Record a backup, and that the cloud has it if `is_uploaded`. All its identities
    /// are made of its number.
    pub(super) fn back_up(&mut self, is_uploaded: bool) -> u64 {
        let store = self.store.as_ref().unwrap();
        let reservation = store.reserve_generation().unwrap();
        let byte = reservation.device_seq() as u8;
        let seq = store
            .record_generation_full(
                reservation,
                [byte; 16],
                [byte; 32],
                [byte.wrapping_add(100); 16],
                1,
                ChunkPolicy::ContentDefined,
                3,
                900,
                &[],
                None,
            )
            .unwrap();
        if is_uploaded {
            store
                .complete_publication(seq, 900, 3, seq, [byte; 16])
                .unwrap();
            self.published = seq;
        } else {
            store
                .put_publication_attempt(&PublicationAttemptRow {
                    generation_seq: seq,
                    pub_id: [byte; 16],
                    attempt: 1,
                })
                .unwrap();
            store.put_publication_sources([byte; 16], b"{}").unwrap();
            store
                .put_publication_reservation(&PublicationReservationRow {
                    pub_id: [byte; 16],
                    bytes: 900,
                    expires_at: 1,
                })
                .unwrap();
        }
        seq
    }

    /// Close the store. `leaves_log` is for a program that was killed: its newest
    /// commits are only in the log.
    pub(super) fn close(&mut self, leaves_log: bool) {
        if !leaves_log {
            self.store = None;
            assert!(!self.dir.join("store.db-wal").exists());
            return;
        }
        let killed = crate::tests::store_dir();
        for name in ["store.db", "store.db-wal"] {
            std::fs::copy(self.dir.join(name), killed.join(name)).unwrap();
        }
        self.store = None;
        std::fs::remove_dir_all(&self.dir).unwrap();
        self.dir = killed;
    }

    /// What the program knows when it repairs this store.
    pub(super) fn circumstances(&self) -> Circumstances {
        Circumstances {
            enrolled: Some(OWN),
            newest_backup: Some(NotedBackup {
                computer: OWN,
                number: self.published,
            }),
        }
    }

    /// A store in which there is something of everything. `size` makes the chats longer.
    pub(super) fn of_everything(size: usize) -> Self {
        let mut sample = Self::new();
        let s = &mut sample;
        // Never uploaded, with one stream and with two.
        for number in 1..=4 {
            s.talk(chat(number), A, 6 * size);
        }
        for round in 0..3 {
            s.talk(chat(5), A, (1 + round % 2) * size);
            s.talk(chat(5), B, size);
        }
        // Wholly uploaded, and the older texts cleaned up here.
        for number in 6..=8 {
            s.talk(chat(number), A, 6 * size);
            s.lease(chat(number), LeaseState::Active);
            s.upload(chat(number), 4 * size as u64, &[]);
        }
        // Uploaded, and gone on since.
        for number in 9..=11 {
            s.talk(chat(number), A, 3 * size);
            s.talk(chat(number), B, 2 * size);
            s.lease(chat(number), LeaseState::Active);
            s.upload(chat(number), 5 * size as u64, &[]);
            s.talk(chat(number), A, 2 * size);
        }
        // Another computer has taken this one.
        s.talk(chat(12), A, 4 * size);
        s.lease(chat(12), LeaseState::Active);
        s.upload(chat(12), 3 * size as u64, &[]);
        s.lease(chat(12), LeaseState::LocalOnly);
        s.store()
            .put_lease_loss_cause(chat(12), Some(LeaseLossCause::ForeignHolder))
            .unwrap();
        // Trimmed by its module, with the cloud's consent.
        s.talk(chat(13), A, 6 * size);
        s.lease(chat(13), LeaseState::Active);
        s.upload(chat(13), 1, &[]);
        let trim = (180 + 217) as u64;
        let end = s.said(chat(13)).streams[A].len() as u64;
        s.store()
            .declare_session_checkpoint(chat(13), A, trim, end, 3)
            .unwrap();
        s.store()
            .request_session_trim(chat(13), A, trim, 3)
            .unwrap();
        s.upload(chat(13), 4 * size as u64, &[(A, trim)]);
        // Deleted, before and after an upload.
        s.talk(chat(14), A, 3 * size);
        s.store()
            .discard_session_stream(chat(14), A, false, false)
            .unwrap();
        s.talk(chat(15), A, 3 * size);
        s.lease(chat(15), LeaseState::Active);
        s.upload(chat(15), 2 * size as u64, &[]);
        s.store()
            .discard_session_stream(chat(15), A, true, false)
            .unwrap();
        // Handed over to another computer, and received from one.
        s.talk(chat(16), A, 4 * size);
        s.seal(chat(16), [0x16; 16]);
        s.hand_over([0x16; 16], true);
        s.receive(chat(17), [0x17; 16], 4 * size, true);
        s.receive(chat(18), [0x18; 16], 4 * size, true);
        s.talk(chat(18), A, 2 * size);
        // On the way out and on the way in.
        s.talk(chat(19), A, 4 * size);
        s.seal(chat(19), [0x19; 16]);
        s.receive(chat(20), [0x20; 16], 4 * size, false);

        // A tail can be the only cloud copy, or extend a saved container.
        use engram_core::cloud::v3::session::{Head, Hex};
        s.lease(chat(21), LeaseState::Active);
        s.talk(chat(21), A, 3 * size);
        s.append_cloud_tail(
            chat(21),
            Head {
                seq: 0,
                token_object_id: None,
                token_digest: None,
                header_hash: None,
            },
        );
        s.talk(chat(22), A, 3 * size);
        s.lease(chat(22), LeaseState::Active);
        s.upload(chat(22), 2 * size as u64, &[]);
        let header = digest(&s.head.to_be_bytes()).finish();
        s.talk(chat(22), A, 3 * size);
        s.append_cloud_tail(
            chat(22),
            Head {
                seq: s.head,
                token_object_id: Some(Hex(header[..16].try_into().unwrap())),
                token_digest: Some(Hex(header)),
                header_hash: Some(Hex(header)),
            },
        );

        for _ in 0..4 {
            s.back_up(true);
        }
        s.back_up(false);
        s.store()
            .put_publication_replan_exclusions(&[[9; 16]])
            .unwrap();
        s.store()
            .put_dedup_map_chunks([8; 16], &[vec![1; 64], vec![2; 64]], [3; 32])
            .unwrap();
        sample
    }
}

/// What a reader gets of a stream from its start to its end: the pieces that are here,
/// by their offsets. The program reads in the same way, and fetches what isn't here
/// from the cloud.
pub(super) fn read(store: &EngramStore, chat: Session, stream: &str) -> Vec<(u64, Vec<u8>)> {
    let end = ends(store, chat).get(stream).copied().unwrap_or(0);
    let floor = floor(store, chat, stream);
    let mut pieces = Vec::new();
    let through = i64::MAX as u64;
    store
        .visit_indexed_session_wal_page(chat, through, stream, floor..end, |bytes| {
            let frame = parse_record_frame(&bytes).unwrap();
            pieces.push((frame.offset, frame.payload.to_vec()));
            true
        })
        .unwrap();
    pieces
}

pub(super) fn floor(store: &EngramStore, chat: Session, stream: &str) -> u64 {
    store
        .session_stream_read_floor(chat, stream)
        .unwrap()
        .map_or(0, |(floor, _)| floor)
}

pub(super) fn ends(store: &EngramStore, chat: Session) -> BTreeMap<String, u64> {
    store
        .session_stream_offsets(chat)
        .unwrap()
        .into_iter()
        .collect()
}

/// Whether the door would take a record of this chat now, without asking the cloud.
pub(super) fn is_free_to_write(store: &EngramStore, chat: Session) -> bool {
    let is_held = store
        .get_lease_state(chat)
        .unwrap()
        .is_some_and(|lease| matches!(lease.state, LeaseState::Active | LeaseState::Uncertain));
    let is_local = store.locally_held_containers().unwrap().contains(&chat);
    store.session_cut_fence(chat).unwrap().is_none()
        && store.session_hub_writer_refusal(chat).unwrap().is_none()
        && (is_held || is_local)
}

/// A copy of a closed store in a directory of its own.
pub(super) fn copy_of(dir: &Path) -> PathBuf {
    let copy = crate::tests::store_dir();
    for name in ["store.db", "store.db-wal"] {
        if dir.join(name).exists() {
            std::fs::copy(dir.join(name), copy.join(name)).unwrap();
        }
    }
    copy
}
