use super::*;
use crate::cloud::v3::{decide, idset};
use proptest::prelude::*;

const CHATS: [Id; 2] = [[31; 16], [32; 16]];
const DEVICES: [Id; 2] = [[41; 16], [42; 16]];
const NOW: u64 = 10;

#[derive(Clone)]
struct Plan {
    writer: Writer,
    object: JournalObject,
    receipt: Uploaded,
    entries: Vec<AppendEntry>,
    replied: bool,
}

/// A separate ledger of the records an accepted reply promised to preserve.
/// Physical head and journal contents are read by object ID from the other
/// maps; neither the ledger nor the reader derives coverage from tail.last_seq.
#[derive(Default)]
struct History {
    store: MemStore,
    next_id: u64,
    promises: BTreeMap<Id, BTreeSet<(u8, u64)>>,
    heads: BTreeMap<Id, (Id, u64)>,
    plans: Vec<Plan>,
    keys: Option<claim::ReceiptKeys>,
}

fn writer(device: Id) -> Writer {
    Writer {
        device,
        term: 1,
        instance: device,
    }
}

fn records(first: u64, last: u64) -> impl Iterator<Item = (u8, u64)> {
    (first..=last).map(|seq| (u8::from(seq % 2 == 0), seq))
}

impl History {
    fn new() -> Self {
        let mut h = Self {
            keys: Some(claim::ReceiptKeys::derive(&[45; 32])),
            ..Self::default()
        };
        h.wipe();
        h
    }

    fn id(&mut self) -> Id {
        self.next_id += 1;
        let mut id = [1; 16];
        id[..8].copy_from_slice(&self.next_id.to_le_bytes());
        id
    }

    fn wipe(&mut self) {
        self.store = MemStore::default();
        self.store.registers.quota_bytes = 1_000_000;
        for device in DEVICES {
            self.store.leases.insert(
                device,
                Lease {
                    term: 1,
                    instance: device,
                    expires_at: 20,
                },
            );
        }
        self.promises.clear();
        self.heads.clear();
    }

    fn bind(&mut self, chat: Id) {
        let previous = self.store.containers.get(&chat).cloned();
        let (w, head, gen) = previous.as_ref().map_or_else(
            || (writer(DEVICES[0]), decide::empty_head(), 0),
            |c| {
                (
                    writer(c.holder_device),
                    c.head.clone(),
                    if c.released {
                        c.bind_gen
                    } else {
                        c.bind_gen - 1
                    },
                )
            },
        );
        let Ok(effects) = decide::container_bind(&self.store, chat, w, &head, gen, NOW) else {
            return;
        };
        self.store.apply(&effects).unwrap();
        if previous.is_none() {
            self.new_copy(chat);
        } else {
            let generation = self.store.containers[&chat].bind_gen;
            let options = TailOptions {
                with_tail: true,
                ..TailOptions::default()
            };
            if let Some(tail) =
                after_acquire(self.store.chat_tail(chat).unwrap(), generation, options).unwrap()
            {
                self.store.apply(&[Effect::ChatTail(chat, tail)]).unwrap();
            }
        }
    }

    fn new_copy(&mut self, chat: Id) {
        let copy = self.id();
        self.promises.insert(copy, BTreeSet::new());
        self.store
            .apply(&[Effect::ChatTail(chat, ChatTail::empty(Some(copy)))])
            .unwrap();
    }

    fn represented_head(&self, c: &Container) -> u64 {
        c.head.token_object_id.map_or(0, |id| self.heads[&id.0].1)
    }

    fn plan(&mut self, w: Writer, read: bool) -> Option<usize> {
        let entries = CHATS
            .iter()
            .filter_map(|&chat| {
                let c = self.store.containers.get(&chat)?;
                let tail = self.store.chat_tails[&chat].view;
                let base_last_seq = self.represented_head(c);
                Some(AppendEntry {
                    session_ref: Hex(chat),
                    copy_id: tail.copy_id,
                    bind_gen: c.bind_gen,
                    head: c.head.clone(),
                    previous: tail.object_id().map(Hex),
                    base_last_seq,
                    last_seq: base_last_seq.max(tail.last_seq) + 4,
                    tail_read: if read {
                        tail.object_id().map(Hex)
                    } else {
                        None
                    },
                })
            })
            .collect::<Vec<_>>();
        if entries.is_empty() {
            return None;
        }
        let id = self.id();
        let object = JournalObject {
            object_id: Hex(id),
            wire_len: 250,
            wire_b3: Hex([88; 32]),
            key_epoch: 0,
            encoding: Encoding::Zstd as u8,
        };
        let binding = object.binding();
        let batch_id = self.id();
        let key = BatchKey {
            domain: Domain::Journal,
            owner: w.device,
            seq_key: SeqKey::ClientKey(id),
        };
        let effects = decide::claim_admission(
            &self.store,
            decide::ClaimRequest {
                key,
                batch_id,
                device: w.device,
                claims: vec![binding.clone()],
                writer: Some(w),
            },
            NOW,
        )
        .unwrap();
        self.store.apply(&effects).unwrap();
        let receipt = Uploaded {
            batch_id: Hex(batch_id),
            object_id: Hex(id),
            receipt: Hex(claim::mac(
                &self.keys.as_ref().unwrap().upload,
                &claim::upload_mac_input([0; 16], batch_id, &binding),
            )),
        };
        let index = self.plans.len();
        self.plans.push(Plan {
            writer: w,
            object,
            receipt,
            entries,
            replied: false,
        });
        Some(index)
    }

    fn send(&mut self, index: usize) -> Vec<Hex<16>> {
        let req = &self.plans[index];
        let result = append(
            &self.store,
            Append {
                writer: req.writer,
                object: req.object,
                receipt: req.receipt.clone(),
                entries: &req.entries,
            },
            Receipts {
                account: [0; 16],
                keys: self.keys.as_ref().unwrap(),
            },
            NOW,
        )
        .unwrap();
        if req.replied {
            assert!(result.effects.is_empty());
            let current: Vec<_> = req
                .entries
                .iter()
                .filter(|e| {
                    self.store
                        .chat_tails
                        .get(&e.session_ref.0)
                        .is_some_and(|t| t.view.object_id() == Some(req.object.object_id.0))
                })
                .map(|e| e.session_ref)
                .collect();
            assert_eq!(current, result.accepted);
        }
        if !result.effects.is_empty() {
            self.store.apply(&result.effects).unwrap();
            for entry in req
                .entries
                .iter()
                .filter(|e| result.accepted.contains(&e.session_ref))
            {
                let expected = self.promises.get_mut(&entry.copy_id.unwrap().0).unwrap();
                expected.extend(records(1, entry.last_seq));
            }
            self.plans[index].replied = true;
        }
        result.accepted
    }

    fn save(&mut self, chat: Id, covering: bool) {
        let Some(mut c) = self.store.containers.get(&chat).cloned() else {
            return;
        };
        if c.released {
            return;
        }
        let tail = self.store.chat_tails[&chat];
        let base = self.represented_head(&c);
        let last = if covering {
            tail.view.last_seq.max(base + 1)
        } else if tail.view.last_seq > base + 1 {
            base + 1
        } else {
            return;
        };
        let token = self.id();
        let update =
            after_save(Some(tail), c.bind_gen, tail.view.object_id().map(Hex), last).unwrap();
        c.head = super::super::super::session::Head {
            seq: c.head.seq + 1,
            token_object_id: Some(Hex(token)),
            token_digest: Some(Hex([2; 32])),
            header_hash: Some(Hex([3; 32])),
        };
        c.closure_digest = idset::content_digest(&[token]);
        let copy = tail.view.copy_id.unwrap().0;
        self.heads.insert(token, (copy, last));
        let mut effects = vec![Effect::Container(c)];
        if let Some(tail) = update {
            effects.push(Effect::ChatTail(chat, tail));
        }
        self.store.apply(&effects).unwrap();
        self.promises
            .get_mut(&copy)
            .unwrap()
            .extend(records(1, last));
    }

    fn release(&mut self, chat: Id) {
        if let Some(c) = self.store.containers.get_mut(&chat).filter(|c| !c.released) {
            c.released = true;
            c.bind_gen += 1;
        }
    }

    fn take(&mut self, chat: Id) {
        if self.store.set_asides.contains_key(&chat) {
            self.return_copy(chat, Some(writer(DEVICES[1])));
            return;
        }
        let Some(mut c) = self.store.containers.get(&chat).cloned() else {
            return;
        };
        let tail = self.store.chat_tails[&chat];
        let options = TailOptions {
            with_tail: true,
            tail: Some(tail.view.object_id().map(Hex)),
            ..TailOptions::default()
        };
        compare(Some(tail), options.tail).unwrap();
        c.holder_device = if c.holder_device == DEVICES[0] {
            DEVICES[1]
        } else {
            DEVICES[0]
        };
        c.released = false;
        c.bind_gen += 1;
        if let Some(new_tail) = after_acquire(Some(tail), c.bind_gen, options).unwrap() {
            self.store
                .apply(&[Effect::ChatTail(chat, new_tail)])
                .unwrap();
        }
        self.store.apply(&[Effect::Container(c)]).unwrap();
    }

    fn replace(&mut self, chat: Id) {
        let Some(old) = self.store.containers.get(&chat).cloned() else {
            return;
        };
        let Ok(current) = decide::container_replace(
            &self.store,
            decide::ReplacementFence {
                session: chat,
                writer: writer(old.holder_device),
                head: &old.head,
                bind_gen: old.bind_gen,
            },
            NOW,
        ) else {
            return;
        };
        self.store.set_asides.insert(chat, old);
        let tail = self.store.chat_tails.remove(&chat).unwrap();
        self.store.set_aside_tails.insert(chat, tail);
        self.store.apply(&[Effect::Container(current)]).unwrap();
        self.new_copy(chat);
    }

    fn return_copy(&mut self, chat: Id, w: Option<Writer>) {
        let Some(saved) = self.store.set_asides.remove(&chat) else {
            return;
        };
        let current = self.store.containers.get(&chat);
        let (restored, _) = decide::restore_set_aside(&self.store, saved, current, w).unwrap();
        let discarded = self
            .store
            .chat_tails
            .remove(&chat)
            .unwrap()
            .view
            .copy_id
            .unwrap()
            .0;
        self.promises.remove(&discarded).unwrap();
        let saved_tail = self.store.set_aside_tails.remove(&chat).unwrap();
        let options = TailOptions {
            with_tail: w.is_some(),
            ..TailOptions::default()
        };
        let restored_tail = after_acquire(Some(saved_tail), restored.bind_gen, options)
            .unwrap()
            .unwrap_or(saved_tail);
        self.store
            .apply(&[
                Effect::Container(restored),
                Effect::ChatTail(chat, restored_tail),
            ])
            .unwrap();
    }

    fn discard(&mut self, chat: Id) {
        let Some(c) = self.store.containers.get(&chat).cloned() else {
            return;
        };
        let tail = self.store.chat_tails[&chat];
        let Ok(Some((removed, _))) = decide::container_discard_with_tail(
            &self.store,
            decide::ReplacementFence {
                session: chat,
                writer: writer(c.holder_device),
                head: &c.head,
                bind_gen: c.bind_gen,
            },
            true,
            tail.view.object.is_some(),
            NOW,
        ) else {
            return;
        };
        self.store
            .apply(&[Effect::RemoveContainer {
                session_ref: chat,
                set_version: removed.set_version,
                indexes: removed.indexes,
            }])
            .unwrap();
        self.promises.remove(&tail.view.copy_id.unwrap().0).unwrap();
        if let Some(aside) = self.store.set_aside_tails.remove(&chat) {
            self.store.set_asides.remove(&chat).unwrap();
            self.promises
                .remove(&aside.view.copy_id.unwrap().0)
                .unwrap();
        }
    }

    fn mark(&mut self) {
        self.store.registers.watermark = self.store.registers.event_seq;
        self.store
            .apply(&decide::mark(&self.store, NOW).unwrap())
            .unwrap();
        let mark = self.store.mark.as_ref().unwrap();
        for id in self.store.tail_objects().unwrap() {
            assert!(mark.ids.contains(&id));
        }
    }

    fn check(&self) {
        let mut live_copies = BTreeSet::new();
        // Check fresh claims with the recent-event interval already consumed.
        // Otherwise a recent claim could hide the loss of the tail's own protection.
        let mut snapshot = self.store.clone();
        snapshot.registers.watermark = snapshot.registers.event_seq;
        let facts = decide::live_contributors(&snapshot, NOW).unwrap();
        for (containers, tails) in [
            (&self.store.containers, &self.store.chat_tails),
            (&self.store.set_asides, &self.store.set_aside_tails),
        ] {
            assert_eq!(containers.len(), tails.len());
            for (chat, c) in containers {
                let tail = tails[chat];
                let copy = tail.view.copy_id.unwrap().0;
                assert!(live_copies.insert(copy));
                let mut represented = BTreeSet::new();
                let head = if let Some(token) = c.head.token_object_id {
                    let (id, seq) = self.heads[&token.0];
                    assert_eq!(id, copy);
                    represented.extend(records(1, seq));
                    seq
                } else {
                    0
                };
                if let Some(object) = tail.view.object {
                    assert_eq!(
                        decide::deletion_claim_check(&facts, object.object_id.0),
                        decide::ClaimCheck::Halt(decide::ContributorKind::C8)
                    );
                    let journal = self.plans.iter().find(|p| p.object == object).unwrap();
                    let entry = journal
                        .entries
                        .iter()
                        .find(|e| e.session_ref.0 == *chat)
                        .unwrap();
                    assert_eq!(entry.copy_id, Some(Hex(copy)), "records from another copy");
                    for record in records((head + 1).max(entry.base_last_seq + 1), entry.last_seq) {
                        assert!(represented.insert(record), "a record was read twice");
                    }
                }
                assert_eq!(represented, self.promises[&copy]);
            }
        }
        assert_eq!(live_copies, self.promises.keys().copied().collect());
    }
}

proptest! {
    #[test]
    fn journal_model_keeps_two_chats_reachable_under_reordered_steps(actions in prop::collection::vec(any::<u8>(), 20..50)) {
        let mut history = History::new();
        let a = writer(DEVICES[0]);
        for chat in CHATS { history.bind(chat); }
        history.mark();
        let first = history.plan(a,true).unwrap();
        assert_eq!(history.send(first),CHATS.map(Hex));
        history.check();
        let delayed = history.plan(a,true).unwrap();
        history.save(CHATS[0],false);
        history.check();
        assert_eq!(history.send(delayed),vec![Hex(CHATS[1])]);
        assert_eq!(history.send(first),vec![Hex(CHATS[0])]);
        history.replace(CHATS[0]);
        history.mark();
        history.return_copy(CHATS[0],None);
        history.check();

        for n in actions {
            let chat = CHATS[usize::from(n & 1)];
            let w = writer(DEVICES[usize::from(n >> 7)]);
            match (n >> 1) % 13 {
                0 => { history.plan(w,n & 2 == 0); }
                1 => { history.send(n as usize % history.plans.len()); }
                2 => { if let Some(index) = history.plan(w,true) { history.send(index); } }
                3 => history.save(chat,false),
                4 => history.save(chat,true),
                5 => history.release(chat),
                6 => history.bind(chat),
                7 => history.take(chat),
                8 => history.replace(chat),
                9 => history.return_copy(chat,None),
                10 => history.discard(chat),
                11 => history.mark(),
                _ => history.wipe(),
            }
            history.check();
        }
    }
}

#[test]
fn journal_orphan_tail_blocks_missing_confirmation_and_history_retry() {
    let mut store = MemStore::default();
    let obj = Object {
        id: [6; 16],
        wire_len: 250,
        uploaded_at: 9,
    };
    let candidate = Candidate {
        object: obj.clone(),
        first_seen: 0,
        uncharged: true,
        abandoned: false,
    };
    store.apply(&decide::mark(&store, NOW).unwrap()).unwrap();
    store
        .apply(&[
            Effect::Candidate(candidate.clone()),
            Effect::ChatTail(
                CHATS[0],
                ChatTail {
                    view: TailView {
                        copy_id: None,
                        last_seq: 2,
                        object: Some(JournalObject {
                            object_id: Hex(obj.id),
                            wire_len: obj.wire_len,
                            wire_b3: Hex([5; 32]),
                            key_epoch: 0,
                            encoding: Encoding::Zstd as u8,
                        }),
                    },
                    unread_bind_gen: None,
                },
            ),
        ])
        .unwrap();
    assert!(store.containers.is_empty());
    assert!(decide::confirm_missing(&store, obj.id, [7; 16], NOW)
        .unwrap()
        .is_empty());
    store
        .apply(&[Effect::Deletion(Deletion {
            batch_id: [7; 16],
            members: vec![candidate],
            state: DeleteState::Deleted,
            decremented: true,
            deleted_at: Some(NOW),
        })])
        .unwrap();
    let scan = decide::scan_merge(&store, &[obj], NOW, Some([8; 16])).unwrap();
    assert_eq!(scan.halt, Some(decide::ContributorKind::C8));
    assert!(scan.retried.is_empty());
}

/// A deletion that has begun can't be taken back, so a late append must not make
/// its object part of a chat's backup.
#[test]
fn journal_append_never_names_an_object_that_is_being_deleted() {
    let mut history = History::new();
    for chat in CHATS {
        history.bind(chat);
    }
    let index = history.plan(writer(DEVICES[0]), true).unwrap();
    let plan = history.plans[index].clone();
    let deletion = |state| {
        Effect::Deletion(Deletion {
            batch_id: [7; 16],
            members: vec![Candidate {
                object: Object {
                    id: plan.object.object_id.0,
                    wire_len: plan.object.wire_len,
                    uploaded_at: 9,
                },
                first_seen: 0,
                uncharged: true,
                abandoned: true,
            }],
            state,
            decremented: false,
            deleted_at: None,
        })
    };
    for state in [DeleteState::Claimed, DeleteState::IntentWritten] {
        history.store.apply(&[deletion(state)]).unwrap();
        let refused = append(
            &history.store,
            Append {
                writer: plan.writer,
                object: plan.object,
                receipt: plan.receipt.clone(),
                entries: &plan.entries,
            },
            Receipts {
                account: [0; 16],
                keys: history.keys.as_ref().unwrap(),
            },
            NOW,
        );
        assert_eq!(refused.err(), Some(Refusal::ObjectBeingDeleted));
    }
}
