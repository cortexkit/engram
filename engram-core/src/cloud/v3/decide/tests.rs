use super::*;
use crate::{cloud::v3::session::Hex, envelope::ObjectType};

#[test]
fn replacement_start_checks_lease_head_binding_batch_handoff_and_pending_copy() {
    let mut s = store();
    bind(&mut s, 9, 1, 0);
    let head = empty_head();
    let fence = ReplacementFence {
        session: id(9),
        writer: writer(1),
        head: &head,
        bind_gen: 1,
    };
    assert_eq!(
        container_replace(
            &s,
            ReplacementFence {
                writer: writer(3),
                ..fence
            },
            0
        ),
        Err(Refusal::DeviceLeaseNotActive)
    );
    assert_eq!(
        container_replace(
            &s,
            ReplacementFence {
                writer: writer(2),
                ..fence
            },
            0
        ),
        Err(Refusal::TakenOver)
    );
    assert_eq!(
        container_replace(
            &s,
            ReplacementFence {
                bind_gen: 0,
                ..fence
            },
            0
        ),
        Err(Refusal::TakenOver)
    );
    let wrong = Head {
        seq: 1,
        ..head.clone()
    };
    assert_eq!(
        container_replace(
            &s,
            ReplacementFence {
                head: &wrong,
                ..fence
            },
            0
        ),
        Err(Refusal::HeadConflict)
    );
    let batch = session_key(9, 3);
    s.open_batches.insert(batch);
    assert_eq!(
        container_replace(&s, fence, 0),
        Err(Refusal::ClaimBatchConflict)
    );
    s.open_batches.remove(&batch);
    s.containers.get_mut(&id(9)).unwrap().handoff_to = Some(id(2));
    assert_eq!(
        container_replace(&s, fence, 0),
        Err(Refusal::ContainerHandedOff)
    );
    s.containers.get_mut(&id(9)).unwrap().handoff_to = None;
    let current = container_replace(&s, fence, 0).unwrap();
    assert_eq!(current.bind_gen, 2);
    assert_eq!(current.set_version, 1);
    assert_eq!(current.head, empty_head());
    s.set_asides
        .insert(id(9), s.containers.insert(id(9), current).unwrap());
    let fence = ReplacementFence {
        bind_gen: 2,
        ..fence
    };
    assert_eq!(
        container_replace(&s, fence, 0),
        Err(Refusal::ClaimBatchConflict)
    );
    assert_eq!(
        container_replaced(&s, fence, 0).err(),
        Some(Refusal::HeadConflict)
    );
    let old = s.set_aside(id(9)).unwrap().unwrap();
    let (again, drop) = container_replace_again(&s, fence, 0).unwrap();
    assert_eq!((again.bind_gen, again.set_version), (3, 2));
    assert_eq!(drop.set_version, 1);
    s.open_batches.insert(batch);
    assert_eq!(
        container_replace_again(&s, fence, 0).err(),
        Some(Refusal::ClaimBatchConflict)
    );
    s.open_batches.remove(&batch);
    s.set_asides.clear();
    assert_eq!(
        container_replace_again(&s, fence, 0).err(),
        Some(Refusal::TakenOver)
    );
    s.set_asides.insert(id(9), old.clone());
    assert_eq!(s.containers().unwrap().len(), 2);
    let (restored, drop) =
        restore_set_aside(&s, old.clone(), s.containers.get(&id(9)), Some(writer(2))).unwrap();
    assert_eq!(restored.bind_gen, 3);
    assert_eq!(restored.holder_device, id(2));
    // An older Worker can have removed the unfinished copy.
    s.containers.remove(&id(9));
    assert_eq!(
        container_bind(&s, id(9), writer(1), &head, 0, 0),
        Err(Refusal::TakenOver)
    );
    assert_eq!(restored.head, old.head);
    assert_eq!(restored.set_version, old.set_version);
    assert_eq!(drop.unwrap().set_version, 1);
}

#[test]
fn replacement_discard_empty_requires_its_open_attempt() {
    let mut s = store();
    let head = empty_head();
    let fence = ReplacementFence {
        session: id(9),
        writer: writer(1),
        head: &head,
        bind_gen: 1,
    };
    assert!(container_discard(&s, fence, false, 0).unwrap().is_none());
    bind(&mut s, 9, 1, 0);
    assert_eq!(
        container_discard(&s, fence, true, 0).err(),
        Some(Refusal::HeadConflict)
    );
    let new = container_replace(&s, fence, 0).unwrap();
    s.set_asides
        .insert(id(9), s.containers.insert(id(9), new).unwrap());
    let fence = ReplacementFence {
        bind_gen: 2,
        ..fence
    };
    assert_eq!(
        container_discard(&s, fence, false, 0).err(),
        Some(Refusal::TakenOver)
    );
    let (active, old) = container_discard(&s, fence, true, 0).unwrap().unwrap();
    assert_eq!(active.set_version, 1);
    assert_eq!(old.unwrap().set_version, 0);
}

#[test]
fn replacement_never_drops_an_index_still_used_by_the_survivor() {
    let mut s = store();
    bind(&mut s, 9, 1, 0);
    let mut old = s.container(id(9)).unwrap().unwrap();
    old.head = Head {
        seq: 1,
        token_object_id: Some(Hex(id(4))),
        token_digest: None,
        header_hash: None,
    };
    old.set = vec![id(3)];
    old.closure_digest = idset::content_digest(&[id(3), id(4), id(5)]);
    s.indexes.insert(
        id(3),
        Index {
            session_ref: id(9),
            kind: IndexKind::Leaf,
            finalized: true,
            members: vec![id(5)],
        },
    );
    let mut current = old.clone();
    current.bind_gen = 5;
    current.set_version = 3;
    current.head.token_object_id = Some(Hex(id(6)));
    current.closure_digest = idset::content_digest(&[id(3), id(5), id(6)]);
    s.set_asides.insert(id(9), old.clone());
    s.containers.insert(id(9), current.clone());
    let fence = ReplacementFence {
        session: id(9),
        writer: writer(1),
        head: &current.head,
        bind_gen: 5,
    };
    assert!(container_replaced(&s, fence, 0).unwrap().indexes.is_empty());
    let (restored, drop) = restore_set_aside(&s, old, Some(&current), None).unwrap();
    assert!(drop.unwrap().indexes.is_empty());
    assert!(restored.released);
    assert_eq!(restored.bind_gen, 6);
    let (active, old) = container_discard(&s, fence, false, 0).unwrap().unwrap();
    assert!(active.indexes.is_empty());
    assert_eq!(old.unwrap().indexes, [id(3)]);
}

#[test]
fn reserve_zero_quota_uses_the_ten_gib_default() {
    let mut s = store();
    s.registers.quota_bytes = 0;
    let reservation = Reservation {
        pub_id: id(90),
        device: id(1),
        expires_at: 10,
        unspent: 10 * 1024 * 1024 * 1024,
        sources: vec![],
        state: ReservationState::Open,
    };
    let mut above = reservation.clone();
    above.unspent += 1;
    assert_eq!(
        reserve(&s, above, 1),
        Err(Refusal::PublishStorageCeilingExceeded)
    );
    let effects = reserve(&s, reservation, 1).unwrap();
    s.apply(&effects).unwrap();
    assert_eq!(s.registers.used_bytes, 10 * 1024 * 1024 * 1024);
    assert_eq!(
        s.registers.quota_bytes, 0,
        "the stored sentinel stays unchanged"
    );
    let next = Reservation {
        pub_id: id(91),
        device: id(1),
        expires_at: 10,
        unspent: 1,
        sources: vec![],
        state: ReservationState::Open,
    };
    assert_eq!(
        reserve(&s, next, 1),
        Err(Refusal::PublishStorageCeilingExceeded)
    );
}

pub(super) fn id(n: u8) -> Id {
    [n; 16]
}
pub(super) fn writer(device: u8) -> Writer {
    Writer {
        device: id(device),
        term: 1,
        instance: id(device + 100),
    }
}
pub(super) fn store() -> MemStore {
    let mut s = MemStore::default();
    s.registers.quota_bytes = u64::MAX;
    for d in [1, 2] {
        s.leases.insert(
            id(d),
            Lease {
                term: 1,
                instance: id(d + 100),
                expires_at: u64::MAX,
            },
        );
    }
    s
}
pub(super) fn keys() -> ReceiptKeys {
    ReceiptKeys::derive(&[9; 32])
}
pub(super) fn auth(keys: &ReceiptKeys) -> Receipts<'_> {
    Receipts {
        account: id(99),
        keys,
    }
}
pub(super) fn session_key(session: u8, seq: u8) -> BatchKey {
    BatchKey {
        domain: Domain::Session,
        owner: id(session),
        seq_key: SeqKey::ClientKey(id(seq)),
    }
}
pub(super) fn claim(id: Id) -> PublishClaim {
    PublishClaim {
        object_id: id,
        object_type: ObjectType::Chunk as u8,
        wire_len: 1,
        wire_b3: [5; 32],
    }
}
pub(super) fn bind(s: &mut MemStore, session: u8, device: u8, now: u64) {
    let effects = container_bind(s, id(session), writer(device), &empty_head(), 0, now).unwrap();
    s.apply(&effects).unwrap();
}
pub(super) fn session_claim(
    s: &mut MemStore,
    session: u8,
    device: u8,
    seq: u8,
    ids: &[Id],
    now: u64,
) -> BatchKey {
    let key = session_key(session, seq);
    let effects = claim_admission(
        s,
        ClaimRequest {
            key,
            batch_id: id(seq),
            device: id(device),
            claims: ids.iter().map(|id| claim(*id)).collect(),
            writer: Some(writer(device)),
        },
        now,
    )
    .unwrap();
    s.apply(&effects).unwrap();
    key
}

#[test]
fn session_claim_checks_type_limit_but_replays_a_stored_claim() {
    let mut store = store();
    bind(&mut store, 10, 1, 0);
    let mut token = claim(id(11));
    token.object_type = ObjectType::Token as u8;
    token.wire_len = crate::envelope::wire_cap(ObjectType::Token);
    let mut request = ClaimRequest {
        key: session_key(10, 12),
        batch_id: id(13),
        device: id(1),
        claims: vec![token],
        writer: Some(writer(1)),
    };
    let effects = claim_admission(&store, request.clone(), 0).unwrap();
    request.claims[0].wire_len += 1;
    assert_eq!(
        claim_admission(&store, request.clone(), 0),
        Err(Refusal::InvalidInput)
    );

    // Simulate a claim admitted before size checks existed. An exact retry
    // must not change the quota ledger or batch.
    store.apply(&effects).unwrap();
    store.batches.get_mut(&request.key).unwrap().claims = request.claims.clone();
    assert!(claim_admission(&store, request, 0).unwrap().is_empty());
}

pub(super) fn proof(s: &MemStore, key: BatchKey, object_id: Id) -> UploadProof {
    let b = s.batches.get(&key).unwrap();
    let c = b.claims.iter().find(|c| c.object_id == object_id).unwrap();
    UploadProof {
        key,
        batch_id: b.batch_id,
        object_id,
        receipt: claim::mac(
            &keys().upload,
            &claim::upload_mac_input(id(99), b.batch_id, c),
        ),
    }
}
pub(super) fn cas(
    s: &MemStore,
    session: u8,
    device: u8,
    set: Vec<Id>,
    token: Id,
    proofs: Vec<UploadProof>,
) -> Cas {
    let seq = s.containers[&id(session)].head.seq;
    let closure =
        closure::closure(id(session), &set, token, |id| s.indexes.get(id).cloned()).unwrap();
    Cas {
        session_ref: id(session),
        writer: writer(device),
        expected_seq: seq,
        head: Head {
            seq: seq + 1,
            token_object_id: Some(Hex(token)),
            token_digest: Some(Hex([0; 32])),
            header_hash: Some(Hex([0; 32])),
        },
        set_digest: idset::content_digest(&set),
        closure_digest: idset::content_digest(&closure),
        set,
        uploads: proofs,
    }
}
pub(super) fn generation(device: u8, rank: u64, ids: Vec<Id>) -> Generation {
    Generation {
        key: GenerationKey {
            device: id(device),
            rank,
        },
        state: GenerationState::Retained,
        manifest: ids[0],
        full: ids.clone(),
        generation_section: ids,
        sections: BTreeMap::new(),
        floors: BTreeSet::new(),
    }
}

#[test]
fn reservation_cap_and_upload_window_fit_sighting_grace() {
    assert!(std::hint::black_box(MAX_RESERVATION_MS + MAX_EDGE_UPLOAD_MS) < SIGHTING_GRACE_MS);
    let s = store();
    let p = Reservation {
        pub_id: id(8),
        device: id(1),
        expires_at: MAX_RESERVATION_MS + 10,
        unspent: 10,
        sources: vec![],
        state: ReservationState::Open,
    };
    assert!(reserve(&s, p.clone(), 10).is_ok());
    assert_eq!(reserve(&s, p, 9), Err(Refusal::ReservationTooLong));
}

#[test]
fn an_open_reservation_can_be_extended_but_never_changed_or_shortened() {
    const HOUR: u64 = 60 * 60 * 1000;
    let mut s = store();
    let source = generation(1, 1, vec![id(30)]);
    s.generations.insert(source.key, source.clone());
    let reservation = Reservation {
        pub_id: id(8),
        device: id(1),
        expires_at: 48 * HOUR,
        unspent: 3,
        sources: vec![source.key],
        state: ReservationState::Open,
    };
    let effects = reserve(&s, reservation.clone(), 0).unwrap();
    s.apply(&effects).unwrap();
    let key = BatchKey {
        domain: Domain::Publish,
        owner: id(8),
        seq_key: SeqKey::BatchSeq(0),
    };
    let effects = claim_admission(
        &s,
        ClaimRequest {
            key,
            batch_id: id(9),
            device: id(1),
            claims: vec![claim(id(20)), claim(id(21))],
            writer: None,
        },
        0,
    )
    .unwrap();
    s.apply(&effects).unwrap();
    let receipt = proof(&s, key, id(20));
    let registers = s.registers.clone();
    let asked = |expires_at| Reservation {
        expires_at,
        ..reservation.clone()
    };

    let now = 40 * HOUR;
    let effects = extend_reservation(&s, &asked(now + 48 * HOUR), now).unwrap();
    s.apply(&effects).unwrap();
    assert_eq!(s.reservations[&id(8)].expires_at, 88 * HOUR);
    assert_eq!(s.reservations[&id(8)].unspent, 1, "claims stay deducted");
    assert_eq!(s.batches[&key].expires_at, 88 * HOUR);
    assert_eq!(s.registers, registers, "an extension charges nothing");
    // A lost reply is asked again, and an older request can arrive last.
    for late in [88 * HOUR, 60 * HOUR, 48 * HOUR] {
        assert_eq!(extend_reservation(&s, &asked(late), now), Ok(vec![]));
    }
    // The upload receipt from before still proves the upload afterwards.
    assert!(uploaded(&s, &receipt, auth(&keys()), 87 * HOUR).is_ok());

    let conflict = Err(Refusal::ClaimBatchConflict);
    let now = 41 * HOUR;
    let later = asked(89 * HOUR);
    for changed in [
        Reservation {
            unspent: 4,
            ..later.clone()
        },
        Reservation {
            sources: vec![],
            ..later.clone()
        },
        Reservation {
            device: id(2),
            ..later.clone()
        },
        Reservation {
            pub_id: id(7),
            ..later.clone()
        },
    ] {
        assert_eq!(extend_reservation(&s, &changed, now), conflict);
    }
    assert_eq!(
        extend_reservation(&s, &asked(now + 48 * HOUR + 1), now),
        Err(Refusal::ReservationTooLong)
    );
    // The reservation is over at its expiry, even before the alarm sees that.
    assert_eq!(
        extend_reservation(&s, &asked(120 * HOUR), 88 * HOUR),
        conflict
    );
    let mut resolving = s.clone();
    resolving.batches.get_mut(&key).unwrap().state = BatchState::Resolving;
    assert_eq!(extend_reservation(&resolving, &later, now), conflict);
    let effects = expire_reservation(&s, id(8)).unwrap();
    s.apply(&effects).unwrap();
    assert_eq!(extend_reservation(&s, &later, now), conflict);
}

#[test]
fn only_bind_creates_and_lost_reply_is_idempotent() {
    let mut s = store();
    let request = ClaimRequest {
        key: session_key(10, 1),
        batch_id: id(5),
        device: id(1),
        claims: vec![claim(id(20))],
        writer: Some(writer(1)),
    };
    assert_eq!(
        claim_admission(&s, request.clone(), 0),
        Err(Refusal::ContainerNotBound)
    );
    let absent = Cas {
        session_ref: id(10),
        writer: writer(1),
        expected_seq: 0,
        head: empty_head(),
        set: vec![],
        set_digest: [0; 16],
        closure_digest: [0; 16],
        uploads: vec![],
    };
    assert_eq!(
        session_cas(&s, absent, auth(&keys()), 0),
        Err(Refusal::ContainerNotBound)
    );
    bind(&mut s, 10, 1, 0);
    let c = s.containers[&id(10)].clone();
    assert_eq!(c.bind_gen, 1);
    assert!(!c.released);
    assert_eq!(c.head, empty_head());
    assert!(c.set.is_empty());
    assert_eq!(
        container_bind(&s, id(10), writer(1), &empty_head(), 0, 0).unwrap(),
        vec![]
    );
    assert_eq!(
        container_bind(&s, id(10), writer(2), &empty_head(), 0, 0),
        Err(Refusal::TakenOver)
    );
    assert_eq!(s.containers[&id(10)], c);
    assert!(claim_admission(&s, request, 0).is_ok());
    s.leases.get_mut(&id(1)).unwrap().expires_at = 1;
    assert_eq!(
        container_bind(&s, id(10), writer(1), &empty_head(), 0, 1),
        Err(Refusal::DeviceLeaseNotActive)
    );
}

#[test]
fn admission_uses_keyed_directory_and_retries_exact_body() {
    let mut s = store();
    bind(&mut s, 10, 1, 0);
    bind(&mut s, 11, 2, 0);
    let key = session_claim(&mut s, 10, 1, 1, &[id(20)], 0);
    for n in 0..1000 {
        let mut b = s.batches[&key].clone();
        b.key = BatchKey {
            domain: Domain::Publish,
            owner: id(60),
            seq_key: SeqKey::BatchSeq(n),
        };
        b.state = BatchState::Resolved;
        b.settlements[0] = Settlement::Refunded;
        s.batches.insert(b.key, b);
    }
    let request = ClaimRequest {
        key,
        batch_id: id(99),
        device: id(1),
        claims: vec![claim(id(20))],
        writer: Some(writer(1)),
    };
    assert!(claim_admission(&s, request.clone(), 0).unwrap().is_empty());
    let mut changed = request.clone();
    changed.claims[0].wire_len += 1;
    assert_eq!(
        claim_admission(&s, changed, 0),
        Err(Refusal::ClaimBatchConflict)
    );
    let mut other = request;
    other.key = session_key(11, 1);
    other.device = id(2);
    other.writer = Some(writer(2));
    assert_eq!(
        claim_admission(&s, other.clone(), 0),
        Err(Refusal::ObjectExists)
    );
    let effects = expire_session_batch(&s, key, SESSION_CLAIM_TTL_MS).unwrap();
    s.apply(&effects).unwrap();
    assert!(s.open_batches.contains(&key));
    let effects = settle(
        &s,
        key,
        &[(id(20), HeadObservation::Absent)],
        SESSION_CLAIM_TTL_MS + MAX_EDGE_UPLOAD_MS,
    )
    .unwrap();
    s.apply(&effects).unwrap();
    assert!(!s.open_batches.contains(&key));
    assert_eq!(claim_admission(&s, other, 0), Err(Refusal::ObjectExists));
}

#[test]
fn settlement_is_once_only_and_abandoned_bypasses_only_grace() {
    let mut s = store();
    bind(&mut s, 10, 1, 0);
    let key = session_claim(&mut s, 10, 1, 1, &[id(20), id(21), id(22), id(23)], 0);
    let c = cas(&s, 10, 1, vec![], id(20), vec![proof(&s, key, id(20))]);
    s.apply(&session_cas(&s, c, auth(&keys()), 0).unwrap())
        .unwrap();
    s.apply(&expire_session_batch(&s, key, SESSION_CLAIM_TTL_MS).unwrap())
        .unwrap();
    let observations = [
        (id(20), HeadObservation::Absent),
        (id(21), HeadObservation::Absent),
        (id(22), HeadObservation::ForeignBind),
        (id(23), HeadObservation::OwnBind { uploaded_at: 0 }),
    ];
    let at = SESSION_CLAIM_TTL_MS + MAX_EDGE_UPLOAD_MS;
    assert_eq!(
        settle(&s, key, &observations, at - 1),
        Err(Refusal::ClaimExpired)
    );
    let effects = settle(&s, key, &observations, at).unwrap();
    assert!(effects.contains(&Effect::Uncharged(id(21), at)));
    s.apply(&effects).unwrap();
    assert_eq!(
        s.batches[&key].settlements,
        [
            Settlement::Named,
            Settlement::Refunded,
            Settlement::Refunded,
            Settlement::Kept
        ]
    );
    assert_eq!(s.batches[&key].state, BatchState::Resolved);
    assert_eq!(s.registers.used_bytes, 2);
    assert_eq!(s.registers.pending_claim_bytes, 0);
    assert_eq!(s.registers.claimed_bytes, 2);
    assert_eq!(s.registers.abandoned_kept_bytes, 1);
    assert_eq!(s.registers.uploaded_bytes, 1);
    assert_eq!(s.registers.live_bytes().unwrap(), 1);
    assert_eq!(s.registers.live_objects().unwrap(), 1);
    assert!(s.uncharged.contains(&id(21)));
    assert!(!s.uncharged.contains(&id(22)));
    assert!(settle(&s, key, &observations, at).unwrap().is_empty());
    let deletion = claim_deletion(&s, id(70), at).unwrap();
    s.apply(&deletion.effects).unwrap();
    assert_eq!(s.registers.abandoned_kept_bytes, 0);
    assert_eq!(s.registers.deleting_bytes, 1);
    assert_eq!(s.deletions[&id(70)].members[0].object.id, id(23));
    s.apply(&intent_written(&s, id(70)).unwrap()).unwrap();
    s.apply(&confirm_delete(&s, id(70), at).unwrap()).unwrap();
    assert_eq!(s.registers.used_bytes, 1);
    assert!(confirm_delete(&s, id(70), at).unwrap().is_empty());
}

#[test]
fn cas_index_additions_need_fresh_receipts_even_after_finalize() {
    let mut s = store();
    bind(&mut s, 10, 1, 0);
    let key = session_claim(&mut s, 10, 1, 1, &[id(20), id(21), id(22)], 0);
    let token = proof(&s, key, id(20));
    let index = proof(&s, key, id(21));
    let child = proof(&s, key, id(22));
    s.apply(
        &index_declare(
            &s,
            id(21),
            Index {
                session_ref: id(10),
                kind: IndexKind::Leaf,
                finalized: false,
                members: vec![],
            },
            writer(1),
            &index,
            auth(&keys()),
            0,
        )
        .unwrap(),
    )
    .unwrap();
    s.apply(
        &index_finalize(
            &s,
            id(21),
            vec![id(22)],
            writer(1),
            std::slice::from_ref(&child),
            auth(&keys()),
            0,
        )
        .unwrap(),
    )
    .unwrap();
    assert!(live_contributors(&s, 0)
        .unwrap()
        .iter()
        .filter(|c| c.kind == ContributorKind::C6)
        .all(|c| c.ids.is_empty()));
    let c = cas(
        &s,
        10,
        1,
        vec![id(21)],
        id(20),
        vec![token.clone(), index.clone()],
    );
    assert_eq!(
        session_cas(&s, c, auth(&keys()), 0),
        Err(Refusal::AdditionWithoutClaim)
    );
    let c = cas(&s, 10, 1, vec![id(21)], id(20), vec![token, index, child]);
    s.apply(&session_cas(&s, c, auth(&keys()), 0).unwrap())
        .unwrap();
    assert_eq!(s.batches[&key].state, BatchState::Committed);
    assert!(s.open_batches.is_empty());
    assert_eq!(
        live_contributors(&s, 0)
            .unwrap()
            .into_iter()
            .find(|c| c.kind == ContributorKind::C6)
            .unwrap()
            .ids,
        [id(22)]
    );
    let c = cas(&s, 10, 1, vec![], id(20), vec![]);
    s.apply(&session_cas(&s, c, auth(&keys()), 0).unwrap())
        .unwrap();
    let c = cas(&s, 10, 1, vec![id(21)], id(20), vec![]);
    assert_eq!(
        session_cas(&s, c, auth(&keys()), 0),
        Err(Refusal::AdditionWithoutClaim)
    );
}

#[test]
fn retired_pin_keeps_its_scope_when_floors_move() {
    let mut s = store();
    let mut g = generation(1, 1, vec![id(20), id(21)]);
    g.state = GenerationState::Retired;
    g.generation_section = vec![id(20)];
    g.sections.insert(id(30), vec![id(21)]);
    g.floors.insert(id(30));
    s.generations.insert(g.key, g.clone());
    s.apply(&pin_set(&s, id(40), g.key, 100, 0).unwrap())
        .unwrap();
    s.generations.get_mut(&g.key).unwrap().floors.clear();
    assert_eq!(s.pins[&id(40)].scope, [id(20), id(21)]);
    assert_eq!(
        pin_scope(&s, g.key, 0),
        Err(Refusal::GenerationNotRestorable)
    );
}

#[test]
fn claim_check_classifies_every_contributor_and_mark_halts_on_corruption() {
    use ContributorKind::*;
    for kind in [C1, C2, C3, C4, C5, C6, C7, E1, E2] {
        let c = [Contributor {
            kind,
            ids: vec![id(20)],
        }];
        let expected = match kind {
            C3 | E2 => ClaimCheck::Drop,
            C4 => ClaimCheck::Anomaly,
            _ => ClaimCheck::Halt(kind),
        };
        assert_eq!(deletion_claim_check(&c, id(20)), expected);
    }
    let mut s = store();
    bind(&mut s, 10, 1, 0);
    s.containers.get_mut(&id(10)).unwrap().closure_digest = [0; 16];
    s.apply(&mark(&s, 1).unwrap()).unwrap();
    assert!(s.registers.halted);
    assert_eq!(
        claim_deletion(&s, id(70), SIGHTING_GRACE_MS),
        Err(Refusal::SetCorrupt)
    );
}

#[test]
fn events_survive_an_abandoned_mark_and_are_consumed_only_by_scan() {
    let mut s = store();
    let mut g = generation(1, 1, vec![id(20)]);
    g.state = GenerationState::Quarantined(0);
    s.generations.insert(g.key, g.clone());
    s.apply(&mark(&s, 1).unwrap()).unwrap();
    s.apply(&pin_set(&s, id(30), g.key, 100, 1).unwrap())
        .unwrap();
    s.pins.clear();
    s.apply(&mark(&s, 2).unwrap()).unwrap();
    assert_eq!(s.mark.as_ref().unwrap().ids, [id(20)]);
    assert_eq!(s.registers.watermark, 0);
    s.apply(&complete_scan(&s).unwrap()).unwrap();
    assert_eq!(s.registers.watermark, 1);
    assert!(s.pin_events.is_empty());
}

#[test]
fn full_publish_batch_bounds_claim_lookup_and_state_steps() {
    const SIZE: usize = 4096;
    let mut store = store();
    let pub_id = id(60);
    let key = BatchKey {
        domain: Domain::Publish,
        owner: pub_id,
        seq_key: SeqKey::BatchSeq(0),
    };
    let reservation = Reservation {
        pub_id,
        device: id(1),
        expires_at: 100,
        unspent: SIZE as u64,
        sources: vec![],
        state: ReservationState::Open,
    };
    store
        .apply(&reserve(&store, reservation, 0).unwrap())
        .unwrap();
    let ids = (0..SIZE)
        .map(|n| (n as u128 + 1).to_be_bytes())
        .collect::<Vec<_>>();
    let mut claims = ids.iter().copied().map(claim).collect::<Vec<_>>();
    claims[0].object_type = ObjectType::Manifest as u8;
    let batch_id = id(70);
    let keys = keys();
    let uploads = claims
        .iter()
        .map(|c| UploadProof {
            key,
            batch_id,
            object_id: c.object_id,
            receipt: claim::mac(&keys.upload, &claim::upload_mac_input(id(99), batch_id, c)),
        })
        .collect();
    let request = ClaimRequest {
        key,
        batch_id,
        device: id(1),
        claims,
        writer: None,
    };
    store
        .apply(&claim_admission(&store, request, 0).unwrap())
        .unwrap();
    let request = Commit {
        pub_id,
        expected_manifest: None,
        generation: generation(1, 1, ids),
        uploads,
    };

    CLAIM_LOOKUP_STEPS.with(|steps| steps.set(0));
    BATCH_STATE_STEPS.with(|steps| steps.set(0));
    let effects = commit(&store, request, auth(&keys), 0).unwrap();
    let lookups = CLAIM_LOOKUP_STEPS.with(|steps| steps.get());
    let states = BATCH_STATE_STEPS.with(|steps| steps.get());
    eprintln!("DECISION_COST {SIZE} receipts: lookups={lookups} settlement_checks={states}");
    assert!(
        lookups > 0 && lookups <= 13 * SIZE,
        "{lookups} claim comparisons for {SIZE} receipts"
    );
    assert_eq!(
        states, SIZE,
        "the final batch state checks each member once"
    );
    store.apply(&effects).unwrap();
    assert_eq!(store.batches[&key].state, BatchState::Committed);
    assert_eq!(store.registers.pending_claim_bytes, 0);
}

#[test]
fn largest_generation_fills_one_reservation_and_one_more_object_is_refused() {
    let batches = OPEN_CLAIM_RESERVATION_CAP as u64;
    assert_eq!(batches, 32);
    assert_eq!(batches * CLAIM_BATCH_OBJECT_CAP as u64, MAX_CLOSURE);
    let mut store = store();
    let pub_id = id(60);
    let reservation = Reservation {
        pub_id,
        device: id(1),
        expires_at: 100,
        unspent: MAX_CLOSURE + 1,
        sources: vec![],
        state: ReservationState::Open,
    };
    store
        .apply(&reserve(&store, reservation, 0).unwrap())
        .unwrap();
    let mut ids: Vec<Id> = (1..=u128::from(MAX_CLOSURE) + 1)
        .map(u128::to_be_bytes)
        .collect();
    let extra = ids.pop().unwrap();
    let request = |seq: u64, claims| ClaimRequest {
        key: BatchKey {
            domain: Domain::Publish,
            owner: pub_id,
            seq_key: SeqKey::BatchSeq(seq),
        },
        batch_id: (1_000 + u128::from(seq)).to_be_bytes(),
        device: id(1),
        claims,
        writer: None,
    };
    let keys = keys();
    let mut uploads = vec![];
    for (seq, ids) in ids.chunks(CLAIM_BATCH_OBJECT_CAP).enumerate() {
        let mut claims: Vec<_> = ids.iter().copied().map(claim).collect();
        if seq == 0 {
            claims[0].object_type = ObjectType::Manifest as u8;
        }
        let request = request(seq as u64, claims);
        for c in &request.claims {
            uploads.push(UploadProof {
                key: request.key,
                batch_id: request.batch_id,
                object_id: c.object_id,
                receipt: claim::mac(
                    &keys.upload,
                    &claim::upload_mac_input(id(99), request.batch_id, c),
                ),
            });
        }
        let effects = claim_admission(&store, request, 0).unwrap();
        store.apply(&effects).unwrap();
    }
    assert_eq!(
        claim_admission(&store, request(batches, vec![claim(extra)]), 0),
        Err(Refusal::TooManyOpenClaims)
    );

    let commit_of = |ids: Vec<Id>| Commit {
        pub_id,
        expected_manifest: None,
        generation: generation(1, 1, ids),
        uploads: uploads.clone(),
    };
    let mut over = ids.clone();
    over.push(extra);
    // Without the cap this object would be refused as unproven reuse instead.
    assert_eq!(
        commit(&store, commit_of(over), auth(&keys), 0),
        Err(Refusal::InvalidInput)
    );
    let effects = commit(&store, commit_of(ids), auth(&keys), 0).unwrap();
    store.apply(&effects).unwrap();
    assert!(store
        .batches
        .values()
        .all(|batch| batch.state == BatchState::Committed));
    assert_eq!(store.registers.pending_claim_objects, 0);
}

#[test]
fn commit_reads_every_source_before_it_accepts_reuse() {
    let manifest = id(200);
    let mut store = store();
    // Each source holds one object that no other holds, among ids that the new
    // generation doesn't name.
    let sources: Vec<_> = (1..=MAX_SOURCES as u8)
        .map(|n| generation(1, n.into(), vec![[0; 16], id(n), id(n + 100)]))
        .collect();
    for source in &sources {
        store.generations.insert(source.key, source.clone());
    }
    let reservation = Reservation {
        pub_id: id(60),
        device: id(1),
        expires_at: 100,
        unspent: 1,
        sources: sources.iter().map(|source| source.key).collect(),
        state: ReservationState::Open,
    };
    store
        .apply(&reserve(&store, reservation, 0).unwrap())
        .unwrap();
    let key = BatchKey {
        domain: Domain::Publish,
        owner: id(60),
        seq_key: SeqKey::BatchSeq(0),
    };
    let mut claims = vec![claim(manifest)];
    claims[0].object_type = ObjectType::Manifest as u8;
    let request = ClaimRequest {
        key,
        batch_id: id(70),
        device: id(1),
        claims,
        writer: None,
    };
    store
        .apply(&claim_admission(&store, request, 0).unwrap())
        .unwrap();
    let commit_of = |store: &MemStore, members: std::ops::RangeInclusive<u8>| {
        let mut g = generation(1, 90, members.map(id).chain([manifest]).collect());
        g.manifest = manifest;
        let request = Commit {
            pub_id: id(60),
            expected_manifest: None,
            generation: g,
            uploads: vec![proof(store, key, manifest)],
        };
        commit(store, request, auth(&keys()), 0)
    };
    let last = MAX_SOURCES as u8;
    assert!(commit_of(&store, 1..=last).is_ok());
    assert_eq!(
        commit_of(&store, 1..=last + 1),
        Err(Refusal::ReuseNotInSource)
    );

    let last_key = sources[MAX_SOURCES - 1].key;
    store.generations.get_mut(&last_key).unwrap().state = GenerationState::Quarantined(0);
    assert_eq!(commit_of(&store, 1..=last), Err(Refusal::ReuseNotInSource));
    // The other sources prove all of these.
    assert!(commit_of(&store, 1..=last - 1).is_ok());

    // A damaged source is an error even when nothing depends on it, and before
    // the generation's own contents are judged.
    let damaged = store.generations.get_mut(&last_key).unwrap();
    damaged.state = GenerationState::Retained;
    damaged.full.reverse();
    assert_eq!(commit_of(&store, 1..=last - 1), Err(Refusal::SetCorrupt));
    assert_eq!(commit_of(&store, 1..=last + 1), Err(Refusal::SetCorrupt));
}

#[test]
fn commit_rechecks_source_retention_receipts_and_delete_fence() {
    let mut s = store();
    let source = generation(1, 1, vec![id(20)]);
    s.generations.insert(source.key, source.clone());
    s.heads.insert(id(1), id(20));
    let p = Reservation {
        pub_id: id(60),
        device: id(1),
        expires_at: MAX_RESERVATION_MS,
        unspent: 2,
        sources: vec![source.key],
        state: ReservationState::Open,
    };
    s.apply(&reserve(&s, p, 0).unwrap()).unwrap();
    let key = BatchKey {
        domain: Domain::Publish,
        owner: id(60),
        seq_key: SeqKey::BatchSeq(0),
    };
    let mut manifest = claim(id(21));
    manifest.object_type = ObjectType::Manifest as u8;
    s.apply(
        &claim_admission(
            &s,
            ClaimRequest {
                key,
                batch_id: id(70),
                device: id(1),
                claims: vec![manifest],
                writer: None,
            },
            0,
        )
        .unwrap(),
    )
    .unwrap();
    let mut g = generation(1, 2, vec![id(20), id(21)]);
    g.manifest = id(21);
    let commit_request = Commit {
        pub_id: id(60),
        expected_manifest: Some(id(20)),
        generation: g,
        uploads: vec![proof(&s, key, id(21))],
    };
    let mut corrupt = commit_request.clone();
    corrupt.uploads[0].receipt = [0; 16];
    assert_eq!(
        commit(&s, corrupt, auth(&keys()), 0),
        Err(Refusal::ReceiptInvalid)
    );
    s.generations.get_mut(&source.key).unwrap().state = GenerationState::Quarantined(0);
    assert_eq!(
        source_admission(&s, &[source.key]),
        Err(Refusal::SourceNotRetained)
    );
    assert_eq!(
        commit(&s, commit_request.clone(), auth(&keys()), 0),
        Err(Refusal::ReuseNotInSource)
    );
    s.generations.get_mut(&source.key).unwrap().state = GenerationState::Retained;
    s.deletions.insert(
        id(80),
        Deletion {
            batch_id: id(80),
            members: vec![Candidate {
                object: Object {
                    id: id(20),
                    wire_len: 1,
                    uploaded_at: 0,
                },
                first_seen: 0,
                uncharged: false,
                abandoned: false,
            }],
            state: DeleteState::Claimed,
            decremented: false,
            deleted_at: None,
        },
    );
    assert_eq!(
        commit(&s, commit_request.clone(), auth(&keys()), 0),
        Err(Refusal::ReuseBeingDeleted)
    );
    s.deletions.clear();
    s.apply(&commit(&s, commit_request, auth(&keys()), 0).unwrap())
        .unwrap();
    assert_eq!(s.reservations[&id(60)].state, ReservationState::Committed);
    assert_eq!(s.batches[&key].settlements, [Settlement::Named]);
    assert_eq!(s.batches[&key].state, BatchState::Committed);
    assert_eq!(s.registers.used_bytes, 1);
    assert_eq!(s.heads[&id(1)], id(21));
}

#[test]
fn scan_abandonment_keeps_completed_candidates_and_reupload_is_new() {
    let mut s = store();
    s.registers.used_bytes = 1;
    s.registers.claimed_bytes = 1;
    s.registers.claimed_objects = 1;
    let object = Object {
        id: id(20),
        wire_len: 1,
        uploaded_at: 0,
    };
    let at = MAX_EDGE_UPLOAD_MS + 1;
    s.apply(&mark(&s, at).unwrap()).unwrap();
    s.apply(
        &scan_merge(&s, std::slice::from_ref(&object), at, None)
            .unwrap()
            .effects,
    )
    .unwrap();
    assert!(s.candidates.is_empty());
    s.apply(&complete_scan(&s).unwrap()).unwrap();
    assert_eq!(s.candidates[&id(20)].first_seen, at);
    s.apply(&mark(&s, at + SIGHTING_GRACE_MS).unwrap()).unwrap();
    s.apply(&scan_merge(&s, &[], at, None).unwrap().effects)
        .unwrap();
    assert_eq!(missing_candidates(&s).unwrap().len(), 1);
    // An abandoned partial scan cannot replace the last completed candidates.
    s.apply(&mark(&s, at + SIGHTING_GRACE_MS + 1).unwrap())
        .unwrap();
    assert!(s.scan_candidates.is_empty());
    assert_eq!(s.candidates[&id(20)].first_seen, at);
    s.apply(
        &claim_deletion(&s, id(70), at + SIGHTING_GRACE_MS + 1)
            .unwrap()
            .effects,
    )
    .unwrap();
    s.apply(&intent_written(&s, id(70)).unwrap()).unwrap();
    let deleted_at = at + SIGHTING_GRACE_MS + 2;
    s.apply(&confirm_delete(&s, id(70), deleted_at).unwrap())
        .unwrap();
    // Only a listing of the recorded incarnation keeps the history; R2 listed
    // it at upload time 0. The Durable Object's deletion time plays no part.
    assert!(verify_deletion(&s, id(70), &[(id(20), Some(0))])
        .unwrap()
        .is_empty());
    s.apply(&mark(&s, deleted_at + MAX_EDGE_UPLOAD_MS + 2).unwrap())
        .unwrap();
    let reupload = Object {
        uploaded_at: deleted_at + 1,
        ..object
    };
    let merged = scan_merge(&s, &[reupload], deleted_at, Some(id(71))).unwrap();
    assert!(merged.retried.is_empty());
    s.apply(&merged.effects).unwrap();
    s.apply(&verify_deletion(&s, id(70), &[(id(20), Some(deleted_at + 1))]).unwrap())
        .unwrap();
    s.apply(&complete_scan(&s).unwrap()).unwrap();
    assert_eq!(
        s.candidates[&id(20)].first_seen,
        deleted_at + MAX_EDGE_UPLOAD_MS + 2
    );
    assert_eq!(s.registers.used_bytes, 0);
}

proptest::proptest! {
    #[test]
    fn quota_families_match_after_interleaved_settlement(steps in proptest::collection::vec((0u8..8,0u8..6),1..80)) {
        let mut s=store();
        s.registers.wrapper_bytes=11;
        s.registers.used_bytes=11;
        let now=MAX_RESERVATION_MS+MAX_EDGE_UPLOAD_MS+1;
        for (slot,action) in steps {
            let owner=id(slot+10);
            let key=BatchKey{domain:Domain::Publish,owner,seq_key:SeqKey::BatchSeq(0)};
            let effects=match action {
                0=>reserve(&s,Reservation{pub_id:owner,device:id(1),expires_at:MAX_RESERVATION_MS,unspent:17,sources:vec![],state:ReservationState::Open},0),
                1=>claim_admission(&s,ClaimRequest{key,batch_id:owner,device:id(1),claims:vec![claim(id(slot+30))],writer:None},1),
                2=>expire_reservation(&s,owner),
                3|4=>settle(&s,key,&[(id(slot+30),if action==3 {HeadObservation::Absent}else{HeadObservation::OwnBind{uploaded_at:2}})],now),
                _=>claim_deletion(&s,id(slot+60),now).map(|d|d.effects),
            };
            if let Ok(effects)=effects {s.apply(&effects).unwrap();}
            let pending=s.deletions.values().filter(|d|d.state!=DeleteState::Deleted).map(|d|d.batch_id).collect::<Vec<_>>();
            for batch in pending {
                let effects=intent_written(&s,batch).unwrap();s.apply(&effects).unwrap();
                let effects=confirm_delete(&s,batch,now).unwrap();s.apply(&effects).unwrap();
            }
            let unspent=s.reservations.values().map(|p|p.unspent).sum::<u64>();
            let claims=s.batches.values().flat_map(|b|b.claims.iter().zip(&b.settlements)).filter(|(_,state)|**state!=Settlement::Refunded).map(|(c,_)|c.wire_len).sum::<u64>();
            let deleted=s.deletions.values().filter(|d|d.decremented).flat_map(|d|&d.members).filter(|m|!m.uncharged).map(|m|m.object.wire_len).sum::<u64>();
            let r=&s.registers;
            proptest::prop_assert_eq!(r.unspent_allotment,unspent);
            proptest::prop_assert_eq!(r.claimed_bytes,claims-deleted);
            proptest::prop_assert_eq!(r.used_bytes,unspent+claims-deleted+11);
            proptest::prop_assert_eq!(r.used_bytes,r.unspent_allotment+r.claimed_bytes+r.wrapper_bytes);
            proptest::prop_assert!(r.live_bytes().is_ok());
            proptest::prop_assert!(r.live_objects().is_ok());
        }
    }
}

#[test]
fn late_put_after_refund_deletes_without_a_second_quota_debit() {
    let mut s = store();
    bind(&mut s, 10, 1, 0);
    let key = session_claim(&mut s, 10, 1, 1, &[id(20)], 0);
    let at = SESSION_CLAIM_TTL_MS + MAX_EDGE_UPLOAD_MS;
    s.apply(&expire_session_batch(&s, key, at).unwrap())
        .unwrap();
    s.apply(&settle(&s, key, &[(id(20), HeadObservation::Absent)], at).unwrap())
        .unwrap();
    assert_eq!(s.registers.used_bytes, 0);
    s.apply(&mark(&s, at + MAX_EDGE_UPLOAD_MS + 2).unwrap())
        .unwrap();
    s.apply(
        &scan_merge(
            &s,
            &[Object {
                id: id(20),
                wire_len: 1,
                uploaded_at: at + 1,
            }],
            at,
            None,
        )
        .unwrap()
        .effects,
    )
    .unwrap();
    s.apply(&complete_scan(&s).unwrap()).unwrap();
    assert!(s.candidates[&id(20)].uncharged);
    s.apply(
        &claim_deletion(&s, id(70), at + MAX_EDGE_UPLOAD_MS + SIGHTING_GRACE_MS + 3)
            .unwrap()
            .effects,
    )
    .unwrap();
    s.apply(&intent_written(&s, id(70)).unwrap()).unwrap();
    s.apply(&confirm_delete(&s, id(70), at + MAX_EDGE_UPLOAD_MS + SIGHTING_GRACE_MS + 3).unwrap())
        .unwrap();
    assert_eq!(s.registers.used_bytes, 0);
    assert_eq!(s.registers.claimed_bytes, 0);
    assert!(!s.uncharged.contains(&id(20)));
}

#[test]
fn deletion_halt_does_not_move_counters_for_a_partial_batch() {
    let mut s = store();
    s.registers.used_bytes = 2;
    s.registers.claimed_bytes = 2;
    s.registers.claimed_objects = 2;
    for n in [20, 21] {
        s.candidates.insert(
            id(n),
            Candidate {
                object: Object {
                    id: id(n),
                    wire_len: 1,
                    uploaded_at: 0,
                },
                first_seen: 0,
                uncharged: false,
                abandoned: false,
            },
        );
    }
    let g = generation(1, 1, vec![id(21)]);
    s.generations.insert(g.key, g);
    let before = s.registers.clone();
    s.apply(
        &claim_deletion(&s, id(70), SIGHTING_GRACE_MS + 1)
            .unwrap()
            .effects,
    )
    .unwrap();
    assert!(s.registers.halted);
    assert_eq!(s.registers.deleting_bytes, before.deleting_bytes);
    assert_eq!(s.registers.deleting_objects, before.deleting_objects);
    assert!(s.deletions.is_empty());
}

fn abandoned(n: u8) -> Candidate {
    Candidate {
        object: listed(n, 0),
        first_seen: 0,
        uncharged: false,
        abandoned: true,
    }
}

#[test]
fn dropping_an_abandoned_candidate_releases_its_kept_charge_once() {
    let mut s = store();
    bind(&mut s, 10, 1, 0);
    // A fresh pending upload claim names id 22: its abandoned candidate is an
    // anomaly. Id 20 already has deletion history. Neither is deleted, and
    // both objects stay in R2 as ordinary charged objects.
    session_claim(&mut s, 10, 1, 1, &[id(22)], 0);
    deleted_history(&mut s, 71, &[20], 5, Some(6));
    s.registers.used_bytes += 2;
    s.registers.claimed_bytes += 2;
    s.registers.claimed_objects += 2;
    s.registers.abandoned_kept_bytes = 2;
    s.registers.abandoned_kept_objects = 2;
    for n in [20, 22] {
        s.candidates.insert(id(n), abandoned(n));
    }
    let before = s.registers.clone();
    let claim = claim_deletion(&s, id(70), 1).unwrap();
    assert_eq!(claim.anomalies, vec![id(22)]);
    s.apply(&claim.effects).unwrap();
    assert!(s.candidates.is_empty());
    assert!(!s.deletions.contains_key(&id(70)));
    assert_eq!(s.registers.abandoned_kept_bytes, 0);
    assert_eq!(s.registers.abandoned_kept_objects, 0);
    assert_eq!(s.registers.used_bytes, before.used_bytes);
    assert_eq!(s.registers.claimed_bytes, before.claimed_bytes);
    assert_eq!(s.registers.deleting_bytes, 0);
    // The released bytes are now ordinary live bytes.
    assert_eq!(
        s.registers.live_bytes().unwrap(),
        before.live_bytes().unwrap() + 2
    );
    // The candidate records are gone, so nothing is released a second time.
    assert!(claim_deletion(&s, id(72), 1).unwrap().effects.is_empty());

    // A halt later in the same range discards the candidate removals, so the
    // kept charge must not move either.
    let mut s = store();
    deleted_history(&mut s, 71, &[20], 5, Some(6));
    s.registers.used_bytes = 2;
    s.registers.claimed_bytes = 2;
    s.registers.claimed_objects = 2;
    s.registers.abandoned_kept_bytes = 1;
    s.registers.abandoned_kept_objects = 1;
    s.candidates.insert(id(20), abandoned(20));
    s.candidates.insert(
        id(21),
        Candidate {
            abandoned: false,
            ..abandoned(21)
        },
    );
    let g = generation(1, 1, vec![id(21)]);
    s.generations.insert(g.key, g);
    s.apply(
        &claim_deletion(&s, id(70), SIGHTING_GRACE_MS + 1)
            .unwrap()
            .effects,
    )
    .unwrap();
    assert!(s.registers.halted);
    assert_eq!(s.registers.abandoned_kept_bytes, 1);
    assert_eq!(s.registers.abandoned_kept_objects, 1);
    assert!(s.candidates.contains_key(&id(20)));
}

fn deleted_history(
    s: &mut MemStore,
    batch: u8,
    ids: &[u8],
    uploaded_at: u64,
    deleted_at: Option<u64>,
) {
    s.deletions.insert(
        id(batch),
        Deletion {
            batch_id: id(batch),
            members: ids
                .iter()
                .map(|n| Candidate {
                    object: Object {
                        id: id(*n),
                        wire_len: 1,
                        uploaded_at,
                    },
                    first_seen: 0,
                    uncharged: false,
                    abandoned: false,
                })
                .collect(),
            state: DeleteState::Deleted,
            decremented: true,
            deleted_at,
        },
    );
}
fn listed(n: u8, uploaded_at: u64) -> Object {
    Object {
        id: id(n),
        wire_len: 1,
        uploaded_at,
    }
}

#[test]
fn scan_retry_matches_the_recorded_incarnation_never_the_deletion_clock() {
    let mut s = store();
    deleted_history(&mut s, 80, &[20, 21], 5, Some(100));
    let now = MAX_EDGE_UPLOAD_MS + 1000;
    s.apply(&mark(&s, now).unwrap()).unwrap();
    // A different R2 upload time is a newer incarnation, even when it is not
    // later than the Durable Object's deletion time.
    for uploaded_at in [4, 6, 100] {
        let merged = scan_merge(&s, &[listed(20, uploaded_at)], now, Some(id(81))).unwrap();
        assert!(merged.retried.is_empty(), "uploaded_at {uploaded_at}");
        assert!(!merged
            .effects
            .iter()
            .any(|e| matches!(e, Effect::Deletion(_) | Effect::RemoveDeletion(_))));
    }
    // Without a batch to fence it, the same incarnation is left for later.
    let merged = scan_merge(&s, &[listed(20, 5)], now, None).unwrap();
    assert!(merged.retried.is_empty() && merged.effects.is_empty());

    // The same incarnation moves out of the old history into a fenced batch
    // that starts decremented, so its later confirmation moves no quota.
    let merged = scan_merge(&s, &[listed(20, 5)], now, Some(id(81))).unwrap();
    assert_eq!(merged.retried, [id(20)]);
    s.apply(&merged.effects).unwrap();
    assert_eq!(s.deletions[&id(80)].members.len(), 1);
    assert_eq!(s.deletions[&id(80)].members[0].object.id, id(21));
    let retry = &s.deletions[&id(81)];
    assert_eq!(retry.state, DeleteState::Claimed);
    assert!(retry.decremented);
    assert!(s.active_deletion(id(20)).unwrap());
    let registers = s.registers.clone();
    s.apply(&intent_written(&s, id(81)).unwrap()).unwrap();
    s.apply(&confirm_delete(&s, id(81), now + 1).unwrap())
        .unwrap();
    assert_eq!(s.registers, registers);
    assert_eq!(s.deletions[&id(81)].state, DeleteState::Deleted);
    assert!(confirm_delete(&s, id(81), now + 2).unwrap().is_empty());
}

#[test]
fn scan_retry_passes_the_deletion_claim_check() {
    let now = MAX_EDGE_UPLOAD_MS + 1000;
    let base = || {
        let mut s = store();
        deleted_history(&mut s, 80, &[20], 5, Some(100));
        s.apply(&mark(&s, now).unwrap()).unwrap();
        s
    };
    // A pin admitted after the mark keeps the object and its history.
    let mut s = base();
    s.pins.insert(
        id(50),
        Pin {
            pin_id: id(50),
            generation: GenerationKey {
                device: id(1),
                rank: 1,
            },
            expires_at: now + 1,
            scope: vec![id(20)],
        },
    );
    let merged = scan_merge(&s, &[listed(20, 5)], now, Some(id(81))).unwrap();
    assert!(merged.retried.is_empty() && merged.halt.is_none());
    assert!(merged.effects.is_empty());
    // An open upload claim does too.
    let mut s = base();
    bind(&mut s, 10, 1, 0);
    session_claim(&mut s, 10, 1, 40, &[id(20)], 0);
    let merged = scan_merge(&s, &[listed(20, 5)], now, Some(id(81))).unwrap();
    assert!(merged.retried.is_empty() && merged.effects.is_empty());
    // A retained generation naming it halts, exactly as an ordinary claim.
    let mut s = base();
    let g = generation(1, 1, vec![id(20)]);
    s.generations.insert(g.key, g);
    let merged = scan_merge(&s, &[listed(20, 5)], now, Some(id(81))).unwrap();
    assert_eq!(merged.halt, Some(ContributorKind::C1));
    assert!(merged.retried.is_empty());
    assert!(matches!(&merged.effects[..], [Effect::Registers(r)] if r.halted));
}

#[test]
fn confirm_missing_refuses_a_reclaimed_id_and_records_no_incarnation() {
    let at = MAX_EDGE_UPLOAD_MS + 1;
    let object = listed(20, 0);
    let mut s = store();
    s.registers.used_bytes = 1;
    s.registers.claimed_bytes = 1;
    s.registers.claimed_objects = 1;
    s.apply(&mark(&s, at).unwrap()).unwrap();
    s.apply(
        &scan_merge(&s, std::slice::from_ref(&object), at, None)
            .unwrap()
            .effects,
    )
    .unwrap();
    s.apply(&complete_scan(&s).unwrap()).unwrap();
    s.apply(&mark(&s, at + 1).unwrap()).unwrap();
    assert_eq!(missing_candidates(&s).unwrap().len(), 1);

    // The id was claimed again after the HEAD saw it absent.
    let mut reclaimed = s.clone();
    bind(&mut reclaimed, 10, 1, 0);
    session_claim(&mut reclaimed, 10, 1, 40, &[id(20)], at);
    assert!(confirm_missing(&reclaimed, id(20), id(70), at)
        .unwrap()
        .is_empty());
    // A reference to it appeared instead.
    let mut referenced = s.clone();
    let g = generation(1, 1, vec![id(20)]);
    referenced.generations.insert(g.key, g);
    assert!(confirm_missing(&referenced, id(20), id(70), at)
        .unwrap()
        .is_empty());

    s.apply(&confirm_missing(&s, id(20), id(70), at).unwrap())
        .unwrap();
    assert_eq!(s.registers.used_bytes, 0);
    let d = &s.deletions[&id(70)];
    assert_eq!((d.state, d.deleted_at), (DeleteState::Deleted, None));
    assert_eq!(d.incarnation(&d.members[0]), None);
    // No later listing matches a recorded absence, whatever its upload time.
    s.apply(&mark(&s, at + 2).unwrap()).unwrap();
    for uploaded_at in [0, at, at + 2] {
        let merged = scan_merge(&s, &[listed(20, uploaded_at)], at + 2, Some(id(71))).unwrap();
        assert!(merged.retried.is_empty());
        assert_eq!(
            verify_deletion(&s, id(70), &[(id(20), Some(uploaded_at))]).unwrap(),
            [Effect::RemoveDeletion(id(70))]
        );
    }
}

#[test]
fn restorable_quarantined_closure_is_a_contributor_until_pins_close() {
    let at = 1000;
    let mut s = store();
    let mut g = generation(1, 1, vec![id(20), id(21)]);
    g.generation_section = vec![id(20)];
    g.state = GenerationState::Quarantined(at);
    s.generations.insert(g.key, g.clone());
    let c1 = |s: &MemStore, now| {
        live_contributors(s, now)
            .unwrap()
            .into_iter()
            .find(|c| c.kind == ContributorKind::C1)
            .unwrap()
            .ids
    };
    for now in [at, at + QUARANTINE_GRACE_MS - 1] {
        assert_eq!(c1(&s, now), [id(20), id(21)]);
        assert_eq!(pin_scope(&s, g.key, now).unwrap(), [id(20), id(21)]);
    }
    assert!(c1(&s, at + QUARANTINE_GRACE_MS).is_empty());
    assert_eq!(
        pin_scope(&s, g.key, at + QUARANTINE_GRACE_MS),
        Err(Refusal::GenerationNotRestorable)
    );
}
