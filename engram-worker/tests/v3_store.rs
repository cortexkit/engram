use engram_core::cloud::v3::{
    closure::{Index, IndexKind},
    refusal::Refusal,
    session::{Head, Hex},
    store::*,
    Id,
};
use std::collections::{BTreeMap, BTreeSet};

pub trait ApplyStore: Store {
    fn apply_case(&mut self, effects: &[Effect]) -> Result<()>;
}
impl ApplyStore for MemStore {
    fn apply_case(&mut self, effects: &[Effect]) -> Result<()> {
        self.apply(effects)
    }
}
fn id(n: u64) -> Id {
    let mut id = [0; 16];
    id[..8].copy_from_slice(&n.to_be_bytes());
    id
}
fn batch(n: u64, domain: Domain, state: BatchState) -> Batch {
    Batch {
        key: BatchKey {
            domain,
            owner: id(10),
            seq_key: if domain == Domain::Publish {
                SeqKey::BatchSeq(n)
            } else {
                SeqKey::ClientKey(id(n))
            },
        },
        batch_id: id(n + 10_000),
        device: id(11),
        expires_at: 99,
        claims: vec![engram_core::client_ops::PublishClaim {
            object_id: id(n),
            object_type: 1,
            wire_len: 42,
            wire_b3: [3; 32],
        }],
        settlements: vec![Settlement::Pending],
        state,
        named_seq: n,
    }
}
macro_rules! check {
    ($condition:expr) => {
        if !$condition {
            return Err(format!("conformance: {}", stringify!($condition)));
        }
    };
}

/// This function is compiled into the host test and the test-only Worker hook.
/// Each assertion therefore exercises the identical contract on both backends.
pub fn run<S: ApplyStore>(store: &mut S) -> std::result::Result<(), String> {
    let run = |r: Result<()>| r.map_err(|e| format!("apply: {}", e.code()));
    let regs = Registers {
        used_bytes: 120,
        quota_bytes: 999,
        stream_bytes: 7,
        wrapper_bytes: 13,
        event_seq: 6,
        watermark: 5,
        halted: true,
        ..Default::default()
    };
    run(store.apply_case(&[Effect::Registers(regs.clone())]))?;
    check!(store.registers() == Ok(regs.clone()));
    check!(store.reservation(id(1)) == Ok(None));
    check!(store.batch(batch(1, Domain::Publish, BatchState::Open).key) == Ok(None));
    check!(store.head(id(1)) == Ok(None));
    check!(store.lease(id(1)) == Ok(None));
    check!(store.container(id(1)) == Ok(None));
    check!(store.index(id(1)) == Ok(None));
    check!(store.mark() == Ok(None));
    check!(store.open_batches() == Ok(BTreeSet::new()));

    let reservation = Reservation {
        pub_id: id(1),
        device: id(11),
        expires_at: 100,
        unspent: 80,
        sources: vec![GenerationKey {
            device: id(11),
            rank: 4,
        }],
        state: ReservationState::Open,
    };
    let full: Vec<_> = (1..40_001).map(id).collect();
    let generation = Generation {
        key: GenerationKey {
            device: id(11),
            rank: 4,
        },
        state: GenerationState::Quarantined(55),
        manifest: id(1),
        full: full.clone(),
        generation_section: vec![id(1)],
        sections: BTreeMap::from([(id(7), full[1..].to_vec())]),
        floors: BTreeSet::from([id(7)]),
    };
    let container = Container {
        session_ref: id(12),
        holder_device: id(11),
        holder_term: 2,
        released: false,
        bind_gen: 3,
        head: Head {
            seq: 4,
            token_object_id: Some(Hex(id(2))),
            token_digest: Some(Hex([3; 32])),
            header_hash: Some(Hex([4; 32])),
        },
        set: full.clone(),
        set_version: 9,
        closure_digest: [5; 16],
        handoff_to: Some(id(13)),
    };
    let index = Index {
        session_ref: id(12),
        kind: IndexKind::Super,
        finalized: true,
        members: full.clone(),
    };
    let pin = Pin {
        pin_id: id(15),
        generation: generation.key,
        expires_at: 88,
        scope: full.clone(),
    };
    let event = PinEvent {
        seq: 7,
        scope: full.clone(),
    };
    run(store.apply_case(&[
        Effect::Reservation(reservation.clone()),
        Effect::Generation(generation.clone()),
        Effect::Head(id(11), id(1)),
        Effect::Container(container.clone()),
        Effect::Index(id(14), index.clone()),
        Effect::Pin(pin.clone()),
        Effect::PinEvent(event.clone()),
    ]))?;
    check!(store.reservation(id(1)) == Ok(Some(reservation)));
    check!(store.generation(generation.key) == Ok(Some(generation.clone())));
    check!(store.generations() == Ok(vec![generation]));
    check!(store.head(id(11)) == Ok(Some(id(1))));
    check!(store.container(id(12)) == Ok(Some(container.clone())));
    check!(store.containers() == Ok(vec![container.clone()]));
    let mut replacement = container;
    replacement.set_version += 1;
    replacement.set = vec![id(1)];
    run(store.apply_case(&[Effect::Container(replacement.clone())]))?;
    check!(store.container(id(12)) == Ok(Some(replacement)));
    check!(store.index(id(14)) == Ok(Some(index)));
    check!(store.pins() == Ok(vec![pin]));
    check!(store.pin_events() == Ok(vec![event]));
    run(store.apply_case(&[Effect::PrunePinEvents(6)]))?;
    check!(store.pin_events().map(|v| v.len()) == Ok(1));
    run(store.apply_case(&[Effect::PrunePinEvents(7)]))?;
    check!(store.pin_events() == Ok(vec![]));

    let batches: Vec<_> = (0..1_005)
        .map(|n| {
            batch(
                n,
                Domain::Publish,
                if n == 1004 {
                    BatchState::Open
                } else {
                    BatchState::Committed
                },
            )
        })
        .chain([batch(3, Domain::Session, BatchState::Resolving)])
        .collect();
    let open: BTreeSet<_> = batches
        .iter()
        .filter(|b| matches!(b.state, BatchState::Open | BatchState::Resolving))
        .map(|b| b.key)
        .collect();
    run(store.apply_case(&[Effect::Batches {
        put: batches.clone(),
        remove: vec![],
        open: open.clone(),
    }]))?;
    check!(store.open_batches() == Ok(open.clone()));
    check!(store.batch(batches[1004].key) == Ok(Some(batches[1004].clone())));
    check!(store.owner_batches(Domain::Publish, id(10)) == Ok(batches[..1005].to_vec()));
    check!(store.owner_batches(Domain::Session, id(10)) == Ok(vec![batches[1005].clone()]));
    check!(store.event_batches() == Ok(batches.clone()));
    let mut changed = regs.clone();
    changed.used_bytes = 123;
    check!(
        store.apply_case(&[
            Effect::Registers(changed),
            Effect::Batches {
                put: vec![],
                remove: vec![],
                open: BTreeSet::new()
            }
        ]) == Err(Refusal::SetCorrupt)
    );
    check!(store.registers() == Ok(regs));
    check!(store.open_batches() == Ok(open.clone()));
    run(store.apply_case(&[Effect::Batches {
        put: vec![],
        remove: batches[..95].iter().map(|b| b.key).collect(),
        open: open.clone(),
    }]))?;
    check!(store.event_batches() == Ok(batches[95..].to_vec()));
    let mut settled = batches[1004].clone();
    settled.state = BatchState::Resolved;
    settled.settlements = vec![Settlement::Refunded];
    let open = BTreeSet::from([batches[1005].key]);
    run(store.apply_case(&[Effect::Batches {
        put: vec![settled.clone()],
        remove: vec![],
        open: open.clone(),
    }]))?;
    check!(store.batch(settled.key) == Ok(Some(settled)));
    check!(store.open_batches() == Ok(open));

    let old = Candidate {
        object: Object {
            id: id(40_001),
            wire_len: 10,
            uploaded_at: 1,
        },
        first_seen: 2,
        uncharged: false,
        abandoned: false,
    };
    let abandoned = Candidate {
        object: Object {
            id: id(40_002),
            wire_len: 11,
            uploaded_at: 1,
        },
        first_seen: 2,
        uncharged: true,
        abandoned: true,
    };
    let new = Candidate {
        object: Object {
            id: id(40_003),
            wire_len: 12,
            uploaded_at: 2,
        },
        first_seen: 3,
        uncharged: false,
        abandoned: false,
    };
    let mark = Mark {
        at: 77,
        seq: 8,
        ids: full,
    };
    run(store.apply_case(&[
        Effect::Candidate(old.clone()),
        Effect::Candidate(abandoned.clone()),
        Effect::ScanCandidate(old.clone()),
        Effect::Mark(mark.clone()),
        Effect::ScanCandidate(new.clone()),
    ]))?;
    check!(store.mark() == Ok(Some(mark)));
    check!(store.scan_candidates() == Ok(vec![new.clone()]));
    run(store.apply_case(&[Effect::CompleteCandidates]))?;
    check!(store.candidates() == Ok(vec![abandoned.clone(), new.clone()]));
    check!(store.scan_candidates() == Ok(vec![]));
    let mut effects: Vec<_> = (1..16_401).map(|n| Effect::Uncharged(id(n), 1)).collect();
    effects.extend([
        Effect::RemoveUncharged(id(1)),
        Effect::Uncharged(abandoned.object.id, 1),
    ]);
    run(store.apply_case(&effects))?;
    check!(store.uncharged(id(1)) == Ok(false));
    check!(store.uncharged(id(16_400)) == Ok(true));
    check!(store.uncharged(abandoned.object.id) == Ok(true));
    check!(store.uncharged(id(90_000)) == Ok(false));
    let deletion = Deletion {
        batch_id: id(99),
        members: vec![abandoned, new],
        state: DeleteState::IntentWritten,
        decremented: true,
        deleted_at: Some(80),
    };
    run(store.apply_case(&[
        Effect::Deletion(deletion.clone()),
        Effect::RemoveCandidate(id(40_002)),
    ]))?;
    check!(store.deletions() == Ok(vec![deletion]));
    check!(store.candidates().map(|c| c.len()) == Ok(1));
    run(store.apply_case(&[Effect::RemoveDeletion(id(99))]))?;
    check!(store.deletions() == Ok(vec![]));
    Ok(())
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn v3_store_memory_conformance() {
    run(&mut MemStore::default()).unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn v3_store_worker_conformance() {
    use ed25519_dalek::SigningKey;
    use engram_worker_harness::{runtime_or_skip, V2Credential, WorkerHarness};
    let Some(runtime) = runtime_or_skip() else {
        return;
    };
    let harness = WorkerHarness::start(runtime, &[]).unwrap();
    let account = [0x71; 16];
    let device = SigningKey::from_bytes(&[0x72; 32]);
    let pseudonym = engram_core::cloud::sync::device_pseudonym(&device.verifying_key().to_bytes());
    let record = engram_core::control::sign_record(
        [0; 32],
        0,
        &device,
        engram_core::control::RecordBody::Genesis {
            account_id: account,
            keyset_id: [0x73; 16],
            device_pseudonym: pseudonym,
            recovery_authority_pubkey: SigningKey::from_bytes(&[0x74; 32])
                .verifying_key()
                .to_bytes(),
            bmk_commitment: [0x75; 32],
            wrapper_locator: [0x76; 32],
            ts: 1,
        },
    );
    let client = harness.client_for_account(account).unwrap();
    let created=client.post_v2(account,"lifecycle",&serde_json::json!({
        "operation":"genesis_create","account_generation":1,"quota_bytes":999,
        "control_head":engram_core::control::record_hash(&record),"control_record":engram_core::control::record_to_bytes(&record),"device":pseudonym,
    }),V2Credential::AccountJwt).unwrap();
    assert_eq!(created.status, 200, "{}", created.text());
    let response = client
        .post_v2(
            account,
            "test-v3",
            &serde_json::json!({"operation":"store_conformance"}),
            V2Credential::AccountJwt,
        )
        .unwrap();
    assert_eq!(response.status, 200, "{}", response.text());
    assert_eq!(response.json().unwrap()["store_conformance"], "passed");
}
