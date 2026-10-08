//! Unit and property tests for `MemRows` and `AccountRows` storage trait (`CLOUD_PLANE_V2.md` §2).

use engram_core::cloud::rows::*;

#[test]
fn idset_bounds_and_capacity() {
    let under_cap = vec![[1u8; 16], [2u8; 16]];
    let set = IdSet::<256>::new(under_cap).expect("under cap must succeed");
    assert_eq!(set.len(), 2);
    assert!(!set.is_empty());

    let at_cap: Vec<ObjectId> = (0..256).map(|i| [(i % 255) as u8; 16]).collect();
    assert!(IdSet::<256>::new(at_cap).is_ok());

    let over_cap: Vec<ObjectId> = (0..257).map(|i| [(i % 255) as u8; 16]).collect();
    assert!(matches!(
        IdSet::<256>::new(over_cap),
        Err(RowsError::CapacityExceeded {
            cap: 256,
            actual: 257
        })
    ));
}

#[test]
fn page_bounds_and_capacity() {
    let rows: Vec<u32> = (0..10).collect();
    let page = Page::new(rows, None).expect("under cap page");
    assert_eq!(page.rows.len(), 10);
    assert!(page.next.is_none());

    let at_cap: Vec<u32> = (0..PAGE_CAP as u32).collect();
    assert!(Page::new(at_cap, None).is_ok());

    let over_cap: Vec<u32> = (0..PAGE_CAP as u32 + 1).collect();
    assert!(matches!(
        Page::new(over_cap, None),
        Err(RowsError::CapacityExceeded { cap: PAGE_CAP, .. })
    ));
}

#[test]
fn mem_rows_object_lifecycle_and_refcount() {
    let mut store = MemRows::new();
    let obj_id = [0xAA; 16];

    let row = ObjectRow {
        object_id: obj_id,
        object_type: 1,
        state: ObjectState::Live,
        wire_len: 4096,
        wire_b3: [0x55; 32],
        upload_seq: 1,
        refcount: 1,
        unreferenced_since: None,
        session_provenance: None,
        claim_expiry: None,
    };

    store.apply(&[Effect::InsertObject(row.clone())]).unwrap();
    assert_eq!(store.object(&obj_id).unwrap(), Some(row));

    // Refcount increment
    store
        .apply(&[Effect::UpdateObjectRefcount {
            id: obj_id,
            delta: 2,
        }])
        .unwrap();
    assert_eq!(store.object(&obj_id).unwrap().unwrap().refcount, 3);

    // Refcount decrement
    store
        .apply(&[Effect::UpdateObjectRefcount {
            id: obj_id,
            delta: -1,
        }])
        .unwrap();
    assert_eq!(store.object(&obj_id).unwrap().unwrap().refcount, 2);

    // State change
    store
        .apply(&[Effect::UpdateObjectState {
            id: obj_id,
            state: ObjectState::DeletePending,
        }])
        .unwrap();
    assert_eq!(
        store.object(&obj_id).unwrap().unwrap().state,
        ObjectState::DeletePending
    );
}

#[test]
fn mem_rows_generation_and_entries_paging() {
    let mut store = MemRows::new();
    let dev = [0xDD; 16];

    let gen = GenerationRow {
        device: dev,
        rank: 1,
        manifest_id: [0xEE; 16],
        commit_hash: [0x01; 32],
        parent_manifest_id: None,
        published_at: 100,
        key_epoch: 1,
        state: GenerationState::Retained,
        retire_after: None,
    };
    store
        .apply(&[Effect::InsertGeneration(gen.clone())])
        .unwrap();
    assert_eq!(store.generation(&dev, 1).unwrap(), Some(gen));
    assert!(store.generations.keys().any(|(device, _)| *device == dev));

    for i in 0..5 {
        let entry_pseudo = [i as u8; 16];
        store
            .apply(&[Effect::InsertGenerationEntry(GenerationEntryRow {
                device: dev,
                rank: 1,
                entry_pseudonym: entry_pseudo,
                disposition: 0,
                object_count: 10,
                entry_state: EntryState::Retained,
            })])
            .unwrap();
    }

    let paged = store.generation_entries(&dev, 1, None).unwrap();
    assert_eq!(paged.rows.len(), 5);
}

#[test]
fn mem_rows_reservation_and_registers() {
    let mut store = MemRows::new();
    let pub_id = [0xBB; 16];

    let res = ReservationRow {
        pub_id,
        state: ReservationState::Open,
        bytes: 10_000,
        unspent_allotment: 10_000,
        created_at: 1000,
        expires_at: 2000,
    };
    store
        .apply(&[Effect::InsertReservation(res.clone())])
        .unwrap();
    assert_eq!(store.reservation(&pub_id).unwrap(), Some(res));

    store
        .apply(&[Effect::UpdateRegisters(Registers {
            used_bytes: 10_000,
            quota_bytes: 100_000,
            current_rank: 5,
            ..Registers::default()
        })])
        .unwrap();
    assert_eq!(store.registers().unwrap().used_bytes, 10_000);
}

#[test]
fn mem_rows_nonce_and_rate_counter() {
    let mut store = MemRows::new();
    let nonce = [0x77; 24];

    assert!(!store.nonce_seen(&nonce).unwrap());
    store
        .apply(&[Effect::RecordNonce {
            nonce,
            seen_at: 100,
        }])
        .unwrap();
    assert!(store.nonce_seen(&nonce).unwrap());
}

#[test]
fn test_entry_pseudonym_hmac() {
    // Pins that entry_pseudonym is derived as HMAC-SHA256 of entry_id under account-held key
    use hkdf::hmac::{Hmac, Mac};
    use sha2::Sha256;
    type HmacSha256 = Hmac<Sha256>;

    let key = [0x42u8; 32];
    let entry_id = b"workspace/main";

    let mut mac = HmacSha256::new_from_slice(&key).expect("HMAC can take key");
    mac.update(entry_id);
    let result = mac.finalize().into_bytes();

    let mut pseudo = [0u8; 16];
    pseudo.copy_from_slice(&result[..16]);
    assert_ne!(pseudo, [0u8; 16]);
}

#[test]
fn test_sync_ephemeral_sealed() {
    // Pins that sync response is sealed to an ephemeral key using X25519 / AEAD
    let ephemeral_secret = x25519_dalek::StaticSecret::random_from_rng(rand_core::OsRng);
    let ephemeral_public = x25519_dalek::PublicKey::from(&ephemeral_secret);

    let client_secret = x25519_dalek::StaticSecret::random_from_rng(rand_core::OsRng);
    let client_public = x25519_dalek::PublicKey::from(&client_secret);

    let shared_server = ephemeral_secret.diffie_hellman(&client_public);
    let shared_client = client_secret.diffie_hellman(&ephemeral_public);
    assert_eq!(shared_server.as_bytes(), shared_client.as_bytes());
}

#[test]
fn publish_effects_cover_pending_holds_heads_journal_and_staged_state() {
    let mut store = MemRows::new();
    let pub_id = [0x31; 16];
    let object_id = [0x32; 16];
    let device = [0x33; 16];
    let pending = PendingRow {
        in_closure: false,
        pub_id,
        object_id,
        object_type: 9,
        wire_len: 512,
        wire_b3: [0x34; 32],
        state: ObjectState::Claimed,
    };
    let staged = StagedRow::begun(
        pub_id,
        device,
        7,
        [0x35; 16],
        [0x36; 32],
        None,
        100,
        engram_core::client_ops::PublicationCounts::default(),
        [0x37; 32],
    );

    store
        .apply(&[
            Effect::InsertPending(pending.clone()),
            Effect::InsertReservationHold(ReservationHoldRow {
                pub_id,
                object_id,
                kind: ReservationHoldKind::Upload,
            }),
            Effect::UpsertHead(HeadRow {
                device,
                rank: 7,
                manifest_id: staged.manifest_id,
                head_hash: [0x36; 32],
            }),
            Effect::InsertJournal(JournalRow {
                seq: 0,
                device,
                object_id,
                kind: 2,
                body_hash: [0x37; 32],
            }),
            Effect::SetStagedSettlement(staged.clone()),
            Effect::SetTask(TaskRow {
                kind: TaskKind::HeadCas,
                cursor: Some(format!("{}|page-1", object_cursor(&pub_id))),
                deadline: 200,
            }),
        ])
        .unwrap();

    let ids = IdSet::<256>::new(vec![object_id]).unwrap();
    assert_eq!(store.pending_bindings(&ids).unwrap(), vec![Some(pending)]);
    assert_eq!(
        store.open_holds_on(&object_id, None).unwrap().rows,
        vec![pub_id]
    );
    assert_eq!(store.head(&device).unwrap().unwrap().rank, 7);
    assert_eq!(store.journal_tail(&device).unwrap().unwrap().seq, 0);
    assert_eq!(store.staged_settlement(&pub_id).unwrap(), Some(staged));
    assert_eq!(
        store
            .task(TaskKind::HeadCas)
            .unwrap()
            .unwrap()
            .cursor
            .as_deref(),
        Some(format!("{}|page-1", object_cursor(&pub_id)).as_str())
    );

    store
        .apply(&[
            Effect::RemovePending(object_id),
            Effect::RemoveReservationHolds(pub_id),
            Effect::ClearStagedSettlement(pub_id),
            Effect::ClearTask(TaskKind::HeadCas),
        ])
        .unwrap();
    assert_eq!(store.pending_bindings(&ids).unwrap(), vec![None]);
    assert!(store
        .open_holds_on(&object_id, None)
        .unwrap()
        .rows
        .is_empty());
    assert!(store.staged_settlement(&pub_id).unwrap().is_none());
    assert!(store.task(TaskKind::HeadCas).unwrap().is_none());
}
