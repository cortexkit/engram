use super::*;
use crate::rows_sql::{CountingSql, InstanceGauge, RequestCounters};
use crate::test_sqlite::Sqlite;
use engram_core::cloud::v3::{claim, decide};
use engram_core::envelope::ObjectType;
use std::sync::Arc;

fn id(n: u8) -> Id {
    [n; 16]
}

fn generation(device: Id, rank: u64, manifest: Id, entries: &[Id]) -> Generation {
    Generation {
        key: GenerationKey { device, rank },
        state: GenerationState::Retained,
        manifest,
        full: vec![manifest],
        generation_section: vec![manifest],
        sections: entries.iter().map(|entry| (*entry, vec![])).collect(),
        floors: entries.iter().copied().collect(),
    }
}

fn commit_with_history(history: u64) -> u64 {
    let backend = Arc::new(Sqlite::new());
    let counters = RequestCounters::new(Arc::new(InstanceGauge::new("commit-floors".into())));
    let rows = SqlRows::new(CountingSql::new(backend.clone(), counters));
    let sql = SqlStore::new(&rows).unwrap();
    let device = id(1);
    let other = id(2);
    let (moved_a, kept_a, moved_b, kept_b) = (id(3), id(4), id(5), id(6));
    let a = generation(device, 1, id(7), &[moved_a, kept_a]);
    let b = generation(device, 2, id(8), &[moved_b, kept_b]);
    let unrelated = generation(other, 2, id(9), &[moved_a, moved_b]);
    let source = generation(device, 3, id(10), &[]);
    let mut registers = sql.registers().unwrap();
    registers.quota_bytes = 100;
    sql.apply(&[
        Effect::Registers(registers),
        Effect::Generation(a.clone()),
        Effect::Generation(b.clone()),
        Effect::Generation(unrelated.clone()),
        Effect::Generation(source.clone()),
        Effect::Head(device, source.manifest),
    ])
    .unwrap();
    for rank in 4..4 + history {
        for dev in [device, other] {
            sql.apply(&[Effect::Generation(generation(dev, rank, id(11), &[]))])
                .unwrap();
        }
    }

    // Reject any attempt to rewrite a displaced owner's chunks, even if the
    // replacement bytes would be identical. A new generation can still write.
    let owner_literals = [a.key, b.key].map(|key| {
        let mut owner = OwnerKey::generation(key.device, key.rank, 0);
        owner.kind |= 128;
        format!("x'{}'", crate::hex(&owner.encode()))
    });
    let owners = owner_literals.join(",");
    for (action, predicate) in [
        ("INSERT", format!("NEW.owner_key IN ({owners})")),
        ("DELETE", format!("OLD.owner_key IN ({owners})")),
        (
            "UPDATE",
            format!("OLD.owner_key IN ({owners}) OR NEW.owner_key IN ({owners})"),
        ),
    ] {
        backend
            .connection
            .lock()
            .unwrap()
            .execute_batch(&format!(
            "CREATE TRIGGER protect_{action} BEFORE {action} ON v3_set_chunks WHEN {predicate} \
             BEGIN SELECT RAISE(ABORT, 'displaced generation chunk write'); END;"
        ))
            .unwrap();
    }

    let key = BatchKey {
        domain: Domain::Publish,
        owner: id(20),
        seq_key: SeqKey::BatchSeq(0),
    };
    let reservation = Reservation {
        pub_id: key.owner,
        device,
        expires_at: 100,
        unspent: 1,
        sources: vec![source.key],
        state: ReservationState::Open,
    };
    sql.apply(&decide::reserve(&sql, reservation, 0).unwrap())
        .unwrap();
    let batch_id = id(21);
    let mut next = generation(device, 100, id(22), &[moved_a, moved_b]);
    next.full.insert(0, source.manifest);
    next.sections
        .get_mut(&moved_a)
        .unwrap()
        .push(source.manifest);
    let claim = PublishClaim {
        object_id: next.manifest,
        object_type: ObjectType::Manifest as u8,
        wire_len: 1,
        wire_b3: [5; 32],
    };
    sql.apply(
        &decide::claim_admission(
            &sql,
            decide::ClaimRequest {
                key,
                batch_id,
                device,
                claims: vec![claim.clone()],
                writer: None,
            },
            0,
        )
        .unwrap(),
    )
    .unwrap();
    let account = id(23);
    let keys = claim::ReceiptKeys::derive(&[24; 32]);
    let before = rows.counting().counters().snapshot().rows_read;
    sql.transaction(|| {
        let effects = decide::commit(
            &sql,
            decide::Commit {
                pub_id: key.owner,
                expected_manifest: Some(source.manifest),
                generation: next.clone(),
                uploads: vec![decide::UploadProof {
                    key,
                    batch_id,
                    object_id: next.manifest,
                    receipt: claim::mac(
                        &keys.upload,
                        &claim::upload_mac_input(account, batch_id, &claim),
                    ),
                }],
            },
            decide::Receipts {
                account,
                keys: &keys,
            },
            0,
        )?;
        sql.apply(&effects)
    })
    .unwrap();
    let reads = rows.counting().counters().snapshot().rows_read - before;

    for (mut old, kept) in [(a, kept_a), (b, kept_b)] {
        old.floors = BTreeSet::from([kept]);
        assert_eq!(sql.generation(old.key).unwrap(), Some(old));
    }
    assert_eq!(sql.generation(unrelated.key).unwrap(), Some(unrelated));
    assert_eq!(sql.head(device).unwrap(), Some(next.manifest));
    assert_eq!(sql.generation(next.key).unwrap(), Some(next));
    reads
}

#[test]
fn commit_moves_only_intersecting_floors_without_rewriting_old_chunks() {
    let baseline = commit_with_history(0);
    let with_history = commit_with_history(12);
    assert!(baseline > 0, "the commit must be measured");
    assert_eq!(with_history, baseline, "commit read unrelated generations");
}
