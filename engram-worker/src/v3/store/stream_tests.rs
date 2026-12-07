use super::*;
use crate::rows_sql::{CountingSql, InstanceGauge, RequestCounters};
use engram_core::cloud::v3::{
    decide,
    idset::content_digest,
    session::{Head, Hex},
};
use std::sync::Arc;

fn id(n: u128) -> Id {
    n.to_be_bytes()
}
fn account(seed: u64) -> Vec<Effect> {
    let mut random = seed + 1;
    let mut subset = || {
        (0..97)
            .filter_map(|n| {
                random ^= random << 13;
                random ^= random >> 7;
                random ^= random << 17;
                random.is_multiple_of(3).then_some(id(n))
            })
            .collect::<Vec<_>>()
    };
    let full = subset();
    let generation_section = subset();
    let floor = subset();
    let pin = subset();
    let event = subset();
    let descendants = subset();
    let mut set = subset();
    let quarantined_full = subset();
    let quarantined_floor = subset();
    let leaf = id(200);
    let root = id(201);
    let token = id(202);
    let session = id(203);
    set.push(root);
    let mut closure: BTreeSet<_> = set.iter().copied().chain([token, leaf]).collect();
    closure.extend(&descendants);
    let open = BatchKey {
        domain: Domain::Publish,
        owner: id(204),
        seq_key: SeqKey::BatchSeq(1),
    };
    let claims = subset()
        .into_iter()
        .map(|object_id| PublishClaim {
            object_id,
            object_type: 0,
            wire_len: 1,
            wire_b3: [0; 32],
        })
        .collect::<Vec<_>>();
    let settlements = claims
        .iter()
        .enumerate()
        .map(|(i, _)| {
            if i % 2 == 0 {
                Settlement::Pending
            } else {
                Settlement::Named
            }
        })
        .collect();
    vec![
        Effect::Registers(Registers {
            event_seq: 3,
            watermark: 1,
            ..Default::default()
        }),
        Effect::Generation(Generation {
            key: GenerationKey {
                device: id(210),
                rank: 1,
            },
            state: GenerationState::Retained,
            manifest: id(0),
            full,
            generation_section: vec![],
            sections: Default::default(),
            floors: Default::default(),
        }),
        Effect::Generation(Generation {
            key: GenerationKey {
                device: id(211),
                rank: 1,
            },
            state: GenerationState::Retired,
            manifest: id(1),
            full: vec![],
            generation_section,
            sections: BTreeMap::from([(id(212), floor)]),
            floors: BTreeSet::from([id(212)]),
        }),
        // Restorable at the test's mark time; only its floor is live one grace
        // later.
        Effect::Generation(Generation {
            key: GenerationKey {
                device: id(216),
                rank: 1,
            },
            state: GenerationState::Quarantined(1),
            manifest: id(2),
            full: quarantined_full,
            generation_section: vec![],
            sections: BTreeMap::from([(id(217), quarantined_floor)]),
            floors: BTreeSet::from([id(217)]),
        }),
        Effect::Pin(Pin {
            pin_id: id(213),
            generation: GenerationKey {
                device: id(210),
                rank: 1,
            },
            expires_at: 1_000_000,
            scope: pin,
        }),
        Effect::PinEvent(PinEvent {
            seq: 3,
            scope: event,
        }),
        Effect::Batches {
            put: vec![Batch {
                key: open,
                batch_id: id(214),
                device: id(210),
                expires_at: 1_000_000,
                claims,
                settlements,
                state: BatchState::Open,
                named_seq: 3,
            }],
            remove: vec![],
            open: BTreeSet::from([open]),
        },
        Effect::Index(
            leaf,
            Index {
                session_ref: session,
                kind: IndexKind::Leaf,
                finalized: true,
                members: descendants,
            },
        ),
        Effect::Index(
            root,
            Index {
                session_ref: session,
                kind: IndexKind::Super,
                finalized: true,
                members: vec![leaf],
            },
        ),
        Effect::Container(Container {
            session_ref: session,
            holder_device: id(210),
            holder_term: 1,
            released: false,
            bind_gen: 1,
            head: Head {
                seq: 1,
                token_object_id: Some(Hex(token)),
                token_digest: Some(Hex([0; 32])),
                header_hash: Some(Hex([0; 32])),
            },
            set,
            set_version: 1,
            closure_digest: content_digest(&closure.into_iter().collect::<Vec<_>>()),
            handoff_to: None,
        }),
    ]
}

#[test]
fn pin_row_deadline_keeps_scope_live_past_the_encoded_deadline() {
    let rows = SqlRows::new(CountingSql::new(
        Arc::new(crate::test_sqlite::Sqlite::new()),
        RequestCounters::new(Arc::new(InstanceGauge::new("renewed-pin".into()))),
    ));
    let sql = SqlStore::new(&rows).unwrap();
    sql.apply(&[Effect::Pin(Pin {
        pin_id: id(1),
        generation: GenerationKey {
            device: id(2),
            rank: 1,
        },
        expires_at: 10,
        scope: vec![id(3)],
    })])
    .unwrap();
    rows.counting()
        .exec_direct(
            "UPDATE v2_pins SET expires_at=20 WHERE pin_id=?",
            &[blob(id(1))],
        )
        .unwrap();
    let pins = sql.pins().unwrap();
    assert_eq!(pins[0].expires_at, 20);
    assert_eq!(pins[0].scope, [id(3)]);
    let protected = |now| {
        decide::contributors_for(&sql, now, &[id(3)])
            .unwrap()
            .iter()
            .any(|c| c.kind == decide::ContributorKind::C3 && c.ids == [id(3)])
    };
    assert!(protected(19));
    assert!(!protected(20));
}

#[test]
fn streamed_mark_and_sweep_match_whole_set_oracle_many_seeds() {
    for seed in 0..256 {
        let rows = SqlRows::new(CountingSql::new(
            Arc::new(crate::test_sqlite::Sqlite::new()),
            RequestCounters::new(Arc::new(InstanceGauge::new(format!(
                "stream-oracle-{seed}"
            )))),
        ));
        let sql = SqlStore::new(&rows).unwrap();
        let mut oracle = MemStore::default();
        let effects = account(seed);
        sql.apply(&effects).unwrap();
        oracle.apply(&effects).unwrap();
        let expected_contributors = decide::live_contributors(&oracle, 300_000).unwrap();
        oracle
            .apply(&decide::mark(&oracle, 300_000).unwrap())
            .unwrap();
        sql.stream_mark(300_000).unwrap();
        assert_eq!(
            sql.mark().unwrap(),
            oracle.mark().unwrap(),
            "mark seed {seed}"
        );
        let all_ids: Vec<_> = (0..220).map(id).collect();
        let late = decide::QUARANTINE_GRACE_MS + 1;
        assert_eq!(
            decide::contributors_for(&sql, late, &all_ids).unwrap(),
            decide::live_contributors(&oracle, late)
                .unwrap()
                .into_iter()
                .filter(|c| !c.ids.is_empty())
                .collect::<Vec<_>>(),
            "contributors after restore grace, seed {seed}"
        );
        let projected = decide::contributors_for(&sql, 300_000, &all_ids).unwrap();
        for width in [1, 7, 31, 1000] {
            let objects: Vec<_> = (0..220)
                .map(|n| Object {
                    id: id(n),
                    wire_len: 1,
                    uploaded_at: 0,
                })
                .collect();
            for page in objects.chunks(width) {
                assert_eq!(
                    decide::scan_merge(&sql, page, 300_000, None),
                    decide::scan_merge(&oracle, page, 300_000, None),
                    "scan seed {seed} width {width}"
                );
                for object in page {
                    assert_eq!(
                        decide::deletion_claim_check(&projected, object.id),
                        decide::deletion_claim_check(&expected_contributors, object.id),
                        "claim seed {seed} width {width} id {:?}",
                        object.id
                    );
                }
            }
        }
    }
}

#[test]
fn streamed_mark_matches_oracle_at_record_and_union_window_edges() {
    let rows = SqlRows::new(CountingSql::new(
        Arc::new(crate::test_sqlite::Sqlite::new()),
        RequestCounters::new(Arc::new(InstanceGauge::new("stream-edges".into()))),
    ));
    let sql = SqlStore::new(&rows).unwrap();
    let mut oracle = MemStore::default();
    for (rank, start, count) in [(1, 0, decide::MARK_WINDOW_IDS + 2), (2, 32_765, 32_770)] {
        let ids: Vec<_> = (start..start + count).map(|n| id(n as u128)).collect();
        let effect = Effect::Generation(Generation {
            key: GenerationKey {
                device: [1; 16],
                rank,
            },
            state: GenerationState::Retained,
            manifest: ids[0],
            full: ids.clone(),
            generation_section: ids,
            sections: Default::default(),
            floors: Default::default(),
        });
        sql.apply(std::slice::from_ref(&effect)).unwrap();
        oracle.apply(&[effect]).unwrap();
    }
    oracle
        .apply(&decide::mark(&oracle, 300_000).unwrap())
        .unwrap();
    sql.stream_mark(300_000).unwrap();
    assert_eq!(sql.mark().unwrap(), oracle.mark().unwrap());
    let ids = [
        0,
        32_766,
        32_767,
        32_768,
        decide::MARK_WINDOW_IDS - 1,
        decide::MARK_WINDOW_IDS,
        decide::MARK_WINDOW_IDS + 1,
        decide::MARK_WINDOW_IDS + 2,
    ]
    .map(|n| id(n as u128));
    assert_eq!(sql.mark_for(&ids).unwrap(), oracle.mark_for(&ids).unwrap());
}

#[test]
fn purge_ownership_refuses_corrupt_or_missing_chunks() {
    for missing in [false, true] {
        let rows = SqlRows::new(CountingSql::new(
            Arc::new(crate::test_sqlite::Sqlite::new()),
            RequestCounters::new(Arc::new(InstanceGauge::new("purge-corruption".into()))),
        ));
        let sql = SqlStore::new(&rows).unwrap();
        sql.apply(&account(3)).unwrap();
        if missing {
            sql.exec(
                "DELETE FROM v3_set_chunks WHERE substr(owner_key,1,1)=x'81'",
                &[],
            )
            .unwrap();
        } else {
            sql.exec(
                "UPDATE v3_set_chunks SET bytes=x'01' WHERE substr(owner_key,1,1)=x'81'",
                &[],
            )
            .unwrap();
        }
        assert!(sql.owned_objects(&[id(999)], true, true).is_err());
    }
}
