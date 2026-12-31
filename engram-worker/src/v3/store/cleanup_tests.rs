use super::*;
use crate::rows_sql::{CountingSql, InstanceGauge, RequestCounters};
use engram_core::cloud::v3::decide::{self, ClaimCheck, MAX_EDGE_UPLOAD_MS, SIGHTING_GRACE_MS};
use std::sync::Arc;

fn rows() -> SqlRows<crate::test_sqlite::Sqlite> {
    SqlRows::new(CountingSql::new(
        Arc::new(crate::test_sqlite::Sqlite::new()),
        RequestCounters::new(Arc::new(InstanceGauge::new("cleanup-oracle".into()))),
    ))
}
fn candidate(n: usize) -> Candidate {
    Candidate {
        object: Object {
            id: (n as u128).to_be_bytes(),
            wire_len: 1,
            uploaded_at: 0,
        },
        first_seen: 0,
        uncharged: true,
        abandoned: false,
    }
}
fn seed(sql: &SqlStore<'_, crate::test_sqlite::Sqlite>, memory: &MemStore) {
    let values: Vec<_> = memory.candidates.values().cloned().collect();
    let (abandoned, ordinary): (Vec<_>, Vec<_>) = values.into_iter().partition(|c| c.abandoned);
    sql.write_chunks("v3_candidates", Some(0), &ordinary)
        .unwrap();
    sql.write_chunks("v3_abandoned", None, &abandoned).unwrap();
    sql.write_chunks(
        "v3_candidates",
        Some(1),
        &memory.scan_candidates.values().cloned().collect::<Vec<_>>(),
    )
    .unwrap();
    for d in memory.deletions.values() {
        sql.apply(&[Effect::Deletion(d.clone())]).unwrap();
    }
}

// These collection algorithms deliberately preserve the implementation before
// candidate paging. Do not use them in production or derive their expected
// result from the paged selectors they are meant to check.
fn whole_scan(
    s: &MemStore,
    listed: &[Object],
    now: u64,
    retry_batch: Option<Id>,
) -> decide::ScanMerge {
    let mark = s.mark.as_ref().unwrap();
    let mut effects = vec![];
    let mut retry = vec![];
    for object in listed {
        let id = object.id;
        if mark.ids.binary_search(&id).is_ok() {
            continue;
        }
        if let Some(d) = s
            .deletions
            .values()
            .find(|d| d.members.iter().any(|c| c.object.id == id))
        {
            if d.state != DeleteState::Deleted {
                continue;
            }
            // A recorded absence (no deletion time) names no upload.
            let member = d.members.iter().find(|c| c.object.id == id).unwrap();
            if d.deleted_at.is_some() && member.object.uploaded_at == object.uploaded_at {
                retry.push((d.batch_id, member.clone()));
                continue;
            }
        }
        let previous = s.candidates.get(&id);
        if previous.is_some_and(|c| c.abandoned) {
            continue;
        }
        if previous.is_none() && object.uploaded_at >= mark.at.saturating_sub(MAX_EDGE_UPLOAD_MS) {
            continue;
        }
        effects.push(Effect::ScanCandidate(Candidate {
            object: object.clone(),
            first_seen: previous.map_or(mark.at, |c| c.first_seen),
            uncharged: s.uncharged.contains(&id),
            abandoned: false,
        }));
    }
    let Some(batch_id) = retry_batch.filter(|_| !retry.is_empty()) else {
        return decide::ScanMerge {
            effects,
            retried: vec![],
            halt: None,
        };
    };
    let contributors = decide::live_contributors(s, now).unwrap();
    let mut members = vec![];
    let mut moved: BTreeMap<Id, Vec<Id>> = BTreeMap::new();
    for (from, member) in retry {
        match decide::deletion_claim_check(&contributors, member.object.id) {
            ClaimCheck::Halt(kind) => {
                let mut r = s.registers.clone();
                r.halted = true;
                return decide::ScanMerge {
                    effects: vec![Effect::Registers(r)],
                    retried: vec![],
                    halt: Some(kind),
                };
            }
            ClaimCheck::Eligible => {
                moved.entry(from).or_default().push(member.object.id);
                members.push(member);
            }
            ClaimCheck::Drop | ClaimCheck::Anomaly => {}
        }
    }
    for (from, ids) in moved {
        let mut d = s.deletions[&from].clone();
        d.members.retain(|m| !ids.contains(&m.object.id));
        effects.push(if d.members.is_empty() {
            Effect::RemoveDeletion(from)
        } else {
            Effect::Deletion(d)
        });
    }
    if members.is_empty() {
        return decide::ScanMerge {
            effects,
            retried: vec![],
            halt: None,
        };
    }
    members.sort_by_key(|m| m.object.id);
    let retried = members.iter().map(|m| m.object.id).collect();
    effects.push(Effect::Deletion(Deletion {
        batch_id,
        members,
        state: DeleteState::Claimed,
        decremented: true,
        deleted_at: None,
    }));
    decide::ScanMerge {
        effects,
        retried,
        halt: None,
    }
}
fn whole_missing(s: &MemStore) -> Vec<Candidate> {
    let mark = s.mark.as_ref().unwrap();
    let scanned: BTreeSet<_> = s.scan_candidates.keys().copied().collect();
    let deleting: BTreeSet<_> = s
        .deletions
        .values()
        .flat_map(|d| d.members.iter().map(|m| m.object.id))
        .collect();
    s.candidates
        .values()
        .filter(|c| {
            !c.abandoned
                && !scanned.contains(&c.object.id)
                && !deleting.contains(&c.object.id)
                && mark.ids.binary_search(&c.object.id).is_err()
        })
        .cloned()
        .collect()
}
fn whole_claim(s: &MemStore, batch_id: Id, now: u64) -> decide::DeleteClaim {
    let contributors = decide::live_contributors(s, now).unwrap();
    let mut r = s.registers.clone();
    let mut effects = vec![];
    let mut members = vec![];
    let mut anomalies = vec![];
    for c in s.candidates.values() {
        if members.len() == 1000 {
            break;
        }
        if !c.abandoned && c.first_seen.checked_add(SIGHTING_GRACE_MS).unwrap() > now {
            continue;
        }
        if s.deletions
            .values()
            .any(|d| d.members.iter().any(|m| m.object.id == c.object.id))
        {
            effects.push(Effect::RemoveCandidate(c.object.id));
            continue;
        }
        match decide::deletion_claim_check(&contributors, c.object.id) {
            ClaimCheck::Halt(_) => {
                r.halted = true;
                return decide::DeleteClaim {
                    effects: vec![Effect::Registers(r)],
                    anomalies,
                };
            }
            ClaimCheck::Anomaly => {
                anomalies.push(c.object.id);
                effects.push(Effect::RemoveCandidate(c.object.id));
            }
            ClaimCheck::Drop => effects.push(Effect::RemoveCandidate(c.object.id)),
            ClaimCheck::Eligible => {
                effects.push(Effect::RemoveCandidate(c.object.id));
                members.push(c.clone());
            }
        }
    }
    if !members.is_empty() {
        for c in members.iter().filter(|c| !c.uncharged) {
            r.deleting_bytes += c.object.wire_len;
            r.deleting_objects += 1;
            if c.abandoned {
                r.abandoned_kept_bytes -= c.object.wire_len;
                r.abandoned_kept_objects -= 1;
            }
        }
        effects.push(Effect::Registers(r));
        effects.push(Effect::Deletion(Deletion {
            batch_id,
            members,
            state: DeleteState::Claimed,
            decremented: false,
            deleted_at: None,
        }));
    }
    decide::DeleteClaim { effects, anomalies }
}
fn whole_verify(d: &Deletion, observed: &[(Id, Option<u64>)]) -> Vec<Effect> {
    // Gone means absent, or listed with an upload time other than the deleted
    // one. A recorded absence names no upload, so any listing is newer.
    let gone = |m: &Candidate, at: &Option<u64>| match (at, d.deleted_at) {
        (None, _) | (Some(_), None) => true,
        (Some(at), Some(_)) => *at != m.object.uploaded_at,
    };
    if d.members.iter().all(|m| {
        observed
            .iter()
            .any(|(id, at)| *id == m.object.id && gone(m, at))
    }) {
        vec![Effect::RemoveDeletion(d.batch_id)]
    } else {
        vec![]
    }
}
fn equal(sql: &SqlStore<'_, crate::test_sqlite::Sqlite>, memory: &MemStore) {
    assert_eq!(
        sql.candidates().unwrap(),
        memory.candidates.values().cloned().collect::<Vec<_>>()
    );
    assert_eq!(
        sql.scan_candidates().unwrap(),
        memory.scan_candidates.values().cloned().collect::<Vec<_>>()
    );
}

#[test]
fn cleanup_differential_whole_collection_oracle_random_seeds() {
    for seed_number in 0..64u64 {
        let mut rng = seed_number + 1;
        let mut random = || {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng
        };
        let rows = rows();
        let sql = SqlStore::new(&rows).unwrap();
        let count = CLEANUP_WINDOW + 8193;
        let mut memory = MemStore {
            registers: sql.registers().unwrap(),
            mark: Some(Mark {
                at: SIGHTING_GRACE_MS,
                seq: 0,
                ids: vec![
                    (8192u128).to_be_bytes(),
                    (CLEANUP_WINDOW as u128).to_be_bytes(),
                ],
            }),
            ..Default::default()
        };
        sql.apply(&[Effect::Mark(memory.mark.clone().unwrap())])
            .unwrap();
        for n in 0..count {
            let mut c = candidate(n);
            c.abandoned = random() % 5 == 0;
            memory.candidates.insert(c.object.id, c.clone());
            if random() % 3 == 0 {
                c.first_seen = 17;
                c.abandoned = false;
                memory.scan_candidates.insert(c.object.id, c);
            }
        }
        for n in 0..260 {
            let c = candidate(random() as usize % count);
            let d = Deletion {
                batch_id: ((n + count) as u128).to_be_bytes(),
                members: if n == 259 {
                    (8191..9191).map(candidate).collect()
                } else {
                    vec![c]
                },
                state: DeleteState::Deleted,
                decremented: true,
                deleted_at: Some(10),
            };
            memory.deletions.insert(d.batch_id, d);
        }
        seed(&sql, &memory);
        let pin = Pin {
            pin_id: [201; 16],
            generation: GenerationKey {
                device: [202; 16],
                rank: 1,
            },
            expires_at: 4 * SIGHTING_GRACE_MS,
            scope: vec![candidate(random() as usize % 1000).object.id],
        };
        let event = PinEvent {
            seq: 1,
            scope: vec![candidate(random() as usize % 1000).object.id],
        };
        let key = BatchKey {
            domain: Domain::Publish,
            owner: [203; 16],
            seq_key: SeqKey::BatchSeq(1),
        };
        let open = BTreeSet::from([key]);
        let batch = Batch {
            key,
            batch_id: [204; 16],
            device: [202; 16],
            expires_at: 4 * SIGHTING_GRACE_MS,
            claims: vec![PublishClaim {
                object_id: candidate(random() as usize % 1000).object.id,
                object_type: 0,
                wire_len: 1,
                wire_b3: [0; 32],
            }],
            settlements: vec![Settlement::Pending],
            state: BatchState::Open,
            named_seq: 0,
        };
        let mut protection = vec![
            Effect::Pin(pin),
            Effect::PinEvent(event),
            Effect::Batches {
                put: vec![batch],
                remove: vec![],
                open,
            },
        ];
        if seed_number % 4 == 0 {
            let id = candidate(random() as usize % 1000).object.id;
            protection.push(Effect::Generation(Generation {
                key: GenerationKey {
                    device: [202; 16],
                    rank: 1,
                },
                state: GenerationState::Retained,
                manifest: id,
                full: vec![id],
                generation_section: vec![id],
                sections: Default::default(),
                floors: Default::default(),
            }));
        }
        sql.apply(&protection).unwrap();
        memory.apply(&protection).unwrap();
        let mut effects = vec![];
        for _ in 0..128 {
            let mut c = candidate(random() as usize % (count + 8));
            c.first_seen = random() % 100;
            c.abandoned = random() % 2 == 0;
            effects.push(match random() % 3 {
                0 => Effect::RemoveCandidate(c.object.id),
                1 => Effect::Candidate(c),
                _ => Effect::ScanCandidate(c),
            });
        }
        if seed_number % 3 == 0 {
            effects.push(Effect::CompleteCandidates);
        }
        if seed_number % 7 == 0 {
            effects.push(Effect::Mark(memory.mark.clone().unwrap()));
        }
        sql.apply(&effects).unwrap();
        memory.apply(&effects).unwrap();
        equal(&sql, &memory);
        let listed: Vec<_> = [
            0,
            8191,
            8192,
            CLEANUP_WINDOW - 1,
            CLEANUP_WINDOW,
            count - 1,
            count + 1,
        ]
        .map(|n| candidate(n).object)
        .into();
        let retry = Some([252; 16]);
        let expected = whole_scan(&memory, &listed, 2 * SIGHTING_GRACE_MS, retry);
        let actual = decide::scan_merge(&sql, &listed, 2 * SIGHTING_GRACE_MS, retry).unwrap();
        assert_eq!(actual, expected, "scan seed {seed_number}");
        // A halted page writes nothing else; keep both stores comparable.
        if expected.halt.is_none() {
            sql.apply(&actual.effects).unwrap();
            memory.apply(&expected.effects).unwrap();
        }
        let mut missing = vec![];
        let mut after = None;
        loop {
            let page = sql.candidate_page(after, CLEANUP_WINDOW).unwrap();
            let full = page.len() == CLEANUP_WINDOW;
            after = page.last().map(|c| c.object.id);
            missing.extend(decide::missing_from(&sql, page).unwrap());
            if !full {
                break;
            }
        }
        assert_eq!(
            missing,
            whole_missing(&memory),
            "missing seed {seed_number}"
        );
        let id = [253; 16];
        let expected = whole_claim(&memory, id, 2 * SIGHTING_GRACE_MS);
        let (actual, _) =
            decide::claim_deletion_range(&sql, id, 2 * SIGHTING_GRACE_MS, None).unwrap();
        assert_eq!(actual.effects, expected.effects, "claim seed {seed_number}");
        assert_eq!(actual.anomalies, expected.anomalies);
        for d in memory
            .deletions
            .values()
            .filter(|d| d.state == DeleteState::Deleted)
        {
            for at in [None, Some(0), Some(9), Some(10), Some(11)] {
                let observed = vec![(d.members[0].object.id, at)];
                assert_eq!(
                    decide::verify_deletion(&sql, d.batch_id, &observed).unwrap(),
                    whole_verify(d, &observed)
                );
            }
            if d.members.len() > 1 {
                let mut observed: Vec<_> = d.members.iter().map(|c| (c.object.id, None)).collect();
                let last = observed.len() - 1;
                for at in [None, Some(0), Some(10), Some(11)] {
                    observed[last].1 = at;
                    assert_eq!(
                        decide::verify_deletion(&sql, d.batch_id, &observed).unwrap(),
                        whole_verify(d, &observed)
                    );
                }
            }
        }
        equal(&sql, &memory);
    }
}

#[test]
fn cleanup_claim_crosses_windows_without_repeating_or_skipping() {
    let rows = rows();
    let sql = SqlStore::new(&rows).unwrap();
    let mut memory = MemStore {
        registers: sql.registers().unwrap(),
        ..Default::default()
    };
    for n in 0..(2 * CLEANUP_WINDOW + 1001) {
        let mut c = candidate(n);
        if n < 2 * CLEANUP_WINDOW {
            c.first_seen = 3 * SIGHTING_GRACE_MS;
        }
        memory.candidates.insert(c.object.id, c);
    }
    seed(&sql, &memory);
    let id = [253; 16];
    let expected = whole_claim(&memory, id, 2 * SIGHTING_GRACE_MS);
    let mut after = None;
    let mut effects = vec![];
    loop {
        let (claim, resume) =
            decide::claim_deletion_range(&sql, id, 2 * SIGHTING_GRACE_MS, after).unwrap();
        let batch = claim
            .effects
            .iter()
            .any(|e| matches!(e, Effect::Deletion(_)));
        effects.extend(claim.effects);
        if batch || resume.is_none() {
            break;
        }
        after = resume;
    }
    assert_eq!(effects, expected.effects);
}

#[test]
fn cleanup_exact_final_window_and_zero_limit_are_exhausted() {
    let rows = rows();
    let sql = SqlStore::new(&rows).unwrap();
    let mut memory = MemStore::default();
    for n in 0..CLEANUP_WINDOW {
        let mut c = candidate(n);
        c.first_seen = 3 * SIGHTING_GRACE_MS;
        memory.candidates.insert(c.object.id, c);
    }
    seed(&sql, &memory);
    assert!(sql.candidate_page(None, 0).unwrap().is_empty());
    let (claim, resume) =
        decide::claim_deletion_range(&sql, [253; 16], 2 * SIGHTING_GRACE_MS, None).unwrap();
    assert!(claim.effects.is_empty());
    assert!(resume.is_none());
}

#[test]
fn cleanup_scan_appends_without_replacing_prior_rows() {
    let rows = rows();
    let store = SqlStore::new(&rows).unwrap();
    // A previous Worker may have packed several listing pages into one row.
    let previous: Vec<_> = (0..=MEMBERS_PER_CHUNK).map(candidate).collect();
    store
        .write_chunks("v3_candidates", Some(1), &previous)
        .unwrap();
    store.exec("CREATE TRIGGER keep_scan_prefix BEFORE DELETE ON v3_candidates WHEN OLD.epoch=1 AND OLD.chunk=0 BEGIN SELECT RAISE(ABORT,'rewrote scan prefix'); END", &[]).unwrap();
    store.exec("CREATE TRIGGER keep_scan_prefix_bytes BEFORE UPDATE ON v3_candidates WHEN OLD.epoch=1 AND OLD.chunk=0 BEGIN SELECT RAISE(ABORT,'updated scan prefix'); END", &[]).unwrap();
    let next = candidate(MEMBERS_PER_CHUNK + 1);
    store
        .apply(&[Effect::ScanCandidate(next.clone())])
        .expect("append must leave the preceding chunk untouched");
    let expected = [previous, vec![next]].concat();
    assert_eq!(store.scan_candidates().unwrap(), expected);
    assert_eq!(
        store
            .candidate_range(true, Some(candidate(MEMBERS_PER_CHUNK - 1).object.id), 5)
            .unwrap(),
        expected[MEMBERS_PER_CHUNK..]
    );
    store.exec("DROP TRIGGER keep_scan_prefix", &[]).unwrap();
    store
        .exec("DROP TRIGGER keep_scan_prefix_bytes", &[])
        .unwrap();
    store
        .apply(&[Effect::ScanCandidate(expected.last().unwrap().clone())])
        .unwrap();
    assert_eq!(store.scan_candidates().unwrap(), expected);
    store.apply(&[Effect::CompleteCandidates]).unwrap();
    assert_eq!(store.candidates().unwrap(), expected);
    assert!(store.scan_candidates().unwrap().is_empty());
}

#[test]
fn cleanup_scan_sorts_a_page_that_is_out_of_order() {
    let rows = rows();
    let store = SqlStore::new(&rows).unwrap();
    let [first, second, third] = [0, 1, 2].map(candidate);
    store
        .apply(&[&second, &third, &first].map(|c| Effect::ScanCandidate(c.clone())))
        .unwrap();
    assert_eq!(store.scan_candidates().unwrap(), [first, second, third]);
}

#[test]
fn cleanup_temporary_rows_are_invisible_and_atomic() {
    let rows = rows();
    let sql = SqlStore::new(&rows).unwrap();
    let mut memory = MemStore::default();
    for n in 0..(CLEANUP_WINDOW + 1) {
        let c = candidate(n);
        memory.candidates.insert(c.object.id, c);
    }
    seed(&sql, &memory);
    let expected = sql.candidates().unwrap();
    sql.exec(
        "INSERT INTO v3_candidates(epoch,chunk,bytes) VALUES(-2,0,x'00')",
        &[],
    )
    .unwrap();
    sql.exec(
        "INSERT INTO v3_abandoned(chunk,bytes) VALUES(-1,x'00')",
        &[],
    )
    .unwrap();
    assert_eq!(sql.candidates().unwrap(), expected);
    assert_eq!(
        sql.candidate_page(None, CLEANUP_WINDOW).unwrap(),
        expected[..CLEANUP_WINDOW]
    );
    sql.exec("DELETE FROM v3_candidates WHERE epoch<0", &[])
        .unwrap();
    sql.exec("DELETE FROM v3_abandoned WHERE chunk<0", &[])
        .unwrap();
    let effects = [
        Effect::Candidate(candidate(CLEANUP_WINDOW + 5)),
        Effect::ScanCandidate(candidate(CLEANUP_WINDOW + 6)),
    ];
    sql.exec("CREATE TRIGGER cleanup_abort BEFORE INSERT ON v3_candidates WHEN NEW.epoch<0 AND NEW.chunk=1 BEGIN SELECT RAISE(ABORT,'cleanup injection'); END",&[]).unwrap();
    let result = sql.apply(&effects);
    assert!(result.is_err());
    assert_eq!(sql.candidates().unwrap(), expected);
    #[derive(Deserialize)]
    struct Count {
        n: u64,
    }
    assert_eq!(
        sql.query::<Count>("SELECT COUNT(*) AS n FROM v3_candidates WHERE epoch<0", &[])
            .unwrap()[0]
            .n,
        0
    );
    sql.exec("DROP TRIGGER cleanup_abort", &[]).unwrap();
    sql.apply(&effects).unwrap();
    assert_eq!(
        sql.query::<Count>(
            "SELECT COUNT(*) AS n FROM v3_candidates WHERE epoch NOT IN (0,1)",
            &[]
        )
        .unwrap()[0]
            .n,
        0
    );
    assert_eq!(
        sql.query::<Count>("SELECT COUNT(*) AS n FROM v3_abandoned WHERE chunk<0", &[])
            .unwrap()[0]
            .n,
        0
    );
}

#[test]
fn cleanup_large_abandoned_rewrite_rollback_and_commit() {
    let rows = rows();
    let sql = SqlStore::new(&rows).unwrap();
    let mut memory = MemStore::default();
    for n in 0..(CLEANUP_WINDOW + 1) {
        let mut c = candidate(n);
        c.abandoned = true;
        memory.candidates.insert(c.object.id, c);
    }
    seed(&sql, &memory);
    let mut c = candidate(CLEANUP_WINDOW + 2);
    c.abandoned = true;
    let effects = [Effect::Candidate(c)];
    sql.exec("CREATE TRIGGER cleanup_abort BEFORE INSERT ON v3_abandoned WHEN NEW.chunk=-2 BEGIN SELECT RAISE(ABORT,'cleanup injection'); END",&[]).unwrap();
    assert!(sql.apply(&effects).is_err());
    equal(&sql, &memory);
    sql.exec("DROP TRIGGER cleanup_abort", &[]).unwrap();
    sql.apply(&effects).unwrap();
    memory.apply(&effects).unwrap();
    equal(&sql, &memory);
    #[derive(Deserialize)]
    struct Count {
        n: u64,
    }
    assert_eq!(
        sql.query::<Count>("SELECT COUNT(*) AS n FROM v3_abandoned WHERE chunk<0", &[])
            .unwrap()[0]
            .n,
        0
    );
}
