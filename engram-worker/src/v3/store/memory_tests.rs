use super::*;
use crate::rows_sql::{CountingSql, InstanceGauge, RequestCounters};
use engram_core::cloud::v3::decide;
use std::sync::Arc;
fn rows() -> SqlRows<crate::test_sqlite::Sqlite> {
    SqlRows::new(CountingSql::new(
        Arc::new(crate::test_sqlite::Sqlite::new()),
        RequestCounters::new(Arc::new(InstanceGauge::new("stream-memory".into()))),
    ))
}
fn seed(sql: &SqlStore<'_, crate::test_sqlite::Sqlite>, count: usize) {
    let ids: Vec<Id> = (0..count as u128).map(u128::to_be_bytes).collect();
    sql.apply(&[Effect::Generation(Generation {
        key: GenerationKey {
            device: [1; 16],
            rank: 1,
        },
        state: GenerationState::Retained,
        manifest: ids[0],
        full: ids.clone(),
        generation_section: ids,
        sections: Default::default(),
        floors: Default::default(),
    })])
    .unwrap();
}

#[test]
fn streamed_mark_memory_flat_across_account_scales() {
    let mut peaks = vec![];
    for count in [50_000, 500_000] {
        let rows = rows();
        let sql = SqlStore::new(&rows).unwrap();
        seed(&sql, count);
        let effects = decide::mark(&sql, 100).unwrap();
        let Effect::Mark(mark) = &effects[0] else {
            panic!("expected mark");
        };
        let before = mark.ids.capacity() * std::mem::size_of::<Id>();
        drop(effects);
        stream::scratch();
        let marked = sql.stream_mark(100).unwrap();
        let (after, record) = stream::scratch();
        assert_eq!(marked.0 as usize, count);
        assert_eq!(sql.mark_count().unwrap() as usize, count);
        let page: Vec<_> = [0, 32_766, 32_767, 32_768, count - 1, count]
            .map(|n| (n as u128).to_be_bytes())
            .into();
        let mark = sql.mark_for(&page).unwrap().unwrap();
        let page_bytes = mark.ids.capacity() * std::mem::size_of::<Id>();
        assert_eq!(mark.ids, page[..5]);
        eprintln!("MARK_MEMORY objects={count} before_mark_ids_bytes={before} after_union_window_bytes={after} largest_record_chunk_bytes={record} page_ids_bytes={page_bytes}");
        assert_eq!(
            after,
            2 * decide::MARK_WINDOW_IDS * std::mem::size_of::<Id>()
        );
        assert!(record <= BLOB_CHUNK);
        assert_eq!(page_bytes, page.len() * std::mem::size_of::<Id>());
        peaks.push(after);
    }
    assert!(
        peaks[1] <= peaks[0] + 1024 * 1024,
        "mark allocations grew with object count: {peaks:?}"
    );
}

#[test]
fn purge_ownership_memory_flat_across_account_scales() {
    let mut peaks = vec![];
    for count in [50_000, 500_000] {
        let rows = rows();
        let sql = SqlStore::new(&rows).unwrap();
        seed(&sql, count);
        let wanted: Vec<_> = [0, count / 2, count - 1, count]
            .map(|n| (n as u128).to_be_bytes())
            .into();
        let generations = sql.generations().unwrap();
        let before: usize = generations
            .iter()
            .map(|g| {
                (g.full.capacity() + g.generation_section.capacity()) * std::mem::size_of::<Id>()
            })
            .sum();
        drop(generations);
        stream::scratch();
        let owned = sql.owned_objects(&wanted, true, true).unwrap();
        let (_, after) = stream::scratch();
        assert_eq!(owned, wanted[..3].iter().copied().collect());
        eprintln!("PURGE_MEMORY objects={count} before_generations_id_vectors_bytes={before} after_largest_record_chunk_bytes={after} requested_ids={} owned_ids={}", wanted.len(), owned.len());
        assert_eq!(after, BLOB_CHUNK);
        peaks.push(after);
    }
    assert!(
        peaks[1] <= peaks[0] + 1024 * 1024,
        "ownership allocations grew with object count: {peaks:?}"
    );
}

#[test]
fn purge_claim_ownership_memory_flat_across_account_scales() {
    let mut sizes = vec![];
    for count in [50_000usize, 500_000] {
        let rows = rows();
        let sql = SqlStore::new(&rows).unwrap();
        let mut open = BTreeSet::new();
        let batches = (0..count / 5000)
            .map(|batch| {
                let key = BatchKey {
                    domain: Domain::Publish,
                    owner: [1; 16],
                    seq_key: SeqKey::BatchSeq(batch as u64),
                };
                let state = [
                    BatchState::Open,
                    BatchState::Committed,
                    BatchState::Resolving,
                    BatchState::Resolved,
                ][batch % 4];
                if matches!(state, BatchState::Open | BatchState::Resolving) {
                    open.insert(key);
                }
                Batch {
                    key,
                    batch_id: (batch as u128).to_be_bytes(),
                    device: [1; 16],
                    expires_at: 1,
                    claims: (batch * 5000..(batch + 1) * 5000)
                        .map(|n| PublishClaim {
                            object_id: (n as u128).to_be_bytes(),
                            object_type: 0,
                            wire_len: 1,
                            wire_b3: [0; 32],
                        })
                        .collect(),
                    settlements: vec![Settlement::Refunded; 5000],
                    state,
                    named_seq: 0,
                }
            })
            .collect();
        sql.apply(&[Effect::Batches {
            put: batches,
            remove: vec![],
            open,
        }])
        .unwrap();
        let batches = sql.event_batches().unwrap();
        let before: usize = batches
            .iter()
            .map(|b| {
                b.claims.capacity() * std::mem::size_of::<PublishClaim>()
                    + b.settlements.capacity() * std::mem::size_of::<Settlement>()
            })
            .sum();
        drop(batches);
        let wanted = [0, count - 1, count].map(|n| (n as u128).to_be_bytes());
        stream::scratch();
        let owned = sql.owned_objects(&wanted, true, true).unwrap();
        let (_, after) = stream::scratch();
        assert_eq!(owned, wanted[..2].iter().copied().collect());
        eprintln!("PURGE_CLAIMS_MEMORY objects={count} before_claim_vectors_bytes={before} after_largest_record_bytes={after}");
        assert!(after <= BLOB_CHUNK);
        sizes.push(after);
        sql.exec("UPDATE v3_claim_batches SET claims=x'0100' WHERE seq_key=(SELECT MAX(seq_key) FROM v3_claim_batches)",&[]).unwrap();
        assert!(
            sql.owned_objects(&[0u128.to_be_bytes()], true, true).is_err(),
            "matching every requested id in an earlier record must not hide unreadable later ownership"
        );
    }
    assert_eq!(sizes[0], sizes[1]);
}
