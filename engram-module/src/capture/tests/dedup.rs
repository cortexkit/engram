use crate::test_support::*;
use crate::*;

/// A dedup map too large to seal must be REPORTED and must not stop the
/// capture. Both halves are load-bearing and they pull opposite ways.
///
/// Silence is what cost eleven hours: at PageDb scale the map is ~424k page
/// rows, ~120 MiB against a 16 MiB cap, so sealing failed on every capture
/// since PageDb was enrolled while an empty table was the only trace.
/// Refusing instead would be worse than the silence -- the map is an
/// optimisation and a backup must not stop because an optimisation could
/// not be cached.
///
/// The control arm is a map that DOES fit: without it, a build that reported
/// on every persist regardless of outcome would pass the first assertion.
/// The fix's whole point: a map at PageDb scale must persist and reload.
/// Before chunking, a body this size returned OverCap from a single seal and
/// was silently dropped, so every capture rebuilt from the manifest -- and a
/// PageDb rebuild needs slab bytes that live only in the cloud once the
/// predecessor sweep has run. With the map persisted the rebuild does not
/// run at all, so the arm that failed is not reachable rather than merely
/// more reliable.
///
/// The body is incompressible by construction: a compressible one would fit
/// in a single chunk and the test would prove nothing about chunking.
#[test]
fn a_pagedb_scale_dedup_map_persists_and_reloads() {
    let _kdf_slot = crate::test_support::kdf();
    use engram_core::envelope::{wire_cap, ObjectContext, ObjectType};

    let (path, state) = ceremony_test_state();
    state.enroll(&json!({"localOnly": true})).unwrap();
    let ks = state.enrollment().unwrap();
    let store = state.store.as_ref().expect("fixture store");
    let ctx = ObjectContext {
        account_id: ks.account_id,
        keyset_id: ks.keyset_id,
        object_id: [5u8; 16],
        object_type: ObjectType::DedupMap,
        key_epoch: 0,
        encoding: engram_core::envelope::Encoding::Zstd,
    };

    // A real map, large enough that it cannot be one chunk.
    let mut map = engram_core::dedup::DedupMap::default();
    for index in 0..200_000u64 {
        let mut digest = [0u8; 32];
        digest[..8].copy_from_slice(&index.to_le_bytes());
        map.rows.insert(
            digest
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>(),
            engram_core::dedup::MapRow {
                object_id: [7u8; 16],
                encoding_id: 1,
                key_epoch: 0,
                raw_len: 4096,
                slice: Some(engram_core::dedup::MapSlice {
                    slab_digest: [9u8; 32],
                    offset: index * 4096,
                    len: 4096,
                }),
                wire_len: Some(8192),
                wire_b3: Some([10; 32]),
            },
        );
    }
    let body = serde_json::to_vec(&map).expect("serialize");
    assert!(
            body.len() as u64 > wire_cap(ObjectType::DedupMap),
            "precondition: the fixture must exceed the single-object cap ({} bytes) or this              test passes without exercising chunking",
            wire_cap(ObjectType::DedupMap)
        );

    let _ = persist_dedup_map(store, &ks, [5u8; 16], &ctx, &[0u8; 24], Some(body));

    let (_id, chunks, _digest) = store
        .get_dedup_map_chunks()
        .expect("the store must be readable")
        .expect("a map past the cap must now persist, which is the entire fix");
    assert!(
        chunks.len() > 1,
        "a body past the cap must be split, not squeezed into one chunk"
    );

    let reloaded = load_dedup_map(store, &ks).expect("the persisted map must reload");
    assert_eq!(
        reloaded.rows.len(),
        map.rows.len(),
        "every row must survive the round trip; a short map would silently re-upload the rest"
    );

    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn failed_dedup_map_store_write_keeps_prior_map_and_capture_proceeds() {
    let _kdf_slot = crate::test_support::kdf();
    use engram_core::envelope::{ObjectContext, ObjectType};

    let (path, state) = ceremony_test_state();
    state.enroll(&json!({"localOnly": true})).unwrap();
    let ks = state.enrollment().unwrap();
    let store = state.store.as_ref().expect("fixture store");
    let ctx = ObjectContext {
        account_id: ks.account_id,
        keyset_id: ks.keyset_id,
        object_id: [3u8; 16],
        object_type: ObjectType::DedupMap,
        key_epoch: 0,
        encoding: engram_core::envelope::Encoding::Zstd,
    };
    assert!(persist_dedup_map(store, &ks, [3; 16], &ctx, &[0; 24], Some(vec![7; 4096])).is_some());
    assert_eq!(store.get_dedup_map_chunks().unwrap().unwrap().0, [3; 16]);

    // The store can refuse writes even when every chunk fits its envelope.
    // A transactional INSERT failure must retain the previous complete map.
    let conn = rusqlite::Connection::open(path.join("store.db")).unwrap();
    conn.execute_batch(
        "CREATE TRIGGER refuse_dedup_chunk BEFORE INSERT ON dedup_map_chunks
             BEGIN SELECT RAISE(ABORT, 'dedup store write refused'); END;",
    )
    .unwrap();
    assert!(persist_dedup_map(store, &ks, [4; 16], &ctx, &[0; 24], Some(vec![8; 4096])).is_none());
    assert_eq!(store.get_dedup_map_chunks().unwrap().unwrap().0, [3; 16]);

    let src = path.join("source");
    std::fs::create_dir_all(src.join("tree")).unwrap();
    std::fs::write(src.join("tree/data.bin"), b"capturable bytes").unwrap();
    let descriptor = path.join("catalog.json");
    std::fs::write(&descriptor, r#"{"schema_version":1,"module_id":"test","entries":[{"entry_id":"test/tree","class":"portable","mechanism":"filetree","path":"tree"}]}"#).unwrap();
    state
        .backup_run_management(&json!({
            "descriptorPath": descriptor, "sourceRoot": src, "captureOnly": true,
        }))
        .expect("a failed dedup cache write must not block capture");
    assert_eq!(store.get_dedup_map_chunks().unwrap().unwrap().0, [3; 16]);
    drop(conn);
    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn delete_pending_refusal_for_staged_local_id_drops_generation_and_returns_stale_plan() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, generation) = stale_publish_recovery_fixture();
    let store = state.store.as_ref().unwrap();
    let keystore = state.enrollment().unwrap();
    let map = load_dedup_map(store, &keystore).expect("capture persisted dedup map");
    let refused = (0u8..=u8::MAX)
        .map(|byte| [byte; 16])
        .find(|candidate| !map.rows.values().any(|row| row.object_id == *candidate))
        .expect("fixture leaves a staged-local object id outside the dedup map");

    let result = recover_stale_publish_plan(
        store,
        state.keystore.as_ref().unwrap(),
        &keystore,
        &generation,
        "object_being_deleted",
        &[refused],
    )
    .map(|detail| ("stale_dedup_plan", detail));

    let (code, detail) = result.expect("a zero-match eviction is recoverable");
    assert_eq!(code, "stale_dedup_plan");
    assert!(detail.contains("no dedup-map entry matched"), "{detail}");
    assert!(detail.contains("staged-local"), "{detail}");
    assert!(store.unpublished_generation(None).unwrap().is_none());
    assert!(store
        .publication_attempt(generation.device_seq)
        .unwrap()
        .is_none());
    assert!(store
        .publication_claim_batches(generation.pub_id)
        .unwrap()
        .is_empty());
    assert_eq!(
        store.publication_replan_exclusions().unwrap(),
        vec![refused]
    );
    assert!(!state
        .keystore
        .as_ref()
        .unwrap()
        .data_dir()
        .join("staging")
        .join(hex16(&generation.pub_id))
        .exists());

    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn delete_pending_refusal_for_dedup_id_evicts_and_reports_count() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, generation) = stale_publish_recovery_fixture();
    let store = state.store.as_ref().unwrap();
    let keystore = state.enrollment().unwrap();
    let before = load_dedup_map(store, &keystore).expect("capture persisted dedup map");
    let refused = before.rows.values().next().unwrap().object_id;
    let refused_rows = before
        .rows
        .values()
        .filter(|row| row.object_id == refused)
        .count();

    let detail = recover_stale_publish_plan(
        store,
        state.keystore.as_ref().unwrap(),
        &keystore,
        &generation,
        "object_being_deleted",
        &[refused],
    )
    .expect("a matching map entry is repairable");

    assert!(
        detail.contains(&format!(
            "evicted {refused_rows} matching dedup-map entries"
        )),
        "{detail}"
    );
    assert!(!detail.contains("staged-local"), "{detail}");
    let after = load_dedup_map(store, &keystore).expect("repaired map reloads");
    assert_eq!(after.rows.len(), before.rows.len() - refused_rows);
    for (digest, row) in &before.rows {
        if row.object_id != refused {
            assert_eq!(after.rows.get(digest), Some(row));
        }
    }

    drop(state);
    let _ = std::fs::remove_dir_all(path);
}
