use super::*;
use crate::tests::{descriptor_at, store_dir};
use engram_core::{session_index::encode_record_frame, wire_hex};

mod cache_tests;

const SESSION: [u8; 16] = [1; 16];
const MODULE: &str = "harness";
const STREAM: &str = "reserved:harness";

#[test]
fn deletion_key_has_portable_golden_vectors() {
    for (module, session, lifetime, expected) in [
        (
            "third-party-harnesses",
            std::array::from_fn(|i| i as u8),
            "inc_00112233445566778899aabbccddeeff",
            "e7d1ea54a0b572fc8a74ef3efc07774575bede75762d8931f8b1bb29161f75a4",
        ),
        (
            "test",
            [255; 16],
            "x-2_9",
            "185afbd1a148b019ace2006da46a4b161d2f8f6de72e574a419e6cd81f90c3aa",
        ),
    ] {
        assert_eq!(
            deletion_key(module, session, lifetime),
            wire_hex::decode(expected).unwrap()
        );
    }
}

fn moved(store: &EngramStore, held: Option<i64>) {
    store.with_conn_fenced(|conn| {
        conn.execute("INSERT INTO session_cuts(cut_id,data) VALUES(zeroblob(16),x'')", [])?;
        for (i, start, data) in [(1, 0, b"abc"), (2, 3, b"def"), (3, 9, b"jkl")] {
            let raw = encode_record_frame(STREAM, start, data).unwrap();
            conn.execute("INSERT INTO session_original_wal_records(session_ref,seq,bytes) VALUES(?1,?2,?3)", params![SESSION,i,raw])?;
        }
        conn.execute("INSERT INTO session_held_ranges(generation_id,session_ref,stream,live_floor,arrived_end,
           missing_end,cut_id,reason,payload_present_from,payload_present_count,payload_present_bytes,held_since_ms)
           VALUES(0,?1,?2,0,12,16,zeroblob(16),'unproven_gap',9,3,9,?3)", params![SESSION,STREAM,held])?;
        Ok(())
    }).unwrap();
}

fn cloud(store: &EngramStore, at: i64, starts: &[u64]) {
    store.with_conn_fenced(|conn| {
        for (i, start) in starts.iter().copied().enumerate() {
            let raw = encode_record_frame(STREAM, start, b"xyz").unwrap();
            conn.execute("INSERT INTO session_unexplained_prefix_records(session_ref,stream,seq,end_offset,bytes,held_since_ms)
               VALUES(?1,?2,?3,?4,?5,?6)", params![SESSION, STREAM,i as i64+1,(start+3) as i64,raw,at])?;
        }
        attach_unexplained(conn, SESSION, STREAM, 20)
    }).unwrap();
}

#[test]
fn both_held_sources_only_export_an_unbroken_checkpoint_prefix() {
    let dir = store_dir();
    let descriptor = descriptor_at(&dir);
    let store = EngramStore::open(&descriptor).unwrap();
    store
        .bind_fragment(MODULE, STREAM, SESSION, "one", "{}", 1)
        .unwrap();
    moved(&store, Some(3));
    cloud(&store, 4, &[4, 7]);
    let rows = store.held_fragments(STREAM, None, 10).unwrap();
    assert_eq!(rows.len(), 1, "cloud suffix has no checkpoint");
    assert_eq!(
        (rows[0].start, rows[0].end, rows[0].missing_to),
        (0, 6, Some(16))
    );
    store
        .with_conn_fenced(|conn| {
            conn.execute(
                "INSERT INTO session_checkpoints VALUES(?1,?2,4,10)",
                params![SESSION, STREAM],
            )?;
            Ok(())
        })
        .unwrap();
    assert_eq!(
        store.held_fragments(STREAM, None, 10).unwrap().len(),
        1,
        "a later declaration cannot turn an old suffix into a checkpoint"
    );
    store
        .with_conn_fenced(|conn| {
            conn.execute("DELETE FROM session_unexplained_prefix_records", [])?;
            Ok(())
        })
        .unwrap();
    cloud(&store, 5, &[4, 7]);
    store
        .with_conn_fenced(|conn| {
            conn.execute("DELETE FROM session_checkpoints", [])?;
            Ok(())
        })
        .unwrap();
    let rows = store.held_fragments(STREAM, None, 10).unwrap();
    assert_eq!(rows.len(), 2);
    let cloud = rows.iter().find(|r| r.start == 4).unwrap();
    assert_eq!((cloud.end, cloud.missing_to), (10, Some(20)));
    let part = cloud.part;
    assert!(
        matches!(store.read_fragment(STREAM, SESSION, part, deletion_key(MODULE, SESSION, "one"), 8, 999).unwrap(), FragmentPage::Bytes { end: 10, bytes } if bytes == b"yz")
    );
    assert!(store
        .held_fragments("reserved:other", None, 10)
        .unwrap()
        .is_empty());
    assert!(!store
        .drop_fragment("reserved:other", SESSION, part)
        .unwrap());
    drop(store);
    let store = EngramStore::open(&descriptor).unwrap();
    assert!(
        store.drop_fragment(STREAM, SESSION, part).unwrap(),
        "part survives reopening"
    );
    assert!(!store.drop_fragment(STREAM, SESSION, part).unwrap());
    assert_eq!(store.held_fragments(STREAM, None, 10).unwrap().len(), 1);
    drop(store);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn retroactive_bind_respects_age_and_held_headers_and_late_deletes_are_lifetime_scoped() {
    let dir = store_dir();
    let store = EngramStore::open(&descriptor_at(&dir)).unwrap();
    moved(&store, Some(20));
    let rows = || store.held_fragments(STREAM, None, 10).unwrap();
    store
        .bind_fragment(MODULE, STREAM, SESSION, "one", "{\"v\":1}", 21)
        .unwrap();
    assert!(rows()[0].binding.is_none());
    store
        .bind_fragment(MODULE, STREAM, SESSION, "one", "{\"v\":1}", 20)
        .unwrap();
    assert_eq!(rows()[0].binding.as_ref().unwrap().header, "{\"v\":1}");
    store
        .bind_fragment(MODULE, STREAM, SESSION, "one", "{\"v\":2}", 20)
        .unwrap();
    assert_eq!(rows()[0].binding.as_ref().unwrap().header, "{\"v\":1}");
    store
        .bind_fragment(MODULE, STREAM, SESSION, "two", "{\"v\":3}", 30)
        .unwrap();
    cloud(&store, 31, &[0, 3]);
    let deletion = || {
        store
            .delete_fragment_lifetime(MODULE, SESSION, "one")
            .unwrap()
    };
    deletion();
    deletion();
    let rows = rows();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].binding.as_ref().unwrap().lifetime, "two");
    assert_eq!(rows[0].binding.as_ref().unwrap().header, "{\"v\":3}");
    drop(store);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_new_chat_never_adopts_what_the_cloud_left_of_an_older_one() {
    let dir = store_dir();
    let store = EngramStore::open(&descriptor_at(&dir)).unwrap();
    cloud(&store, 20, &[0, 3]);
    for (alive_since, bound) in [(21, false), (20, true)] {
        store
            .bind_fragment(MODULE, STREAM, SESSION, "one", "{}", alive_since)
            .unwrap();
        let rows = store.held_fragments(STREAM, None, 10).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].binding.is_some(), bound, "{alive_since}");
    }
    drop(store);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn deletion_before_binding_and_durable_owed_keys_survive_account_changes() {
    let dir = store_dir();
    let descriptor = descriptor_at(&dir);
    let store = EngramStore::open(&descriptor).unwrap();
    let one = deletion_key(MODULE, SESSION, "one");
    let seen = deletion_key(MODULE, SESSION, "seen");
    store
        .delete_fragment_lifetime(MODULE, SESSION, "one")
        .unwrap();
    store.remember_fragment_deletion(seen).unwrap();
    store.set_fragment_seeded_hub(Some("old-hub")).unwrap();
    store
        .remember_fragment_boxes(&[("known-fingerprint".into(), "known-box".into())])
        .unwrap();
    store.clear_for_unenroll().unwrap();
    store.clear_for_new_setup(Some([3; 16])).unwrap();
    store.wipe_backup_plane().unwrap();
    store
        .with_conn_fenced(crate::hub_cuts::clear_cloud_session_bookkeeping)
        .unwrap();
    drop(store);
    let store = EngramStore::open(&descriptor).unwrap();
    assert!(store.knows_fragment_deletion(seen).unwrap());
    assert_eq!(store.fragment_deletion_keys(true, None).unwrap(), [one]);
    assert_eq!(
        store.fragment_seeded_hub().unwrap().as_deref(),
        Some("old-hub")
    );
    assert_eq!(
        store
            .fragment_box_for("known-fingerprint")
            .unwrap()
            .as_deref(),
        Some("known-box")
    );
    cloud(&store, 2, &[0]);
    store
        .bind_fragment(MODULE, STREAM, SESSION, "one", "{}", 1)
        .unwrap();
    let rows = store.held_fragments(STREAM, None, 10).unwrap();
    assert_eq!(rows.len(), 1);
    assert!(rows[0].binding.is_none());
    store.fragment_deletion_written(one).unwrap();
    assert!(store.fragment_deletion_keys(true, None).unwrap().is_empty());
    assert_eq!(store.fragment_deletion_keys(false, None).unwrap().len(), 2);
    drop(store);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn undated_parts_stay_unbound_and_trim_discard_and_verified_return_still_retire_parts() {
    let dir = store_dir();
    let store = EngramStore::open(&descriptor_at(&dir)).unwrap();
    moved(&store, None);
    store
        .bind_fragment(MODULE, STREAM, SESSION, "one", "{}", 0)
        .unwrap();
    let rows = || store.held_fragments(STREAM, None, 10).unwrap();
    assert_eq!(rows().len(), 1);
    assert!(rows()[0].binding.is_none());
    cloud(&store, 2, &[0, 3]);
    let remaining = |conn: &Connection| {
        conn.query_row(
        "SELECT COALESCE(MAX(end_offset),0) FROM session_unexplained_prefix_records WHERE session_ref=?1 AND stream=?2",
        params![SESSION,STREAM], |row| row.get::<_,i64>(0),
    )
    };
    store
        .with_conn_fenced(|conn| {
            crate::hub_cuts::held::trim_unexplained(conn, SESSION, STREAM, 3)?;
            // The later record still exists, but without a declaration at its
            // start it cannot be exported as a different beginning.
            assert_eq!(remaining(conn)?, 6);
            Ok(())
        })
        .unwrap();
    assert_eq!(rows().len(), 1);
    store
        .with_conn_fenced(|conn| {
            let changed = encode_record_frame(STREAM, 3, b"bad").unwrap();
            crate::hub_cuts::held::retire_restored_record(conn, SESSION, STREAM, 6, &changed)?;
            assert_eq!(remaining(conn)?, 6);
            let same = encode_record_frame(STREAM, 3, b"xyz").unwrap();
            crate::hub_cuts::held::retire_restored_record(conn, SESSION, STREAM, 6, &same)?;
            assert_eq!(remaining(conn)?, 0);
            crate::hub_cuts::held::retire(conn, SESSION, Some(STREAM))
        })
        .unwrap();
    assert!(rows().is_empty());
    assert!(!store
        .knows_fragment_deletion(deletion_key(MODULE, SESSION, "one"))
        .unwrap());
    drop(store);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn a_deleted_binding_never_claims_later_holds_before_a_new_chat_binds() {
    for peer in [false, true] {
        let dir = store_dir();
        let store = EngramStore::open(&descriptor_at(&dir)).unwrap();
        store
            .bind_fragment(MODULE, STREAM, SESSION, "old", "{}", 0)
            .unwrap();
        if peer {
            store
                .remember_fragment_deletions(&[deletion_key(MODULE, SESSION, "old")])
                .unwrap();
        } else {
            store
                .delete_fragment_lifetime(MODULE, SESSION, "old")
                .unwrap();
        }
        moved(&store, Some(3));
        cloud(&store, 4, &[0, 3]);
        store
            .bind_fragment(MODULE, STREAM, SESSION, "old", "{}", 0)
            .unwrap();
        let parts = store.held_fragments(STREAM, None, 10).unwrap();
        assert_eq!(parts.len(), 2);
        assert!(parts.iter().all(|part| part.binding.is_none()));
        store
            .bind_fragment(MODULE, STREAM, SESSION, "new", "{}", 3)
            .unwrap();
        store
            .bind_fragment(MODULE, STREAM, SESSION, "old", "{}", 0)
            .unwrap();
        let parts = store.held_fragments(STREAM, None, 10).unwrap();
        assert_eq!(parts.len(), 2);
        assert!(parts.iter().all(|part| part
            .binding
            .as_ref()
            .is_some_and(|bind| bind.lifetime == "new")));
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }
}

#[test]
fn migration_96_assigns_parts_to_every_hold_written_on_95() {
    let dir = store_dir();
    let descriptor = descriptor_at(&dir);
    let migrations =
        &crate::MIGRATIONS[..crate::MIGRATIONS.partition_point(|m| m.version < MIGRATION.version)];
    let old = EngramStore::open_with_chain(&descriptor, migrations).unwrap();
    moved(&old, None);
    cloud(&old, 4, &[4, 7]);
    old.with_conn_fenced(|conn| {
        conn.execute(
            "INSERT INTO session_checkpoints VALUES(?1,?2,4,10)",
            params![SESSION, STREAM],
        )?;
        Ok(())
    })
    .unwrap();
    drop(old);
    let store = EngramStore::open(&descriptor).unwrap();
    store
        .with_conn_fenced(|conn| {
            for table in ["session_held_ranges", "session_unexplained_prefix_records"] {
                assert_eq!(
                    conn.query_row(
                        &format!("SELECT count(*) FROM {table} WHERE fragment_part IS NULL"),
                        [],
                        |r| r.get::<_, i64>(0)
                    )?,
                    0
                );
            }
            conn.execute("DELETE FROM session_checkpoints", [])?;
            Ok(())
        })
        .unwrap();
    let parts = store.held_fragments(STREAM, None, 10).unwrap();
    assert_eq!(parts.len(), 2);
    assert!(parts.iter().any(|part| part.start == 4 && part.end == 10));
    assert!(parts.iter().all(|part| part.binding.is_none()));
    drop(store);
    std::fs::remove_dir_all(dir).unwrap();
}
