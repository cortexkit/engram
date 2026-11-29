#[test]
fn slab_target_respects_the_raw_cap_and_zero_size_fallback() {
    assert_eq!(slab_pages_for(0), 1024);
    assert_eq!(slab_pages_for(512), 1024);
    assert_eq!(slab_pages_for(4096), 1024);
    assert_eq!(slab_pages_for(8192), 512);
    assert_eq!(slab_pages_for(65536), 64);
}

#[test]
fn capture_with_1024_slot_slabs_checks_rows_and_restores_byte_exactly() {
    let tmp = tempdir("1024-slot-restore");
    let db = tmp.join("live.db");
    let source = make_page_db(&db, 5_000);
    let expected = fs::read(&db).unwrap();
    let st = staging(&[0x91; 32], &tmp.join("stage"));
    let capture = st.capture_page_db("db", &db, &mut seq_ids(), None).unwrap();
    let map = staged_map(&st, &capture.map_tip);
    let full = capture
        .slabs_sealed
        .iter()
        .find(|slab| slab.raw_len == 1024 * 4096)
        .expect("the writer must fill a 1,024-slot slab");
    assert!(map.rows.values().any(|row| {
        row.slab.as_ref().map(|slab| slab.object_id) == Some(full.object_id) && row.offset == 1023
    }));
    check_new_slab_rows(
        &map.rows.values().cloned().collect::<Vec<_>>(),
        &capture.slabs_sealed,
        4096,
    )
    .unwrap();
    assert_restored_image(&st, &capture.map_tip, &expected, &tmp.join("restored.db"));
    drop(source);
    fs::remove_dir_all(tmp).unwrap();
}

#[test]
fn full_historical_256_page_slabs_are_not_mass_repacked_without_dirty_pages() {
    let tmp = tempdir("historical-256-slabs");
    let db = tmp.join("live.db");
    let source = make_page_db(&db, 4_000);
    let mut id = 4_000;
    while !usize::try_from(
        source
            .query_row("PRAGMA page_count", [], |row| row.get::<_, i64>(0))
            .unwrap(),
    )
    .unwrap()
    .is_multiple_of(256)
    {
        source
            .execute("INSERT INTO t VALUES (?1, zeroblob(960))", [id])
            .unwrap();
        id += 1;
        assert!(id < 6_000, "the fixture must reach a full slab boundary");
    }
    source
        .execute_batch("PRAGMA wal_checkpoint(TRUNCATE)")
        .unwrap();
    let pages = backed_up_pages(&source, &db, &[]);
    // Live heads retain full 256-page slabs written before the target grew.
    let layout: Vec<Vec<usize>> = (0..pages.len())
        .collect::<Vec<_>>()
        .chunks(256)
        .map(<[usize]>::to_vec)
        .collect();
    assert!(layout.len() >= 4);
    assert!(layout.iter().all(|slab| slab.len() == 256));
    let st = staging(&[0x92; 32], &tmp.join("stage"));
    let mut ids = seq_ids();
    let head = seal_old_writer_head(&st, &mut ids, &pages, &layout, &[]);
    let capture = st
        .capture_page_db("db", &db, &mut ids, Some(&head))
        .unwrap();
    // The 2C rule may consolidate a small run, but must not rewrite the head.
    assert!(capture.status.repacked_slabs < layout.len());
    assert_eq!(
        capture.status.selected_pages as usize,
        capture.status.repacked_slabs * 256
    );
    assert!(capture.status.selected_pages < pages.len() as u32);
    assert_restored_image(
        &st,
        &capture.map_tip,
        &pages.concat(),
        &tmp.join("restored.db"),
    );
    drop(source);
    fs::remove_dir_all(tmp).unwrap();
}

#[test]
fn incompressible_1024_page_slab_seals_within_the_edge_wire_limit() {
    let tmp = tempdir("1024-slot-wire");
    let st = staging(&[0x93; 32], &tmp.join("stage"));
    fs::create_dir_all(&st.dir).unwrap();
    let mut bytes = vec![0; 1024 * 4096];
    let mut seed = 0x751a_942e_39bd_26c8u64;
    for word in bytes.as_chunks_mut::<8>().0 {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        word.copy_from_slice(&seed.to_le_bytes());
    }
    let slab = st.seal_slab(&bytes, &mut seq_ids()).unwrap();
    let wire = fs::read(st.dir.join(hex(&slab.object_id))).unwrap();
    assert_eq!(slab.raw_len, 4 * 1024 * 1024);
    assert!(
        slab.wire_len > slab.raw_len,
        "the fixture must not compress"
    );
    assert!(slab.wire_len <= crate::envelope::EDGE_OBJECT_WIRE_LIMIT);
    assert_eq!(wire.len() as u64, slab.wire_len);
    assert_eq!(
        crate::envelope::parse_header(&wire).unwrap().encoding,
        Encoding::Zstd
    );
    fs::remove_dir_all(tmp).unwrap();
}
