use super::*;

mod acceptance;
mod guards;
mod visibility;

const STREAM: &str = "reserved:joined";

fn shortened<'a>(
    stream: &'a str,
    prefix: &'a [u8],
    payload: &[u8],
    records: &'a [(u64, u64)],
) -> HubImportItem<'a> {
    let mut floor = RunningSha256::new();
    floor.update(prefix);
    let mut end = floor.clone();
    end.update(payload);
    HubImportItem {
        floor: floor.len(),
        chaining: floor.chaining_value(),
        tail: &prefix[prefix.len() - floor.tail().len()..],
        end_offset: end.len(),
        digest: end.finish(),
        ..item(0, stream, records, payload)
    }
}

fn seed(
    store: &EngramStore,
    seq: u64,
    stream: &str,
    start: u64,
    payload: Option<&[u8]>,
    indexed_prefix: Option<&[u8]>,
) {
    let names = crate::test_history_tables();
    store.with_conn_fenced(|conn| {
        if let Some(payload) = payload {
            let raw = engram_core::session_index::encode_record_frame(stream, start, payload).unwrap();
            conn.execute(&format!("INSERT INTO {} (session_ref,seq,bytes) VALUES(?1,?2,?3)", names.records), params![SESSION, sql_u64(seq)?, raw])?;
        }
        if let Some(prefix) = indexed_prefix {
            let mut state = RunningSha256::new();
            state.update(prefix);
            conn.execute(&format!("INSERT INTO {} (session_ref,seq,stream,start_offset,end_offset,sha_chaining,sha_tail) VALUES(?1,?2,?3,?4,?5,?6,?7)", names.index),
                params![SESSION, sql_u64(seq)?, stream, sql_u64(start)?, sql_u64(state.len())?, state.chaining_value(), state.tail()])?;
        }
        Ok(())
    }).unwrap();
}

fn floor(store: &EngramStore, stream: &str, prefix: &[u8]) {
    let name = crate::test_history_tables().floors;
    let mut state = RunningSha256::new();
    state.update(prefix);
    store.with_conn_fenced(|conn| {
        conn.execute(&format!("INSERT INTO {name} (session_ref,stream,floor,sha_chaining,sha_tail) VALUES(?1,?2,?3,?4,?5)"),
            params![SESSION, stream, sql_u64(state.len())?, state.chaining_value(), state.tail()])?;
        Ok(())
    }).unwrap();
}

fn stored_end(store: &EngramStore, stream: &str, end: u64) {
    let name = crate::test_history_tables().offsets;
    store
        .with_conn_fenced(|conn| {
            conn.execute(
                &format!("INSERT INTO {name} (session_ref,stream,end_offset) VALUES(?1,?2,?3)"),
                params![SESSION, stream, sql_u64(end)?],
            )?;
            Ok(())
        })
        .unwrap();
}

fn attempt(
    store: &EngramStore,
    cut: [u8; 16],
    incoming: &HubImportItem<'_>,
    payload: &[u8],
) -> Result<bool, EngramStoreError> {
    store.import_hub_takeover_stream_with_progress(
        cut,
        incoming,
        None,
        MIB + 128,
        || Ok(payload),
        || {},
    )
}

fn joined_page(store: &EngramStore, span: std::ops::Range<u64>) -> Option<HubSourceRange> {
    let job = store.hub_takeover(CUT).unwrap().unwrap();
    store
        .read_hub_receiver_range(CUT, &job.items[0], span)
        .unwrap()
}

fn live_wal_rows(store: &EngramStore) -> Vec<(u64, Vec<u8>)> {
    let records = crate::test_history_tables().records;
    store
        .read_staging(|conn| {
            let mut query = conn.prepare(&format!(
                "SELECT seq,bytes FROM {records} WHERE session_ref=?1 ORDER BY seq"
            ))?;
            let rows = query.query_map([SESSION], |r| Ok((get_unsigned(r, 0)?, r.get(1)?)))?;
            rows.collect()
        })
        .unwrap()
}

#[test]
fn matching_touch_and_overlap_copy_the_prefix_and_keep_the_live_rows() {
    for (overlap, pruned) in [(false, false), (true, false), (true, true)] {
        let dir = TestStore::new("staged-retained-prefix");
        let store = EngramStore::open(&dir.descriptor()).unwrap();
        seed(
            &store,
            1,
            STREAM,
            0,
            (!pruned).then_some(b"ab"),
            pruned.then_some(b"ab"),
        );
        if overlap {
            seed(&store, 2, STREAM, 2, Some(b"cd"), Some(b"abcd"));
        }
        queue(&store, CUT);
        let incoming = [shortened(STREAM, b"ab", b"cdef", &[(2, 4), (3, 6)])];
        install(&store, CUT, &incoming);
        let live_head = store.session_wal_watermark(SESSION).unwrap();
        let before = live_wal_rows(&store);
        import(&store, &incoming[0], b"cdef");
        assert_eq!(live_wal_rows(&store), before);
        assert_eq!(store.session_wal_watermark(SESSION).unwrap(), live_head);
        assert!(store.session_stream_offsets(SESSION).unwrap().is_empty());
        assert_eq!(joined_page(&store, 2..6).unwrap().bytes, b"cdef");
        if pruned {
            assert!(joined_page(&store, 0..6).is_none());
        } else {
            assert_eq!(joined_page(&store, 0..6).unwrap().bytes, b"abcdef");
        }
        let job = store.hub_takeover(CUT).unwrap().unwrap();
        assert_eq!(store.hub_receiver_manifest(job.id).unwrap().items[0].1, 0);
        let lowest: Option<u64> = store
            .read_staging(|conn| {
                conn.query_row(
                    "SELECT lowest_new_seq FROM session_cut_parts WHERE cut_id=?1",
                    [CUT],
                    |r| get_optional_unsigned(r, 0),
                )
            })
            .unwrap();
        assert_eq!(lowest, Some(if overlap { 3 } else { 2 }));
        drop(store);
        let store = EngramStore::open(&dir.descriptor()).unwrap();
        assert_eq!(joined_page(&store, 2..6).unwrap().floor, 0);
    }
}

#[test]
fn unproven_prefixes_and_missing_payload_overlap_conflicts_are_refused() {
    for case in 0..7 {
        let dir = TestStore::new("staged-refuses-unproved-prefix");
        let store = EngramStore::open(&dir.descriptor()).unwrap();
        let incoming = match case {
            0 => {
                seed(&store, 1, STREAM, 0, Some(b"xx"), Some(b"ab"));
                shortened(STREAM, b"ab", b"cd", &[(2, 4)])
            }
            1 => {
                seed(&store, 1, STREAM, 1, Some(b"b"), Some(b"ab"));
                shortened(STREAM, b"ab", b"cd", &[(2, 4)])
            }
            2 => {
                seed(&store, 201, STREAM, 0, Some(b"ab"), Some(b"ab"));
                shortened(STREAM, b"ab", b"", &[])
            }
            3 => {
                seed(&store, 1, STREAM, 0, Some(b"ax"), Some(b"ax"));
                shortened(STREAM, b"ab", b"cd", &[(2, 4)])
            }
            4 => {
                seed(&store, 1, STREAM, 0, Some(b"ax"), Some(b"ax"));
                seed(&store, 2, STREAM, 2, None, Some(b"axcd"));
                shortened(STREAM, b"ab", b"cd", &[(2, 4)])
            }
            5 => {
                // The first byte is missing, and only the index is left of the rest.
                seed(&store, 1, STREAM, 1, None, Some(b"ab"));
                shortened(STREAM, b"ab", b"cd", &[(2, 4)])
            }
            _ => {
                seed(&store, 1, STREAM, 0, Some(b"ab"), Some(b"ab"));
                seed(&store, 2, STREAM, 2, None, Some(b"abxx"));
                shortened(STREAM, b"ab", b"cd", &[(2, 4)])
            }
        };
        let before = live_wal_rows(&store);
        let payload = if case == 2 { &b""[..] } else { &b"cd"[..] };
        queue(&store, CUT);
        let incoming = [incoming];
        install(&store, CUT, &incoming);
        assert_conflict(
            attempt(&store, CUT, &incoming[0], payload),
            "cut_import_conflict",
        );
        assert_eq!(live_wal_rows(&store), before);
        assert_eq!(candidate_count(&store, 0), 0);
        assert!(joined_page(&store, 0..0).is_none());
    }
}

#[test]
fn manifest_requires_all_nonempty_local_streams_and_carries_an_empty_one() {
    for kind in 0..5 {
        let dir = TestStore::new("staged-local-stream-inventory");
        let store = EngramStore::open(&dir.descriptor()).unwrap();
        let sibling = "reserved:unnamed";
        match kind {
            0 => seed(&store, 1, sibling, 0, None, Some(b"ab")),
            1 => floor(&store, sibling, b"ab"),
            2 => stored_end(&store, sibling, 2),
            3 => seed(&store, 1, sibling, 0, Some(b"ab"), None),
            _ => stored_end(&store, sibling, 0),
        }
        queue(&store, CUT);
        let incoming = [item(0, STREAM, &[(2, 2)], b"cd")];
        if kind != 4 {
            assert_conflict(
                store.install_hub_manifest(CUT, &incoming, None),
                "cut_import_conflict",
            );
            let job = store.hub_takeover(CUT).unwrap().unwrap();
            assert!(!job.manifest_verified);
            assert!(job.items.is_empty());
        } else {
            install(&store, CUT, &incoming);
            import(&store, &incoming[0], b"cd");
            store.finish_hub_takeover_parts(CUT).unwrap();
            store.read_staging(|conn| {
                let end: u64 = conn.query_row("SELECT end_offset FROM session_generation_stream_offsets WHERE generation_id=?1 AND stream=?2",
                    params![candidate(conn, CUT, SESSION)?, sibling], |r| get_unsigned(r, 0))?;
                assert_eq!(end, 0);
                Ok(())
            }).unwrap();
        }
    }
}

#[test]
fn earlier_incoming_floor_requires_the_local_checkpoint_and_matches_undeleted_rows() {
    for case in 0..4 {
        let dir = TestStore::new("staged-protected-floor");
        let store = EngramStore::open(&dir.descriptor()).unwrap();
        floor(&store, STREAM, b"abcd");
        stored_end(&store, STREAM, 4);
        if case == 3 {
            seed(&store, 11, STREAM, 2, None, Some(b"abcd"));
        }
        queue(&store, CUT);
        let (payload, ends): (&[u8], &[(u64, u64)]) = match case {
            1 => (b"cdef", &[(2, 6)]),
            2 => (b"cxef", &[(2, 4), (3, 6)]),
            _ => (b"cdef", &[(2, 4), (3, 6)]),
        };
        let incoming = [shortened(STREAM, b"ab", payload, ends)];
        install(&store, CUT, &incoming);
        if case == 0 {
            import(&store, &incoming[0], payload);
            let page = joined_page(&store, 2..6).unwrap();
            assert_eq!(page.floor, 2);
            assert_eq!(page.bytes, b"cdef");
        } else {
            assert_conflict(
                attempt(&store, CUT, &incoming[0], payload),
                "cut_import_conflict",
            );
            assert!(joined_page(&store, 2..6).is_none());
        }
        store
            .read_staging(|conn| {
                let history = resolve_history(conn, HistoryScope::Live(SESSION))?;
                assert_eq!(
                    retention::floor_state_in(conn, &history, SESSION, STREAM)?
                        .unwrap()
                        .0,
                    4
                );
                Ok(())
            })
            .unwrap();
    }
}

#[test]
fn arrived_and_stored_ends_are_upper_bounds_but_only_arrived_rows_join() {
    for (arrived, stored, allowed) in [
        (0, 5, true),
        (2, 7, false),
        (7, 0, false),
        (2, 5, true),
        (2, 4, true),
        (2, 3, true),
        (4, 5, false),
    ] {
        let dir = TestStore::new("staged-arrived-and-stored-ends");
        let store = EngramStore::open(&dir.descriptor()).unwrap();
        if arrived != 0 {
            let bytes = &b"abcdefg"[..arrived];
            seed(&store, 1, STREAM, 0, Some(bytes), Some(bytes));
        }
        stored_end(&store, STREAM, stored);
        queue(&store, CUT);
        let incoming = [shortened(STREAM, b"abcd", b"ef", &[(1, 6)])];
        install(&store, CUT, &incoming);
        if allowed {
            // A gap leaves the old rows out of the candidate, so their sequences can be reused.
            import(&store, &incoming[0], b"ef");
            let page = joined_page(&store, 4..6).unwrap();
            assert_eq!((page.floor, page.bytes.as_slice()), (4, &b"ef"[..]));
            assert_eq!(baseline(&store).0, arrived as u64);
        } else {
            // At the touching boundary, reusing the retained sequence must fail.
            assert_conflict(
                attempt(&store, CUT, &incoming[0], b"ef"),
                "cut_import_conflict",
            );
        }
    }
}

type Baseline = (
    u64,
    Option<Vec<u8>>,
    u64,
    u64,
    u64,
    Option<String>,
    Option<Vec<u8>>,
);

fn baseline(store: &EngramStore) -> Baseline {
    store.read_staging(|conn| {
        conn.query_row("SELECT arrived_end,arrived_sha_tail,payload_present_from,payload_present_count,payload_present_bytes,
           retirement_proof,retirement_cut_id FROM session_cut_stream_baselines WHERE cut_id=?1 AND session_ref=?2 AND stream=?3",
           params![CUT, SESSION, STREAM], |r| Ok((get_unsigned(r,0)?, r.get(1)?, get_unsigned(r,2)?, get_unsigned(r,3)?, get_unsigned(r,4)?, r.get(5)?, r.get(6)?)))
    }).unwrap()
}

#[test]
fn separated_local_history_remains_live_with_exact_hold_baseline() {
    for start in [2, 3] {
        let dir = TestStore::new("staged-held-baseline");
        let store = EngramStore::open(&dir.descriptor()).unwrap();
        seed(&store, 1, STREAM, 0, None, Some(b"ab"));
        seed(&store, 2, STREAM, start, Some(b"cd"), None);
        queue(&store, CUT);
        let incoming = [shortened(STREAM, b"abcdef", b"gh", &[(2, 8)])];
        install(&store, CUT, &incoming);
        let before = store.read_session_wal(SESSION, 2, 2).unwrap();
        import(&store, &incoming[0], b"gh");
        assert_eq!(store.read_session_wal(SESSION, 2, 2).unwrap(), before);
        assert_eq!(candidate_count(&store, 0), 1);
        assert_eq!(joined_page(&store, 6..8).unwrap().bytes, b"gh");
        assert_eq!(
            baseline(&store),
            (
                start + 2,
                (start == 2).then(|| b"abcd".to_vec()),
                start,
                1,
                2,
                None,
                None
            )
        );
    }
}

#[test]
fn retirement_snapshot_needs_the_whole_local_extent_and_its_digest() {
    for (source, starts_late, wrote_more, other_digest) in [
        (true, false, false, false),
        (false, false, false, false),
        (true, true, false, false),
        (false, true, false, false),
        (false, false, true, false),
        (false, false, false, true),
    ] {
        let dir = TestStore::new("staged-snapshot-proof");
        let store = EngramStore::open(&dir.descriptor()).unwrap();
        seed(&store, 1, STREAM, 0, Some(b"ab"), Some(b"ab"));
        if wrote_more {
            seed(&store, 2, STREAM, 2, Some(b"c"), Some(b"abc"));
        }
        queue_mode(&store, NEXT, ReceiverMode::InPlace);
        let old = if starts_late {
            shortened(STREAM, b"a", b"b", &[(1, 2)])
        } else {
            item(
                0,
                STREAM,
                &[(1, 2)],
                if other_digest { b"ax" } else { b"ab" },
            )
        };
        install(&store, NEXT, &[old]);
        store
            .with_conn_fenced(|conn| {
                drop_receiver_protections(conn, NEXT)?;
                if source {
                    let mut row = cut_load(conn, NEXT)?.unwrap();
                    row.local = true;
                    row.handoff_started = true;
                    cut_save(conn, &row)?;
                    conn.execute(
                        "INSERT INTO session_hub_latches(session_ref,cut_id) VALUES(?1,?2)",
                        params![SESSION, NEXT],
                    )?;
                } else {
                    conn.execute(
                        "UPDATE session_hub_takeover_jobs SET phase='released' WHERE cut_id=?1",
                        [NEXT],
                    )?;
                }
                Ok(())
            })
            .unwrap();

        queue(&store, CUT);
        let incoming = [shortened(STREAM, b"abcd", b"ef", &[(1, 6)])];
        install(&store, CUT, &incoming);
        let before = live_wal_rows(&store);
        import(&store, &incoming[0], b"ef");
        assert_eq!(live_wal_rows(&store), before);
        let proof = baseline(&store);
        let retire = !starts_late && !wrote_more && !other_digest;
        assert_eq!(proof.5.as_deref(), retire.then_some("superseded_transfer"));
        assert_eq!(proof.6, retire.then(|| NEXT.to_vec()));
    }
}

#[test]
fn aborted_import_proves_emptiness_only_from_the_first_chunk_marker() {
    for case in 0..6 {
        let dir = TestStore::new("staged-aborted-import-proof");
        let store = EngramStore::open(&dir.descriptor()).unwrap();
        match case {
            1 => seed(&store, 1, STREAM, 0, None, Some(b"ab")),
            2 => seed(&store, 1, STREAM, 0, Some(b"ab"), None),
            3 => stored_end(&store, STREAM, 0),
            _ => {}
        }
        queue_mode(&store, NEXT, ReceiverMode::InPlace);
        let first = item(0, STREAM, &[(1, 2), (2, 4)], b"abcd");
        install(&store, NEXT, std::slice::from_ref(&first));
        if case >= 4 {
            // Such a first chunk was written by a binary without the marker.
            store.with_conn_fenced(|conn| {
                conn.execute("UPDATE session_hub_takeover_streams SET started=1,end_before=?2 WHERE cut_id=?1",
                    params![NEXT, (case == 4).then_some(0)])?;
                Ok(())
            }).unwrap();
        }
        assert!(attempt(&store, NEXT, &first, b"abcd").unwrap());
        store.abort_hub_takeover(NEXT).unwrap();
        store
            .read_staging(|conn| {
                let marker: bool = conn.query_row(
                    "SELECT empty_at_start FROM session_hub_takeover_streams WHERE cut_id=?1",
                    [NEXT],
                    |r| r.get(0),
                )?;
                assert_eq!(marker, case == 0);
                Ok(())
            })
            .unwrap();
        queue(&store, CUT);
        let incoming = [shortened(STREAM, b"abcdef", b"gh", &[(1, 8)])];
        install(&store, CUT, &incoming);
        import(&store, &incoming[0], b"gh");
        let proof = baseline(&store);
        assert_eq!(
            proof.5.as_deref(),
            (case == 0).then_some("aborted_empty_import")
        );
    }
}

#[test]
fn incoming_sequence_cannot_replace_a_retained_sibling_or_unframed_row() {
    for framed in [false, true] {
        let dir = TestStore::new("staged-retained-sequence-collision");
        let store = EngramStore::open(&dir.descriptor()).unwrap();
        let sibling = "reserved:sibling";
        if framed {
            seed(&store, 1, sibling, 0, Some(b"ab"), Some(b"ab"));
        } else {
            store.append_session_wal(SESSION, b"unframed").unwrap();
        }
        queue(&store, CUT);
        let mut items = vec![item(0, STREAM, &[(1, 2)], b"xy")];
        if framed {
            items.push(HubImportItem {
                index: 1,
                ..shortened(sibling, b"ab", b"cd", &[(2, 4)])
            });
        }
        install(&store, CUT, &items);
        import(&store, &items[0], b"xy");
        let before = store.read_session_wal(SESSION, 1, 1).unwrap();
        if framed {
            assert_conflict(
                attempt(&store, CUT, &items[1], b"cd"),
                "cut_import_conflict",
            );
        } else {
            assert_conflict(store.finish_hub_takeover_parts(CUT), "cut_import_conflict");
        }
        assert_eq!(store.read_session_wal(SESSION, 1, 1).unwrap(), before);
        assert_eq!(
            store.hub_takeover(CUT).unwrap().unwrap().phase,
            HubTakeoverPhase::Importing
        );
    }
}

#[test]
fn retained_prefix_resume_repairs_local_rows_without_recounting_or_reserving_them_twice() {
    let dir = TestStore::new("staged-prefix-resume");
    let store = EngramStore::open(&dir.descriptor()).unwrap();
    let payload = vec![0x51; 18 * MIB];
    seed(&store, 1, STREAM, 0, Some(&payload[..9 * MIB]), None);
    seed(
        &store,
        2,
        STREAM,
        (9 * MIB) as u64,
        Some(&payload[9 * MIB..]),
        None,
    );
    let incoming = [shortened(STREAM, &payload, b"", &[])];
    let (_, needed) = store.archive_restore_space(&incoming).unwrap();
    let frame_charge = (9 * MIB + 17 + STREAM.len()) as u64 + space::WAL_ROW + space::INDEX_ROW;
    assert_eq!(needed, 2 * frame_charge + 2 * space::INDEX_ROW);
    queue(&store, CUT);
    install(&store, CUT, &incoming);
    let interrupted = std::panic::catch_unwind(AssertUnwindSafe(|| {
        let _ = store.import_hub_takeover_stream_with_progress(
            CUT,
            &incoming[0],
            None,
            128,
            || Ok(&[][..]),
            || panic!("stop after one local chunk"),
        );
    }));
    assert!(interrupted.is_err());
    assert_eq!(candidate_count(&store, 0), 1);
    assert!(joined_page(&store, 0..0).is_none());
    let (_, remaining, pending, last) = store
        .staged_takeover_space(CUT, &incoming)
        .unwrap()
        .unwrap();
    assert_eq!(
        (remaining, pending, last),
        (needed - frame_charge, vec![0], Some(0))
    );
    store.with_conn_fenced(|conn| {
        conn.execute("UPDATE session_generation_wal_records SET bytes=zeroblob(length(bytes)) WHERE generation_id=?1 AND seq=1",
            [candidate(conn, CUT, SESSION)?])?;
        Ok(())
    }).unwrap();
    drop(store);
    let store = EngramStore::open(&dir.descriptor()).unwrap();
    let progress = RefCell::new(Vec::new());
    assert!(store
        .import_hub_takeover_stream_with_progress(
            CUT,
            &incoming[0],
            None,
            128,
            || Ok(&[][..]),
            || {
                progress.borrow_mut().push(candidate_count(&store, 0));
            }
        )
        .unwrap());
    assert_eq!(
        *progress.borrow(),
        [2, 2],
        "only the second chunk and publication advance progress"
    );
    assert_eq!(joined_page(&store, 0..2).unwrap().bytes, b"QQ");
}

#[test]
fn malformed_unindexed_frame_refuses_the_whole_manifest() {
    let dir = TestStore::new("staged-malformed-frame");
    let store = EngramStore::open(&dir.descriptor()).unwrap();
    let names = crate::test_history_tables();
    store
        .with_conn_fenced(|conn| {
            conn.execute(
                &format!(
                    "INSERT INTO {} (session_ref,seq,bytes) VALUES(?1,1,?2)",
                    names.records
                ),
                params![SESSION, engram_core::session_index::RECORD_MAGIC],
            )?;
            Ok(())
        })
        .unwrap();
    queue(&store, CUT);
    let incoming = [item(0, STREAM, &[(2, 2)], b"ab")];
    assert_conflict(
        store.install_hub_manifest(CUT, &incoming, None),
        "cut_import_conflict",
    );
    assert_eq!(
        store.read_session_wal(SESSION, 1, 1).unwrap(),
        engram_core::session_index::RECORD_MAGIC
    );
    assert!(!store.hub_takeover(CUT).unwrap().unwrap().manifest_verified);
}
