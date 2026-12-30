use std::{
    cell::{Cell, RefCell},
    io,
    panic::AssertUnwindSafe,
};

use super::{super::tests::TestStore, *};

mod joining;

const CUT: [u8; 16] = [3; 16];
const NEXT: [u8; 16] = [4; 16];
const SESSION: [u8; 16] = [5; 16];
const MIB: usize = 1024 * 1024;

fn queue(store: &EngramStore, id: [u8; 16]) {
    queue_mode(store, id, ReceiverMode::Staged);
}

fn queue_mode(store: &EngramStore, id: [u8; 16], mode: ReceiverMode) {
    store
        .with_conn_fenced(|conn| {
            insert_takeover(
                conn,
                id,
                &HubTakeoverRequest {
                    author: [1; 16],
                    manifest_sha256: [2; 32],
                    sealed_key: vec![3; 80],
                },
                [6; 16],
                mode,
            )
        })
        .unwrap();
}

fn item<'a>(
    index: usize,
    stream: &'a str,
    records: &'a [(u64, u64)],
    payload: &[u8],
) -> HubImportItem<'a> {
    let running = RunningSha256::new();
    let mut digest = running.clone();
    digest.update(payload);
    HubImportItem {
        index,
        session_ref: SESSION,
        stream,
        end_offset: digest.len(),
        digest: digest.finish(),
        floor: 0,
        chaining: running.chaining_value(),
        tail: &[],
        records,
        seq_head: 200,
    }
}

fn install(store: &EngramStore, cut: [u8; 16], items: &[HubImportItem<'_>]) {
    assert_eq!(
        store.install_hub_manifest(cut, items, None).unwrap(),
        HubManifestInstall::Ready
    );
}

fn import(store: &EngramStore, item: &HubImportItem<'_>, payload: &[u8]) {
    assert!(store
        .import_hub_takeover_stream_with_progress(CUT, item, None, MIB + 128, || Ok(payload), || {})
        .unwrap());
}

fn candidate_count(store: &EngramStore, owner: i64) -> usize {
    store
        .read_staging(|conn| staged_counts(conn, candidate(conn, CUT, SESSION)?, owner))
        .unwrap()
        .0
}

fn assert_conflict<T: std::fmt::Debug>(
    result: Result<T, EngramStoreError>,
    expected: &'static str,
) {
    assert!(matches!(result.unwrap_err(), EngramStoreError::Conflict(c) if c.reason == expected));
}

struct Interrupted<'a> {
    payload: &'a [u8],
    fail_after: Option<usize>,
    at: usize,
}

impl Read for Interrupted<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if self.fail_after == Some(self.at) {
            return Err(io::Error::other("stop after a committed chunk"));
        }
        let count = self.payload.read(out)?;
        self.at += count;
        Ok(count)
    }
}

#[test]
fn staged_stream_repairs_after_restart_without_recounting_or_touching_siblings() {
    let dir = TestStore::new("staged-stream-restart");
    let store = EngramStore::open(&dir.descriptor()).unwrap();
    queue(&store, CUT);
    let small = item(0, "reserved:sibling", &[(101, 2)], b"ok");
    let payload = vec![0x51; 17 * MIB];
    let ends: Vec<_> = (1..=17).map(|seq| (seq, seq * MIB as u64)).collect();
    let large = item(1, "reserved:large", &ends, &payload);
    let manifest = [small, large];
    install(&store, CUT, &manifest);
    import(&store, &manifest[0], b"ok");
    let sibling = store.hub_takeover(CUT).unwrap().unwrap().items[0].clone();
    let before = store
        .staged_takeover_space(CUT, &manifest)
        .unwrap()
        .unwrap()
        .1;

    let attempt = |store: &EngramStore, progress: &Cell<usize>| {
        let mut pass = 0;
        let result = store.import_hub_takeover_stream_with_progress(
            CUT,
            &manifest[1],
            None,
            MIB + 128,
            || {
                pass += 1;
                Ok(Interrupted {
                    payload: &payload,
                    fail_after: (pass == 2).then_some(15 * MIB),
                    at: 0,
                })
            },
            || progress.set(progress.get() + 1),
        );
        assert!(result.is_err());
        assert_eq!(candidate_count(store, 1), 15);
        assert_eq!(
            store.hub_takeover(CUT).unwrap().unwrap().imported,
            [true, false]
        );
        assert_eq!(store.session_wal_watermark(SESSION).unwrap(), 0);
        assert!(store.session_stream_offsets(SESSION).unwrap().is_empty());
        assert!(store
            .read_hub_receiver_range(CUT, &sibling, 0..2)
            .unwrap()
            .is_some());
    };
    let progress = Cell::new(0);
    attempt(&store, &progress);
    assert_eq!(progress.get(), 1);
    let after = store
        .staged_takeover_space(CUT, &manifest)
        .unwrap()
        .unwrap()
        .1;
    assert!(before - after >= (15 * MIB) as u64);
    store.with_conn_fenced(|conn| {
        let generation = candidate(conn, CUT, SESSION)?;
        conn.execute("DELETE FROM session_generation_record_index WHERE generation_id=?1 AND seq=1", [generation])?;
        conn.execute("UPDATE session_generation_wal_records SET bytes=zeroblob(length(bytes)) WHERE generation_id=?1 AND seq=2", [generation])?;
        Ok(())
    }).unwrap();
    drop(store);
    let store = EngramStore::open(&dir.descriptor()).unwrap();
    attempt(&store, &progress);
    assert_eq!(
        progress.get(),
        1,
        "repairing counted chunks is not new progress"
    );
    import(&store, &manifest[1], &payload);
    assert_eq!(
        store.hub_takeover(CUT).unwrap().unwrap().phase,
        HubTakeoverPhase::Importing
    );
    store.finish_hub_takeover_parts(CUT).unwrap();
    assert_eq!(
        store.hub_takeover(CUT).unwrap().unwrap().phase,
        HubTakeoverPhase::Taken
    );
    assert_eq!(store.session_wal_watermark(SESSION).unwrap(), 0);
    assert!(store.session_stream_offsets(SESSION).unwrap().is_empty());
    assert!(store.accept_hub_takeover(CUT).unwrap().is_empty());
    assert_eq!(store.session_wal_watermark(SESSION).unwrap(), 200);
}

#[test]
fn staged_empty_last_stream_waits_for_repaired_session_part() {
    let dir = TestStore::new("staged-session-part");
    let store = EngramStore::open(&dir.descriptor()).unwrap();
    let raw = vec![0x25u8; 17 * MIB];
    let names = crate::test_history_tables();
    store.with_conn_fenced(|conn| {
        conn.execute(&format!("INSERT INTO {} (session_ref,seq,bytes) VALUES(?1,10,X'1234'),(?1,20,?2),(?1,30,X'5678')", names.records), params![SESSION, raw])?;
        conn.execute(&format!("INSERT INTO {} (session_ref,stream,end_offset) VALUES(?1,'reserved:local-empty',0)", names.offsets), [SESSION])?;
        Ok(())
    }).unwrap();
    queue(&store, CUT);
    let manifest = [item(0, "reserved:empty-from-source", &[], &[])];
    install(&store, CUT, &manifest);
    import(&store, &manifest[0], &[]);
    assert_eq!(
        store.hub_takeover(CUT).unwrap().unwrap().phase,
        HubTakeoverPhase::Importing
    );
    assert_eq!(
        store
            .staged_takeover_space(CUT, &manifest)
            .unwrap()
            .unwrap()
            .1,
        raw.len() as u64 + 4 + 3 * space::WAL_ROW + space::INDEX_ROW
    );
    let stopped = std::panic::catch_unwind(AssertUnwindSafe(|| {
        let _ = store.copy_session_part(CUT, SESSION, || {
            panic!("stop after first local-copy transaction")
        });
    }));
    assert!(stopped.is_err());
    assert_eq!(candidate_count(&store, PART_OWNER), 1);
    store
        .with_conn_fenced(|conn| {
            conn.execute(
                "UPDATE session_generation_wal_records SET bytes=x'00' WHERE stage_owner=-1",
                [],
            )?;
            Ok(())
        })
        .unwrap();
    drop(store);
    let store = EngramStore::open(&dir.descriptor()).unwrap();
    let progress = RefCell::new(Vec::new());
    store
        .copy_session_part(CUT, SESSION, || {
            progress
                .borrow_mut()
                .push(candidate_count(&store, PART_OWNER))
        })
        .unwrap();
    assert_eq!(
        *progress.borrow(),
        [2, 3],
        "the oversized row commits alone; rebuilding the first row is not progress"
    );
    assert_eq!(
        store.hub_takeover(CUT).unwrap().unwrap().phase,
        HubTakeoverPhase::Taken
    );
    let (copies, offset): (usize, u64) = store.read_staging(|conn| {
        let generation = candidate(conn, CUT, SESSION)?;
        conn.query_row("SELECT (SELECT COUNT(*) FROM session_generation_wal_records WHERE generation_id=?1 AND stage_owner=-1
                    AND ((seq=10 AND bytes=X'1234') OR (seq=20 AND bytes=?2) OR (seq=30 AND bytes=X'5678'))),
                (SELECT end_offset FROM session_generation_stream_offsets WHERE generation_id=?1 AND stream='reserved:local-empty')",
            params![generation, raw], |r| Ok((get_unsigned(r,0)?, get_unsigned(r,1)?)))
    }).unwrap();
    assert_eq!((copies, offset), (3, 0));
    assert_eq!(
        store.read_session_wal(SESSION, 10, 10).unwrap(),
        [0x12, 0x34]
    );
    assert_eq!(store.read_session_wal(SESSION, 20, 20).unwrap(), raw);
    assert_eq!(
        store.read_session_wal(SESSION, 30, 30).unwrap(),
        [0x56, 0x78]
    );
}

#[test]
fn staged_manifest_saves_latch_and_refuses_a_second_fence_atomically() {
    let dir = TestStore::new("staged-refuses-second-cut");
    let store = EngramStore::open(&dir.descriptor()).unwrap();
    queue(&store, CUT);
    queue(&store, NEXT);
    let first = [item(0, "reserved:item", &[(1, 1)], b"a")];
    store
        .with_conn_fenced(|conn| {
            conn.execute(
                "INSERT INTO session_hub_latches(session_ref,cut_id) VALUES(?1,?2)",
                params![SESSION, NEXT],
            )?;
            conn.execute(
                "INSERT INTO session_verified_heads(session_ref,receipt) VALUES(?1,X'61')",
                [SESSION],
            )?;
            Ok(())
        })
        .unwrap();
    install(&store, CUT, &first);
    let another = HubImportItem {
        session_ref: [1; 16],
        ..item(1, "reserved:other", &[], &[])
    };
    assert_conflict(
        store.install_hub_manifest(
            NEXT,
            &[another, item(0, "reserved:item", &[(1, 1)], b"a")],
            None,
        ),
        "cut_import_conflict",
    );
    store.read_staging(|conn| {
        let (latch, bindings): (Vec<u8>, usize) = conn.query_row("SELECT hub_latch_cut_id,
                (SELECT COUNT(*) FROM session_cut_generations WHERE cut_id=?2) FROM session_cut_generations WHERE cut_id=?1",
            params![CUT, NEXT], |r| Ok((r.get(0)?, get_unsigned(r,1)?)))?;
        assert_eq!(latch, NEXT);
        assert_eq!(bindings, 0);
        let receipt: Vec<u8> = conn.query_row("SELECT receipt FROM session_verified_heads WHERE session_ref=?1", [SESSION], |r| r.get(0))?;
        assert_eq!(receipt, b"a");
        Ok(())
    }).unwrap();
    store.abort_hub_takeover(CUT).unwrap();
    assert!(!store
        .import_hub_takeover_stream_with_progress(
            CUT,
            &first[0],
            None,
            128,
            || Ok(&b"a"[..]),
            || panic!("aborted stream progressed")
        )
        .unwrap());
    install(&store, NEXT, &first);
}

#[test]
fn staged_matching_nonempty_live_stream_is_copied_without_an_in_place_import() {
    let dir = TestStore::new("staged-does-not-overwrite-live");
    let store = EngramStore::open(&dir.descriptor()).unwrap();
    let stream = "reserved:item";
    let raw = engram_core::session_index::encode_record_frame(stream, 0, b"live").unwrap();
    store.append_session_wal(SESSION, &raw).unwrap();
    let before = store.read_session_wal(SESSION, 1, 1).unwrap();
    let offsets = store.session_stream_offsets(SESSION).unwrap();
    queue(&store, CUT);
    let first = item(0, stream, &[(1, 4)], b"live");
    install(&store, CUT, &[item(0, stream, &[(1, 4)], b"live")]);
    import(&store, &first, b"live");
    assert_eq!(store.read_session_wal(SESSION, 1, 1).unwrap(), before);
    assert_eq!(candidate_count(&store, 0), 1);
    assert_eq!(store.session_stream_offsets(SESSION).unwrap(), offsets);
    assert!(store.hub_takeover_running(CUT).unwrap());
}
