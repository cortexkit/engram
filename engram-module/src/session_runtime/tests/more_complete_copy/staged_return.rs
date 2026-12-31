use super::*;
use engram_core::session_index::RunningSha256;
use engram_store::{HubImportItem, HubTakeoverRequest};

const STREAM: &str = "reserved:mc";
const END: usize = OLD + 2;
const TRIM: usize = 3;

mod retained_prefix;

fn trim_cloud(rig: &Rig) {
    rig.door(
        "session.checkpoint",
        json!({"start":TRIM * LEN,"end":END * LEN}),
    );
    rig.door("session.trim", json!({"floor":TRIM * LEN}));
    rig.settle();
    assert_eq!(rig.signed_floor(), TRIM);
}

pub(super) fn staged_receive(rig: &Rig, start: usize) {
    let cut = [0x92; 16];
    let store = rig.store();
    let request = HubTakeoverRequest {
        author: [1; 16],
        manifest_sha256: [2; 32],
        sealed_key: vec![3; 81],
    };
    store.start_hub_takeover(cut, &request, [4; 16]).unwrap();
    let mut sha = RunningSha256::new();
    sha.update(&said(0, start));
    let (chaining, tail) = (sha.chaining_value(), sha.tail().to_vec());
    let payload = said(start, END);
    sha.update(&payload);
    let ends: Vec<_> = (start + 1..=END)
        .map(|n| (n as u64, (n * LEN) as u64))
        .collect();
    let item = HubImportItem {
        index: 0,
        session_ref: rig.id,
        stream: STREAM,
        end_offset: sha.len(),
        digest: sha.finish(),
        floor: (start * LEN) as u64,
        chaining,
        tail: &tail,
        records: &ends,
        seq_head: END as u64,
    };
    store
        .install_hub_manifest(cut, std::slice::from_ref(&item), None)
        .unwrap();
    assert!(store
        .import_hub_takeover_stream_with_progress(
            cut,
            &item,
            None,
            1024,
            || { Ok(payload.as_slice()) },
            || {}
        )
        .unwrap());
    store.finish_hub_takeover_parts(cut).unwrap();
    store.accept_hub_takeover(cut).unwrap();
    store.release_hub_takeover(cut).unwrap();
    assert_eq!(
        store.session_old_container_status(rig.id).unwrap(),
        Some(false)
    );
}

#[test]
fn staged_return_replaces_a_proven_short_cloud_copy_without_releasing_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let _folds = SmallFolds::new();
    let (mut rig, mut second) = computers!(*b"return-with-note");
    rig.on_both(&mut second);
    rig.wipes(&second.state);
    let floor = rig.makes_a_short_copy(&second);
    rig.goes_on(OLD, END);
    assert_eq!(rig.signed_floor(), floor);
    let short = rig.container().unwrap().head;
    rig.released();
    rig.switch(&mut second);
    staged_receive(&rig, 0);
    let sent = rig.requests(|| {
        for _ in 0..8 {
            rig.tick();
        }
        rig.goes_on(END, END + 1);
    });
    assert!(sent.iter().any(replacement::is_replace));
    assert!(!sent
        .iter()
        .any(|r| operation(r) == Some("v3.container_release")));
    assert_ne!(rig.container().unwrap().head, short);
    assert_eq!((rig.floor(), rig.signed_floor()), (0, 0));
    rig.assert_whole(END + 1);
    second.close();
    rig.close();
}

#[test]
fn staged_comparison_ignores_rows_left_below_the_read_floor_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let _folds = SmallFolds::new();
    let mut rig = Rig::new(*b"return-leftovers").expect("isolated Worker required");
    let mut second = rig.second_computer();
    rig.on_both(&mut second);
    rig.goes_on(OLD, END);
    trim_cloud(&rig);
    rig.released();
    rig.switch(&mut second);

    // The local floor was already published, but cleanup has not removed
    // its old records. Staging the incoming copy carries those rows along.
    let mut midstate = RunningSha256::new();
    midstate.update(&said(0, TRIM));
    rusqlite::Connection::open(rig.path.join("store.db")).unwrap().execute(
        "INSERT INTO session_original_stream_floors(session_ref,stream,floor,sha_chaining,sha_tail)
         VALUES (?1,?2,?3,?4,?5) ON CONFLICT(session_ref,stream) DO UPDATE
         SET floor=excluded.floor,sha_chaining=excluded.sha_chaining,sha_tail=excluded.sha_tail",
        rusqlite::params![rig.id, STREAM, (TRIM * LEN) as i64, midstate.chaining_value(), midstate.tail()],
    ).unwrap();
    staged_receive(&rig, TRIM);
    assert_eq!(rig.floor(), TRIM);
    assert!(rig
        .store()
        .read_held_session_wal(rig.id, 1)
        .unwrap()
        .is_some());
    assert!(rig
        .store()
        .read_held_session_wal(rig.id, TRIM as u64)
        .unwrap()
        .is_some());

    rig.tick();
    let aside = rig.store().session_old_container_status(rig.id).unwrap();
    second.close();
    rig.close();
    assert_eq!(aside, None);
}
