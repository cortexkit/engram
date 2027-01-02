//! A chat whose database was damaged and repaired, and its copy in the cloud.

use super::{fresh_database::*, later_enrollment::install_enrollment};
use crate::test_support::*;
use crate::*;
use cortexkit_store::repair::{
    acknowledge_repair,
    kit::{Damager, PageUse},
};
use engram_store::repair::{
    repair_store, Circumstances, Counts, EnrolledComputer, NotedBackup, StoreRepair,
};
use engram_store::LeaseState;
use serde_json::Value;

/// Destroy the pages of `table` that hold `bytes`, and repair the closed database in
/// `data`. The library's report is acknowledged, as the program does after it has told
/// the person.
pub(super) fn destroy_and_repair(
    data: &Path,
    circumstances: Circumstances,
    table: &str,
    bytes: &[u8],
) -> Counts {
    destroy_pages(data, table, bytes);
    repair_damaged(data, circumstances)
}

pub(super) fn destroy_pages(data: &Path, table: &str, bytes: &[u8]) {
    let mut damager = Damager::new(&data.join("store.db"), 1).unwrap();
    let mut pages = damager.pages_of(table, PageUse::Leaf);
    pages.extend(damager.pages_of(table, PageUse::Overflow));
    pages.retain(|page| {
        let content = damager.read(*page).unwrap();
        content.windows(bytes.len()).any(|window| window == bytes)
    });
    assert!(!pages.is_empty(), "{table} doesn't hold these bytes");
    for page in pages {
        damager.noise(page).unwrap();
    }
}

pub(super) fn repair_damaged(data: &Path, circumstances: Circumstances) -> Counts {
    let descriptor = ceremony_test_storage_descriptor(data);
    match repair_store(&descriptor, circumstances, &mut |_| {}).unwrap() {
        StoreRepair::Repaired {
            counts, kept_copy, ..
        } => {
            assert!(acknowledge_repair(&descriptor, &kept_copy).unwrap());
            counts
        }
        end => panic!("{end:?}"),
    }
}

impl Computer {
    /// Stop, lose the pages of `table` that hold `bytes`, repair, and start again.
    fn loses(&mut self, table: &str, bytes: &[u8]) -> Counts {
        let keys = self.state().enrollment().unwrap();
        self.stop(true);
        let note: Value = serde_json::from_slice(
            &std::fs::read(self.data_dir().join("newest-backup.json")).unwrap(),
        )
        .unwrap();
        let computer = EnrolledComputer {
            account_id: keys.account_id,
            device: keys.device_pseudonym,
        };
        let circumstances = Circumstances {
            enrolled: Some(computer),
            newest_backup: Some(NotedBackup {
                computer,
                number: note["backup"]["device_seq"].as_u64().unwrap(),
            }),
        };
        let counts = destroy_and_repair(&self.data_dir(), circumstances, table, bytes);
        self.start_again(|_| {});
        counts
    }

    /// Read a stream from its start to its end as a module does, piece by piece.
    fn read_whole(&self) -> Vec<u8> {
        let mut bytes = String::new();
        loop {
            let from = bytes.len() / 2;
            let read = self
                .door(
                    "session.read",
                    json!({"fromOffset": from, "limit": 1024 * 1024}),
                )
                .unwrap();
            let piece = read["bytes"].as_str().unwrap();
            bytes.push_str(piece);
            if piece.is_empty() || read["streamEnd"] == json!(bytes.len() / 2) {
                break;
            }
        }
        (0..bytes.len() / 2)
            .map(|at| u8::from_str_radix(&bytes[2 * at..2 * at + 2], 16).unwrap())
            .collect()
    }
}

#[test]
fn a_chat_that_lost_what_was_known_about_the_cloud_is_compared_and_goes_on() {
    let _guards = serial();
    let Some(mut computer) = Computer::new(0xa1) else {
        return;
    };
    let counts = computer.loses("session_roots", &CHAT);
    assert_eq!(counts.compared_with_cloud, 1, "{counts:?}");
    assert!(computer.store().get_lease_state(CHAT).unwrap().is_none());
    assert_eq!(computer.read_whole(), [PREFIX, SECOND].concat());
    // The cloud is asked before anything is written.
    let first = computer.admit(uploaded_end(), LATER).unwrap_err();
    assert_eq!(first["error"], "lease_acquiring", "{first}");
    computer.writer_tick();
    computer.admit(uploaded_end(), LATER).unwrap();
    session_idle_settle(computer.state(), &computer.target(), CHAT);
    assert_eq!(computer.read_whole(), [PREFIX, SECOND, LATER].concat());
    assert_cloud_records(
        &computer,
        &[
            (0, PREFIX),
            (PREFIX.len() as u64, SECOND),
            (uploaded_end(), LATER),
        ],
    );
}

/// The last record isn't uploaded when it is lost.
fn comes_back_from_the_cloud(computer: Option<Computer>) {
    let Some(mut computer) = computer else {
        return;
    };
    computer.admit(uploaded_end(), LATER).unwrap();
    let counts = computer.loses(engram_store::test_history_tables().records, LATER);
    assert_eq!(counts.only_in_cloud, 1, "{counts:?}");
    assert!(computer.store().get_lease_state(CHAT).unwrap().is_none());
    assert_eq!(computer.read_whole(), [PREFIX, SECOND].concat());
    // From here on it is like a chat on a computer with an empty database.
    recover_and_admit(&computer);
    assert_eq!(computer.read_whole(), [PREFIX, SECOND, LATER].concat());
}

#[test]
fn a_chat_that_lost_records_comes_back_from_the_cloud_and_takes_the_rest_again() {
    let _guards = serial();
    comes_back_from_the_cloud(Computer::new(0xa2));
}

/// The newer format of the cloud's copy keeps the numbers of the records, and another
/// import reads it.
#[test]
fn the_same_when_the_copy_in_the_cloud_keeps_its_record_numbers() {
    let _guards = serial();
    comes_back_from_the_cloud(Computer::with_retention(0xa4));
}

/// The person deletes a chat in one module, another module still uses it, and the
/// database is damaged before the cloud knows. `lost` is what is destroyed, and the
/// count says what the repair made of the chat.
fn deletion_reaches_the_cloud(marker: u8, lost: (&str, &[u8]), count: impl Fn(&Counts) -> u64) {
    let _guards = serial();
    let Some(mut computer) = Computer::with_retention(marker) else {
        return;
    };
    const PEER: &str = "reserved:peer";
    let peer = |computer: &Computer, method: &str, params: Value| {
        let mut params = params;
        params["sessionRef"] = json!(hex16(&CHAT));
        session_door::execute(computer.state(), PEER, method, &params)
    };
    let said = json!({"fromOffset": 0, "bytes": hex_bytes(LATER)});
    peer(&computer, "session.admit", said).unwrap();
    session_idle_settle(computer.state(), &computer.target(), CHAT);
    assert_eq!(
        computer.door("session.discard", json!({})).unwrap(),
        json!({"floor": uploaded_end()})
    );
    let more = json!({"fromOffset": LATER.len(), "bytes": hex_bytes(NEWEST)});
    peer(&computer, "session.admit", more.clone()).unwrap();
    let counts = computer.loses(lost.0, lost.1);
    assert_eq!(count(&counts), 1, "{counts:?}");
    let before = computer.door("session.offsets", json!({})).unwrap();
    assert_eq!(before["durableOffset"], uploaded_end(), "{before}");

    // Nobody opens the chat again.
    for _ in 0..4 {
        computer.writer_tick();
    }
    let read = computer.door("session.read", json!({"fromOffset": 0, "limit": 64}));
    assert_eq!(read.unwrap_err()["error"], "below_floor");
    let records = computer.cloud_records();
    let deleted = |record: &Value| record["stream"] != PEER;
    assert!(
        !records.as_array().unwrap().iter().any(deleted),
        "{records}"
    );
    // What wasn't uploaded comes again from its module, if it is gone here.
    let has = peer(&computer, "session.offsets", json!({})).unwrap();
    if has["durableOffset"] == json!(LATER.len()) {
        peer(&computer, "session.admit", more).unwrap();
    }
    session_idle_settle(computer.state(), &computer.target(), CHAT);
    assert_eq!(
        computer.cloud_records(),
        json!([
            {"stream": PEER, "offset": 0, "walBytes": hex_bytes(LATER)},
            {"stream": PEER, "offset": LATER.len(), "walBytes": hex_bytes(NEWEST)},
        ])
    );
}

/// A lost row can have said that another computer has taken the chat. A deletion that
/// waits here must not take it back.
#[test]
fn a_waiting_deletion_takes_no_chat_from_another_computer() {
    let _guards = serial();
    let Some(mut computer) = Computer::with_retention(0xa9) else {
        return;
    };
    computer.door("session.discard", json!({})).unwrap();
    let counts = computer.loses("session_roots", &CHAT);
    assert_eq!(counts.compared_with_cloud, 1, "{counts:?}");

    let keys = computer.second_device();
    let (path, other) = ceremony_test_state();
    install_enrollment(&other, &keys);
    session_fix_acquire(&other, &computer.target(), CHAT);
    let taken = computer.cloud_status();
    for _ in 0..4 {
        computer.writer_tick();
    }
    assert_eq!(computer.cloud_status()["term"], taken["term"]);
    let lease = computer.store().get_lease_state(CHAT).unwrap().unwrap();
    assert_eq!(lease.state, LeaseState::LocalOnly);
    let records = computer.cloud_records();
    assert_eq!(records.as_array().unwrap().len(), 2, "{records}");
    assert!(computer.admit(uploaded_end(), LATER).is_err());
    close_state_and_remove_dir(other, &path);
}

const NEWEST: &[u8] = b"one more of the other module";

#[test]
fn a_deletion_reaches_the_cloud_although_the_chat_lost_records() {
    let records = engram_store::test_history_tables().records;
    deletion_reaches_the_cloud(0xa5, (records, NEWEST), |counts| counts.only_in_cloud);
}

#[test]
fn a_deletion_reaches_the_cloud_although_what_was_known_about_it_is_lost() {
    deletion_reaches_the_cloud(0xa8, ("session_roots", &CHAT), |counts| {
        counts.compared_with_cloud
    });
}

const LONG: usize = 300 * 1024;

fn long_text(nth: u8) -> Vec<u8> {
    (0..LONG)
        .map(|at| (at / 7) as u8 ^ (at % 251) as u8 ^ nth.wrapping_mul(37))
        .collect()
}

impl Computer {
    /// Say more than fits into one object of the cloud, so that the first one is closed
    /// and the clean-up may delete its texts here. Returns the whole chat.
    fn says_a_lot(&self) -> Vec<u8> {
        let mut said = [PREFIX, SECOND].concat();
        for nth in 1..=12 {
            self.admit(said.len() as u64, &long_text(nth)).unwrap();
            said.extend(long_text(nth));
        }
        said
    }

    /// One more message arrives once, at the end.
    fn goes_on(&self, mut said: Vec<u8>) {
        let end = said.len() as u64;
        if self.admit(end, LATER).is_err() {
            self.writer_tick();
            self.admit(end, LATER).unwrap();
        }
        said.extend(LATER);
        session_idle_settle(self.state(), &self.target(), CHAT);
        assert!(
            self.read_whole() == said,
            "the new message isn't at the end"
        );
        assert_offsets(self, said.len() as u64, said.len() as u64);
    }
}

/// The older texts lie only in the cloud, and what was known about the cloud is lost.
fn finds_its_older_texts_again(computer: Option<Computer>) {
    let Some(mut computer) = computer else {
        return;
    };
    let said = computer.says_a_lot();
    session_idle_settle(computer.state(), &computer.target(), CHAT);
    let (first, _) = computer
        .store()
        .session_wal_held_range(CHAT)
        .unwrap()
        .unwrap();
    assert!(first > 2, "the older texts are still here");
    let counts = computer.loses("session_roots", &CHAT);
    assert_eq!(counts.compared_with_cloud, 1, "{counts:?}");
    let refused = computer.admit(said.len() as u64, LATER).unwrap_err();
    assert_eq!(refused["error"], "lease_acquiring", "{refused}");
    computer.writer_tick();
    assert!(computer.read_whole() == said, "the chat isn't read whole");
    computer.goes_on(said);
}

#[test]
fn a_chat_whose_older_texts_are_only_in_the_cloud_finds_them_again() {
    let _guards = serial();
    finds_its_older_texts_again(Computer::new(0xa6));
}

#[test]
fn a_chat_finds_its_older_texts_also_where_the_cloud_keeps_record_numbers() {
    let _guards = serial();
    finds_its_older_texts_again(Computer::with_retention(0xa7));
}

#[test]
fn a_chat_that_only_lost_uploaded_texts_reads_them_from_the_cloud() {
    let _guards = serial();
    let Some(mut computer) = Computer::new(0xa3) else {
        return;
    };
    let said = computer.says_a_lot();
    // A cut keeps the texts here while the clean-up would delete them.
    let cut = [0x5c; 16];
    let sealed =
        computer
            .store()
            .seal_hub_session_cut(cut, &[cut_item(CHAT, &said)], [1; 16], [2; 16]);
    let sealed = sealed.unwrap().outcome;
    assert!(
        matches!(sealed, engram_store::CutOutcome::Row(_)),
        "{sealed:?}"
    );
    session_idle_settle(computer.state(), &computer.target(), CHAT);
    computer.store().abort_hub_source(cut, false).unwrap();
    let boundary = computer
        .store()
        .writer_fold_watermarks(CHAT)
        .unwrap()
        .unwrap();
    assert!(boundary.retention_floor > 4, "{boundary:?}");

    let needle = &long_text(1)[150 * 1024..][..64];
    let counts = computer.loses(engram_store::test_history_tables().records, needle);
    assert_eq!(counts.texts_in_cloud, 1, "{counts:?}");
    assert!(computer.read_whole() == said, "the chat isn't read whole");
    computer.goes_on(said);
    let lease = computer.store().get_lease_state(CHAT).unwrap().unwrap();
    assert_eq!(lease.state, LeaseState::Active);
}
