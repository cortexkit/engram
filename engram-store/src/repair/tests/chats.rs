//! One test for each rule about chats and backups.

use engram_core::session_index::encode_record_frame;
use rusqlite::params;

use super::{
    damage::{ended, repair, repair_with, repaired, Pages},
    sample::{chat, ends, floor, is_free_to_write, read, words, Sample, A, B, OWN},
    *,
};
use crate::{
    session_history::ORIGINAL, tests::descriptor_at, EngramStore, LeaseLossCause, LeaseState,
};

const CHAT: u8 = 1;

/// So long that each text has a page for itself.
const LONG: usize = 2500;

fn long(nth: usize) -> Vec<u8> {
    words(chat(CHAT), nth, LONG)
}

/// A chat with `records` texts in one stream, never uploaded.
fn local(records: usize) -> Sample {
    let mut sample = Sample::new();
    (0..records).for_each(|nth| sample.say(chat(CHAT), A, &long(nth)));
    sample
}

/// The same with a copy in the cloud, and the texts before `keep_from` cleaned up.
fn uploaded(records: usize, keep_from: u64) -> Sample {
    let mut sample = local(records);
    sample.lease(chat(CHAT), LeaseState::Active);
    sample.upload(chat(CHAT), keep_from, &[]);
    sample
}

/// What a reader gets of a stream, in one piece. Fails at a gap.
fn whole(sample: &Sample, stream: &str) -> (u64, Vec<u8>) {
    let floor = floor(sample.store(), chat(CHAT), stream);
    let mut bytes = Vec::new();
    for (offset, piece) in read(sample.store(), chat(CHAT), stream) {
        assert_eq!(offset, floor + bytes.len() as u64, "a gap");
        bytes.extend(piece);
    }
    let end = ends(sample.store(), chat(CHAT)).get(stream).copied();
    assert_eq!(end.unwrap_or(0), floor + bytes.len() as u64, "the end");
    (floor, bytes)
}

fn number(sample: &Sample, sql: &str) -> i64 {
    sample
        .store()
        .inner
        .with_conn(|conn| conn.query_row(sql, [], |row| row.get(0)))
        .unwrap()
}

fn lost_part(sample: &Sample) -> Option<(u64, String)> {
    let sql = "SELECT lost_through,cause FROM session_lost_prefixes WHERE session_ref=?1";
    sample
        .store()
        .inner
        .with_conn(|conn| {
            rusqlite::OptionalExtension::optional(conn.query_row(sql, [chat(CHAT)], |row| {
                Ok((row.get::<_, i64>(0)? as u64, row.get(1)?))
            }))
        })
        .unwrap()
}

/// The texts that are held apart, by the ends of their records.
fn held(sample: &Sample) -> Vec<(u64, Vec<u8>)> {
    let sql = "SELECT end_offset,bytes FROM session_unexplained_prefix_records ORDER BY end_offset";
    sample
        .store()
        .inner
        .with_conn(|conn| {
            conn.prepare(sql)?
                .query_map([], |row| Ok((row.get::<_, i64>(0)? as u64, row.get(1)?)))?
                .collect()
        })
        .unwrap()
}

fn frame(nth: usize) -> Vec<u8> {
    encode_record_frame(A, (nth * LONG) as u64, &long(nth)).unwrap()
}

// Moves.

#[test]
fn a_chat_with_an_unfinished_move_ends_the_repair() {
    for is_finished in [false, true] {
        let mut sample = local(4);
        sample.seal(chat(CHAT), [7; 16]);
        if is_finished {
            sample.hand_over([7; 16], true);
        }
        sample.close(false);
        Pages::of(&sample).destroy(ORIGINAL.records, &long(2));
        if is_finished {
            repaired(&mut sample);
            assert!(!is_free_to_write(sample.store(), chat(CHAT)));
        } else {
            assert_eq!(ended(repair(&sample)), CHAT_IS_BEING_MOVED);
        }
    }
}

#[test]
fn a_chat_that_is_just_arriving_ends_the_repair() {
    let mut sample = Sample::new();
    sample.receive(chat(CHAT), [7; 16], 4, false);
    sample.close(false);
    let received = words(chat(CHAT), 2, 240);
    Pages::of(&sample).destroy(crate::session_history::GENERATED.records, &received);
    assert_eq!(ended(repair(&sample)), CHAT_IS_BEING_MOVED);
}

/// The last commit before the damage hands a chat over. Wherever the damage is, nobody
/// can write to that chat here afterwards.
#[test]
fn a_chat_that_was_handed_over_last_never_becomes_writable() {
    use cortexkit_store::repair::kit::{wal_entries, Random};
    let mut sample = local(4);
    sample.seal(chat(CHAT), [7; 16]);
    sample.hand_over([7; 16], false);
    sample.close(true);
    let healthy = super::sample::copy_of(&sample.dir);
    let concerned: Vec<u32> = Pages::at(&healthy.join("store.db"))
        .leaves_of(&["session_handed_off", "session_hub_latches", "session_cuts"])
        .chain([1])
        .collect();
    let pages = std::fs::metadata(sample.path()).unwrap().len() / 4096;
    let entries = wal_entries(&sample.path()).unwrap();
    let last_commit = entries.iter().rposition(|entry| entry.commits).unwrap();
    let before_last = entries[..last_commit]
        .iter()
        .rposition(|entry| entry.commits);
    let mut damages: Vec<(&str, u64, usize)> = concerned
        .into_iter()
        .filter(|page| u64::from(*page) <= pages)
        .map(|page| ("", u64::from(page - 1) * 4096, 4096))
        .collect();
    assert!(!damages.is_empty());
    for entry in entries[..=before_last.unwrap()].iter().step_by(7) {
        damages.push(("-wal", entry.content.start, 64));
    }
    for (file, at, len) in damages {
        use std::io::{Seek, SeekFrom, Write};
        let mut damaged = Sample::new();
        damaged.store = None;
        for name in ["store.db", "store.db-wal"] {
            std::fs::copy(sample.dir.join(name), damaged.dir.join(name)).unwrap();
        }
        let path = damaged.dir.join(format!("store.db{file}"));
        let mut target = std::fs::OpenOptions::new().write(true).open(path).unwrap();
        target.seek(SeekFrom::Start(at)).unwrap();
        target.write_all(&Random::new(at).bytes(len)).unwrap();
        drop(target);
        match repair(&damaged) {
            StoreRepair::Ended(_) => {}
            StoreRepair::NotDamaged | StoreRepair::Repaired { .. } => {
                let descriptor = crate::tests::descriptor_at(&damaged.dir);
                let store = crate::EngramStore::open(&descriptor).unwrap();
                assert!(!is_free_to_write(&store, chat(CHAT)), "{file} at {at}");
                let (_, handed_off) = store.session_cut_fence(chat(CHAT)).unwrap().unwrap();
                assert!(handed_off, "{file} at {at}");
            }
            end => panic!("{end:?}"),
        }
    }
    std::fs::remove_dir_all(healthy).unwrap();
}

// Chats that only lost what was known about the cloud.

#[test]
fn a_chat_whose_upload_state_is_lost_has_to_ask_the_cloud_before_it_writes() {
    let mut sample = uploaded(4, 3);
    // Its lease has run out. A chat that is held here would get local authority.
    sample.lease(chat(CHAT), LeaseState::LocalOnly);
    sample
        .store()
        .put_lease_loss_cause(chat(CHAT), Some(LeaseLossCause::Expired))
        .unwrap();
    sample.close(false);
    Pages::of(&sample).destroy("session_roots", &chat(CHAT));
    let counts = repaired(&mut sample);
    assert_eq!(
        counts,
        Counts {
            compared_with_cloud: 1,
            ..Counts::default()
        }
    );
    let store = sample.store();
    assert!(!is_free_to_write(store, chat(CHAT)));
    assert_eq!(store.locally_held_containers().unwrap(), [[0; 16]; 0]);
    assert!(store.get_lease_state(chat(CHAT)).unwrap().is_none());
    // Everything that was here is still here.
    let end = (4 * LONG) as u64;
    assert_eq!(ends(store, chat(CHAT))[A], end);
    let pieces = read(store, chat(CHAT), A);
    assert_eq!(pieces, [2, 3].map(|nth| ((nth * LONG) as u64, long(nth))));
}

// Chats that only lost texts which the cloud has.

/// Texts below the boundary of the newest fold that the clean-up couldn't delete yet.
fn with_texts_that_the_cloud_has() -> Sample {
    let mut sample = local(6);
    sample.lease(chat(CHAT), LeaseState::Active);
    sample.seal(chat(CHAT), [7; 16]);
    sample.upload(chat(CHAT), 4, &[]);
    sample.store().abort_hub_source([7; 16], false).unwrap();
    assert_eq!(
        sample.store().session_wal_held_range(chat(CHAT)).unwrap(),
        Some((1, 6)),
        "the cut kept the texts"
    );
    sample
}

#[test]
fn a_lost_text_that_the_clean_up_would_delete_as_well_changes_nothing() {
    let mut sample = with_texts_that_the_cloud_has();
    sample.close(false);
    Pages::of(&sample).destroy(ORIGINAL.records, &long(1));
    let counts = repaired(&mut sample);
    assert_eq!(
        counts,
        Counts {
            texts_in_cloud: 1,
            ..Counts::default()
        }
    );
    let lease = sample.store().get_lease_state(chat(CHAT)).unwrap();
    assert_eq!(lease.unwrap().state, LeaseState::Active);
    assert_eq!(ends(sample.store(), chat(CHAT))[A], (6 * LONG) as u64);
}

#[test]
fn a_lost_text_that_the_next_fold_needs_is_not_taken_for_an_uploaded_one() {
    // Number 5 was uploaded, but it lies above the boundary of the newest fold. Number
    // 7 wasn't uploaded at all.
    for lost in [5, 7] {
        let mut sample = with_texts_that_the_cloud_has();
        sample.say(chat(CHAT), A, &long(6));
        sample.close(false);
        Pages::of(&sample).destroy(ORIGINAL.records, &long(lost - 1));
        let counts = repaired(&mut sample);
        assert_eq!(
            counts,
            Counts {
                only_in_cloud: 1,
                ..Counts::default()
            },
            "number {lost}"
        );
        assert!(ends(sample.store(), chat(CHAT)).is_empty());
        assert!(!is_free_to_write(sample.store(), chat(CHAT)));
    }
}

// Chats with a copy in the cloud that lost more.

#[test]
fn a_chat_that_goes_to_the_cloud_keeps_no_number_floor() {
    // Also none that an earlier clear of the cloud's records has left.
    for earlier in [0, 9] {
        let mut sample = uploaded(4, 3);
        sample.say(chat(CHAT), A, &long(4));
        let store = sample.store();
        store
            .raise_session_sequence_floor(chat(CHAT), earlier)
            .unwrap();
        sample.close(false);
        // The newest record isn't uploaded.
        Pages::of(&sample).destroy(ORIGINAL.records, &long(4));
        let counts = repaired(&mut sample);
        assert_eq!(counts.only_in_cloud, 1);
        let store = sample.store();
        assert_eq!(store.session_sequence_floor(chat(CHAT)).unwrap(), 0);
        // Readers ask the cloud when nothing says that the chat was here.
        let position = store.session_read_position(chat(CHAT), A).unwrap();
        assert_eq!((position.through, position.end), (0, 0));
    }
}

/// The tables with rows of a chat.
fn tables_with(sample: &Sample, chat: Session) -> Vec<&'static str> {
    let has_row = |table: &str| {
        sample
            .store()
            .inner
            .with_conn(|conn| {
                if !crate::has_session_ref_column(conn, table)? {
                    return Ok(false);
                }
                let sql = format!("SELECT EXISTS(SELECT 1 FROM {table} WHERE session_ref=?1)");
                conn.query_row(&sql, [chat], |row| row.get(0))
            })
            .unwrap()
    };
    let names = super::super::tables::TABLES.iter().map(|(name, _)| *name);
    names.filter(|name| has_row(name)).collect()
}

#[test]
fn nothing_that_could_contradict_the_cloud_is_left_of_a_chat_that_goes_there() {
    // One chat that its module has trimmed, with a deleted stream and a later start in
    // the cloud, and one that was handed over to another computer.
    for is_handed_over in [false, true] {
        let mut sample = with_a_late_cloud_start();
        sample.say(chat(CHAT), B, b"another stream");
        if is_handed_over {
            sample.seal(chat(CHAT), [7; 16]);
            sample.hand_over([7; 16], true);
        } else {
            sample
                .store()
                .discard_session_stream(chat(CHAT), B, true, false)
                .unwrap();
        }
        let before = tables_with(&sample, chat(CHAT));
        sample.close(false);
        Pages::of(&sample).destroy(ORIGINAL.records, &long(3));
        let counts = repaired(&mut sample);
        assert_eq!(counts.only_in_cloud, 1, "{counts:?}");
        let after = tables_with(&sample, chat(CHAT));
        // The part that only this computer had is held apart, with a mark of the loss.
        let mut meant_to_stay = vec![
            "session_fragment_parts",
            "session_lost_prefixes",
            "session_unexplained_prefix_records",
        ];
        if is_handed_over {
            // The records that say that the move is finished.
            meant_to_stay.extend([
                "session_cut_generations",
                "session_handed_off",
                "session_hub_handoff_progress",
                "session_hub_latches",
            ]);
        } else {
            // The deletion, and the stream that it is about. It begins and ends where
            // the deletion ends. The lease that has run out and the request make the
            // writer bring the deletion to the cloud.
            meant_to_stay.extend([
                "lease_state",
                "session_trim_requests",
                "session_discard_requests",
                "session_local_only_floors",
                "session_module_trims",
                "session_original_stream_floors",
                "session_original_stream_offsets",
            ]);
            let ends: Vec<_> = ends(sample.store(), chat(CHAT)).into_keys().collect();
            assert_eq!(ends, [B]);
            assert_eq!(floor(sample.store(), chat(CHAT), A), 0);
        }
        meant_to_stay.sort_unstable();
        assert_eq!(after, meant_to_stay, "before: {before:?}");
    }
}

/// The cloud's copy begins later than the one here, although no module asked to trim
/// the chat.
fn with_a_late_cloud_start() -> Sample {
    let mut sample = local(4);
    sample.lease(chat(CHAT), LeaseState::Active);
    sample.upload(chat(CHAT), 1, &[]);
    // The cloud's copy now starts after two records, as when another computer has
    // shortened it and the writer here goes on from there.
    let store = sample.store.take().unwrap();
    store
        .inner
        .with_conn_fenced(|conn| {
            let mut state = crate::retention::confirmed_state(conn, chat(CHAT))?.unwrap();
            let start = super::sample::digest(&[long(0), long(1)].concat());
            state.streams[0].floor = start.len();
            state.streams[0].sha_chaining = start.chaining_value();
            state.streams[0].sha_tail = start.tail().to_vec();
            conn.execute(
                "UPDATE session_confirmed_state SET data=?2 WHERE session_ref=?1",
                params![chat(CHAT), serde_json::to_vec(&state).unwrap()],
            )
        })
        .unwrap();
    sample.store = Some(store);
    sample
}

#[test]
fn records_that_only_this_computer_has_are_held_apart_before_a_chat_goes_to_the_cloud() {
    for lost in [1, 4] {
        let mut sample = with_a_late_cloud_start();
        sample.close(false);
        Pages::of(&sample).destroy(ORIGINAL.records, &long(lost - 1));
        let counts = repaired(&mut sample);
        assert_eq!(counts.only_in_cloud, 1, "number {lost}");
        let start = (2 * LONG) as u64;
        let (part, cause, short) = if lost == 1 {
            (vec![(start, frame(1))], "unknown", 1)
        } else {
            (
                vec![(LONG as u64, frame(0)), (start, frame(1))],
                "cloud_floor_adopted",
                0,
            )
        };
        assert_eq!(held(&sample), part);
        assert_eq!(lost_part(&sample), Some((start, cause.into())));
        assert_eq!(counts.missing_earlier_part, short);
    }
}

#[test]
fn a_chat_that_lost_records_and_the_start_of_its_cloud_copy_ends_the_repair() {
    let mut sample = with_a_late_cloud_start();
    sample.close(false);
    let mut pages = Pages::of(&sample);
    pages.destroy(ORIGINAL.records, &long(3));
    pages.destroy("session_confirmed_state", &chat(CHAT));
    assert_eq!(ended(repair(&sample)), CLOUD_START_UNKNOWN);
}

#[test]
fn a_deletion_that_the_cloud_has_not_confirmed_survives_the_loss_of_the_chat() {
    let mut sample = uploaded(3, 1);
    sample
        .store()
        .discard_session_stream(chat(CHAT), A, true, false)
        .unwrap();
    sample.talk(chat(CHAT), B, 1);
    sample.close(false);
    Pages::of(&sample).destroy(ORIGINAL.records, &words(chat(CHAT), 0, 180));
    let counts = repaired(&mut sample);
    assert_eq!(counts.only_in_cloud, 1);
    let end = (3 * LONG) as u64;
    assert_eq!(floor(sample.store(), chat(CHAT), A), end);
    assert_eq!(ends(sample.store(), chat(CHAT))[A], end);
}

// Chats without a copy in the cloud.

#[test]
fn a_gap_in_a_chat_without_a_cloud_copy_is_recorded_and_everything_around_it_stays() {
    let mut sample = local(6);
    sample.close(false);
    Pages::of(&sample).destroy(ORIGINAL.records, &long(2));
    let counts = repaired(&mut sample);
    assert_eq!(
        counts,
        Counts {
            missing_earlier_part: 1,
            ..Counts::default()
        }
    );
    let gap_end = (3 * LONG) as u64;
    assert_eq!(whole(&sample, A), (gap_end, [3, 4, 5].map(long).concat()));
    assert_eq!(lost_part(&sample), Some((gap_end, "unknown".into())));
    let before = [0, 1].map(|nth| (((nth + 1) * LONG) as u64, frame(nth)));
    assert_eq!(held(&sample), before);
    // The chat goes on.
    sample.say(chat(CHAT), A, &long(6));
    assert_eq!(whole(&sample, A).1, [3, 4, 5, 6].map(long).concat());
}

#[test]
fn a_chat_whose_newest_record_is_lost_goes_back_before_it_and_can_be_sent_again() {
    for lost in [6, 1] {
        let mut sample = local(5);
        sample.say(chat(CHAT), B, b"an answer in another stream");
        sample.say(chat(CHAT), A, &long(5));
        sample.say(chat(CHAT), B, b"and one more");
        sample.close(false);
        let mut pages = Pages::of(&sample);
        pages.destroy(ORIGINAL.records, &long(5));
        if lost == 1 {
            (0..5).for_each(|nth| pages.destroy(ORIGINAL.records, &long(nth)));
        }
        let counts = repaired(&mut sample);
        assert_eq!(
            counts,
            Counts {
                sent_again: 1,
                ..Counts::default()
            }
        );
        let kept = lost - 1;
        assert_eq!(whole(&sample, A), (0, (0..kept).flat_map(long).collect()));
        // The other stream goes back to the same moment.
        let other: &[u8] = if lost == 1 {
            b""
        } else {
            b"an answer in another stream"
        };
        assert_eq!(whole(&sample, B), (0, other.to_vec()));
        assert_eq!(lost_part(&sample), None);
        assert!(is_free_to_write(sample.store(), chat(CHAT)));

        // The part that wrote it sends the rest again, from the lower ends.
        let said = sample.chats.remove(&chat(CHAT)).unwrap();
        for stream in [A, B] {
            let end = whole(&sample, stream).1.len();
            let again = said.streams[stream][end..].to_vec();
            let begun = sample.chats.entry(chat(CHAT)).or_default();
            let bytes = said.streams[stream][..end].to_vec();
            begun.streams.insert(stream.into(), bytes);
            for piece in again.chunks(LONG) {
                sample.say(chat(CHAT), stream, piece);
            }
            assert_eq!(whole(&sample, stream), (0, said.streams[stream].clone()));
        }
        // No number is left out. A first upload stops at one that is missing.
        let (first, last) = sample
            .store()
            .session_wal_held_range(chat(CHAT))
            .unwrap()
            .unwrap();
        sample
            .store()
            .read_session_wal(chat(CHAT), first, last)
            .unwrap();
        assert_eq!(first, 1);
    }
}

/// Whether the numbers of records that went come back depends on whether the cloud can
/// have seen them, and on whether a first upload accepts a hole.
#[test]
fn numbers_that_the_cloud_may_know_come_back_only_where_a_hole_would_stop_the_upload() {
    for (was_cleared, has_trim, next) in [
        (false, false, 5),
        (false, true, 5),
        (true, false, 5),
        (true, true, 6),
    ] {
        let mut sample = local(5);
        if has_trim {
            sample.lease(chat(CHAT), LeaseState::Active);
            let floor = LONG as u64;
            sample.upload(chat(CHAT), 1, &[(A, floor)]);
            sample.store().clear_for_unenroll().unwrap();
            if !was_cleared {
                // As if every mark of that time were older than the newest record.
                let store = sample.store();
                store
                    .inner
                    .with_conn_fenced(|conn| {
                        conn.execute("UPDATE session_sequence_floors SET floor=4", [])
                    })
                    .unwrap();
            }
        } else if was_cleared {
            sample.lease(chat(CHAT), LeaseState::Active);
            sample.store().clear_for_unenroll().unwrap();
        }
        sample.close(false);
        Pages::of(&sample).destroy(ORIGINAL.records, &long(4));
        let counts = repaired(&mut sample);
        let case = format!("cleared: {was_cleared}, trimmed: {has_trim}");
        assert_eq!(counts.sent_again, 1, "{case}");
        sample
            .chats
            .get_mut(&chat(CHAT))
            .unwrap()
            .streams
            .get_mut(A)
            .unwrap()
            .truncate(4 * LONG);
        sample.say(chat(CHAT), A, &long(4));
        let (_, last) = sample
            .store()
            .session_wal_held_range(chat(CHAT))
            .unwrap()
            .unwrap();
        assert_eq!(last, next, "{case}");
    }
}

// Rows that follow exactly from what is left.

/// One page of the record index, with texts on other pages.
#[test]
fn rows_of_the_record_index_are_computed_again_and_proven() {
    // The table is destroyed, and both indexes still name the records. So the newest
    // rows are accepted as well, although nothing follows them.
    let mut sample = local(5);
    let original = index_rows(&sample);
    sample.close(false);
    Pages::of(&sample).destroy(ORIGINAL.index, &chat(CHAT));
    let counts = repaired(&mut sample);
    assert_eq!(
        counts,
        Counts {
            restored: 1,
            ..Counts::default()
        }
    );
    assert_eq!(index_rows(&sample), original);
    assert_eq!(
        whole(&sample, A).1,
        (0..5).flat_map(long).collect::<Vec<_>>()
    );
}

#[test]
fn several_lost_rows_are_proven_by_the_next_one() {
    // So many records that the index has several pages. Without the second index, only
    // the next row can prove the ones before it.
    let mut sample = Sample::new();
    sample.talk(chat(CHAT), A, 120);
    let original = index_rows(&sample);
    sample.close(false);
    let mut pages = Pages::of(&sample);
    let first = pages.with(ORIGINAL.index, &chat(CHAT))[0];
    pages.destroy_page(first);
    pages.destroy("session_record_index_stream", &chat(CHAT));
    let counts = repaired(&mut sample);
    assert_eq!(counts.restored, 1, "{counts:?}");
    assert_eq!(index_rows(&sample), original);
}

#[test]
fn the_newest_row_is_not_made_up_when_the_indexes_do_not_name_it() {
    let mut sample = Sample::new();
    sample.talk(chat(CHAT), A, 120);
    sample.close(false);
    let mut pages = Pages::of(&sample);
    let last = *pages.with(ORIGINAL.index, &chat(CHAT)).last().unwrap();
    pages.destroy_page(last);
    pages.destroy("session_record_index_stream", &chat(CHAT));
    let counts = repaired(&mut sample);
    assert_eq!(counts.sent_again, 1, "{counts:?}");
    let (floor, bytes) = whole(&sample, A);
    assert_eq!(floor, 0);
    assert!(sample.said(chat(CHAT)).streams[A].starts_with(&bytes));
}

type IndexRow = (i64, i64, i64, Vec<u8>, Vec<u8>);

fn index_rows(sample: &Sample) -> Vec<IndexRow> {
    let sql = format!(
        "SELECT seq,start_offset,end_offset,sha_chaining,sha_tail FROM {} ORDER BY seq",
        ORIGINAL.index
    );
    sample
        .store()
        .inner
        .with_conn(|conn| {
            conn.prepare(&sql)?
                .query_map([], |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                })?
                .collect()
        })
        .unwrap()
}

// Rows in doubt.

#[test]
fn a_text_in_doubt_counts_as_missing_unless_the_rows_around_it_prove_it() {
    let text = |nth| words(chat(CHAT), nth, 300);
    let mut sample = Sample::new();
    (0..6).for_each(|nth| sample.say(chat(CHAT), A, &text(nth)));
    sample.close(false);
    // All texts are on one page. Number 6 is broken, which shows that the page is
    // damaged, and a byte of number 4 is wrong.
    Pages::of(&sample).falsify(ORIGINAL.records, &text(3), &text(5));
    let counts = repaired(&mut sample);
    // Number 6 was the newest one. Of the others, only number 4 isn't what its
    // neighbours in the index say.
    assert_eq!((counts.sent_again, counts.missing_earlier_part), (1, 1));
    assert_eq!(whole(&sample, A), (4 * 300, text(4)));
    assert_eq!(held(&sample).len(), 3);
    assert_eq!(lost_part(&sample), Some((4 * 300, "unknown".into())));
}

/// Two chats with their texts on one page. The one of the second chat is broken, and a
/// byte of the fourth text of the first chat is wrong. So all texts are in doubt.
fn with_all_texts_in_doubt() -> (Sample, Pages) {
    let text = |nth| words(chat(CHAT), nth, 300);
    let mut sample = Sample::new();
    (0..6).for_each(|nth| sample.say(chat(CHAT), A, &text(nth)));
    let other = words(chat(2), 0, 300);
    sample.say(chat(2), A, &other);
    sample.close(false);
    let mut pages = Pages::of(&sample);
    pages.falsify(ORIGINAL.records, &text(3), &other);
    (sample, pages)
}

#[test]
fn a_row_computed_from_a_text_does_not_prove_that_text() {
    // Both indexes still name every record with its stream and end, so a row could be
    // computed from each text, and would then agree with it.
    let (mut sample, mut pages) = with_all_texts_in_doubt();
    pages.destroy(ORIGINAL.index, &chat(CHAT));
    let counts = repaired(&mut sample);
    assert_eq!(counts.restored, 0, "{counts:?}");
    assert_eq!(whole(&sample, A), (0, Vec::new()));
}

#[test]
fn a_row_in_doubt_does_not_prove_a_text() {
    let (mut sample, mut pages) = with_all_texts_in_doubt();
    // The rows of the first chat still read well, on a page with a broken one.
    let page = pages.with(ORIGINAL.index, &chat(2))[0];
    pages.break_row(ORIGINAL.index, page, &chat(2));
    let counts = repaired(&mut sample);
    assert_eq!(counts.restored, 0, "{counts:?}");
    assert_eq!(whole(&sample, A), (0, Vec::new()));
}

/// The texts of several chats lie on each page, as `cortexkit-store` needs it to tell
/// whose page it is.
#[test]
fn texts_to_which_no_page_leads_any_more_are_proven_one_by_one() {
    let mut sample = Sample::new();
    for _ in 0..40 {
        (1..=3).for_each(|number| sample.talk(chat(number), A, 1));
    }
    (4..=5).for_each(|number| sample.say(chat(number), A, b"on the last page"));
    sample.close(false);
    Pages::of(&sample).destroy_inner(ORIGINAL.records);
    let counts = repaired(&mut sample);
    assert_eq!(
        counts,
        Counts {
            restored: 5,
            ..Counts::default()
        }
    );
    let all = &sample.said(chat(CHAT)).streams[A];
    assert_eq!(whole(&sample, A), (0, all.clone()));
}

#[test]
fn a_lease_in_doubt_counts_as_lost() {
    let mut sample = Sample::new();
    for number in [1, 2] {
        sample.talk(chat(number), A, 2);
        sample.lease(chat(number), LeaseState::Active);
        sample.upload(chat(number), 1, &[]);
    }
    sample.close(false);
    // A byte in the state of chat 1 is wrong, and the row of chat 2 is broken.
    Pages::of(&sample).falsify("lease_state", &[1; 32], &chat(2));
    let counts = repaired(&mut sample);
    assert_eq!(counts.compared_with_cloud, 2);
    for number in [1, 2] {
        assert!(!is_free_to_write(sample.store(), chat(number)));
    }
}

// Promises that settling writes to.

#[test]
fn a_lost_mark_of_an_earlier_loss_ends_the_repair() {
    let mut sample = local(6);
    sample.close(false);
    Pages::of(&sample).destroy(ORIGINAL.records, &long(2));
    repaired(&mut sample);
    sample.close(false);
    Pages::of(&sample).destroy("session_lost_prefixes", &chat(CHAT));
    assert_eq!(ended(repair(&sample)), refusal::PROMISE_MISSING);
}

// Backups.

fn backed_up() -> Sample {
    let mut sample = Sample::new();
    for is_uploaded in [true, true, true, false] {
        sample.back_up(is_uploaded);
    }
    sample
}

#[test]
fn a_lost_newest_backup_ends_the_repair_unless_the_note_names_it() {
    let other = EnrolledComputer {
        device: [1; 16],
        ..OWN
    };
    let note = |computer, number| Some(NotedBackup { computer, number });
    for (newest_backup, is_repaired) in [
        (note(OWN, 3), true),
        (note(OWN, 2), false),
        (note(other, 3), false),
        (None, false),
    ] {
        let mut sample = backed_up();
        sample.close(false);
        Pages::of(&sample).destroy("generations", &[103; 16]);
        let circumstances = Circumstances {
            enrolled: Some(OWN),
            newest_backup,
        };
        match repair_with(&sample, circumstances) {
            StoreRepair::Repaired { .. } => assert!(is_repaired, "{newest_backup:?}"),
            end => {
                assert_eq!(ended(end), NEWEST_BACKUP_UNKNOWN);
                assert!(!is_repaired, "{newest_backup:?}");
            }
        }
    }
}

#[test]
fn a_waiting_backup_is_given_up_when_part_of_its_upload_is_lost() {
    let mut sample = backed_up();
    sample.close(false);
    Pages::of(&sample).destroy("publication_sources", &[4; 16]);
    let counts = repaired(&mut sample);
    assert_eq!(
        counts,
        Counts {
            retired_backups: 1,
            ..Counts::default()
        }
    );
    let store = sample.store();
    assert_eq!(store.unpublished_count().unwrap(), 0);
    let tombstone = store.generation_retirement_tombstone([4; 32]).unwrap();
    assert_eq!(tombstone.unwrap().cause, "database_repaired");
    for table in ["publication_attempts", "publication_reservations"] {
        assert_eq!(number(&sample, &format!("SELECT count(*) FROM {table}")), 0);
    }
}

#[test]
fn the_sums_over_the_backups_are_counted_anew() {
    for table in ["generation_status_counts", "published_history_summary"] {
        let mut sample = backed_up();
        sample.close(false);
        let page = Pages::of(&sample).leaves_of(&[table]).next().unwrap();
        Pages::of(&sample).destroy_page(page);
        repaired(&mut sample);
        let stats = sample.store().generation_stats().unwrap();
        assert_eq!((stats.staged, stats.staged_unpublished), (4, 1), "{table}");
        let history = sample.store().published_history(10).unwrap();
        assert_eq!(history.sample_count, 3, "{table}");
    }
}

// The rest of the entry point.

#[test]
fn a_database_of_a_newer_program_is_refused() {
    let mut sample = local(2);
    sample.close(false);
    rusqlite::Connection::open(sample.path())
        .unwrap()
        .execute(
            "INSERT INTO cortexkit_schema_version VALUES('engram',?1,0)",
            [crate::MIGRATIONS.last().unwrap().version + 1],
        )
        .unwrap();
    Pages::of(&sample).destroy(ORIGINAL.records, &long(1));
    assert_eq!(ended(repair(&sample)), NEWER_DATABASE);
}

// Databases of earlier versions.

/// Undo the newest steps in a closed store, so that it is as an earlier version left it.
fn take_back_to(sample: &Sample, step: u32) {
    let conn = rusqlite::Connection::open(sample.path()).unwrap();
    for later in crate::MIGRATIONS.iter().filter(|one| one.version > step) {
        for statement in later.statements.split(';') {
            let words: Vec<_> = statement.split_whitespace().take(3).collect();
            let [_, kind, name] = words[..] else { continue };
            let name = name.split('(').next().unwrap();
            conn.execute_batch(&format!("DROP {kind} {name}")).unwrap();
        }
        conn.execute(
            "DELETE FROM cortexkit_schema_version WHERE version=?1",
            [later.version],
        )
        .unwrap();
    }
    conn.pragma_update(None, "journal_mode", "WAL").unwrap();
}

#[test]
fn a_damaged_store_of_an_earlier_version_is_repaired_before_its_new_steps() {
    let mut sample = uploaded(6, 1);
    sample.close(false);
    take_back_to(&sample, 96);
    Pages::of(&sample).destroy(ORIGINAL.records, &long(3));
    let StoreRepair::Repaired { counts, .. } = repair(&sample) else {
        panic!("not repaired");
    };
    assert_eq!(counts.only_in_cloud, 1);
    let step = |path: &std::path::Path| {
        super::super::backups::schema_step(&rusqlite::Connection::open(path).unwrap()).unwrap()
    };
    assert_eq!(step(&sample.path()), 96);
    sample.store = Some(EngramStore::open(&descriptor_at(&sample.dir)).unwrap());
    assert_eq!(
        step(&sample.path()),
        crate::MIGRATIONS.last().unwrap().version
    );
}

/// What is missing there can't be judged, but the store stays as it was.
#[test]
fn a_loss_in_a_store_from_before_the_judged_steps_ends_the_repair() {
    let mut sample = uploaded(6, 1);
    sample.close(false);
    take_back_to(&sample, 96);
    let conn = rusqlite::Connection::open(sample.path()).unwrap();
    conn.execute("DELETE FROM cortexkit_schema_version WHERE version=96", [])
        .unwrap();
    drop(conn);
    Pages::of(&sample).destroy(ORIGINAL.records, &long(3));
    let before = std::fs::read(sample.path()).unwrap();
    assert_eq!(ended(repair(&sample)), OLDER_DATABASE);
    assert!(std::fs::read(sample.path()).unwrap() == before);
}
