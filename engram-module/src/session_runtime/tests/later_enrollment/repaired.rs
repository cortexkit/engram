//! A chat that never had a copy in the cloud, whose database was damaged and repaired,
//! and its first upload afterwards.

use super::super::repaired_database::destroy_and_repair;
use super::*;
use engram_store::repair::Circumstances;

/// Long enough for a page of its own.
fn text(nth: usize) -> Vec<u8> {
    (0..2500)
        .map(|at| (at as u8).wrapping_mul(7) ^ nth as u8)
        .collect()
}

fn end(state: &EngramState, id: [u8; 16]) -> u64 {
    let offsets = state.store.as_ref().unwrap().session_stream_offsets(id);
    offsets.unwrap().get(A).copied().unwrap_or(0)
}

/// What the newest head in the cloud has of the stream.
fn in_cloud(
    target: &cloud::CloudTarget,
    keys: &keystore::Keystore,
    id: [u8; 16],
) -> Vec<(u64, Vec<u8>)> {
    let head =
        read_current_session_token(target, keys, id, crate::ObjectReadCaller::Other).unwrap();
    let (_, token) = head.expect("the chat isn't in the cloud");
    let mut records = Vec::new();
    session::state::visit_records(
        target,
        keys,
        &token.body,
        None,
        crate::ObjectReadCaller::Other,
        |_, record| {
            records.push((record.offset, record.bytes));
            Ok::<_, String>(())
        },
    )
    .unwrap();
    records
}

/// Damage a chat of six records on a computer without a cloud backup at the record
/// `lost`, repair it, send again what the repair asks for and one more, and then turn
/// on the backup.
fn survives(marker: u8, lost: usize) {
    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let id = [marker; 16];
    let Some((worker, account_path, account, target, _)) = held_fixture(3, id) else {
        return;
    };
    let keys = fold_scale_worker::second_device(&worker, &account);
    let (path, state) = ceremony_test_state();
    let all: Vec<u8> = (0..7).flat_map(text).collect();
    for nth in 0..6 {
        admit(&state, id, A, (nth * 2500) as u64, &text(nth)).unwrap();
    }
    release_store_device_leases(&state);
    drop(state);
    let counts = destroy_and_repair(
        &path,
        Circumstances::default(),
        engram_store::test_history_tables().records,
        &text(lost),
    );

    let (path, state) = ceremony_test_state_at(path);
    let begins = if lost == 5 {
        assert_eq!((counts.sent_again, counts.missing_earlier_part), (1, 0));
        0
    } else {
        assert_eq!((counts.sent_again, counts.missing_earlier_part), (0, 1));
        lost + 1
    };
    let whole = |from: usize| {
        let read = session_door::execute(
            &state,
            A,
            "session.read",
            &json!({"sessionRef": hex16(&id), "fromOffset": begins * 2500, "limit": 65536}),
        )
        .unwrap();
        assert_eq!(read["bytes"], hex_bytes(&all[begins * 2500..from]));
    };
    // Everything before the lost record reads byte for byte, or everything after it.
    let here = end(&state, id) as usize;
    assert_eq!(here, if lost == 5 { 5 * 2500 } else { 6 * 2500 });
    whole(here);
    for nth in here / 2500..7 {
        admit(&state, id, A, (nth * 2500) as u64, &text(nth)).unwrap();
    }
    whole(7 * 2500);

    install_enrollment(&state, &keys);
    target.ensure_worker_token(&keys).unwrap();
    for _ in 0..3 {
        state.session_writer_scheduler_tick(&target, &mut SessionWriterScheduler::default());
    }
    let expected: Vec<_> = (begins..7)
        .map(|nth| ((nth * 2500) as u64, text(nth)))
        .collect();
    assert!(in_cloud(&target, &keys, id) == expected, "the first upload");
    close_state_and_remove_dir(state, &path);
    close_state_and_remove_dir(account, &account_path);
}

#[test]
fn a_chat_that_lost_its_newest_record_is_sent_again_and_then_uploaded() {
    survives(0xd1, 5);
}

#[test]
fn a_chat_with_a_gap_goes_on_behind_it_and_is_then_uploaded() {
    survives(0xd2, 2);
}
