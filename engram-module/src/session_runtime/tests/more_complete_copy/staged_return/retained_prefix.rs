use super::*;
use crate::archive::{cleanup::Paths, open_with_current_keys};
use engram_core::archive_file::ArchiveReader;
use rusqlite::params;

fn assert_archive_has_the_local_range(rig: &Rig, to: usize) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let _runtime = runtime.enter();
    let id = [0x93; 16];
    let expected = said(0, to);
    let mut sha = RunningSha256::new();
    sha.update(&expected);
    let mut request = crate::cut_ops::view(
        [0; 16],
        &[engram_core::cut::CutItem {
            session_ref: rig.id,
            stream: STREAM.into(),
            end_offset: sha.len(),
            digest: sha.finish(),
        }],
    );
    request["cutId"] = json!(hex16(&id));
    request["archive"] = json!({
        "label": {"agentId":"agent-1","name":"Casey","computerName":"Desk",
            "participants":[{"module":"prefrontal","format":"prefrontal-agent/1"}]},
    });
    let cut = |method| {
        crate::cut_ops::execute_with_identity(
            &rig.state,
            "reserved:entorhinal",
            method,
            &request,
            || panic!("a local archive needs no hub identity"),
        )
        .unwrap_or_else(|error| panic!("{method}: {error}"))
    };
    assert_eq!(cut("cut.seal")["archive"]["state"], "writing");
    crate::hub_cut_jobs::archive::write_and_observe_temp_for_test(
        &rig.state,
        &rig.path,
        id,
        |_| {},
    );
    let file = std::fs::File::open(Paths::new(&rig.path, id).published).unwrap();
    let reader = ArchiveReader::read_header(file, Some(id)).unwrap();
    let mut opened = open_with_current_keys(reader, Some(&rig.ks())).unwrap();
    assert_eq!(opened.manifest().items[0].floor, 0);
    let mut bytes = Vec::new();
    opened
        .open_stream(0, |chunk| bytes.extend_from_slice(chunk))
        .unwrap();
    assert_eq!(bytes, expected);
    drop(opened);
    // Releasing an archive hands the chat off. Abort after reading the file
    // so the same computer can still trim and discard the chat.
    assert_eq!(cut("cut.abort")["reservationDropped"], true);
}

/// Without the last record before the cloud's start, a read must not go on with
/// the cloud's bytes as if they followed.
fn assert_a_gap_before_the_cloud_part_is_not_skipped(rig: &Rig, start: usize) {
    let db = rusqlite::Connection::open(rig.path.join("store.db")).unwrap();
    let row = params![rig.id, start as i64];
    let bytes: Vec<u8> = db
        .query_row(
            "SELECT bytes FROM session_generation_wal_records WHERE session_ref=?1 AND seq=?2",
            row,
            |row| row.get(0),
        )
        .unwrap();
    let set = |bytes: Option<&[u8]>| {
        let sql = match bytes {
            Some(_) => {
                "INSERT INTO session_generation_wal_records(generation_id,session_ref,seq,bytes)
                 SELECT generation_id,session_ref,?2,?3 FROM session_live_generations WHERE session_ref=?1"
            }
            None => {
                "DELETE FROM session_generation_wal_records WHERE session_ref=?1 AND seq=?2 AND ?3 IS NULL"
            }
        };
        let changed = db
            .execute(sql, params![rig.id, start as i64, bytes])
            .unwrap();
        assert_eq!(changed, 1);
    };
    set(None);
    let read = rig.door(
        "session.read",
        json!({"fromOffset":(start - 2) * LEN,"limit":3 * LEN}),
    );
    assert_eq!(read["error"], "unavailable", "{read}");
    set(Some(&bytes));
}

#[test]
fn staged_return_keeps_older_bytes_local_and_folds_onto_the_same_cloud_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let _folds = SmallFolds::new();
    returning_session(TRIM);
}

#[test]
fn staged_return_with_equal_starts_keeps_the_same_cloud_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let _folds = SmallFolds::new();
    returning_session(0);
}

fn returning_session(start: usize) {
    let mut id = *b"return-prefix-00";
    id[15] += start as u8;
    let mut rig = Rig::new(id).expect("isolated Worker required");
    let mut second = rig.second_computer();
    rig.on_both(&mut second);
    rig.goes_on(OLD, END);
    if start > 0 {
        trim_cloud(&rig);
    }
    rig.released();
    rig.switch(&mut second);
    staged_receive(&rig, start);
    for _ in 0..4 {
        rig.tick();
    }
    assert_eq!(
        rig.store().session_old_container_status(rig.id).unwrap(),
        None
    );
    assert_eq!(rig.lease(), Some(engram_store::LeaseState::Active));
    rig.assert_whole(END);
    rig.goes_on(END, END + 1);
    assert_eq!(rig.signed_floor(), start);
    assert_eq!(rig.floor(), 0);
    if start > 0 {
        assert!(rig
            .store()
            .read_held_session_wal(rig.id, (start + 1) as u64)
            .unwrap()
            .is_none());
        let boundary = start * LEN;
        let end = (END + 1) * LEN;
        let history = said(0, END + 1);
        for (from, limit) in [
            (boundary - 7, 4),
            (boundary - 7, 7),
            (boundary - 7, 15),
            (boundary, LEN + 4),
            (0, end + LEN),
        ] {
            let to = (from + limit).min(end);
            assert_eq!(
                rig.door("session.read", json!({"fromOffset":from,"limit":limit})),
                json!({"fromOffset":from,"endOffset":to,"streamEnd":end,"bytes":hex_bytes(&history[from..to])}),
                "page from {from} with limit {limit}"
            );
        }
    }
    rig.assert_whole(END + 1);
    let first_fold = rig.container().unwrap().head.token_object_id;

    rig.released();
    session_fix_acquire(&rig.state, &rig.target, rig.id);
    assert_eq!(rig.container().unwrap().head.token_object_id, first_fold);
    assert_eq!(rig.signed_floor(), start);
    rig.assert_whole(END + 1);
    session_fix_pub(&rig.state, rig.id, engram_store::LeasePubOk::Ok);
    rig.settle();

    rig.released();
    let rig = rig.restart();
    rig.store().invalidate_session_history(rig.id).unwrap();
    rig.target.ensure_worker_token(&rig.ks()).unwrap();
    let before_full_check = rig.container().unwrap().head.token_object_id;
    session_fix_acquire(&rig.state, &rig.target, rig.id);
    assert_eq!(
        rig.container().unwrap().head.token_object_id,
        before_full_check
    );
    assert_eq!(rig.signed_floor(), start);
    rig.assert_whole(END + 1);

    rig.goes_on(END + 1, END + 2);
    assert_eq!(rig.signed_floor(), start);
    assert_eq!(rig.floor(), 0);
    rig.assert_whole(END + 2);

    let remote_keys = second.state.enrollment().unwrap();
    second.target.ensure_worker_token(&remote_keys).unwrap();
    let head = crate::session_runtime::token::read_verified_session_head(
        &second.target,
        &remote_keys,
        rig.id,
        None,
        None,
        ObjectReadCaller::LeaseVerify,
    )
    .unwrap()
    .token
    .unwrap()
    .1;
    let mut cloud = Vec::new();
    session::state::visit_records(
        &second.target,
        &remote_keys,
        &head.body,
        None,
        ObjectReadCaller::LeaseVerify,
        |_, record| {
            cloud.extend_from_slice(&record.bytes);
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(cloud, said(start, END + 2));
    assert_archive_has_the_local_range(&rig, END + 2);

    if start > 0 {
        let checkpoint = json!({"start":LEN,"end":(END + 2) * LEN});
        assert_eq!(
            rig.door("session.checkpoint", checkpoint.clone()),
            checkpoint
        );
        assert_eq!(
            rig.door("session.trim", json!({"floor":LEN})),
            json!({"requestedFloor":LEN,"committedFloor":LEN})
        );
        assert_eq!(rig.floor(), 1);
        assert_eq!(rig.signed_floor(), start);
        assert!(rig
            .store()
            .read_held_session_wal(rig.id, 1)
            .unwrap()
            .is_none());
        assert_eq!(
            rig.door("session.read", json!({"fromOffset":LEN,"limit":LEN}))["bytes"],
            hex_bytes(&said(1, 2))
        );
        assert_a_gap_before_the_cloud_part_is_not_skipped(&rig, start);

        // A trim beyond the cloud's start ends the difference between the two.
        let start = start + 1;
        rig.door(
            "session.checkpoint",
            json!({"start":start * LEN,"end":(END + 2) * LEN}),
        );
        rig.door("session.trim", json!({"floor":start * LEN}));
        rig.settle();
        rig.tick();
        assert_eq!(rig.signed_floor(), start);
        assert_eq!(rig.floor(), start);
        assert!(rig
            .store()
            .read_held_session_wal(rig.id, 2)
            .unwrap()
            .is_none());
    }

    assert_eq!(
        rig.door("session.discard", json!({})),
        json!({"floor":(END + 2) * LEN})
    );
    rig.settle();
    rig.tick();
    assert_eq!(rig.floor(), END + 2);
    assert_eq!(rig.signed_floor(), END + 2);
    assert!(rig
        .store()
        .read_held_session_wal(rig.id, 2)
        .unwrap()
        .is_none());
    second.close();
    rig.close();
}
