//! A long conversation after its cloud backup ended on this computer.

use super::*;
use crate::test_support;

#[test]
fn a_lost_history_is_refused_until_the_same_account_is_back_real_worker() {
    let _kdf = test_support::kdf();
    let _serial = test_support::SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(FoldedSource {
        worker: _worker,
        path,
        source,
        target,
        mut item,
        mut bytes,
        ..
    }) = folded_source()
    else {
        return;
    };
    let _dir = crate::session::TestDirectory(path);
    let door = |method: &str, params: Value| session_door::execute(&source, A, method, &params);
    let session = crate::hex16(&SESSION);
    let read = || {
        door(
            "session.read",
            json!({"sessionRef":session,"fromOffset":0,"limit":4}),
        )
    };
    let seal = |item: &CutItem, params: Value| {
        let mut request = cut_ops::view([0; 16], std::slice::from_ref(item));
        request["cutId"] = json!(crate::hex16(&ID));
        for (key, value) in params.as_object().unwrap() {
            request[key] = value.clone();
        }
        session_door::execute(&source, "reserved:entorhinal", "cut.seal", &request)
    };
    let label = json!({"agentId":"agent-1","name":"Casey","computerName":"Desk","participants":[]});
    let archive = json!({"archive":{"label":label}});
    assert_eq!(read().unwrap()["bytes"], "01010101");

    // What leaving the account does to the store.
    let store = source.store.as_ref().unwrap();
    store.clear_for_unenroll().unwrap();
    assert_eq!(read().unwrap_err()["error"], "below_floor");
    let refused = seal(&item, archive.clone()).unwrap_err();
    assert_eq!(refused["error"], "cut_history_lost");
    assert_eq!(
        refused["message"],
        "This Fonso can't be moved or archived: the older part of a long conversation was only \
         in the cloud backup, and that has ended. The chat itself goes on working here."
    );
    let outcome = store
        .seal_hub_session_cut(ID, std::slice::from_ref(&item), AUTHOR, RECEIVER)
        .unwrap()
        .outcome;
    assert_eq!(
        cut_ops::row(outcome).unwrap_err()["error"],
        "cut_history_lost"
    );

    // Back in the account that still has everything.
    let message = json!({"sessionRef":session,"fromOffset":bytes.len(),"bytes":"ab"});
    let admit = || door("session.admit", message.clone());
    assert_eq!(admit().unwrap_err()["error"], "lease_acquiring");
    source.session_writer_scheduler_tick(&target, &mut Default::default());
    assert_eq!(read().unwrap()["bytes"], "01010101");
    // The next fold tells this computer again what the cloud can serve.
    admit().unwrap();
    let ks = source.enrollment().unwrap();
    source
        .drive_session_writer(&target, &ks, SESSION, true)
        .unwrap();
    bytes.push(0xab);
    item.end_offset += 1;
    item.digest = Sha256::digest(&bytes).into();
    let sealed = seal(&item, archive).unwrap();
    assert_eq!(sealed["archive"]["state"], "writing", "{sealed}");
}

/// A conversation whose older part is only in the cloud backup.
pub(in crate::hub_cut_jobs) fn long_conversation(store: &EngramStore) -> CutItem {
    append(store, A, b"abc");
    store
        .append_session_record(SESSION, A, Some(3), 3, |offset| {
            crate::session::records::encode(&crate::session::records::Record {
                stream: A.into(),
                offset,
                bytes: b"def".to_vec(),
            })
        })
        .unwrap();
    store
        .put_lease_state(&engram_store::LeaseRow {
            session_ref: SESSION,
            state: engram_store::LeaseState::Active,
            classification_term: Some(1),
            classification_token_hash: Some([0; 32]),
            classification_cloud_durable: Some(true),
            pub_ok: engram_store::LeasePubOk::Ok,
            last_token_hash: None,
            acquire_id: None,
            ack_through_seq: 2,
            renewal_deadline_unix_ms: None,
        })
        .unwrap();
    complete_fold(store, 1, 1);
    assert!(store.read_held_session_wal(SESSION, 1).unwrap().is_none());
    CutItem {
        session_ref: SESSION,
        stream: A.into(),
        end_offset: 6,
        digest: Sha256::digest(b"abcdef").into(),
    }
}

/// The cloud backup ends between the seal of a move and its upload. Nothing can
/// bring the older part back, and the person reads why the move fails.
#[tokio::test]
async fn a_move_that_loses_its_history_with_the_cloud_backup_says_so() {
    for ends in [true, false] {
        let (_dir, descriptor, state) = setup();
        let store = state.store.as_ref().unwrap();
        let item = long_conversation(store);
        let sealed = store
            .enrollment_scope()
            .unwrap()
            .seal_hub_session_cut(ID, std::slice::from_ref(&item), AUTHOR, RECEIVER)
            .unwrap();
        let row = cut_ops::row(sealed.outcome).unwrap();
        let begun = manifest_items(store, &row).unwrap().remove(0);
        if ends {
            store.clear_for_unenroll().unwrap();
        } else {
            // Something else went wrong. The backup itself goes on.
            db(&descriptor)
                .execute("DELETE FROM writer_fold_watermarks", [])
                .unwrap();
        }

        // An upload that was already reading when it happened.
        let range = HubFrameRange {
            cut_id: ID,
            floor: begun.floor,
            chaining: begun.midstate.chaining,
            tail: &begun.midstate.tail,
            records: &begun.records,
        };
        let stopped = source::Reader::default()
            .frame(None, store, SESSION, A, range, 0..6)
            .map_err(UploadStop::from)
            .unwrap_err();
        let expected = if ends {
            "cut_history_lost"
        } else {
            "cut_range_not_local"
        };
        assert!(
            matches!(stopped, UploadStop::Failed { code, .. } if code == expected),
            "{stopped:?}"
        );

        // And one that starts only then.
        Driver::default()
            .tick(store, &FixtureHub::default())
            .await
            .unwrap();

        let failure = source_status(store, ID).unwrap()["failure"].clone();
        if ends {
            assert_eq!(failure["code"], "cut_history_lost", "{failure}");
            let sentence = failure["message"].as_str().unwrap();
            assert!(
                sentence.contains("only in the cloud backup, and that has ended"),
                "{sentence}"
            );
        } else {
            assert_eq!(failure["code"], "cut_range_not_local", "{failure}");
            assert!(failure.get("message").is_none(), "{failure}");
        }
    }
}
