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
