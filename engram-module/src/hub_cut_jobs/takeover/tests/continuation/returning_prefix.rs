use super::*;
use crate::hub_cut_jobs::tests::frozen_source::set_pending_frozen_floor;

const BACK: [u8; 16] = [0x68; 16];
const ONWARD: [u8; 16] = [0x69; 16];
const FULL: &[u8] = b"onetwothreefour";
const START: usize = 6;

fn unbound(state: &EngramState, from: usize) -> Value {
    crate::session_door::execute(
        state,
        A,
        "session.read",
        &json!({"sessionRef":crate::hex16(&SESSION),"fromOffset":from,"limit":100}),
    )
    .unwrap()
}

fn assert_joined(state: &EngramState, cut: [u8; 16]) {
    for from in [0, START - 1, START] {
        let bound = read_session(state, cut, A, from as u64).unwrap();
        assert_eq!(bound["floor"], 0);
        assert_eq!(bound["fromOffset"], from);
        assert_eq!(bound["endOffset"], FULL.len());
        assert_eq!(bound["streamEnd"], FULL.len());
        assert_eq!(bound["bytes"], crate::hex_bytes(&FULL[from..]));
        assert_eq!(bound["digest"], crate::hex_bytes(&Sha256::digest(FULL)));
    }
}

#[tokio::test]
async fn returning_hub_prefix_survives_restart_and_onward_export() {
    for overlap in [false, true] {
        let (a_dir, descriptor, a) = setup();
        let (b_dir, b_descriptor, b) = setup();
        let hub = MoveHub::default();
        let a_store = a.store.as_ref().unwrap();
        let b_store = b.store.as_ref().unwrap();
        admit(&a, A, 0, b"one");
        admit(&a, B, 0, b"side");
        admit(&a, A, 3, b"two");
        let arrived = if overlap { 11 } else { START };
        if overlap {
            admit(&a, A, START, b"three");
        }
        let original = a_store.session_wal_page(SESSION, 1, 10).unwrap();
        seal_two_streams(&a, ID, (AUTHOR, RECEIVER), &FULL[..arrived], b"side");
        Driver::default().tick(a_store, &hub).await.unwrap();
        let outbound = offer(&a, ID, AUTHOR);
        as_box(&a, AUTHOR, "cut.handoff", &outbound);
        as_box(&b, RECEIVER, "cut.takeover", &outbound);
        drive(&b, &hub, &b_dir.0).await;
        assert!(b_store.session_wal_page(SESSION, 1, 10).unwrap().is_empty());
        as_box(&b, RECEIVER, "cut.accept", &outbound);
        as_box(&b, RECEIVER, "cut.release", &outbound);
        as_box(&a, AUTHOR, "cut.release", &outbound);

        if !overlap {
            admit(&b, A, START, b"three");
        }
        admit(&b, A, 11, b"four");
        let whole = b_store.session_wal_page(SESSION, 1, 10).unwrap();
        seal_two_streams(&b, BACK, (RECEIVER, AUTHOR), FULL, b"side");
        set_pending_frozen_floor(&db(&b_descriptor), &b, BACK, A, START);
        Driver::default().tick(b_store, &hub).await.unwrap();
        let inbound = offer(&b, BACK, RECEIVER);
        as_box(&b, RECEIVER, "cut.handoff", &inbound);
        as_box(&a, AUTHOR, "cut.takeover", &inbound);
        drive(&a, &hub, &a_dir.0).await;
        assert_eq!(cut_status(&a, &inbound)["takeover"]["state"], "taken");
        assert_eq!(unbound(&a, 0)["bytes"], crate::hex_bytes(&FULL[..arrived]));
        assert_eq!(unbound(&a, 0)["streamEnd"], arrived);
        assert_eq!(a_store.session_wal_page(SESSION, 1, 10).unwrap(), original);
        assert_eq!(
            a_store.session_cut_fence(SESSION).unwrap(),
            Some((BACK, false))
        );
        assert_eq!(
            crate::session_door::execute(
                &a,
                A,
                "session.admit",
                &json!({"sessionRef":crate::hex16(&SESSION), "fromOffset":arrived, "bytes":"21"}),
            )
            .unwrap_err()["error"],
            "cut_pending_handoff"
        );
        assert_joined(&a, BACK);
        drop(a);

        let a = EngramState {
            store: Some(EngramStore::open(&descriptor).unwrap()),
            ..Default::default()
        };
        let a_store = a.store.as_ref().unwrap();
        assert_joined(&a, BACK);
        assert_eq!(unbound(&a, START - 1)["streamEnd"], arrived);
        assert_eq!(
            as_box(&a, AUTHOR, "cut.accept", &inbound)["lifted"],
            json!([crate::hex16(&SESSION)])
        );
        assert_eq!(a_store.session_cut_fence(SESSION).unwrap(), None);
        assert_eq!(a_store.session_wal_page(SESSION, 1, 10).unwrap(), whole);
        assert_joined(&a, BACK);
        for from in [0, START - 1, START] {
            assert_eq!(unbound(&a, from)["bytes"], crate::hex_bytes(&FULL[from..]));
        }
        as_box(&a, AUTHOR, "cut.release", &inbound);
        as_box(&b, RECEIVER, "cut.release", &inbound);

        seal_two_streams(&a, ONWARD, (AUTHOR, RECEIVER), FULL, b"side");
        Driver::default().tick(a_store, &hub).await.unwrap();
        let onward = offer(&a, ONWARD, AUTHOR);
        as_box(&a, AUTHOR, "cut.handoff", &onward);
        // A fresh third receiver proves the onward object itself contains the prefix.
        let (c_dir, _, c) = setup();
        as_box(&c, RECEIVER, "cut.takeover", &onward);
        drive(&c, &hub, &c_dir.0).await;
        assert_joined(&c, ONWARD);
        as_box(&c, RECEIVER, "cut.accept", &onward);
        let c_store = c.store.as_ref().unwrap();
        assert_eq!(c_store.session_wal_page(SESSION, 1, 10).unwrap(), whole);
        admit(&c, A, FULL.len(), b"!");
    }
}
