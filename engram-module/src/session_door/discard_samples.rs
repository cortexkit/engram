use super::discard_waiting_tests::{
    accepted_and_released, import_cut, request, CEREBELLUM, ENTORHINAL,
};
use super::*;
use crate::lane::DoorVerification;
use std::{fs, path::Path, sync::Arc};
use subc_protocol::{Frame, FrameType};

pub(crate) async fn pin_sample(
    state: &Arc<EngramState>,
    caller: &str,
    name: &str,
    method: &str,
    params: Value,
) {
    state.session_routes.lock().unwrap().insert(
        1,
        Binding {
            epoch: 1,
            principal: Some(Principal::Reserved {
                module_id: caller.strip_prefix("reserved:").unwrap().into(),
            }),
            scoped: false,
        },
    );
    let mut sample = json!({"method":method,"params":params});
    let request = Frame::build(
        FrameType::Request,
        crate::control_flags(),
        1,
        1,
        1,
        serde_json::to_vec(&sample).unwrap(),
    )
    .unwrap();
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    serve(request, &tx, state).await.unwrap();
    let reply = rx.try_recv().unwrap();
    let envelope = match reply.header.ty {
        FrameType::Response => "reply",
        FrameType::Error => "error",
        other => panic!("{name}: unexpected reply frame {other:?}"),
    };
    sample[envelope] = serde_json::from_slice(&reply.body).unwrap();

    let current = format!("{}\n", serde_json::to_string_pretty(&sample).unwrap());
    let suite = if method == CUT_DISCARD_WAITING {
        "contract-samples/cut-discard-waiting-v1"
    } else {
        "../contract-samples/session-discard-v1"
    };
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(suite).join(name);
    if std::env::var("ENGRAM_UPDATE_SAMPLES").as_deref() == Ok("1") {
        fs::write(&path, current).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
    } else {
        let pinned =
            fs::read_to_string(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()));
        assert_eq!(current, pinned, "sample changed: {name}");
    }
}

#[tokio::test]
async fn session_discard_contract_samples() {
    let (_local_dir, local) = local_fixture();
    let local = Arc::new(local);
    let id = [1; 16];
    let discard = json!({"sessionRef":crate::hex16(&id)});
    pin_sample(&local, S, "01-empty.json", DISCARD, discard.clone()).await;

    admit(&local, id, S, 0, b"prefix");
    pin_sample(&local, S, "02-populated.json", DISCARD, discard.clone()).await;
    pin_sample(&local, S, "03-repeated.json", DISCARD, discard).await;
    pin_sample(
        &local,
        S,
        "04-read-below-floor.json",
        READ,
        json!({"sessionRef":crate::hex16(&id),"fromOffset":0,"limit":6}),
    )
    .await;
    pin_sample(
        &local,
        S,
        "05-admit-at-end.json",
        ADMIT,
        params(id, 6, b"tail"),
    )
    .await;

    let (_enrolled_dir, enrolled) = fixture();
    let enrolled = Arc::new(enrolled);
    let id = [2; 16];
    active(&enrolled, id);
    admit(&enrolled, id, S, 0, b"bytes");
    let item = engram_core::cut::CutItem {
        session_ref: id,
        stream: S.into(),
        end_offset: 5,
        digest: sha256(b"bytes"),
    };
    let store = enrolled.store.as_ref().unwrap();
    let cut = store.seal_session_cut([3; 16], &[item], [4; 16]).unwrap();
    assert!(matches!(cut, engram_store::CutOutcome::Row(_)), "{cut:?}");
    let discard = json!({"sessionRef":crate::hex16(&id)});
    pin_sample(
        &enrolled,
        S,
        "06-cut-with-stream.json",
        DISCARD,
        discard.clone(),
    )
    .await;
    pin_sample(&enrolled, T, "07-cut-without-stream.json", DISCARD, discard).await;

    let id = [5; 16];
    active(&enrolled, id);
    admit(&enrolled, id, S, 0, b"bytes");
    enrolled
        .session_lane_for(id)
        .lock()
        .unwrap()
        .queue_verification(DoorVerification::Restart);
    pin_sample(
        &enrolled,
        S,
        "08-lease-acquiring.json",
        DISCARD,
        json!({"sessionRef":crate::hex16(&id)}),
    )
    .await;
    pin_sample(
        &enrolled,
        S,
        "09-invalid-session-ref.json",
        DISCARD,
        json!({"sessionRef":"not-a-session-ref"}),
    )
    .await;
}

#[tokio::test]
async fn cut_discard_waiting_contract_samples() {
    let (_dir, state) = local_fixture();
    let state = Arc::new(state);
    let (waiting, written, local) = ([1; 16], [2; 16], [3; 16]);
    for (session, cut) in [(waiting, [4; 16]), (written, [5; 16])] {
        import_cut(&state, session, cut, false);
        accepted_and_released(&state, cut);
    }
    admit(&state, written, CEREBELLUM, 6, b"tail");
    admit(&state, local, CEREBELLUM, 0, b"local");

    for (name, caller, params) in [
        ("01-waiting.json", ENTORHINAL, request(waiting)),
        ("02-repeated.json", ENTORHINAL, request(waiting)),
        ("03-written-after-import.json", ENTORHINAL, request(written)),
        ("04-local-stream.json", ENTORHINAL, request(local)),
        ("05-caller-forbidden.json", CEREBELLUM, request(waiting)),
        (
            "06-invalid-module.json",
            ENTORHINAL,
            json!({"sessionRef":crate::hex16(&waiting),"module":"entorhinal"}),
        ),
        ("07-unknown-stream.json", ENTORHINAL, request([6; 16])),
    ] {
        pin_sample(&state, caller, name, CUT_DISCARD_WAITING, params).await;
    }

    let (unreleased, cut) = ([7; 16], [8; 16]);
    import_cut(&state, unreleased, cut, false);
    state
        .store
        .as_ref()
        .unwrap()
        .accept_hub_takeover(cut)
        .unwrap();
    pin_sample(
        &state,
        ENTORHINAL,
        "08-unreleased-cut.json",
        CUT_DISCARD_WAITING,
        request(unreleased),
    )
    .await;
}
