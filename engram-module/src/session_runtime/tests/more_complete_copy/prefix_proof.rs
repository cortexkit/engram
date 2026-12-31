use super::*;
use crate::session::lease_driver::prefix::LEGACY_WITHOUT_NOTE;
use engram_worker_harness::proxy::ProxiedRequest;
use serde_json::Value;

mod availability;
mod pause;

pub(super) fn held_aside(rig: &Rig) -> usize {
    rusqlite::Connection::open(rig.path.join("store.db"))
        .unwrap()
        .query_row(
            "SELECT count(*) FROM session_unexplained_prefix_records WHERE session_ref=?1
             AND reason='unexplained start in the cloud'",
            [rig.id],
            |r| r.get::<_, i64>(0),
        )
        .unwrap() as usize
}

pub(super) fn lookup_note(rig: &Rig) -> Value {
    rig.target
        .v3_session_request(
            rig.ks().account_id,
            &json!({
                "operation":"v3.container_read", "session_ref":hex16(&rig.id), "with_note":true,
            }),
        )
        .unwrap()["container"]["note"]
        .clone()
}

#[test]
fn an_older_commit_drops_the_proof_but_the_early_records_stay_held_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let _folds = SmallFolds::new();
    let (mut rig, mut second) = computers!(*b"prefix-old-write");
    rig.on_both(&mut second);
    rig.wipes(&second.state);
    let floor = rig.makes_a_short_copy(&second);
    assert!(lookup_note(&rig).is_string());
    LEGACY_WITHOUT_NOTE.set(true);
    let legacy = rig.requests(|| rig.goes_on(OLD, OLD + 1));
    LEGACY_WITHOUT_NOTE.set(false);
    assert!(legacy
        .iter()
        .any(|r| operation(r) == Some("v3.session_cas")));
    assert!(lookup_note(&rig).is_null());
    rig.released();
    rig.switch(&mut second);

    let sent = rig.requests(|| rig.bound());
    assert!(!sent.iter().any(replacement::is_replace));
    assert_eq!(
        (held_aside(&rig), rig.floor(), rig.lost()),
        (floor, floor, floor)
    );
    let mut rig = rig.restart();
    rig.target.ensure_worker_token(&rig.ks()).unwrap();
    assert_eq!(held_aside(&rig), floor);
    assert_eq!(
        rig.door("session.read", json!({"fromOffset":0,"limit":LEN}))["error"],
        "below_floor"
    );
    rig.goes_on(OLD + 1, OLD + 2);
    assert_eq!(rig.signed_floor(), floor);
    assert!(lookup_note(&rig).is_null());
    assert_eq!(held_aside(&rig), floor);
    assert_eq!(rig.read_from_cloud(0)["error"], "below_floor");
    assert_eq!(
        rig.door("session.discard", json!({}))["floor"],
        (OLD + 2) * LEN
    );
    assert_eq!(held_aside(&rig), 0);
    second.close();
    rig.close();
}

#[test]
fn a_deliberate_trim_inside_a_lost_part_refreshes_the_note_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let _folds = SmallFolds::new();
    let (mut rig, mut second) = computers!(*b"prefix-trim-note");
    rig.on_both(&mut second);
    rig.wipes(&second.state);
    let floor = rig.makes_a_short_copy(&second);
    assert!(floor > 1);
    rig.bound();
    let before = rig.container().unwrap().head;
    let trimmed = (floor - 1) * LEN;
    let checkpoint = rig.door("session.checkpoint", json!({"start":trimmed,"end":OLD*LEN}));
    assert_eq!(checkpoint["start"], trimmed, "{checkpoint}");
    let trim = rig.door("session.trim", json!({"floor":trimmed}));
    assert_eq!(trim["requestedFloor"], floor * LEN, "{trim}");
    // No new messages are needed to publish a narrower proof.
    rig.settle();
    assert_ne!(rig.container().unwrap().head, before);
    assert_eq!(rig.signed_floor(), floor);
    assert!(lookup_note(&rig).is_string());
    rig.released();
    rig.switch(&mut second);
    let sent = rig.requests(|| rig.bound());
    assert!(sent.iter().any(replacement::is_replace));
    rig.goes_on(OLD, OLD + 1);
    assert_eq!((rig.floor(), rig.signed_floor()), (floor - 1, floor - 1));
    assert_eq!(
        rig.door("session.read", json!({"fromOffset":0,"limit":LEN}))["error"],
        "below_floor"
    );
    assert_eq!(
        rig.door(
            "session.read",
            json!({"fromOffset":trimmed,"limit":(OLD+1)*LEN})
        )["bytes"],
        hex_bytes(&said(floor - 1, OLD + 1))
    );
    second.close();
    rig.close();
}

#[test]
fn a_prefix_note_is_replayed_byte_for_byte_after_restart_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let _folds = SmallFolds::new();
    let _clock = RecoveryClock;
    session::device_lease::TEST_INSTANCE_ID.set(Some([0x95; 16]));
    let (mut rig, mut second) = computers!(*b"prefix-restart--");
    rig.on_both(&mut second);
    rig.wipes(&second.state);
    rig.makes_a_short_copy(&second);
    rig.bound();
    rig.admit(OLD * LEN, &said(OLD, OLD + 1));
    rig.proxy.set_fault(Some(Box::new(|r| {
        (operation(r) == Some("v3.session_cas")).then_some(ProxyFault::DropRequest)
    })));
    let attempt = rig.requests(|| {
        assert!(rig
            .state
            .drive_session_writer(&rig.target, &rig.ks(), rig.id, true)
            .is_err());
    });
    let first = attempt
        .iter()
        .find(|r| operation(r) == Some("v3.session_cas"))
        .and_then(|r| r.json_body.as_ref())
        .unwrap();
    assert!(first["note"].is_string());
    assert!(rig.store().session_cas_intent_v3(rig.id).unwrap().is_some());
    rig.proxy.set_fault(None);
    let rig = rig.restart();
    rig.target.ensure_worker_token(&rig.ks()).unwrap();
    let replay = rig.requests(|| {
        rig.bound();
        rig.settle();
    });
    let repeated = replay
        .iter()
        .filter_map(|r| r.json_body.as_ref())
        .find(|body| body["operation"] == "v3.session_cas" && body["token"] == first["token"])
        .expect("the durable CAS was replayed");
    assert_eq!(repeated["note"], first["note"]);
    assert!(lookup_note(&rig).is_string());
    second.close();
    rig.close();
}

#[test]
fn tail_fold_and_compaction_keep_the_proof_for_an_untrimmed_stream_real_worker() {
    let _kdf = kdf();
    let _serial = serial();
    let _folds = SmallFolds::new();
    let (mut rig, mut second) = computers!(*b"prefix-cas-kinds");
    rig.on_both(&mut second);
    rig.wipes(&second.state);
    let floor = rig.makes_a_short_copy(&second);
    assert!(lookup_note(&rig).is_string());
    rig.bound();
    let side = |method, mut args: Value| {
        args["sessionRef"] = hex16(&rig.id).into();
        session_door::execute(&rig.state, "reserved:side", method, &args).unwrap()
    };
    let assert_notes = |requests: &[engram_worker_harness::proxy::ProxiedRequest]| {
        let notes: Vec<_> = requests
            .iter()
            .filter(|r| operation(r) == Some("v3.session_cas"))
            .map(|r| &r.json_body.as_ref().unwrap()["note"])
            .collect();
        assert!(!notes.is_empty());
        assert!(notes.iter().all(|note| note.is_string()));
    };
    let append = rig.requests(|| {
        for n in 0..2 {
            side(
                "session.admit",
                json!({"fromOffset":n*LEN,"bytes":hex_bytes(&said(n,n+1))}),
            );
            rig.state
                .drive_session_writer(&rig.target, &rig.ks(), rig.id, false)
                .unwrap();
        }
        rig.settle();
    });
    assert_notes(&append);
    assert!(rig.container().unwrap().last_cas_was_fold);
    side("session.checkpoint", json!({"start":LEN,"end":2*LEN}));
    side("session.trim", json!({"floor":LEN}));
    let compaction = rig.requests(|| rig.settle());
    assert_notes(&compaction);
    let state = rig
        .store()
        .session_confirmed_state(rig.id)
        .unwrap()
        .unwrap();
    assert_eq!(
        state
            .streams
            .iter()
            .find(|s| s.label == "reserved:side")
            .unwrap()
            .floor,
        LEN as u64
    );
    assert_eq!(rig.signed_floor(), floor);
    assert!(lookup_note(&rig).is_string());
    second.close();
    rig.close();
}
