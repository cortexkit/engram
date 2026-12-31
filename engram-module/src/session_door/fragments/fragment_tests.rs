use super::*;
use crate::{
    fragment_deletions::TestHub,
    session_door::{self, Binding},
};
use engram_core::session_index::encode_record_frame;
use rusqlite::{params, Connection};
use std::{path::Path, sync::Arc};
use subc_protocol::{Frame, FrameType, Principal};

pub(crate) const MODULE: &str = "harness";
const STREAM: &str = "reserved:harness";
pub(crate) const SESSION: [u8; 16] = [0x11; 16];
const OTHER: [u8; 16] = [0x22; 16];
pub(crate) const MOVE: [u8; 16] = [0x33; 16];
const CLOUD: [u8; 16] = [0x44; 16];
const UNBOUND: [u8; 16] = [0x55; 16];

pub(crate) async fn call(
    state: &Arc<EngramState>,
    channel: u16,
    method: &str,
    params: Value,
) -> Value {
    let (writer, mut reader) = tokio::sync::mpsc::channel(1);
    let frame = Frame::build(
        FrameType::Request,
        crate::control_flags(),
        channel,
        1,
        1,
        serde_json::to_vec(&json!({"method":method,"params":params})).unwrap(),
    )
    .unwrap();
    session_door::serve(frame, &writer, state).await.unwrap();
    let reply = reader.recv().await.unwrap();
    let body: Value = serde_json::from_slice(&reply.body).unwrap();
    if let Some(code) = body["code"].as_str() {
        assert!(super::REFUSALS
            .iter()
            .any(|row| row.code == code && row.methods.contains(&method)));
    }
    body
}

pub(crate) fn seed_move(db: &Connection) {
    db.execute(
        "INSERT INTO session_cuts(cut_id,data) VALUES(zeroblob(16),x'')",
        [],
    )
    .unwrap();
    for (seq, offset, data) in [(1, 0, b"abc"), (2, 3, b"def")] {
        db.execute(
            "INSERT INTO session_original_wal_records(session_ref,seq,bytes) VALUES(?1,?2,?3)",
            params![
                SESSION,
                seq,
                encode_record_frame(STREAM, offset, data).unwrap()
            ],
        )
        .unwrap();
    }
    db.execute("INSERT INTO session_held_ranges(generation_id,session_ref,stream,live_floor,arrived_end,
        missing_end,cut_id,reason,payload_present_from,payload_present_count,payload_present_bytes,held_since_ms,fragment_part)
        VALUES(0,?1,?2,0,6,9,zeroblob(16),'unproven_gap',0,2,6,110,?3)",params![SESSION,STREAM,MOVE]).unwrap();
}

fn seed_cloud(db: &Connection, session: [u8; 16], part: [u8; 16], held: i64, bind: bool) {
    let binding = if bind {
        Some(db.query_row("SELECT id FROM session_fragment_binds WHERE session_ref=?1 AND stream=?2 AND current=1", params![session,STREAM], |r| r.get::<_,i64>(0)).unwrap())
    } else {
        None
    };
    db.execute("INSERT INTO session_unexplained_prefix_records(session_ref,stream,seq,end_offset,bytes,held_since_ms,
        fragment_part,fragment_bind,fragment_missing_to) VALUES(?1,?2,1,3,?3,?4,?5,?6,7)",
        params![session,STREAM,encode_record_frame(STREAM,0,b"xyz").unwrap(),held,part,binding]).unwrap();
    db.execute("INSERT INTO session_fragment_parts(part,session_ref,stream,held_since_ms,missing_end) VALUES(?1,?2,?3,?4,7)",
        params![part,session,STREAM,held]).unwrap();
}

#[tokio::test]
async fn fragment_tests_real_door_records_replies_and_checks_deletion_on_every_read() {
    let (dir, state) = session_door::tests::local_fixture();
    let state = Arc::new(state);
    for (channel, module, scoped) in [(1, MODULE, false), (2, "other", false), (3, MODULE, true)] {
        state.session_routes.lock().unwrap().insert(
            channel,
            Binding {
                epoch: 1,
                scoped,
                principal: Some(Principal::Reserved {
                    module_id: module.into(),
                }),
            },
        );
    }
    state.fragment_deletions.set_test_hub(TestHub::Alone);
    let db = Connection::open(dir.0.join("store.db")).unwrap();
    db.busy_timeout(std::time::Duration::from_secs(2)).unwrap();
    let session = crate::hex16(&SESSION);
    let other = crate::hex16(&OTHER);
    let moving = crate::hex16(&MOVE);
    let unbound = crate::hex16(&UNBOUND);
    let mut samples = Vec::new();
    macro_rules! sample {
        ($name:literal,$method:expr,$params:expr) => {{
            let params = $params;
            let reply = call(&state,1,$method,params.clone()).await;
            samples.push(json!({"name":$name,"request":{"method":$method,"params":params},"reply":reply}));
            reply
        }};
    }
    let original = json!({"sessionRef":session,"lifetime":"inc_one","header":{"version":1},"alive_since_ms":100});
    assert_eq!(
        sample!("bind", BIND, original.clone())["result"]["accepted"],
        true
    );
    assert_eq!(
        sample!("repeat bind", BIND, original)["result"]["accepted"],
        true
    );
    seed_move(&db);
    let header = json!({"sessionRef":session,"lifetime":"inc_one","header":{"version":2},"alive_since_ms":100});
    assert_eq!(
        sample!("new header", BIND, header)["result"]["accepted"],
        true
    );
    seed_cloud(&db, SESSION, CLOUD, 112, true);
    seed_cloud(&db, OTHER, UNBOUND, 99, false);
    assert_eq!(
        sample!(
            "new lifetime",
            BIND,
            json!({"sessionRef":session,"lifetime":"inc_two","header":{},"alive_since_ms":120})
        )["result"]["accepted"],
        true
    );
    assert_eq!(
        sample!(
            "delete unknown lifetime",
            DELETE,
            json!({"sessionRef":other,"lifetime":"inc_unknown"})
        )["result"]["accepted"],
        true
    );

    let listed = sample!("held parts", LIST, json!({"after":null}));
    assert_eq!(call(&state, 1, LIST, json!({})).await, listed);
    let rows = listed["result"]["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0]["reason"], "unproven_gap");
    assert_eq!(rows[0]["header"], json!({"version":1}));
    assert_eq!(rows[1]["reason"], "unexplained_start_in_cloud");
    assert_eq!(rows[1]["header"], json!({"version":2}));
    assert_eq!(rows[2]["readable"], json!({"code":"not_bound"}));
    assert_eq!(
        call(&state, 2, LIST, json!({})).await["result"]["rows"],
        json!([])
    );
    assert_eq!(
        call(&state, 3, LIST, json!({})).await["code"],
        "caller_forbidden"
    );
    assert_eq!(
        call(
            &state,
            2,
            READ,
            json!({"sessionRef":session,"part":moving,"start":0,"limit":3})
        )
        .await["code"],
        "fragment_gone"
    );
    assert_eq!(
        sample!(
            "unbound read",
            READ,
            json!({"sessionRef":other,"part":unbound,"start":0,"limit":3})
        )["code"],
        "not_bound"
    );

    state.fragment_deletions.set_test_hub(TestHub::Unknown);
    assert_eq!(
        sample!(
            "unconfirmed deletion state",
            READ,
            json!({"sessionRef":session,"part":moving,"start":0,"limit":3})
        )["code"],
        "deletion_unknown"
    );
    assert_eq!(
        call(&state, 1, LIST, json!({})).await["result"]["rows"][0]["readable"],
        json!({"code":"deletion_unknown"})
    );
    state.fragment_deletions.set_test_hub(TestHub::Alone);
    for (start, limit, bytes) in [(0, 3, "616263"), (3, 50, "646566")] {
        assert_eq!(
            sample!(
                "read page",
                READ,
                json!({"sessionRef":session,"part":moving,"start":start,"limit":limit})
            )["result"],
            json!({"bytes":bytes,"fromOffset":start,"endOffset":start+3,"streamEnd":6})
        );
    }
    let key = engram_store::fragments::deletion_key(MODULE, SESSION, "inc_one");
    state
        .store
        .as_ref()
        .unwrap()
        .remember_fragment_deletion(key)
        .unwrap();
    assert_eq!(
        sample!(
            "read after deletion arrived",
            READ,
            json!({"sessionRef":session,"part":moving,"start":3,"limit":3})
        )["code"],
        "fragment_gone"
    );
    assert_eq!(
        sample!(
            "drop the unbound held part",
            DROP,
            json!({"sessionRef":other,"part":unbound})
        )["result"],
        json!({"dropped":true})
    );
    assert_eq!(
        call(&state, 1, LIST, json!({})).await["result"]["rows"],
        json!([])
    );

    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../contract-samples/engram-fragments-v1/samples.json");
    if let Some(output) = std::env::var_os("ENGRAM_REGEN_FRAGMENT_SAMPLES") {
        let path = if output == "1" {
            path
        } else {
            std::path::PathBuf::from(output)
        };
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(
            path,
            format!("{}\n", serde_json::to_string_pretty(&samples).unwrap()),
        )
        .unwrap();
    } else {
        let expected: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        assert_eq!(expected, json!(samples));
    }
}
