use super::*;

const STREAM: &str = "reserved:prefrontal";
const PREFIX: &[u8] = b"the beginning";
const MORE: &[u8] = b" and the end";
const CHAT: Id = [0x44; 16];
const PEER: Id = [0x45; 16];

fn append(state: &EngramState, session: Id, then: usize, bytes: &[u8]) -> u64 {
    let result = state
        .store
        .as_ref()
        .unwrap()
        .append_session_record(
            session,
            STREAM,
            Some(then as u64),
            bytes.len() as u64,
            |offset| encode_record_frame(STREAM, offset, bytes).map_err(|error| error.to_string()),
        )
        .unwrap();
    let engram_store::SessionRecordAppend::Appended { seq, .. } = result else {
        panic!("could not force a record: {result:?}");
    };
    seq
}

fn item(session_ref: Id, bytes: &[u8]) -> CutItem {
    CutItem {
        session_ref,
        stream: STREAM.into(),
        end_offset: bytes.len() as u64,
        digest: Sha256::digest(bytes).into(),
    }
}

fn publish(state: &EngramState, dir: &TestDirectory, items: &[CutItem]) -> Vec<u8> {
    let ticket = issue(state, Purpose::Archive);
    let mut params = request(ID, items, Some(&ticket));
    params["agentId"] = json!("agent_0000000000000042");
    params["claimEpoch"] = json!(5);
    call(state, "cut.seal", &params).unwrap();
    params["claimEpoch"] = json!(6);
    call(state, "cut.seal", &params).unwrap();
    let owner = state
        .store
        .as_ref()
        .unwrap()
        .session_cut_owner(ID)
        .unwrap()
        .unwrap();
    assert_eq!(owner.claim_epoch, 5);
    run_once(state, dir, ID, File::sync_all, |_| {});
    fs::read(Paths::new(&dir.0, ID).published).unwrap()
}

fn lookup(id: Id) -> Value {
    json!({"cutId":crate::hex16(&id)})
}

fn keep(state: &EngramState, id: Id) -> DoorResult<Value> {
    let mut params = lookup(id);
    params["keepCopy"] = json!(true);
    call(state, "cut.release", &params)
}

fn read_live(state: &EngramState, session: Id) -> Value {
    session_door::execute(
        state,
        STREAM,
        "session.read",
        &json!({"sessionRef":crate::hex16(&session), "fromOffset":0,"limit":1000}),
    )
    .unwrap()["bytes"]
        .clone()
}

fn close_restore(state: &EngramState, id: Id) {
    call(state, "cut.accept", &lookup(id)).unwrap();
    assert_eq!(
        call(state, "cut.release", &lookup(id)).unwrap()["outcome"],
        "published"
    );
}

fn use_old_cut_row(dir: &TestDirectory) {
    use std::collections::BTreeMap;

    // Rewrite through the released program's row shape. What it doesn't
    // understand must not be needed to refuse an abort or allow a restore.
    #[derive(serde::Serialize, serde::Deserialize)]
    struct OldCutRow {
        cut_id: Id,
        items: Vec<u8>,
        digest: [u8; 32],
        author: Id,
        local: bool,
        state: CutState,
        publish_sent: bool,
        fenced: bool,
        abort_requested: bool,
        failure: Option<String>,
        handoff: BTreeMap<String, String>,
        takeover: BTreeMap<String, String>,
        handoff_started: bool,
        #[serde(default)]
        hub_seq_heads: BTreeMap<String, u64>,
        #[serde(default)]
        hub_floors: BTreeMap<String, u64>,
        #[serde(default)]
        hub_stream_indexes: BTreeMap<String, usize>,
    }
    let db = database(dir);
    let raw: Vec<u8> = db
        .query_row("SELECT data FROM session_cuts WHERE cut_id=?1", [ID], |r| {
            r.get(0)
        })
        .unwrap();
    let old: OldCutRow = serde_json::from_slice(&raw).unwrap();
    db.execute(
        "UPDATE session_cuts SET data=?2 WHERE cut_id=?1",
        params![ID, serde_json::to_vec(&old).unwrap()],
    )
    .unwrap();
}

#[tokio::test]
async fn keep_copy_protects_the_archive_for_old_programs_and_preserves_the_longer_chat() {
    let (dir, state) = setup();
    let store = state.store.as_ref().unwrap();
    append(&state, CHAT, 0, PREFIX);
    append(&state, PEER, 0, PREFIX);
    let file = publish(&state, &dir, &[item(CHAT, PREFIX), item(PEER, PREFIX)]);
    // Add a record as if a repair had changed the live copy since the seal.
    append(&state, PEER, PREFIX.len(), MORE);
    assert_eq!(
        call(&state, "cut.release", &lookup(ID)).unwrap_err()["error"],
        "cut_end_mismatch"
    );
    assert!(!store.archive_available_for_restore(ID).unwrap());

    let released = json!({"outcome":"published","reservationDropped":true});
    assert_eq!(keep(&state, ID).unwrap(), released);
    assert_eq!(keep(&state, ID).unwrap(), released);
    assert_eq!(call(&state, "cut.release", &lookup(ID)).unwrap(), released);
    assert_eq!(
        call(&state, "cut.status", &lookup(ID)).unwrap(),
        json!({
            "state":"released","archive":{"state":"written"},"handoff":{"state":"not_started"}
        })
    );
    for session in [CHAT, PEER] {
        assert!(store.session_cut_fence(session).unwrap().is_none());
        assert!(store.session_reserving_cuts(session).unwrap().is_empty());
    }
    assert!(store.pending_hub_handoffs().unwrap().is_empty());

    use_old_cut_row(&dir);
    assert_eq!(
        call(&state, "cut.abort", &lookup(ID)).unwrap_err()["error"],
        "cut_handoff_started"
    );
    assert_eq!(call(&state, "cut.release", &lookup(ID)).unwrap(), released);
    let ticket = issue(&state, Purpose::Restore(ID));
    let run = restore_file(&state, &dir, OTHER, ID, &ticket).await;
    assert_eq!(run["code"], "cut_import_conflict", "{run}");
    call(&state, "cut.abort", &lookup(OTHER)).unwrap();
    assert_eq!(
        read_live(&state, PEER),
        crate::hex_bytes(&[PREFIX, MORE].concat())
    );
    assert_eq!(fs::read(Paths::new(&dir.0, ID).published).unwrap(), file);

    let (fresh_dir, fresh) = setup();
    import_file(&fresh, ID, &file);
    let ticket = issue(&fresh, Purpose::Restore(ID));
    assert_eq!(
        restore_file(&fresh, &fresh_dir, OTHER, ID, &ticket).await["state"],
        "taken"
    );
    close_restore(&fresh, OTHER);
    assert_eq!(read_live(&fresh, CHAT), crate::hex_bytes(PREFIX));
    assert_eq!(read_live(&fresh, PEER), crate::hex_bytes(PREFIX));
}

#[tokio::test]
async fn keep_copy_lets_a_shorter_local_chat_restore_the_missing_end() {
    let (dir, state) = setup();
    append(&state, CHAT, 0, PREFIX);
    let seq = append(&state, CHAT, PREFIX.len(), MORE);
    let whole = [PREFIX, MORE].concat();
    let file = publish(&state, &dir, &[item(CHAT, &whole)]);
    {
        // Put back a shorter live copy without changing the written archive.
        let mut db = database(&dir);
        let tx = db.transaction().unwrap();
        let history = engram_store::test_history_tables();
        for table in [history.records, history.index] {
            assert_eq!(
                tx.execute(
                    &format!("DELETE FROM {table} WHERE session_ref=?1 AND seq=?2"),
                    params![CHAT, i64::try_from(seq).unwrap()]
                )
                .unwrap(),
                1
            );
        }
        assert_eq!(
            tx.execute(
                &format!(
                    "UPDATE {} SET end_offset=?2 WHERE session_ref=?1",
                    history.offsets
                ),
                params![CHAT, i64::try_from(PREFIX.len()).unwrap()]
            )
            .unwrap(),
            1
        );
        tx.commit().unwrap();
    }
    assert_eq!(
        call(&state, "cut.release", &lookup(ID)).unwrap_err()["error"],
        "cut_end_mismatch"
    );
    assert_eq!(keep(&state, ID).unwrap()["outcome"], "published");
    assert_eq!(read_live(&state, CHAT), crate::hex_bytes(PREFIX));

    let ticket = issue(&state, Purpose::Restore(ID));
    let run = restore_file(&state, &dir, OTHER, ID, &ticket).await;
    assert_eq!(run["state"], "taken", "{run}");
    close_restore(&state, OTHER);
    assert_eq!(read_live(&state, CHAT), crate::hex_bytes(&whole));
    assert_eq!(fs::read(Paths::new(&dir.0, ID).published).unwrap(), file);
}

#[tokio::test]
async fn keep_copy_when_checks_pass_releases_normally_and_replays() {
    let (dir, state) = setup();
    append(&state, CHAT, 0, PREFIX);
    let ticket = issue(&state, Purpose::Archive);
    call(
        &state,
        "cut.seal",
        &request(ID, &[item(CHAT, PREFIX)], Some(&ticket)),
    )
    .unwrap();
    assert_eq!(
        keep(&state, ID).unwrap_err()["error"],
        "archive_not_written"
    );
    run_once(&state, &dir, ID, File::sync_all, |_| {});
    let released = json!({"outcome":"published","reservationDropped":true});
    assert_eq!(keep(&state, ID).unwrap(), released);
    assert_eq!(call(&state, "cut.release", &lookup(ID)).unwrap(), released);
    assert_eq!(keep(&state, ID).unwrap(), released);
    let store = state.store.as_ref().unwrap();
    assert_eq!(store.session_cut_fence(CHAT).unwrap(), Some((ID, true)));
    assert!(
        !store
            .archive_source(ID)
            .unwrap()
            .unwrap()
            .row
            .archive_kept_copy
    );
}

#[test]
fn keep_copy_refuses_a_hub_cut_without_releasing_it() {
    let (_dir, state) = setup();
    crate::hub_cut_jobs::tests::seal(&state, ID, &[]).unwrap();
    let store = state.store.as_ref().unwrap();
    let before = store.session_cut(ID).unwrap();
    assert_eq!(keep(&state, ID).unwrap_err()["error"], "invalid_request");
    assert_eq!(store.session_cut(ID).unwrap(), before);
}
