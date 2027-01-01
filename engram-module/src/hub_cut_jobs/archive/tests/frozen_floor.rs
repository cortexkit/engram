use super::*;
use crate::{
    archive::import,
    hub_cut_jobs::{
        takeover,
        tests::{frozen_source::*, A, ID as FROZEN, SESSION},
        CutIdentity, HubError, HubObjects, TakeoverAccess,
    },
};
use engram_core::{
    hub_cut::SealedKey,
    session_index::{encode_record_frame, RunningSha256},
};

const STREAMS: [(&str, &[u8], usize); 2] = [(A, &MAIN, 2), (B, &SIBLING, 0)];
const ACCOUNT: Id = [0xaa; 16];
const PASSWORD_KEY: [u8; 32] = [0x96; 32];
const RESTORE: Id = [0x75; 16];

fn database(dir: &TestDirectory) -> Connection {
    Connection::open(dir.0.join("store.db")).unwrap()
}

fn queue_frozen(state: &EngramState, db: &Connection, ticket: Option<&Value>) -> [CutItem; 2] {
    let items = populate(state.store.as_ref().unwrap());
    assert_eq!(
        call(state, "cut.seal", &request(FROZEN, &items, ticket)).unwrap()["archive"]["state"],
        "writing"
    );
    seed_frozen_floor(db, state);
    items
}

fn saved_frozen(db: &Connection) -> Value {
    let bytes: Vec<u8> = db
        .query_row(
            "SELECT data FROM session_cuts WHERE cut_id=?1",
            [FROZEN],
            |row| row.get(0),
        )
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

fn assert_same_range(db: &Connection, expected: &Value) {
    let saved = saved_frozen(db);
    for field in ["hub_floors", "hub_seq_heads"] {
        assert_eq!(saved[field], expected[field], "{field}");
    }
}

fn assert_archive(path: &Path, id: Id, key: OpenKey<'_>) {
    let mut opened = ArchiveReader::read_header(File::open(path).unwrap(), Some(id))
        .unwrap()
        .open(key)
        .unwrap();
    opened.verify_all().unwrap();
    assert_eq!(opened.manifest().items.len(), STREAMS.len());
    for (index, (stream, seqs, skip)) in STREAMS.into_iter().enumerate() {
        let all = payloads(seqs);
        let floor = skip * SIZE;
        let mut prefix = RunningSha256::new();
        prefix.update(&all[..floor]);
        let item = &opened.manifest().items[index];
        assert_eq!(item.session_ref, SESSION);
        assert_eq!(item.stream, stream);
        assert_eq!(item.floor, floor as u64);
        assert_eq!(item.plain_length, (all.len() - floor) as u64);
        assert_eq!(item.end_offset, all.len() as u64);
        assert_eq!(item.midstate.chaining, prefix.chaining_value());
        assert_eq!(item.midstate.tail, all[floor - (floor % 64)..floor]);
        assert_eq!(item.digest.as_slice(), Sha256::digest(&all).as_slice());
        assert_eq!(item.seq_head, 9);
        assert_eq!(
            item.records,
            seqs.iter()
                .enumerate()
                .skip(skip)
                .map(|(i, &seq)| (u64::from(seq), ((i + 1) * SIZE) as u64))
                .collect::<Vec<_>>()
        );
        let mut plaintext = Vec::new();
        opened
            .open_stream(index, |bytes| plaintext.extend_from_slice(bytes))
            .unwrap();
        assert_eq!(plaintext, all[floor..], "{stream}");
    }
}

fn archive_status(state: &EngramState, id: Id) -> Value {
    call(state, "cut.status", &json!({"cutId":crate::hex16(&id)})).unwrap()["archive"].clone()
}

fn assert_no_file(dir: &TestDirectory) {
    let paths = Paths::new(&dir.0, FROZEN);
    assert!(!paths.published.exists());
    assert!(!paths.temp.exists());
    assert_eq!(record(dir, FROZEN), None);
}

#[tokio::test]
async fn writing_refuses_unusable_frozen_floors_without_recalculating_them() {
    for (case, code, detail) in [
        ("missing floor", "verify_failed", json!("write")),
        ("past the sequence head", "cut_range_not_local", Value::Null),
        ("past the cut end", "cut_range_not_local", Value::Null),
        ("below the live floor", "cut_range_not_local", Value::Null),
        ("inside a record", "cut_range_not_local", Value::Null),
        ("missing checkpoint", "cut_range_not_local", Value::Null),
        ("malformed checkpoint", "cut_range_not_local", Value::Null),
    ] {
        let (dir, state) = setup();
        let db = database(&dir);
        queue_frozen(&state, &db, Some(&issue(&state, Purpose::Archive)));
        let mut row = saved_frozen(&db);
        let key = floor_key();
        match case {
            "missing floor" => {
                row["hub_floors"].as_object_mut().unwrap().remove(&key);
            }
            "past the sequence head" => row["hub_seq_heads"][crate::hex16(&SESSION)] = json!(3),
            "past the cut end" => row["hub_floors"][&key] = json!(MAIN.len() * SIZE + 1),
            "below the live floor" => {
                db.execute(
                    &format!(
                        "INSERT INTO {floors}
                     SELECT session_ref,stream,end_offset,sha_chaining,sha_tail FROM {index}
                     WHERE session_ref=?1 AND seq=6",
                        floors = engram_store::test_history_tables().floors,
                        index = engram_store::test_history_tables().index
                    ),
                    [SESSION],
                )
                .unwrap();
            }
            "inside a record" => row["hub_floors"][&key] = json!(FLOOR + 1),
            "missing checkpoint" => {
                db.execute(
                    &format!(
                        "DELETE FROM {index} WHERE session_ref=?1 AND seq=4",
                        index = engram_store::test_history_tables().index
                    ),
                    [SESSION],
                )
                .unwrap();
            }
            "malformed checkpoint" => {
                db.pragma_update(None, "ignore_check_constraints", true)
                    .unwrap();
                db.execute(
                    &format!(
                        "UPDATE {index} SET sha_tail=x'01' WHERE session_ref=?1 AND seq=4",
                        index = engram_store::test_history_tables().index
                    ),
                    [SESSION],
                )
                .unwrap();
            }
            _ => unreachable!(),
        }
        save_row(&db, &row);
        run_once(&state, &dir, FROZEN, File::sync_all, |_| {});
        let status = archive_status(&state, FROZEN);
        assert_eq!(status["state"], "failed", "{case}: {status}");
        assert_eq!(status["code"], code, "{case}: {status}");
        assert_eq!(status["detail"], detail, "{case}: {status}");
        assert_no_file(&dir);
        assert_same_range(&db, &row);
    }
}

#[tokio::test]
async fn writing_refuses_a_malformed_serialized_floor_before_opening_a_file() {
    let (dir, state) = setup();
    let db = database(&dir);
    queue_frozen(&state, &db, Some(&issue(&state, Purpose::Archive)));
    let mut row = saved_frozen(&db);
    row["hub_floors"][floor_key()] = json!("not an offset");
    save_row(&db, &row);
    let store = state.store.as_ref().unwrap();
    // The writer cannot record a job outcome until it can decode the sealed range.
    let error = Attempt::start(
        &state,
        store,
        &dir.0,
        Work::Write(FROZEN),
        WriteHooks::new(File::sync_all, |_: &Path| {}),
    )
    .err()
    .unwrap();
    assert_eq!(door_store(error)["error"], "unavailable");
    assert_eq!(status(store, FROZEN).unwrap_err()["error"], "unavailable");
    assert_no_file(&dir);
    assert_eq!(saved_frozen(&db), row);
}

#[tokio::test]
async fn writing_refuses_damaged_or_missing_payloads_after_freeze() {
    for (case, code) in [
        ("damaged payload", "cut_digest_mismatch"),
        ("missing payload", "cut_range_not_local"),
        ("wrong boundary state", "cut_digest_mismatch"),
    ] {
        let (dir, state) = setup();
        let db = database(&dir);
        queue_frozen(&state, &db, Some(&issue(&state, Purpose::Archive)));
        let row = saved_frozen(&db);
        match case {
            "damaged payload" => {
                let wrong = encode_record_frame(A, FLOOR as u64, &[0; SIZE]).unwrap();
                db.execute(
                    &format!(
                        "UPDATE {records} SET bytes=?2 WHERE session_ref=?1 AND seq=6",
                        records = engram_store::test_history_tables().records
                    ),
                    params![SESSION, wrong],
                )
                .unwrap();
            }
            "missing payload" => {
                db.execute(
                    &format!(
                        "DELETE FROM {records} WHERE session_ref=?1 AND seq=6",
                        records = engram_store::test_history_tables().records
                    ),
                    [SESSION],
                )
                .unwrap();
            }
            "wrong boundary state" => {
                db.execute(
                    &format!("UPDATE {index} SET sha_chaining=zeroblob(32) WHERE session_ref=?1 AND seq=4", index = engram_store::test_history_tables().index),
                    [SESSION],
                )
                .unwrap();
            }
            _ => unreachable!(),
        }
        run_once(&state, &dir, FROZEN, File::sync_all, |_| {});
        let status = archive_status(&state, FROZEN);
        assert_eq!(status["state"], "failed", "{case}: {status}");
        assert_eq!(status["code"], code, "{case}: {status}");
        assert_no_file(&dir);
        assert_same_range(&db, &row);
    }
}

fn enroll(state: &EngramState) -> (u32, [u8; 32]) {
    let keys = state.keystore.as_ref().unwrap();
    keys.enroll_for_test();
    keys.mark_cloud_account(ACCOUNT).unwrap();
    keys.load().unwrap().unwrap().write_key().unwrap()
}

#[test]
fn account_restart_rewrites_an_unpublished_archive_from_the_frozen_floor() {
    let _slot = test_support::kdf();
    let (dir, state) = setup();
    let (epoch, master_key) = enroll(&state);
    let db = database(&dir);
    queue_frozen(&state, &db, None);
    let row = saved_frozen(&db);
    let paths = Paths::new(&dir.0, FROZEN);
    let attempt = Attempt::start(
        &state,
        state.store.as_ref().unwrap(),
        &dir.0,
        Work::Write(FROZEN),
        WriteHooks::new(
            |_: &File| Err(io::Error::other("stopped before publish")),
            |_: &Path| panic!("the writer stopped before publication"),
        ),
    )
    .unwrap()
    .unwrap();
    assert!(matches!(attempt.result, Err(Failure::Verify("fsync"))));
    assert!(paths.temp.exists());
    assert!(!paths.published.exists());
    drop(state);

    let (_, state) = test_support::ceremony_test_state_at(dir.0.clone());
    recover_startup(&state, state.store.as_ref().unwrap(), &dir.0).unwrap();
    assert!(!paths.temp.exists());
    assert!(!paths.published.exists());
    run_next_recovery(&state, &dir, File::sync_all);
    assert_eq!(archive_status(&state, FROZEN)["state"], "written");
    assert_same_range(&db, &row);
    assert_archive(
        &paths.published,
        FROZEN,
        OpenKey::AccountKeys(Some(AccountKey {
            account_id: ACCOUNT,
            epoch,
            master_key: &master_key,
        })),
    );
}

#[test]
fn account_restart_reads_back_a_published_archive_without_its_source_range() {
    let _slot = test_support::kdf();
    let (dir, state) = setup();
    let (epoch, master_key) = enroll(&state);
    let db = database(&dir);
    queue_frozen(&state, &db, None);
    let row = saved_frozen(&db);
    interrupt_after_link(&state, &dir, FROZEN);
    let path = Paths::new(&dir.0, FROZEN).published;
    let published = fs::read(&path).unwrap();
    // The restart must verify the existing file even when it could not write it again.
    db.execute(
        &format!(
            "DELETE FROM {index} WHERE session_ref=?1 AND seq=4",
            index = engram_store::test_history_tables().index
        ),
        [SESSION],
    )
    .unwrap();
    drop(state);

    let (_, state) = test_support::ceremony_test_state_at(dir.0.clone());
    recover_startup(&state, state.store.as_ref().unwrap(), &dir.0).unwrap();
    run_next_recovery(&state, &dir, |_| {
        panic!("a linked file must not be rewritten")
    });
    assert_eq!(archive_status(&state, FROZEN)["state"], "written");
    assert_eq!(fs::read(&path).unwrap(), published);
    assert_eq!(
        record(&dir, FROZEN),
        Some((
            published.len() as i64,
            Sha256::digest(published).to_vec(),
            Some(FROZEN)
        ))
    );
    assert_same_range(&db, &row);
    assert_archive(
        &path,
        FROZEN,
        OpenKey::AccountKeys(Some(AccountKey {
            account_id: ACCOUNT,
            epoch,
            master_key: &master_key,
        })),
    );
}

#[tokio::test]
async fn password_restart_interrupts_the_frozen_archive_job() {
    let (dir, state) = setup();
    let db = database(&dir);
    queue_frozen(&state, &db, Some(&issue(&state, Purpose::Archive)));
    let row = saved_frozen(&db);
    interrupt_after_link(&state, &dir, FROZEN);
    drop(state);

    let (_, state) = test_support::ceremony_test_state_at(dir.0.clone());
    recover_startup(&state, state.store.as_ref().unwrap(), &dir.0).unwrap();
    let status = archive_status(&state, FROZEN);
    assert_eq!(status["state"], "failed");
    assert_eq!(status["code"], "interrupted");
    assert_no_file(&dir);
    assert_same_range(&db, &row);
}

struct NoHub;

#[async_trait::async_trait]
impl TakeoverAccess for NoHub {
    async fn objects(&self) -> Result<&dyn HubObjects, HubError> {
        panic!("archive restore must not fetch hub objects");
    }

    async fn open_key(
        &self,
        _: &SealedKey,
        _: &CutIdentity,
    ) -> Result<Zeroizing<[u8; 32]>, crate::hub_keys::KeyFailure> {
        panic!("archive restore must not open a hub sealed key");
    }
}

fn import_file(state: &EngramState, id: Id, bytes: &[u8]) {
    let begin = import::begin(
        state,
        &json!({"callerKey":"archive-file","size":bytes.len()}),
    )
    .unwrap();
    import::append(
        state,
        &json!({"uploadId":begin["uploadId"],"offset":0,"bytes":crate::hex_bytes(bytes)}),
    )
    .unwrap();
    let committed = import::commit(
        state,
        &json!({"uploadId":begin["uploadId"],"sha256":crate::hex_bytes(&Sha256::digest(bytes))}),
    )
    .unwrap();
    assert_eq!(committed["archiveId"], crate::hex16(&id));
}

async fn restore_file(
    state: &EngramState,
    dir: &TestDirectory,
    cut: Id,
    archive: Id,
    ticket: &Value,
) -> Value {
    restore_file_in_mode(state, dir, cut, archive, ticket, false).await
}

async fn restore_file_in_mode(
    state: &EngramState,
    dir: &TestDirectory,
    cut: Id,
    archive: Id,
    ticket: &Value,
    in_place: bool,
) -> Value {
    let params = json!({
        "cutId":crate::hex16(&cut),
        "archive":{"archiveId":crate::hex16(&archive),"ticket":ticket},
    });
    assert_eq!(
        call(state, "cut.takeover", &params).unwrap()["takeover"],
        "in_progress"
    );
    if in_place {
        crate::hub_cut_jobs::receiver_test_fixtures::seed_in_place_job(&database(dir), cut);
    }
    takeover::tick(
        state,
        state.store.as_ref().unwrap(),
        &NoHub,
        &dir.0.join("hub-import"),
        |_| Ok(u64::MAX),
    )
    .await
    .unwrap();
    call(state, "cut.status", &params).unwrap()["takeover"].clone()
}

mod keep_copy;

fn read_restored(state: &EngramState, session: Id, cut: Id, stream: &str, from: usize) -> Value {
    session_door::execute(
        state,
        stream,
        "session.read",
        &json!({"sessionRef":crate::hex16(&session),"cutId":crate::hex16(&cut),"fromOffset":from,"limit":1000}),
    )
    .unwrap()
}

fn finish_restore(state: &EngramState) {
    let params = json!({"cutId":crate::hex16(&RESTORE)});
    call(state, "cut.accept", &params).unwrap();
    assert_eq!(
        call(state, "cut.release", &params).unwrap()["outcome"],
        "published"
    );
}

fn imported_index(db: &Connection) -> Vec<(i64, String, i64, i64)> {
    db.prepare(&format!(
        "SELECT seq,stream,start_offset,end_offset FROM {index} WHERE session_ref=?1 ORDER BY seq",
        index = engram_store::test_history_tables().index
    ))
    .unwrap()
    .query_map([SESSION], |r| {
        Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
    })
    .unwrap()
    .collect::<rusqlite::Result<_>>()
    .unwrap()
}

#[tokio::test]
async fn frozen_archive_round_trips_into_a_fresh_store_and_re_exports() {
    let (source_dir, source) = setup();
    let db = database(&source_dir);
    let items = queue_frozen(&source, &db, Some(&issue(&source, Purpose::Archive)));
    let row = saved_frozen(&db);
    run_once(&source, &source_dir, FROZEN, File::sync_all, |_| {});
    assert_eq!(archive_status(&source, FROZEN)["state"], "written");
    assert_same_range(&db, &row);
    let id = json!({"cutId":crate::hex16(&FROZEN)});
    assert_eq!(
        call(&source, "cut.read", &id).unwrap_err()["error"],
        "cut_not_published"
    );
    let path = Paths::new(&source_dir.0, FROZEN).published;
    assert_archive(&path, FROZEN, OpenKey::PasswordKey(&PASSWORD_KEY));

    let (dir, receiver) = setup();
    let db = database(&dir);
    let store = receiver.store.as_ref().unwrap();
    assert!(imported_index(&db).is_empty());
    assert!(store.session_wal_page(SESSION, 1, 10).unwrap().is_empty());
    let bytes = fs::read(&path).unwrap();
    import_file(&receiver, FROZEN, &bytes);
    assert_eq!(
        fs::read(Paths::new(&dir.0, FROZEN).published).unwrap(),
        bytes
    );
    let ticket = issue(&receiver, Purpose::Restore(FROZEN));
    let taken = restore_file_in_mode(&receiver, &dir, RESTORE, FROZEN, &ticket, true).await;
    assert_eq!(taken["state"], "taken", "{taken}");

    let mut index = Vec::new();
    let mut wal = Vec::new();
    for (stream, seqs, skip) in STREAMS {
        let all = payloads(seqs);
        let floor = skip * SIZE;
        let reply = read_restored(&receiver, SESSION, RESTORE, stream, floor);
        assert_eq!(reply["floor"], floor);
        assert_eq!(reply["digest"], crate::hex_bytes(&Sha256::digest(&all)));
        assert_eq!(reply["bytes"], crate::hex_bytes(&all[floor..]));
        for (i, &seq) in seqs.iter().enumerate().skip(skip) {
            let start = (i * SIZE) as u64;
            index.push((
                i64::from(seq),
                stream.to_owned(),
                start as i64,
                start as i64 + SIZE as i64,
            ));
            wal.push((
                u64::from(seq),
                encode_record_frame(stream, start, &[seq; SIZE]).unwrap(),
            ));
        }
    }
    index.sort_unstable();
    wal.sort_unstable();
    assert_eq!(imported_index(&db), index);
    assert_eq!(store.session_wal_page(SESSION, 1, 10).unwrap(), wal);
    let (floor, tail): (i64, Vec<u8>) = db
        .query_row(
            &format!(
                "SELECT floor,sha_tail FROM {floors} WHERE session_ref=?1 AND stream=?2",
                floors = engram_store::test_history_tables().floors
            ),
            params![SESSION, A],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    let prefix = payloads(&MAIN[..2]);
    assert_eq!(floor, FLOOR as i64);
    assert_eq!(tail, prefix[FLOOR - (FLOOR % 64)..]);

    finish_restore(&receiver);
    let ticket = issue(&receiver, Purpose::Archive);
    call(
        &receiver,
        "cut.seal",
        &request(OTHER, &items, Some(&ticket)),
    )
    .unwrap();
    run_once(&receiver, &dir, OTHER, File::sync_all, |_| {});
    assert_eq!(archive_status(&receiver, OTHER)["state"], "written");
    assert_archive(
        &Paths::new(&dir.0, OTHER).published,
        OTHER,
        OpenKey::PasswordKey(&PASSWORD_KEY),
    );
}

#[tokio::test]
async fn staged_frozen_archive_joins_the_live_prefix_and_exports_all_of_it() {
    let (source_dir, source) = setup();
    let items = queue_frozen(
        &source,
        &database(&source_dir),
        Some(&issue(&source, Purpose::Archive)),
    );
    run_once(&source, &source_dir, FROZEN, File::sync_all, |_| {});
    let path = Paths::new(&source_dir.0, FROZEN).published;
    assert_archive(&path, FROZEN, OpenKey::PasswordKey(&PASSWORD_KEY));
    let bytes = fs::read(&path).unwrap();
    let whole = source
        .store
        .as_ref()
        .unwrap()
        .session_wal_page(SESSION, 1, 10)
        .unwrap();

    for head in [0, 4, 7] {
        let (dir, receiver) = setup();
        let store = receiver.store.as_ref().unwrap();
        let mut offsets = std::collections::BTreeMap::new();
        for seq in 1..=head {
            let stream = if MAIN.contains(&seq) { A } else { B };
            let from = offsets.entry(stream).or_insert(0_u64);
            store
                .append_session_record(SESSION, stream, Some(*from), SIZE as u64, |at| {
                    Ok(encode_record_frame(stream, at, &[seq; SIZE]).unwrap())
                })
                .unwrap();
            *from += SIZE as u64;
        }
        let before = store.session_wal_page(SESSION, 1, 10).unwrap();
        import_file(&receiver, FROZEN, &bytes);
        let ticket = issue(&receiver, Purpose::Restore(FROZEN));
        let taken = restore_file(&receiver, &dir, RESTORE, FROZEN, &ticket).await;
        assert_eq!(taken["state"], "taken", "{taken}");
        assert_eq!(store.session_wal_page(SESSION, 1, 10).unwrap(), before);
        assert_eq!(
            store.session_cut_fence(SESSION).unwrap(),
            Some((RESTORE, false))
        );
        assert!(!store.archive_record(FROZEN).unwrap().unwrap().spent);
        let a = payloads(&MAIN);
        let floor = if head == 0 { FLOOR } else { 0 };
        let offsets: Vec<_> = if head == 0 {
            vec![FLOOR]
        } else {
            vec![0, FLOOR - 1, FLOOR]
        };
        for &from in &offsets {
            let page = read_restored(&receiver, SESSION, RESTORE, A, from);
            assert_eq!(page["sourceCutId"], crate::hex16(&FROZEN));
            assert_eq!(page["floor"], floor);
            assert_eq!(page["streamEnd"], a.len());
            assert_eq!(page["digest"], crate::hex_bytes(&Sha256::digest(&a)));
            assert_eq!(page["bytes"], crate::hex_bytes(&a[from..]));
        }
        drop(receiver);
        let (_, receiver) = test_support::ceremony_test_state_at(dir.0.clone());
        for from in offsets {
            assert_eq!(
                read_restored(&receiver, SESSION, RESTORE, A, from)["bytes"],
                crate::hex_bytes(&a[from..])
            );
        }
        finish_restore(&receiver);
        let store = receiver.store.as_ref().unwrap();
        assert!(store.archive_record(FROZEN).unwrap().unwrap().spent);
        assert_eq!(store.session_cut_fence(SESSION).unwrap(), None);
        let wanted = whole
            .iter()
            .filter(|(seq, _)| head != 0 || ![u64::from(MAIN[0]), u64::from(MAIN[1])].contains(seq))
            .cloned()
            .collect::<Vec<_>>();
        assert_eq!(store.session_wal_page(SESSION, 1, 10).unwrap(), wanted);
        let ticket = issue(&receiver, Purpose::Archive);
        call(
            &receiver,
            "cut.seal",
            &request(OTHER, &items, Some(&ticket)),
        )
        .unwrap();
        run_once(&receiver, &dir, OTHER, File::sync_all, |_| {});
        let onward = Paths::new(&dir.0, OTHER).published;
        let mut opened = ArchiveReader::read_header(File::open(onward).unwrap(), Some(OTHER))
            .unwrap()
            .open(OpenKey::PasswordKey(&PASSWORD_KEY))
            .unwrap();
        opened.verify_all().unwrap();
        let item = opened
            .manifest()
            .items
            .iter()
            .find(|item| item.stream == A)
            .unwrap();
        assert_eq!(item.floor, floor as u64);
        assert_eq!(item.end_offset, a.len() as u64);
        assert_eq!(item.plain_length, (a.len() - floor) as u64);
        assert_eq!(item.digest.as_slice(), Sha256::digest(&a).as_slice());
    }
}

#[tokio::test]
async fn the_unchanged_v1_archive_restores_but_cannot_replace_newer_history() {
    const OLD: Id = [0x42; 16];
    const OLD_SESSION: Id = [0x0a; 16];
    const STREAM: &str = "reserved:prefrontal";
    const PREFIX: &[u8] = b"historical prefix: ";
    const PAYLOAD: &[u8] = b"archive password vector\n";
    const VECTOR: &[u8] =
        include_bytes!("../../../../../engram-core/tests/fixtures/archive-v1/password.ckagent");

    let _slot = test_support::kdf();
    let (dir, state) = setup();
    let state = Arc::new(state);
    import_file(&state, OLD, VECTOR);
    let ticket = || {
        tickets::handle(
            Arc::clone(&state),
            json!({"purpose":"restore","archiveId":crate::hex16(&OLD)}),
            Some(Zeroizing::new("ckagent-v1-fixture-password".into())),
        )
    };
    let first_ticket = ticket().await.unwrap();
    let taken = restore_file(&state, &dir, RESTORE, OLD, &first_ticket["ticket"]).await;
    assert_eq!(taken["state"], "taken", "{taken}");
    let reply = read_restored(&state, OLD_SESSION, RESTORE, STREAM, PREFIX.len());
    assert_eq!(reply["floor"], PREFIX.len());
    assert_eq!(reply["bytes"], crate::hex_bytes(PAYLOAD));
    assert_eq!(
        reply["digest"],
        crate::hex_bytes(&Sha256::digest([PREFIX, PAYLOAD].concat()))
    );
    finish_restore(&state);

    let store = state.store.as_ref().unwrap();
    let later = b"newer history";
    store
        .append_session_record(
            OLD_SESSION,
            STREAM,
            Some((PREFIX.len() + PAYLOAD.len()) as u64),
            later.len() as u64,
            |at| encode_record_frame(STREAM, at, later).map_err(|error| error.to_string()),
        )
        .unwrap();
    let before = store.session_wal_page(OLD_SESSION, 1, 10).unwrap();
    let second_ticket = ticket().await.unwrap();
    let failed = restore_file(&state, &dir, OTHER, OLD, &second_ticket["ticket"]).await;
    assert_eq!(failed["state"], "failed", "{failed}");
    assert_eq!(failed["code"], "cut_import_conflict", "{failed}");
    assert_eq!(store.session_wal_page(OLD_SESSION, 1, 10).unwrap(), before);
}
