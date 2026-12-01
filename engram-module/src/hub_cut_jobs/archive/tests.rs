use super::*;
use crate::{session::TestDirectory, test_support};
use engram_core::archive_file::{PasswordParams, Protection};
use engram_store::archives::{ArchiveIdOwner, ArchiveRestoreLink};
use rusqlite::{params, Connection, OptionalExtension};
use std::io::{Read, SeekFrom, Write};

const ID: Id = [0x73; 16];
const OTHER: Id = [0x74; 16];
const BYTES: &[u8] = b"frozen conversation records";

fn setup() -> (TestDirectory, EngramState) {
    let (dir, state) = test_support::ceremony_test_state();
    (TestDirectory(dir), state)
}

fn label() -> Value {
    json!({
        "agentId":"agent-1", "name":"Casey", "computerName":"Desk",
        "participants":[{"module":"prefrontal","format":"prefrontal-agent/1"}],
    })
}

fn issue(state: &EngramState, purpose: Purpose) -> Value {
    state.archive_tickets.issue_for_test(
        purpose,
        TicketKey {
            params: PasswordParams {
                salt: [0x65; 16],
                argon: Default::default(),
            },
            wrap_key: Zeroizing::new([0x96; 32]),
        },
    )["ticket"]
        .clone()
}

fn request(id: Id, items: &[CutItem], ticket: Option<&Value>) -> Value {
    let mut params = crate::cut_ops::view([0; 16], items);
    params["cutId"] = json!(crate::hex16(&id));
    params["archive"] = json!({"label":label()});
    if let Some(ticket) = ticket {
        params["archive"]["ticket"] = ticket.clone();
    }
    params
}

fn call(state: &EngramState, method: &str, params: &Value) -> DoorResult<Value> {
    cut_ops::execute_with_identity(state, "reserved:entorhinal", method, params, || {
        panic!("archive RPC must not resolve the hub box identity")
    })
}

fn record(dir: &TestDirectory, id: Id) -> Option<(i64, Vec<u8>, Option<Id>)> {
    let sql = Connection::open(dir.0.join("store.db")).unwrap();
    sql.query_row(
        "SELECT size, sha256, writing_cut_id FROM session_archive_records WHERE archive_id=?1",
        params![id],
        |r| {
            let writing_cut_id = r
                .get::<_, Option<Vec<u8>>>(2)?
                .map(|bytes| bytes.try_into().unwrap());
            Ok((r.get(0)?, r.get(1)?, writing_cut_id))
        },
    )
    .optional()
    .unwrap()
}

fn run_once(
    state: &EngramState,
    dir: &TestDirectory,
    id: Id,
    sync_temp: impl FnOnce(&File) -> io::Result<()>,
    before_read_back: impl FnOnce(&Path),
) {
    let store = state.store.as_ref().unwrap();
    Attempt::start(
        state,
        store,
        &dir.0,
        id,
        WriteHooks {
            sync_temp,
            before_read_back,
        },
    )
    .unwrap()
    .unwrap()
    .settle(state, store)
    .unwrap();
}

#[tokio::test]
async fn password_seal_replays_while_writing_and_after_ticket_drop() {
    let (dir, state) = setup();
    let store = state.store.as_ref().unwrap();
    let item = super::super::tests::append(store, "reserved:prefrontal", BYTES);
    let ticket = issue(&state, Purpose::Archive);
    let params = request(ID, &[item], Some(&ticket));
    let expect_writing =
        json!({"state":"pending","archive":{"state":"writing"},"handoff":{"state":"not_started"}});
    let mut expect_seal = expect_writing.clone();
    expect_seal["cancelledFloors"] = json!([]);
    assert_eq!(call(&state, "cut.seal", &params).unwrap(), expect_seal);
    let admitted = store.archive_source(ID).unwrap().unwrap();
    let fp = tickets::fingerprint(ticket.as_str().unwrap()).unwrap();
    let key = state.archive_tickets.bound_key(fp, ID).unwrap();
    assert_eq!(admitted.row.author, ARCHIVE_NO_SENDING_BOX);
    assert_eq!(
        admitted.job.protection,
        ArchiveSealProtection::Password {
            ticket_fingerprint: fp
        }
    );
    assert_eq!(
        admitted.job.label_json,
        r#"{"agentId":"agent-1","name":"Casey","computerName":"Desk","participants":[{"module":"prefrontal","format":"prefrontal-agent/1"}]}"#
    );
    assert!(admitted.job.created_at > 0);
    assert_eq!(record(&dir, ID), None);

    let mut renamed = label();
    renamed["name"] = json!("New name");
    for (field, value) in [
        ("label", renamed),
        ("ticket", issue(&state, Purpose::Archive)),
    ] {
        let mut changed = params.clone();
        changed["archive"][field] = value;
        assert_eq!(
            call(&state, "cut.seal", &changed).unwrap_err()["error"],
            "id_reused"
        );
    }
    let changed = request(ID, &[], Some(&ticket));
    assert_eq!(
        call(&state, "cut.seal", &changed).unwrap_err()["error"],
        "id_reused"
    );

    run_once(&state, &dir, ID, File::sync_all, |published| {
        assert!(published.is_file());
        assert_eq!(
            record(&dir, ID),
            None,
            "no record is visible until the full open succeeds"
        );
        assert_eq!(
            store.archive_id_owner(ID).unwrap(),
            Some(ArchiveIdOwner::WritingJob)
        );
        assert_eq!(call(&state, "cut.status", &params).unwrap(), expect_writing);
        assert_eq!(call(&state, "cut.seal", &params).unwrap(), expect_seal);
        assert_eq!(state.hub_cuts.archive_writer.ready.lock().unwrap().len(), 1);
    });
    let paths = Paths::new(&dir.0, ID);
    let file = fs::read(&paths.published).unwrap();
    assert!(!paths.temp.exists());
    assert_eq!(
        record(&dir, ID),
        Some((file.len() as i64, Sha256::digest(&file).to_vec(), Some(ID)))
    );
    let reader = ArchiveReader::read_header(io::Cursor::new(&file), Some(ID)).unwrap();
    assert_eq!(reader.header().created_at, admitted.job.created_at);
    assert_eq!(reader.header().protection, Protection::Password(key.params));
    let mut opened = reader.open(OpenKey::PasswordKey(&key.wrap_key)).unwrap();
    assert_eq!(json!(opened.manifest().label), label());
    let mut plaintext = Vec::new();
    opened
        .open_stream(0, |bytes| plaintext.extend_from_slice(bytes))
        .unwrap();
    assert_eq!(plaintext, BYTES);
    state.archive_tickets.drop_cut(ID);
    let mut sealed =
        json!({"state":"sealed","archive":{"state":"written"},"handoff":{"state":"not_started"}});
    assert_eq!(call(&state, "cut.status", &params).unwrap(), sealed);
    sealed["cancelledFloors"] = json!([]);
    assert_eq!(call(&state, "cut.seal", &params).unwrap(), sealed);
    assert_eq!(state.hub_cuts.archive_writer.ready.lock().unwrap().len(), 1);
    assert_eq!(fs::read(&paths.published).unwrap(), file);
}

fn import_fixture(dir: &TestDirectory, id: Id) {
    let paths = Paths::new(&dir.0, id);
    fs::create_dir_all(&paths.folder).unwrap();
    fs::write(&paths.published, b"imported file").unwrap();
    let sql = Connection::open(dir.0.join("store.db")).unwrap();
    sql.execute(
        "INSERT INTO session_archive_records (archive_id,size,sha256,created_at,protection,spent)
         VALUES (?1,13,?2,2,'password',1)",
        params![id, Sha256::digest(b"imported file").as_slice()],
    )
    .unwrap();
}

#[tokio::test]
async fn seal_admission_checks_ownership_then_protection_then_ticket_then_items() {
    let (dir, state) = setup();
    let store = state.store.as_ref().unwrap();
    import_fixture(&dir, ID);
    let before = record(&dir, ID);
    let invalid = json!("not a live ticket");
    let wrong_purpose = issue(&state, Purpose::Restore(ID));
    let ticket = issue(&state, Purpose::Archive);
    let invalid_item = CutItem {
        session_ref: [0x12; 16],
        stream: "reserved:prefrontal".into(),
        end_offset: 1,
        digest: [0; 32],
    };
    let items = [invalid_item];
    for (id, ticket, code) in [
        (ID, None, "id_reused"),
        (ID, Some(&ticket), "id_reused"),
        (OTHER, None, "archive_protection_unavailable"),
        (OTHER, Some(&invalid), "archive_ticket_unknown"),
        (OTHER, Some(&wrong_purpose), "archive_ticket_unknown"),
        (OTHER, Some(&ticket), "cut_item_unknown"),
    ] {
        assert_eq!(
            call(&state, "cut.seal", &request(id, &items, ticket)).unwrap_err()["error"],
            code
        );
        assert!(store.session_cut(id).unwrap().is_none());
    }
    assert_eq!(record(&dir, ID), before);
    assert_eq!(
        fs::read(Paths::new(&dir.0, ID).published).unwrap(),
        b"imported file"
    );
    let first = [0x75; 16];
    call(&state, "cut.seal", &request(first, &[], Some(&ticket))).unwrap();
    assert_eq!(
        call(&state, "cut.seal", &request(OTHER, &items, Some(&ticket))).unwrap_err()["error"],
        "id_reused"
    );
}

#[tokio::test]
async fn archive_and_restore_handoff_refuse_without_changing_the_cut() {
    let (dir, state) = setup();
    let store = state.store.as_ref().unwrap();
    let ticket = issue(&state, Purpose::Archive);
    call(&state, "cut.seal", &request(ID, &[], Some(&ticket))).unwrap();
    let imported = [0x75; 16];
    import_fixture(&dir, imported);
    store
        .start_archive_restore(
            OTHER,
            [0; 16],
            &ArchiveRestoreLink {
                archive_id: imported,
                ticket_fingerprint: Some([1; 32]),
                agent_id: "agent-1".into(),
                participants_json: "[]".into(),
            },
            [0; 32],
        )
        .unwrap();
    for id in [ID, OTHER] {
        let before = store.session_cut(id).unwrap().unwrap();
        let params = json!({"cutId":crate::hex16(&id)});
        assert_eq!(
            call(&state, "cut.handoff", &params).unwrap_err(),
            json!({"error":"hub_cut_step_unavailable","detail":{"method":"cut.handoff"}})
        );
        assert_eq!(store.session_cut(id).unwrap().unwrap(), before);
        assert!(store.pending_hub_handoffs().unwrap().is_empty());
    }
}

#[tokio::test]
async fn cloud_backup_requires_account_keys_and_the_worker_writes_with_the_admitting_account() {
    let _kdf_slot = test_support::kdf();
    let (dir, state) = setup();
    let accounts = state.keystore.as_ref().unwrap();
    accounts.enroll_for_test();
    let account_id = [0xaa; 16];
    accounts.mark_cloud_account(account_id).unwrap();
    let ticket = issue(&state, Purpose::Archive);
    assert_eq!(
        call(&state, "cut.seal", &request(ID, &[], Some(&ticket))).unwrap_err()["error"],
        "archive_protection_unavailable"
    );
    let params = request(ID, &[], None);
    assert_eq!(
        call(&state, "cut.seal", &params).unwrap()["archive"]["state"],
        "writing"
    );
    let store = state.store.as_ref().unwrap();
    let job = store.archive_job(ID).unwrap().unwrap();
    assert_eq!(
        job.protection,
        ArchiveSealProtection::AccountKeys { account_id }
    );
    let state = Arc::new(state);
    let worker = tokio::spawn({
        let state = Arc::clone(&state);
        let data_dir = dir.0.clone();
        async move { run(&state, &data_dir).await }
    });
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            let reply = call(&state, "cut.status", &params).unwrap();
            match reply["archive"]["state"].as_str().unwrap() {
                "written" => break,
                "writing" => tokio::time::sleep(std::time::Duration::from_millis(5)).await,
                _ => panic!("archive writer reported {reply}"),
            }
        }
    })
    .await
    .unwrap();
    worker.abort();
    assert!(worker.await.unwrap_err().is_cancelled());
    let reader = ArchiveReader::read_header(
        File::open(Paths::new(&dir.0, ID).published).unwrap(),
        Some(ID),
    )
    .unwrap();
    let Protection::AccountKeys {
        account_id: header_account,
        epoch,
    } = reader.header().protection
    else {
        panic!("archive must be protected by the backup account")
    };
    assert_eq!(header_account, account_id);
    assert_eq!(reader.header().created_at, job.created_at);
    reader
        .open(OpenKey::AccountKeys(Some(AccountKey {
            account_id,
            epoch,
            master_key: &[0x42; 32],
        })))
        .unwrap()
        .verify_all()
        .unwrap();
}

#[tokio::test]
async fn fsync_failures_report_the_step_and_remove_the_temporary() {
    let (dir, state) = setup();
    for (id, kind, expected) in [
        (
            ID,
            io::ErrorKind::StorageFull,
            json!({"state":"failed","code":"disk_full"}),
        ),
        (
            OTHER,
            io::ErrorKind::Other,
            json!({"state":"failed","code":"verify_failed","detail":"fsync"}),
        ),
    ] {
        let ticket = issue(&state, Purpose::Archive);
        let params = request(id, &[], Some(&ticket));
        call(&state, "cut.seal", &params).unwrap();
        let paths = Paths::new(&dir.0, id);
        run_once(
            &state,
            &dir,
            id,
            |_| {
                assert!(paths.temp.is_file());
                assert!(!paths.published.exists());
                Err(kind.into())
            },
            |_| panic!("a failed fsync must not publish"),
        );
        assert_eq!(
            call(&state, "cut.status", &params).unwrap()["archive"],
            expected
        );
        assert!(!paths.published.exists());
        assert!(!paths.temp.exists());
        assert_eq!(record(&dir, id), None);
    }
}

#[tokio::test]
async fn read_back_checks_stream_frames_and_removes_a_damaged_publication() {
    let (dir, state) = setup();
    let store = state.store.as_ref().unwrap();
    let ticket = issue(&state, Purpose::Archive);
    let item = super::super::tests::append(store, "reserved:prefrontal", BYTES);
    let params = request(ID, &[item], Some(&ticket));
    call(&state, "cut.seal", &params).unwrap();
    run_once(&state, &dir, ID, File::sync_all, |published| {
        let mut file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(published)
            .unwrap();
        file.seek(SeekFrom::End(-1)).unwrap();
        let mut byte = [0];
        file.read_exact(&mut byte).unwrap();
        file.seek(SeekFrom::End(-1)).unwrap();
        file.write_all(&[byte[0] ^ 1]).unwrap();
    });
    assert_eq!(
        call(&state, "cut.status", &params).unwrap()["archive"],
        json!({"state":"failed","code":"verify_failed","detail":"read_back"})
    );
    assert!(!Paths::new(&dir.0, ID).published.exists());
    assert_eq!(record(&dir, ID), None);
    assert_eq!(store.archive_id_owner(ID).unwrap(), None);
}

#[tokio::test]
async fn the_publication_link_never_replaces_an_existing_file() {
    let (dir, state) = setup();
    let ticket = issue(&state, Purpose::Archive);
    let params = request(ID, &[], Some(&ticket));
    call(&state, "cut.seal", &params).unwrap();
    let paths = Paths::new(&dir.0, ID);
    fs::create_dir_all(&paths.folder).unwrap();
    fs::write(&paths.published, b"pre-existing file").unwrap();
    run_once(&state, &dir, ID, File::sync_all, |_| {
        panic!("a failed link must not read back")
    });
    assert_eq!(
        call(&state, "cut.status", &params).unwrap()["archive"],
        json!({"state":"failed","code":"verify_failed","detail":"publish"})
    );
    assert_eq!(fs::read(&paths.published).unwrap(), b"pre-existing file");
    assert_eq!(record(&dir, ID), None);
    assert!(!paths.temp.exists());
}

#[tokio::test]
async fn writer_losing_the_race_removes_its_file_but_not_a_new_owners_file() {
    let (dir, state) = setup();
    let store = state.store.as_ref().unwrap();
    for (id, new_owner) in [(ID, false), (OTHER, true)] {
        let ticket = issue(&state, Purpose::Archive);
        call(&state, "cut.seal", &request(id, &[], Some(&ticket))).unwrap();
        run_once(&state, &dir, id, File::sync_all, |published| {
            // Close the cut between the link and completion, as abort does.
            let lock = state.hub_cuts.archive_locks.for_id(id);
            let _guard = lock.lock().unwrap();
            let mut row = store.session_cut(id).unwrap().unwrap();
            row.state = CutState::Aborted;
            row.fenced = false;
            row.abort_requested = true;
            let mut sql = Connection::open(dir.0.join("store.db")).unwrap();
            let txn = sql.transaction().unwrap();
            txn.execute(
                "UPDATE session_cuts SET data=?2 WHERE cut_id=?1",
                params![id, serde_json::to_vec(&row).unwrap()],
            )
            .unwrap();
            txn.execute(
                "UPDATE session_archive_jobs SET state='aborted' WHERE cut_id=?1",
                params![id],
            )
            .unwrap();
            txn.commit().unwrap();
            if new_owner {
                cleanup::unlink(published).unwrap();
                import_fixture(&dir, id);
            }
        });
        let paths = Paths::new(&dir.0, id);
        assert_eq!(
            store.archive_job(id).unwrap().unwrap().state,
            ArchiveJobState::Aborted
        );
        assert!(!paths.temp.exists());
        if new_owner {
            assert_eq!(fs::read(paths.published).unwrap(), b"imported file");
            assert_eq!(record(&dir, id).unwrap().2, None);
        } else {
            assert!(!paths.published.exists());
            assert_eq!(record(&dir, id), None);
        }
    }
}
