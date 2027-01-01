use super::*;
use crate::{session::TestDirectory, test_support};
use engram_core::archive_file::{PasswordParams, Protection};
use engram_store::archives::{ArchiveIdOwner, ArchiveRestoreLink};
use rusqlite::{params, Connection, OptionalExtension};
use std::io::{Read, SeekFrom, Write};

mod frozen_floor;
mod transfer_start;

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

fn assert_no_sealed_key(dir: &TestDirectory, id: Id) {
    let sql = Connection::open(dir.0.join("store.db")).unwrap();
    let count: i64 = sql
        .query_row(
            "SELECT count(*) FROM (
                SELECT sealed_key FROM session_hub_upload_jobs WHERE cut_id=?1
                UNION ALL SELECT sealed_key FROM session_hub_takeover_jobs WHERE cut_id=?1
            ) WHERE sealed_key IS NOT NULL",
            params![id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(count, 0);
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
        Work::Write(id),
        WriteHooks::new(sync_temp, before_read_back),
    )
    .unwrap()
    .unwrap()
    .settle(state, store)
    .unwrap();
}

#[tokio::test]
async fn archive_source_cut_read_refuses_with_cut_not_published_on_the_wire() {
    use subc_protocol::{Frame, FrameType, Principal};

    let (dir, state) = setup();
    let state = Arc::new(state);
    let ticket = issue(&state, Purpose::Archive);
    call(&state, "cut.seal", &request(ID, &[], Some(&ticket))).unwrap();
    state.session_routes.lock().unwrap().insert(
        1,
        session_door::Binding {
            epoch: 1,
            principal: Some(Principal::Reserved {
                module_id: "entorhinal".into(),
            }),
            scoped: false,
        },
    );
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    for (request_id, advance) in [(1, false), (2, true)] {
        if advance {
            run_once(&state, &dir, ID, flush_writer, |_| {});
        }
        let frame = Frame::build(
            FrameType::Request,
            crate::control_flags(),
            1,
            1,
            request_id,
            serde_json::to_vec(&json!({"method":"cut.read","params":{"cutId":crate::hex16(&ID)}}))
                .unwrap(),
        )
        .unwrap();
        session_door::serve(frame, &tx, &state).await.unwrap();
        let reply = rx.recv().await.unwrap();
        assert_eq!(reply.header.ty, FrameType::Error);
        let error: Value = serde_json::from_slice(&reply.body).unwrap();
        assert_eq!(error["code"], "cut_not_published");
    }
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

#[tokio::test]
async fn password_release_waits_for_written_and_journals_handoff_without_enrollment() {
    let (dir, state) = setup();
    let store = state.store.as_ref().unwrap();
    let ticket = issue(&state, Purpose::Archive);
    let fingerprint = tickets::fingerprint(ticket.as_str().unwrap()).unwrap();
    let item = super::super::tests::append(store, "reserved:prefrontal", BYTES);
    let session = item.session_ref;
    let params = request(ID, &[item], Some(&ticket));
    assert!(state.enrollment_checked().unwrap().is_none());
    assert!(store.get_lease_state(session).unwrap().is_none());
    call(&state, "cut.seal", &params).unwrap();

    let assert_unwritten = || {
        assert_eq!(
            call(&state, "cut.release", &params).unwrap_err(),
            json!({"error":"archive_not_written"})
        );
        assert_eq!(store.session_reserving_cuts(session).unwrap(), [ID].into());
        assert_eq!(store.session_cut_fence(session).unwrap(), Some((ID, false)));
        assert!(store.pending_hub_handoffs().unwrap().is_empty());
        assert!(state.archive_tickets.bound_key(fingerprint, ID).is_ok());
    };
    assert_unwritten();
    run_once(&state, &dir, ID, File::sync_all, |_| assert_unwritten());

    let paths = Paths::new(&dir.0, ID);
    let original_file = fs::read(&paths.published).unwrap();
    let original_record = record(&dir, ID).unwrap();
    assert!(!store.archive_available_for_restore(ID).unwrap());
    let reply = json!({"outcome":"published","reservationDropped":true});
    assert_eq!(call(&state, "cut.release", &params).unwrap(), reply);
    assert_eq!(call(&state, "cut.release", &params).unwrap(), reply);
    assert!(store.session_reserving_cuts(session).unwrap().is_empty());
    assert_eq!(store.session_cut_fence(session).unwrap(), Some((ID, true)));
    assert!(store.archive_available_for_restore(ID).unwrap());
    assert!(state.archive_tickets.bound_key(fingerprint, ID).is_err());
    let pending = store.pending_hub_handoffs().unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!((pending[0].cut_id, pending[0].session_ref), (ID, session));
    assert_eq!(pending[0].lease_term, None);
    assert_eq!(
        call(&state, "cut.status", &params).unwrap(),
        json!({"state":"released","archive":{"state":"written"},"handoff":{"state":"in_progress"}})
    );
    super::handoff::pass(&state, store).unwrap();
    assert!(store.pending_hub_handoffs().unwrap().is_empty());
    assert_eq!(
        call(&state, "cut.status", &params).unwrap()["handoff"]["state"],
        "expiring"
    );
    assert_eq!(
        call(&state, "cut.abort", &params).unwrap_err(),
        json!({"error":"cut_handoff_started"})
    );
    drop(state);

    let (_, reopened) = test_support::ceremony_test_state_at(dir.0.clone());
    assert_eq!(call(&reopened, "cut.release", &params).unwrap(), reply);
    assert_eq!(
        call(&reopened, "cut.status", &params).unwrap()["handoff"]["state"],
        "expiring"
    );
    assert!(reopened
        .store
        .as_ref()
        .unwrap()
        .pending_hub_handoffs()
        .unwrap()
        .is_empty());
    assert_eq!(record(&dir, ID).unwrap(), original_record);
    assert_eq!(fs::read(&paths.published).unwrap(), original_file);
}

#[tokio::test]
async fn abort_after_written_removes_its_record_and_file_and_unfreezes_the_container() {
    let (dir, state) = setup();
    let store = state.store.as_ref().unwrap();
    let ticket = issue(&state, Purpose::Archive);
    let fingerprint = tickets::fingerprint(ticket.as_str().unwrap()).unwrap();
    let item = super::super::tests::append(store, "reserved:prefrontal", BYTES);
    let session = item.session_ref;
    let params = request(ID, &[item], Some(&ticket));
    call(&state, "cut.seal", &params).unwrap();
    run_once(&state, &dir, ID, File::sync_all, |_| {});
    let paths = Paths::new(&dir.0, ID);
    assert!(paths.published.is_file());
    assert!(record(&dir, ID).is_some());

    let reply = json!({"outcome":"aborted","reservationDropped":true});
    assert_eq!(call(&state, "cut.abort", &params).unwrap(), reply);
    assert_eq!(
        call(&state, "cut.status", &params).unwrap()["state"],
        "aborted"
    );
    assert_eq!(record(&dir, ID), None);
    assert!(!paths.published.exists());
    assert!(!paths.temp.exists());
    assert!(store.session_reserving_cuts(session).unwrap().is_empty());
    assert!(store.session_cut_fence(session).unwrap().is_none());
    assert!(store.pending_hub_handoffs().unwrap().is_empty());
    assert!(state.archive_tickets.bound_key(fingerprint, ID).is_err());

    import_fixture(&dir, ID);
    let imported = record(&dir, ID).unwrap();
    assert_eq!(call(&state, "cut.abort", &params).unwrap(), reply);
    assert_eq!(record(&dir, ID).unwrap(), imported);
    assert_eq!(fs::read(paths.published).unwrap(), b"imported file");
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
async fn unavailable_vault_refuses_new_seal_but_preserves_list_protection() {
    let _kdf_slot = test_support::kdf();
    let (_dir, state) = setup();
    let accounts = state.keystore.as_ref().unwrap();
    accounts.enroll_for_test();
    accounts.mark_cloud_account([0xaa; 16]).unwrap();
    accounts.simulate_vault_outage();

    assert_eq!(
        crate::session_door::execute(
            &state,
            "reserved:entorhinal",
            "archive.protection",
            &json!({})
        ),
        Err(json!({"error":"unavailable"}))
    );
    assert_eq!(
        call(&state, "cut.seal", &request(ID, &[], None)),
        Err(json!({"error":"unavailable"}))
    );
    assert!(state
        .store
        .as_ref()
        .unwrap()
        .session_cut(ID)
        .unwrap()
        .is_none());
    assert_eq!(
        crate::archive::ops::list(&state).unwrap()["protection"],
        "account_keys"
    );
}

#[tokio::test]
async fn archive_protection_refuses_legacy_keys_without_migrating_them() {
    let _kdf_slot = test_support::kdf();
    let (dir, state) = setup();
    let accounts = state.keystore.as_ref().unwrap();
    accounts.enroll_for_test();
    accounts.mark_cloud_account([0xaa; 16]).unwrap();
    accounts.write_legacy_for_test(&accounts.load().unwrap().unwrap());
    let path = dir.0.join("keystore.json");
    let original = fs::read(&path).unwrap();

    assert_eq!(
        crate::session_door::execute(
            &state,
            "reserved:entorhinal",
            "archive.protection",
            &json!({})
        ),
        Err(json!({"error":"unavailable"}))
    );
    assert!(
        fs::read(&path).unwrap() == original,
        "the check rewrote the keystore"
    );
    assert!(accounts.test_vault().item("keys").is_none());
}

#[tokio::test]
async fn archive_protection_refuses_keys_behind_the_verified_epoch() {
    let _kdf_slot = test_support::kdf();
    let (dir, state) = setup();
    let accounts = state.keystore.as_ref().unwrap();
    accounts.enroll_for_test();
    accounts.mark_cloud_account([0xaa; 16]).unwrap();
    let path = dir.0.join("keystore.json");
    let mut enrollment: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    enrollment["verified_key_epoch"] = json!(1);
    fs::write(&path, serde_json::to_vec(&enrollment).unwrap()).unwrap();

    assert_eq!(
        crate::session_door::execute(
            &state,
            "reserved:entorhinal",
            "archive.protection",
            &json!({})
        ),
        Err(json!({"error":"unavailable"}))
    );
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
    let store = state.store.as_ref().unwrap();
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
        let item = super::super::tests::append_to(store, id, "reserved:prefrontal", BYTES);
        let params = request(id, &[item], Some(&ticket));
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
        assert_eq!(
            call(&state, "cut.release", &params).unwrap_err(),
            json!({"error":"archive_not_written"})
        );
        assert!(!paths.published.exists());
        assert!(!paths.temp.exists());
        assert_eq!(record(&dir, id), None);

        let queued = state.hub_cuts.archive_writer.ready.lock().unwrap().len();
        state.archive_tickets.drop_cut(id);
        assert_eq!(
            call(&state, "cut.seal", &params).unwrap()["archive"],
            expected
        );
        assert_eq!(
            state.hub_cuts.archive_writer.ready.lock().unwrap().len(),
            queued
        );
        assert!(store.session_cut_fence(id).unwrap().is_some());
        assert_eq!(
            call(&state, "cut.abort", &params).unwrap(),
            json!({
                "outcome":"aborted", "reservationDropped":true
            })
        );
        assert_eq!(
            call(&state, "cut.status", &params).unwrap()["state"],
            "aborted"
        );
        assert!(store.session_reserving_cuts(id).unwrap().is_empty());
        assert!(store.session_cut_fence(id).unwrap().is_none());
    }
}

#[tokio::test]
async fn abort_racing_publication_cleans_the_active_name_and_prevents_completion() {
    let (dir, state) = setup();
    for (id, after_link) in [(ID, false), (OTHER, true)] {
        let paths = Paths::new(&dir.0, id);
        let ticket = issue(&state, Purpose::Archive);
        let params = request(id, &[], Some(&ticket));
        call(&state, "cut.seal", &params).unwrap();
        let abort = || {
            assert_eq!(
                call(&state, "cut.abort", &params).unwrap(),
                json!({"outcome":"aborted","reservationDropped":true})
            );
            assert!(!paths.temp.exists());
            assert!(!paths.published.exists());
            assert_eq!(record(&dir, id), None);
        };
        run_once(
            &state,
            &dir,
            id,
            |file| {
                if !after_link {
                    assert!(paths.temp.exists());
                    abort();
                }
                file.sync_all()
            },
            |published| {
                assert!(
                    after_link,
                    "an aborted writer must not link its temporary file"
                );
                assert!(published.exists());
                abort();
            },
        );
        assert_eq!(record(&dir, id), None);
        assert!(!paths.temp.exists());
        assert!(!paths.published.exists());
        assert!(state
            .store
            .as_ref()
            .unwrap()
            .archive_id_owner(id)
            .unwrap()
            .is_none());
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

fn interrupt_after_link(state: &EngramState, dir: &TestDirectory, id: Id) {
    let store = state.store.as_ref().unwrap();
    let mut hooks = WriteHooks::new(File::sync_all, |_: &Path| {
        panic!("the writer stopped before read-back")
    });
    hooks.sync_folder = |_| Err(io::Error::other("stopped after link"));
    let attempt = Attempt::start(state, store, &dir.0, Work::Write(id), hooks)
        .unwrap()
        .unwrap();
    assert!(matches!(attempt.result, Err(Failure::Verify("fsync"))));
    assert!(attempt.paths.published.is_file());
    assert!(!attempt.paths.temp.exists());
    assert_eq!(record(dir, id), None);
    // Drop the attempt without settling to leave the on-disk state of a crash after the link.
}

fn run_next_recovery(
    state: &EngramState,
    dir: &TestDirectory,
    sync_temp: impl FnOnce(&File) -> io::Result<()>,
) {
    run_recovery(state, dir, WriteHooks::new(sync_temp, |_: &Path| {}));
}

fn run_recovery(
    state: &EngramState,
    dir: &TestDirectory,
    hooks: WriteHooks<impl FnOnce(&File) -> io::Result<()>, impl FnOnce(&Path)>,
) {
    let store = state.store.as_ref().unwrap();
    let work = state
        .hub_cuts
        .archive_writer
        .ready
        .lock()
        .unwrap()
        .pop_front()
        .unwrap();
    Attempt::start(state, store, &dir.0, work, hooks)
        .unwrap()
        .unwrap()
        .settle(state, store)
        .unwrap();
}

#[test]
fn restart_does_not_record_an_account_publication_when_its_directory_sync_fails() {
    let _kdf_slot = test_support::kdf();
    let (dir, state) = setup();
    let accounts = state.keystore.as_ref().unwrap();
    accounts.enroll_for_test();
    accounts.mark_cloud_account([0xaa; 16]).unwrap();
    let params = request(ID, &[], None);
    call(&state, "cut.seal", &params).unwrap();
    interrupt_after_link(&state, &dir, ID);
    drop(state);

    let (_, state) = test_support::ceremony_test_state_at(dir.0.clone());
    recover_startup(&state, state.store.as_ref().unwrap(), &dir.0).unwrap();
    let mut hooks = WriteHooks::new(
        |_: &File| panic!("the linked file must not be rewritten"),
        |_: &Path| {},
    );
    hooks.sync_folder = |_| Err(io::Error::other("injected directory sync failure"));
    run_recovery(&state, &dir, hooks);
    assert_eq!(
        call(&state, "cut.status", &params).unwrap()["archive"],
        json!({"state":"failed","code":"verify_failed","detail":"fsync"})
    );
    assert_eq!(record(&dir, ID), None);
    assert!(!Paths::new(&dir.0, ID).published.exists());
}

/// After an update is undone, or a damaged database is replaced, the store no
/// longer knows archives that were made or imported since. Their files are the
/// only copies.
#[test]
fn restart_keeps_an_archive_that_the_store_does_not_know() {
    let _kdf_slot = test_support::kdf();
    let (dir, state) = setup();
    let accounts = state.keystore.as_ref().unwrap();
    accounts.enroll_for_test();
    accounts.mark_cloud_account([0xaa; 16]).unwrap();
    let unknown = Paths::new(&dir.0, OTHER).published;
    fs::create_dir_all(unknown.parent().unwrap()).unwrap();
    fs::write(&unknown, b"an archive").unwrap();

    // The store does know that this one was given up, and the program ended
    // before the file was gone.
    let params = request(ID, &[], None);
    call(&state, "cut.seal", &params).unwrap();
    let given_up = Paths::new(&dir.0, ID).published;
    fs::write(&given_up, b"half an archive").unwrap();
    let store = state.store.as_ref().unwrap();
    store.abort_archive_source(ID).unwrap();

    recover_startup(&state, store, &dir.0).unwrap();
    assert_eq!(fs::read(&unknown).unwrap(), b"an archive");
    assert!(!given_up.exists());
}

/// The database is lost, and the program starts with an empty one. A copy under
/// the name of another archive and one that was cut off are not listed.
#[tokio::test]
async fn archives_that_the_store_does_not_know_are_in_the_list_again() {
    let _kdf_slot = test_support::kdf();
    let (dir, state) = setup();
    let store = state.store.as_ref().unwrap();
    let item = super::super::tests::append(store, "reserved:prefrontal", BYTES);
    for (id, items) in [(ID, &[item][..]), (OTHER, &[][..])] {
        let ticket = issue(&state, Purpose::Archive);
        call(&state, "cut.seal", &request(id, items, Some(&ticket))).unwrap();
        run_once(&state, &dir, id, File::sync_all, |_| {});
    }
    let written = store.archive_record(ID).unwrap().unwrap();
    drop(state);
    let path = Paths::new(&dir.0, ID).published;
    let bytes = fs::read(&path).unwrap();
    let renamed = Paths::new(&dir.0, [0x75; 16]).published;
    fs::write(&renamed, &bytes).unwrap();
    let cut_off = Paths::new(&dir.0, OTHER).published;
    let rest = fs::read(&cut_off).unwrap();
    fs::write(&cut_off, &rest[..rest.len() - 1]).unwrap();
    for name in ["store.db", "store.db-wal", "store.db-shm"] {
        cleanup::unlink(&dir.0.join(name)).unwrap();
    }

    let (_, state) = test_support::ceremony_test_state_at(dir.0.clone());
    let state = Arc::new(state);
    let store = state.store.as_ref().unwrap();
    recover_startup(&state, store, &dir.0).unwrap();
    // Reading the files doesn't hold up the start.
    assert!(store.archive_records().unwrap().is_empty());
    let worker = {
        let (state, path) = (Arc::clone(&state), dir.0.clone());
        tokio::spawn(async move { run(&state, &path).await })
    };
    tokio::time::timeout(super::super::Duration::from_secs(20), async {
        while store.archive_records().unwrap().is_empty() {
            tokio::time::sleep(super::super::Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    worker.abort();
    // By now every file has been looked at, also those the worker didn't reach.
    add_unknown_archives(&state, &Arc::new(dir.0.clone())).await;

    assert_eq!(store.archive_records().unwrap(), [written]);
    let list = crate::archive::ops::list(&state).unwrap();
    assert_eq!(list["archives"][0]["archiveId"], json!(crate::hex16(&ID)));
    assert_eq!(list["archives"][0]["reason"], "password");
    assert!(store.archive_available_for_restore(ID).unwrap());
    assert_eq!(fs::read(&path).unwrap(), bytes);
    assert!(renamed.exists());
    assert!(cut_off.exists());
}

#[test]
fn restart_reads_stream_frames_again_before_recording_an_account_publication() {
    let _kdf_slot = test_support::kdf();
    let (dir, state) = setup();
    let accounts = state.keystore.as_ref().unwrap();
    accounts.enroll_for_test();
    accounts.mark_cloud_account([0xaa; 16]).unwrap();
    let item =
        super::super::tests::append(state.store.as_ref().unwrap(), "reserved:prefrontal", BYTES);
    let params = request(ID, &[item], None);
    call(&state, "cut.seal", &params).unwrap();
    interrupt_after_link(&state, &dir, ID);
    drop(state);

    let paths = Paths::new(&dir.0, ID);
    let mut bytes = fs::read(&paths.published).unwrap();
    *bytes.last_mut().unwrap() ^= 1;
    fs::write(&paths.published, bytes).unwrap();
    let (_, state) = test_support::ceremony_test_state_at(dir.0.clone());
    recover_startup(&state, state.store.as_ref().unwrap(), &dir.0).unwrap();
    run_next_recovery(&state, &dir, |_| {
        panic!("a linked file must not be rewritten")
    });
    assert_eq!(
        call(&state, "cut.status", &params).unwrap()["archive"],
        json!({"state":"failed","code":"verify_failed","detail":"read_back"})
    );
    assert_eq!(record(&dir, ID), None);
    assert!(!paths.published.exists());
}

#[tokio::test]
async fn restart_verifies_an_account_publication_at_its_original_epoch_and_rewrites_a_temp() {
    let _kdf_slot = test_support::kdf();
    let (dir, state) = setup();
    let accounts = state.keystore.as_ref().unwrap();
    accounts.enroll_for_test();
    let account_id = [0xaa; 16];
    accounts.mark_cloud_account(account_id).unwrap();
    let old_epoch = accounts.load().unwrap().unwrap().write_key().unwrap().0;
    let new_epoch = old_epoch + 1;

    let store = state.store.as_ref().unwrap();
    let item = super::super::tests::append(store, "reserved:prefrontal", BYTES);
    let other_item = super::super::tests::append_to(store, OTHER, "reserved:prefrontal", BYTES);
    call(&state, "cut.seal", &request(ID, &[item], None)).unwrap();
    let mut other_request = request(OTHER, &[other_item], None);
    other_request["archive"]["label"]["name"] = json!("Name at admission");
    call(&state, "cut.seal", &other_request).unwrap();
    let original_times = [ID, OTHER].map(|id| store.archive_job(id).unwrap().unwrap().created_at);
    interrupt_after_link(&state, &dir, ID);
    let paths = Paths::new(&dir.0, ID);
    let other = Paths::new(&dir.0, OTHER);
    let published = fs::read(&paths.published).unwrap();
    let attempt = Attempt::start(
        &state,
        store,
        &dir.0,
        Work::Write(OTHER),
        WriteHooks::new(
            |_: &File| Err(io::Error::other("stopped before publish")),
            |_: &Path| panic!("the writer stopped before publication"),
        ),
    )
    .unwrap()
    .unwrap();
    assert!(matches!(attempt.result, Err(Failure::Verify("fsync"))));
    let before_restart = fs::read(&other.temp).unwrap();

    accounts
        .update_after_rotation(
            new_epoch,
            [0x43; 32],
            [0x21; 32],
            vec![],
            [0x22; 32],
            2,
            vec![],
        )
        .unwrap();
    drop(state);
    let (_, state) = test_support::ceremony_test_state_at(dir.0.clone());
    let store = state.store.as_ref().unwrap();
    recover_startup(&state, store, &dir.0).unwrap();
    assert!(!other.temp.exists());
    assert!(!other.published.exists());
    assert_eq!(fs::read(&paths.published).unwrap(), published);
    run_next_recovery(&state, &dir, |_| {
        panic!("a linked file must not be rewritten")
    });
    run_next_recovery(&state, &dir, File::sync_all);

    assert_eq!(fs::read(&paths.published).unwrap(), published);
    for (id, created_at, epoch, master_key, expected_label) in [
        (ID, original_times[0], old_epoch, [0x42; 32], label()),
        (
            OTHER,
            original_times[1],
            new_epoch,
            [0x43; 32],
            other_request["archive"]["label"].clone(),
        ),
    ] {
        assert_eq!(
            store.archive_job(id).unwrap().unwrap().state,
            ArchiveJobState::Written
        );
        assert_eq!(record(&dir, id).unwrap().2, Some(id));
        assert_no_sealed_key(&dir, id);
        let reader = ArchiveReader::read_header(
            File::open(Paths::new(&dir.0, id).published).unwrap(),
            Some(id),
        )
        .unwrap();
        assert_eq!(reader.header().created_at, created_at);
        assert_eq!(
            reader.header().protection,
            Protection::AccountKeys { account_id, epoch }
        );
        let mut opened = reader
            .open(OpenKey::AccountKeys(Some(AccountKey {
                account_id,
                epoch,
                master_key: &master_key,
            })))
            .unwrap();
        opened.verify_all().unwrap();
        assert_eq!(json!(opened.manifest().label), expected_label);
        let mut plaintext = Vec::new();
        opened
            .open_stream(0, |bytes| plaintext.extend_from_slice(bytes))
            .unwrap();
        assert_eq!(plaintext, BYTES);
    }

    let rewritten = fs::read(other.published).unwrap();
    let mut cursor = io::Cursor::new(&rewritten);
    ArchiveReader::read_header(&mut cursor, Some(OTHER)).unwrap();
    let header_len = cursor.position() as usize;
    // The 24-byte wrapping nonce precedes the 48-byte wrapped key and 32-byte digest.
    let nonce_end = header_len - 48 - 32;
    let nonce = nonce_end - 24..nonce_end;
    assert_ne!(before_restart[nonce.clone()], rewritten[nonce]);

    // Frames bind to the same archive ID and object index. Old frames under
    // the new header would authenticate if the content key had been reused.
    let mixed = [&rewritten[..header_len], &before_restart[header_len..]].concat();
    let reader = ArchiveReader::read_header(io::Cursor::new(mixed), Some(OTHER)).unwrap();
    assert_eq!(
        reader
            .open(OpenKey::AccountKeys(Some(AccountKey {
                account_id,
                epoch: new_epoch,
                master_key: &[0x43; 32],
            })))
            .err(),
        Some(archive_file::OpenError::Damaged)
    );
}

#[tokio::test]
async fn restart_fails_password_writes_and_sweeps_a_file_left_after_abort() {
    const CHILD_DIR: &str = "ENGRAM_TEST_ARCHIVE_CRASH_DIR";
    const PARKED: &str = "archive-writer-parked";
    let aborted = [0x75; 16];
    if let Some(path) = std::env::var_os(CHILD_DIR) {
        let (path, state) = test_support::ceremony_test_state_at(path.into());
        let dir = std::mem::ManuallyDrop::new(TestDirectory(path));
        let store = state.store.as_ref().unwrap();
        let item = super::super::tests::append(store, "reserved:prefrontal", BYTES);
        for (id, items) in [(ID, &[][..]), (OTHER, &[item][..]), (aborted, &[][..])] {
            let ticket = issue(&state, Purpose::Archive);
            call(&state, "cut.seal", &request(id, items, Some(&ticket))).unwrap();
        }
        interrupt_after_link(&state, &dir, ID);
        run_once(&state, &dir, aborted, File::sync_all, |_| {});
        {
            // Commit the abort without unlinking, as if the process died
            // immediately after the abort transaction.
            let lock = state.hub_cuts.archive_locks.for_id(aborted);
            let _guard = lock.lock().unwrap();
            source_row(store.abort_archive_source(aborted).unwrap()).unwrap();
        }
        let mut hooks = WriteHooks::new(File::sync_all, |_: &Path| {});
        hooks.before_stream_frame = || {
            let path = PathBuf::from(std::env::var_os(CHILD_DIR).unwrap());
            fs::write(path.join(PARKED), b"").unwrap();
            loop {
                std::thread::park();
            }
        };
        let _ = Attempt::start(&state, store, &dir.0, Work::Write(OTHER), hooks).unwrap();
        panic!("the writer should have been killed while writing a stream");
    }

    let (dir, state) = setup();
    let imported = [0x76; 16];
    import_fixture(&dir, imported);
    let imported_record = record(&dir, imported).unwrap();
    let import_part = dir.0.join("archives/.imports/upload.part");
    fs::create_dir_all(import_part.parent().unwrap()).unwrap();
    fs::write(&import_part, b"upload in progress").unwrap();
    let import_temp = import_part.with_extension("tmp");
    fs::write(&import_temp, b"not an archive writer temp").unwrap();

    drop(state);
    let test = concat!(
        module_path!(),
        "::restart_fails_password_writes_and_sweeps_a_file_left_after_abort"
    );
    let mut child = std::process::Command::new(std::env::current_exe().unwrap())
        .env_clear()
        .args(["--exact", test.split_once("::").unwrap().1])
        .env(CHILD_DIR, &dir.0)
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    let parked = loop {
        if dir.0.join(PARKED).exists() {
            break true;
        }
        if std::time::Instant::now() >= deadline || child.try_wait().unwrap().is_some() {
            break false;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    };
    let kill = child.kill();
    let result = child.wait().unwrap();
    assert!(parked, "child did not reach the streaming write: {result}");
    kill.unwrap();
    assert!(!result.success());
    assert!(Paths::new(&dir.0, ID).published.exists());
    let partial = Paths::new(&dir.0, OTHER);
    assert!(fs::metadata(&partial.temp).unwrap().len() > 0);
    assert!(!partial.published.exists());
    assert!(Paths::new(&dir.0, aborted).published.exists());
    assert_eq!(record(&dir, aborted), None);

    let (_, state) = test_support::ceremony_test_state_at(dir.0.clone());
    let store = state.store.as_ref().unwrap();
    recover_startup(&state, store, &dir.0).unwrap();
    assert!(state
        .hub_cuts
        .archive_writer
        .ready
        .lock()
        .unwrap()
        .is_empty());
    for id in [ID, OTHER] {
        let params = json!({"cutId":crate::hex16(&id)});
        assert_eq!(
            call(&state, "cut.status", &params).unwrap()["archive"],
            json!({"state":"failed","code":"interrupted"})
        );
        assert_eq!(record(&dir, id), None);
        assert_no_sealed_key(&dir, id);
        let paths = Paths::new(&dir.0, id);
        assert!(!paths.temp.exists());
        assert!(!paths.published.exists());
    }
    assert!(!Paths::new(&dir.0, aborted).published.exists());
    assert_eq!(record(&dir, imported).unwrap(), imported_record);
    assert_eq!(
        fs::read(Paths::new(&dir.0, imported).published).unwrap(),
        b"imported file"
    );
    assert_eq!(fs::read(import_part).unwrap(), b"upload in progress");
    assert_eq!(
        fs::read(import_temp).unwrap(),
        b"not an archive writer temp"
    );
}

#[tokio::test]
async fn restart_without_the_admitting_backup_account_neither_recovers_nor_rewrites() {
    let _kdf_slot = test_support::kdf();
    let admitting_account = [0xaa; 16];
    for changed_account in [false, true] {
        let (dir, state) = setup();
        let accounts = state.keystore.as_ref().unwrap();
        accounts.enroll_for_test();
        accounts.mark_cloud_account(admitting_account).unwrap();
        call(&state, "cut.seal", &request(ID, &[], None)).unwrap();
        call(&state, "cut.seal", &request(OTHER, &[], None)).unwrap();
        interrupt_after_link(&state, &dir, ID);
        drop(state);
        fs::remove_file(dir.0.join("keystore.json")).unwrap();

        let (_, state) = test_support::ceremony_test_state_at(dir.0.clone());
        if changed_account {
            state.enroll(&json!({"localOnly":true})).unwrap();
            let account = state.enrollment_checked().unwrap().unwrap().account_id;
            assert_ne!(account, admitting_account);
            state
                .keystore
                .as_ref()
                .unwrap()
                .mark_cloud_account(account)
                .unwrap();
        }
        let store = state.store.as_ref().unwrap();
        recover_startup(&state, store, &dir.0).unwrap();
        for id in [ID, OTHER] {
            run_next_recovery(&state, &dir, |_| {
                panic!("a missing or different account must not write a file")
            });
            assert_eq!(
                call(&state, "cut.status", &request(id, &[], None)).unwrap()["archive"],
                json!({"state":"failed","code":"interrupted","detail":"account"})
            );
            assert_eq!(store.archive_id_owner(id).unwrap(), None);
            let paths = Paths::new(&dir.0, id);
            assert!(!paths.published.exists());
            assert!(!paths.temp.exists());
        }
    }
}

/// The computer restarts while two archives are being written, one of them
/// already complete on disk, and the vault that holds the keys starts later.
#[tokio::test(start_paused = true)]
async fn a_restart_before_the_vault_answers_loses_no_archive() {
    let _kdf_slot = test_support::kdf();
    let (dir, state) = setup();
    let accounts = state.keystore.as_ref().unwrap();
    accounts.enroll_for_test();
    accounts.mark_cloud_account([0xaa; 16]).unwrap();
    call(&state, "cut.seal", &request(ID, &[], None)).unwrap();
    call(&state, "cut.seal", &request(OTHER, &[], None)).unwrap();
    interrupt_after_link(&state, &dir, ID);
    drop(state);
    let complete = Paths::new(&dir.0, ID).published;
    let bytes = fs::read(&complete).unwrap();

    let (_, state) = test_support::ceremony_test_state_at(dir.0.clone());
    let accounts = state.keystore.as_ref().unwrap();
    accounts.simulate_vault_outage();
    recover_startup(&state, state.store.as_ref().unwrap(), &dir.0).unwrap();
    let state = Arc::new(state);
    let writer = {
        let (state, path) = (Arc::clone(&state), dir.0.clone());
        tokio::spawn(async move { run(&state, &path).await })
    };
    let archive =
        |id| call(&state, "cut.status", &request(id, &[], None)).unwrap()["archive"].take();
    tokio::time::sleep(super::super::Duration::from_secs(1200)).await;
    for id in [ID, OTHER] {
        assert_eq!(archive(id), json!({"state":"writing"}));
    }
    assert_eq!(fs::read(&complete).unwrap(), bytes);
    assert_eq!(state.hub_cuts.archive_writer.attempts(), 2 * 12);

    state.keystore.as_ref().unwrap().end_vault_outage();
    tokio::time::sleep(super::super::Duration::from_secs(600)).await;
    for id in [ID, OTHER] {
        assert_eq!(archive(id), json!({"state":"written"}));
    }
    assert_eq!(fs::read(&complete).unwrap(), bytes);
    writer.abort();
}

/// Waiting can't bring these keys back, so the archive says so at once.
#[test]
fn missing_or_conflicting_keys_still_fail_an_archive() {
    let _kdf_slot = test_support::kdf();
    for conflict in [false, true] {
        let (dir, state) = setup();
        let accounts = state.keystore.as_ref().unwrap();
        accounts.enroll_for_test();
        accounts.mark_cloud_account([0xaa; 16]).unwrap();
        let params = request(ID, &[], None);
        call(&state, "cut.seal", &params).unwrap();
        interrupt_after_link(&state, &dir, ID);
        drop(state);

        let (_, state) = test_support::ceremony_test_state_at(dir.0.clone());
        let accounts = state.keystore.as_ref().unwrap();
        recover_startup(&state, state.store.as_ref().unwrap(), &dir.0).unwrap();
        accounts.forget_cached_keys();
        let vault = accounts.test_vault();
        if conflict {
            vault.set_item("keys", 9, b"not a keys item".to_vec());
        } else {
            vault.remove_item("keys");
        }
        run_next_recovery(&state, &dir, |_| panic!("no file can be written"));
        assert_eq!(
            call(&state, "cut.status", &params).unwrap()["archive"],
            json!({"state":"failed","code":"verify_failed","detail":"read_back"})
        );
        assert!(!Paths::new(&dir.0, ID).published.exists());
    }
}

/// The stream's early history is only in the cloud, and the cloud can't be
/// read: here the vault that holds its key is down.
#[tokio::test(start_paused = true)]
async fn an_archive_whose_history_cannot_be_read_waits_longer_after_each_try() {
    let _kdf_slot = test_support::kdf();
    let (dir, state) = setup();
    let state = Arc::new(state);
    let store = state.store.as_ref().unwrap();
    let blocked = super::super::tests::append(store, "reserved:prefrontal", BYTES);
    let session = blocked.session_ref;
    let ticket = issue(&state, Purpose::Archive);
    let wanted = request(ID, &[blocked], Some(&ticket));
    call(&state, "cut.seal", &wanted).unwrap();
    // The record was uploaded and then removed from this computer. The
    // watermark says that the cloud holds it.
    let sql = Connection::open(dir.0.join("store.db")).unwrap();
    sql.execute(
        &format!(
            "DELETE FROM {records}",
            records = engram_store::test_history_tables().records
        ),
        [],
    )
    .unwrap();
    sql.execute(
        "INSERT INTO writer_fold_watermarks(session_ref,covered_through,retention_floor,completed_token_seq,completed_header_hash)
         VALUES(?1,2,2,1,?2)",
        params![session, [0u8; 32]],
    )
    .unwrap();
    drop(sql);
    let accounts = state.keystore.as_ref().unwrap();
    accounts.enroll_for_test();
    accounts.mark_cloud_account([0xaa; 16]).unwrap();
    accounts.simulate_vault_outage();

    let writer = {
        let (state, path) = (Arc::clone(&state), dir.0.clone());
        tokio::spawn(async move { run(&state, &path).await })
    };
    let attempts = |state: &EngramState| state.hub_cuts.archive_writer.attempts();
    // Tries after 0, 1, 3, 7, 15, 31, 63, 127, 255 and 511 seconds, then every
    // five minutes: 811 and 1111.
    tokio::time::sleep(super::super::Duration::from_secs(1200)).await;
    assert_eq!(attempts(&state), 12);
    assert_eq!(
        call(&state, "cut.status", &wanted).unwrap()["archive"]["state"],
        "writing"
    );

    // Another archive does not wait for the blocked one. A normal request
    // needs the vault, which is down, so this one is sealed in the store.
    let ticket = issue(&state, Purpose::Archive);
    let ticket_fingerprint = tickets::fingerprint(ticket.as_str().unwrap()).unwrap();
    let sealed = ArchiveSealRequest {
        protection: ArchiveSealProtection::Password { ticket_fingerprint },
        label_json: &label().to_string(),
        created_at: 1,
        owner: None,
    };
    state
        .archive_tickets
        .admit(ticket_fingerprint, Purpose::Archive, OTHER, |_| {
            store
                .seal_archive_session_cut(OTHER, &[], ARCHIVE_NO_SENDING_BOX, &sealed)
                .map(drop)
                .map_err(|_| Refusal::Unavailable)
        })
        .unwrap();
    state.hub_cuts.archive_writer.enqueue(Work::Write(OTHER));
    tokio::time::sleep(super::super::Duration::from_secs(1)).await;
    assert_eq!(status(store, OTHER).unwrap()["archive"]["state"], "written");
    assert_eq!(attempts(&state), 13);

    // Asking for the blocked one again tries it at once.
    call(&state, "cut.seal", &wanted).unwrap();
    tokio::time::sleep(super::super::Duration::from_millis(500)).await;
    assert_eq!(attempts(&state), 14);

    // An abort takes effect at once, and the delay is forgotten with it.
    call(&state, "cut.abort", &wanted).unwrap();
    assert_eq!(
        call(&state, "cut.status", &wanted).unwrap()["state"],
        "aborted"
    );
    tokio::time::sleep(super::super::Duration::from_secs(3600)).await;
    assert_eq!(attempts(&state), 15, "one last look finds nothing to write");
    writer.abort();
}

#[test]
fn an_archive_ends_only_when_the_cloud_refuses_this_computer_for_good() {
    use super::super::tests::{
        ended_backup::long_conversation,
        refused_sign_in::{computer, say, FOR_GOOD, FOR_NOW},
    };
    let _kdf_slot = test_support::kdf();
    for (answer, sentence, removed) in FOR_GOOD {
        let (dir, state, cloud) = computer(FOR_NOW[0]);
        let store = state.store.as_ref().unwrap();
        let wanted = request(ID, &[long_conversation(store)], None);
        call(&state, "cut.seal", &wanted).unwrap();
        for unavailable in FOR_NOW {
            say(&cloud, unavailable);
            run_once(&state, &dir, ID, flush_writer, |_| {});
            assert_eq!(
                status(store, ID).unwrap()["archive"],
                json!({"state":"writing"}),
                "{unavailable:?}"
            );
        }

        say(&cloud, answer);
        run_once(&state, &dir, ID, flush_writer, |_| {});
        let mut archive = status(store, ID).unwrap()["archive"].take();
        let message = archive["message"].take();
        assert!(message.as_str().unwrap().contains(sentence), "{message}");
        let mut expected = json!({"state":"failed","code":"cut_history_lost","message":null});
        if removed {
            expected["detail"] = json!("not in the backup");
        }
        assert_eq!(archive, expected, "{answer:?}");
        assert!(!Paths::new(&dir.0, ID).temp.exists());
        assert!(!Paths::new(&dir.0, ID).published.exists());
    }
}

#[test]
fn a_removed_computer_archives_a_conversation_that_is_complete_here() {
    use super::super::tests::{
        append,
        refused_sign_in::{computer, REMOVED},
    };
    let _kdf_slot = test_support::kdf();
    let (dir, state, cloud) = computer(REMOVED);
    let store = state.store.as_ref().unwrap();
    let item = append(store, "reserved:prefrontal", BYTES);
    call(&state, "cut.seal", &request(ID, &[item], None)).unwrap();
    run_once(&state, &dir, ID, flush_writer, |_| {});
    assert_eq!(
        status(store, ID).unwrap()["archive"],
        json!({"state":"written"})
    );
    assert!(cloud.state.lock().unwrap().requests.is_empty());
}

/// A leftover file that this user can't delete, as after a crash while a
/// scanner held it. The folder is writable again when this is dropped.
#[cfg(unix)]
struct Leftover {
    folder: PathBuf,
    file: PathBuf,
}

#[cfg(unix)]
impl Leftover {
    fn new(data_dir: &Path) -> Self {
        let folder = data_dir.join("archives/.tmp");
        fs::create_dir_all(&folder).unwrap();
        let file = folder.join(format!("{}.tmp", crate::hex16(&OTHER)));
        fs::write(&file, b"left behind").unwrap();
        let leftover = Self { folder, file };
        leftover.set_mode(0o500);
        leftover
    }

    fn set_mode(&self, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&self.folder, fs::Permissions::from_mode(mode)).unwrap();
    }
}

#[cfg(unix)]
impl Drop for Leftover {
    fn drop(&mut self) {
        self.set_mode(0o700);
    }
}

#[cfg(unix)]
#[tokio::test]
async fn a_leftover_archive_file_does_not_stop_the_module_from_starting() {
    let _kdf_slot = test_support::kdf();
    let (dir, state) = setup();
    drop(state);
    let leftover = Leftover::new(&dir.0);
    let descriptor = test_support::ceremony_test_storage_descriptor(&dir.0);
    test_support::production_startup_result(&descriptor)
        .await
        .unwrap();
    assert!(leftover.file.exists());
}

#[cfg(unix)]
#[tokio::test(start_paused = true)]
async fn archives_wait_for_a_cleanup_that_is_retried_by_itself() {
    let _kdf_slot = test_support::kdf();
    let (dir, state) = setup();
    let accounts = state.keystore.as_ref().unwrap();
    accounts.enroll_for_test();
    accounts.mark_cloud_account([0xaa; 16]).unwrap();
    call(&state, "cut.seal", &request(ID, &[], None)).unwrap();
    drop(state);
    let leftover = Leftover::new(&dir.0);

    let (_, state) = test_support::ceremony_test_state_at(dir.0.clone());
    let state = Arc::new(state);
    clean_up_at_startup(&state, state.store.as_ref().unwrap(), &dir.0);
    let health = state.current_health_report();
    assert_eq!(
        health.metrics["backupProblem"]["code"],
        "backup_health_degraded"
    );
    assert_eq!(
        json!(health.causes),
        json!([{"code":"archive_cleanup_pending", "group":"wait"}])
    );
    let overview = crate::backup_app::overview_tests::render_health_problem(
        Some(health.metrics["backupProblem"].clone()),
        health.causes,
    );
    assert_eq!(
        overview["causes"],
        json!([{"code":"archive_cleanup_pending", "group":"wait"}])
    );
    let writer = {
        let (state, path) = (Arc::clone(&state), dir.0.clone());
        tokio::spawn(async move { run(&state, &path).await })
    };
    tokio::time::sleep(super::super::Duration::from_secs(60)).await;

    let new = [0x75; 16];
    let seal = request(new, &[], None);
    let restore = json!({
        "cutId": crate::hex16(&new), "archive": {"archiveId": crate::hex16(&ID)},
    });
    for (method, params) in [("cut.seal", &seal), ("cut.takeover", &restore)] {
        let refusal = call(&state, method, params).unwrap_err();
        assert_eq!(refusal["error"], "unavailable", "{method}");
    }
    for method in crate::archive::WAIT_FOR_CLEANUP {
        let refusal = if method == crate::archive::tickets::TICKET_OP {
            crate::archive::tickets::handle(Arc::clone(&state), json!({}), None)
                .await
                .map_err(|error| error.legacy)
        } else {
            crate::dispatch_management_op(&state, method, &json!({}))
        };
        assert_eq!(refusal.unwrap_err().0, "unavailable", "{method}");
    }
    crate::dispatch_management_op(&state, crate::archive::ops::LIST_OP, &json!({})).unwrap();
    let archive =
        || call(&state, "cut.status", &request(ID, &[], None)).unwrap()["archive"]["state"].take();
    assert_eq!(archive(), "writing");
    state.refresh_health_cache();
    let (_, detail, _) = state.health_report();
    assert!(detail.contains(CLEANUP_SENTENCE), "{detail}");
    assert!(!detail.contains(&dir.0.display().to_string()), "{detail}");

    leftover.set_mode(0o700);
    tokio::time::sleep(super::super::Duration::from_secs(300)).await;
    assert!(!leftover.file.exists());
    assert_eq!(archive(), "written");
    call(&state, "cut.seal", &seal).unwrap();
    state.refresh_health_cache();
    let (_, detail, _) = state.health_report();
    assert!(!detail.contains(CLEANUP_SENTENCE));
    writer.abort();
}

#[test]
fn an_archive_says_why_the_history_is_gone() {
    use crate::hub_cut_jobs::UploadStop;
    use engram_store::hub_cuts::HubSourceReadError as Error;
    let outcome = |failure: Failure| failure.outcome().0;
    for (error, code) in [
        (Error::Gone, "cut_range_not_local"),
        (Error::Lost, "cut_history_lost"),
    ] {
        let missing = UploadStop::failed(code, "manifest", "no range");
        assert_eq!(outcome(Failure::index(missing)), code);
        assert_eq!(outcome(Failure::io("write")(io::Error::other(error))), code);
    }
    assert_eq!(
        Failure::io("write")(io::Error::other(Error::Removed)).outcome(),
        ("cut_history_lost", Some("not in the backup"))
    );
    let other = UploadStop::failed("cut_digest_mismatch", "manifest", "other");
    assert_eq!(outcome(Failure::index(other)), "verify_failed");
}
