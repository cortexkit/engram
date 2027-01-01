use super::*;
use crate::archive::tickets::{Purpose, TicketKey};
use crate::session::TestDirectory;
use crate::test_support::{
    ceremony_test_state, desktop_management_bind_frame, kdf, management_bind_frame,
};
use crate::{handle_frame, Flags, Frame, FrameType, Priority};
use engram_core::archive_file::{
    write_archive, AccountKey, ArchiveManifest, PasswordParams, SealProtection,
};
use engram_core::hub_cut::{ManifestItem, Midstate};
use engram_core::session_index::RunningSha256;
use engram_store::archives::{
    ArchiveRestoreLink, ArchiveSealProtection, ArchiveSealRequest, ARCHIVE_NO_SENDING_BOX,
};
use rusqlite::{params, Connection};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use subc_protocol::session::OperatorConfirmReply;
use tokio::sync::mpsc;

const ARCHIVE: Id = [0x12; 16];
const PASSWORD_PARAMS: PasswordParams = PasswordParams {
    salt: [0x35; 16],
    argon: engram_core::wrapper::ArgonParams {
        m_kib: 256 * 1024,
        t: 3,
        p: 1,
    },
};
const WRAP_KEY: [u8; 32] = [0x36; 32];

fn fixture() -> (TestDirectory, Arc<EngramState>) {
    let (path, mut state) = ceremony_test_state();
    state.operator = crate::operator_confirm::Connection::new(&["operator.confirm".into()]);
    fs::create_dir(path.join("archives")).unwrap();
    (TestDirectory(path), Arc::new(state))
}

fn label() -> Value {
    json!({
        "agentId": "agent-1", "name": "Casey", "computerName": "Desk",
        "participants": [{"module": "prefrontal", "format": "prefrontal-agent/1"}],
    })
}

fn archive_bytes(
    id: Id,
    created_at: u64,
    protection: SealProtection<'_>,
    payload: &[u8],
) -> Vec<u8> {
    let len = payload.len() as u64;
    let item = ManifestItem {
        digest: Sha256::digest(payload).into(),
        end_offset: len,
        floor: 0,
        index: 0,
        midstate: Midstate {
            chaining: RunningSha256::new().chaining_value(),
            tail: vec![],
        },
        plain_length: len,
        records: vec![(1, len)],
        seq_head: 1,
        session_ref: [1; 16],
        stream: "reserved:prefrontal".into(),
    };
    let items = if payload.is_empty() {
        vec![]
    } else {
        vec![item]
    };
    let manifest = ArchiveManifest::new(id, items, serde_json::from_value(label()).unwrap());
    let mut bytes = vec![];
    write_archive(&mut bytes, &manifest, created_at, protection, |_, range| {
        Ok(payload[range.start as usize..range.end as usize].to_vec())
    })
    .unwrap();
    bytes
}

fn password_archive(id: Id, created_at: u64, payload: &[u8]) -> Vec<u8> {
    archive_bytes(
        id,
        created_at,
        SealProtection::Password {
            params: PASSWORD_PARAMS,
            wrap_key: &WRAP_KEY,
        },
        payload,
    )
}

fn seed_import(
    dir: &TestDirectory,
    id: Id,
    created_at: u64,
    protection: &str,
    spent: bool,
    bytes: &[u8],
) -> PathBuf {
    let path = cleanup::Paths::new(&dir.0, id).published;
    fs::write(&path, bytes).unwrap();
    let sha256: [u8; 32] = Sha256::digest(bytes).into();
    Connection::open(dir.0.join("store.db"))
        .unwrap()
        .execute(
            "INSERT INTO session_archive_records (archive_id,size,sha256,created_at,protection,spent) VALUES (?1,?2,?3,?4,?5,?6)",
            params![id, bytes.len() as i64, sha256, created_at as i64, protection, spent],
        )
        .unwrap();
    path
}

async fn bind(state: &Arc<EngramState>, frame: Frame) {
    let (tx, mut rx) = mpsc::channel(2);
    handle_frame(frame, &tx, state).await.unwrap();
    assert_eq!(rx.recv().await.unwrap().header.ty, FrameType::Response);
}

async fn start_call(
    state: &Arc<EngramState>,
    method: &str,
    params: Value,
) -> (mpsc::Sender<Frame>, mpsc::Receiver<Frame>) {
    let (tx, rx) = mpsc::channel(2);
    let request = Frame::build(
        FrameType::Request,
        Flags::new(false, Priority::Interactive, false),
        9,
        3,
        43,
        serde_json::to_vec(&json!({"method": method, "params": params})).unwrap(),
    )
    .unwrap();
    handle_frame(request, &tx, state).await.unwrap();
    (tx, rx)
}

async fn next_frame(rx: &mut mpsc::Receiver<Frame>) -> Frame {
    tokio::time::timeout(Duration::from_secs(8), rx.recv())
        .await
        .expect("expected an archive management frame")
        .unwrap()
}

async fn approve_delete(state: &Arc<EngramState>, tx: &mpsc::Sender<Frame>, prompt: Frame) {
    assert_eq!(prompt.header.ty, FrameType::Request);
    assert_eq!((prompt.header.channel, prompt.header.epoch), (0, 0));
    let question: Value = serde_json::from_slice(&prompt.body).unwrap();
    assert_eq!(question["op"], "operator.confirm");
    let reply = Frame::build(
        FrameType::Response,
        crate::control_flags(),
        0,
        0,
        prompt.header.corr,
        serde_json::to_vec(&OperatorConfirmReply::confirmed()).unwrap(),
    )
    .unwrap();
    handle_frame(reply, tx, state).await.unwrap();
}

async fn call(state: &Arc<EngramState>, method: &str, params: Value) -> (FrameType, Value) {
    let (tx, mut rx) = start_call(state, method, params).await;
    let mut reply = next_frame(&mut rx).await;
    if reply.header.ty == FrameType::Request {
        assert_eq!(method, DELETE_OP);
        approve_delete(state, &tx, reply).await;
        reply = next_frame(&mut rx).await;
    }
    route_reply(reply)
}

fn route_reply(reply: Frame) -> (FrameType, Value) {
    assert_eq!(
        (reply.header.channel, reply.header.epoch, reply.header.corr),
        (9, 3, 43)
    );
    (
        reply.header.ty,
        serde_json::from_slice(&reply.body).unwrap(),
    )
}

async fn result(state: &Arc<EngramState>, method: &str, params: Value) -> Value {
    let (ty, mut reply) = call(state, method, params).await;
    assert_eq!(ty, FrameType::Response, "{method}: {reply}");
    reply["result"].take()
}

async fn refusal(state: &Arc<EngramState>, method: &str, params: Value, code: &str) -> Value {
    let (ty, reply) = call(state, method, params).await;
    assert_eq!(ty, FrameType::Error, "{method}: {reply}");
    assert_eq!(reply["code"], code, "{method}: {reply}");
    reply
}

fn read_request(id: Id, offset: u64, length: u64) -> Value {
    json!({"archiveId": hex16(&id), "offset": offset, "length": length})
}

#[tokio::test]
async fn list_orders_records_and_applies_first_matching_lock_reason() {
    let (dir, state) = fixture();
    let account = [0xaa; 16];
    let (epoch, master_key) = {
        let _slot = kdf();
        let accounts = state.keystore.as_ref().unwrap();
        accounts.enroll_for_test();
        accounts.mark_cloud_account(account).unwrap();
        state.enrollment().unwrap().write_key().unwrap()
    };
    let account_file = |id, time, account_id, epoch| {
        archive_bytes(
            [id; 16],
            time,
            SealProtection::AccountKeys(AccountKey {
                account_id,
                epoch,
                master_key: &master_key,
            }),
            b"conversation bytes",
        )
    };
    let good = account_file(1, 20, account, epoch);
    seed_import(&dir, [1; 16], 20, "account_keys", true, &good);
    seed_import(
        &dir,
        [2; 16],
        40,
        "account_keys",
        false,
        &account_file(2, 40, [0xbb; 16], epoch),
    );
    seed_import(
        &dir,
        [3; 16],
        20,
        "account_keys",
        false,
        &account_file(3, 20, account, epoch + 1),
    );
    seed_import(
        &dir,
        [4; 16],
        40,
        "password",
        false,
        &password_archive([4; 16], 40, b""),
    );
    state.archive_tickets.issue_for_test(
        Purpose::Restore([4; 16]),
        TicketKey {
            params: PASSWORD_PARAMS,
            wrap_key: zeroize::Zeroizing::new(WRAP_KEY),
        },
    );

    let mut bad_header = password_archive([5; 16], 30, b"");
    bad_header[0] ^= 1;
    seed_import(&dir, [5; 16], 30, "password", false, &bad_header);
    let wrong_size = seed_import(
        &dir,
        [6; 16],
        30,
        "password",
        false,
        &password_archive([6; 16], 30, b""),
    );
    let wrong_size = fs::OpenOptions::new().write(true).open(wrong_size).unwrap();
    wrong_size
        .set_len(wrong_size.metadata().unwrap().len() + 1)
        .unwrap();
    let missing = seed_import(
        &dir,
        [7; 16],
        50,
        "password",
        false,
        &password_archive([7; 16], 50, b""),
    );
    fs::remove_file(missing).unwrap();
    let framed = account_file(8, 50, account, epoch);
    let framed_path = seed_import(&dir, [8; 16], 50, "account_keys", false, &framed);
    let mut damaged_stream = framed;
    *damaged_stream.last_mut().unwrap() ^= 1;
    fs::write(framed_path, damaged_stream).unwrap();
    seed_import(&dir, [9; 16], 10, "account_keys", false, &good);

    bind(&state, desktop_management_bind_frame()).await;
    let reply = result(&state, "archive.list", json!({})).await;
    assert_eq!(reply["protection"], "account_keys");
    let rows = reply["archives"].as_array().unwrap();
    let expected = [
        (7, Some("damaged")),
        (8, None),
        (2, Some("account")),
        (4, Some("password")),
        (5, Some("damaged")),
        (6, Some("damaged")),
        (1, None),
        (3, Some("account")),
        (9, Some("damaged")),
    ];
    assert_eq!(rows.len(), expected.len());
    for (row, (id, reason)) in rows.iter().zip(expected) {
        assert_eq!(row["archiveId"], hex16(&[id; 16]));
        assert_eq!(row["locked"], reason.is_some(), "archive {id}");
        assert_eq!(
            row.get("reason").and_then(Value::as_str),
            reason,
            "archive {id}"
        );
        if reason.is_none() {
            assert_eq!(row["label"], label());
        } else {
            assert!(row.get("label").is_none());
        }
    }
    assert_eq!(
        rows[6],
        json!({
            "archiveId": hex16(&[1; 16]), "createdAt": 20, "size": good.len(),
            "protection": "account_keys", "spent": true, "locked": false, "label": label(),
        })
    );
}

#[tokio::test]
async fn list_without_cloud_backup_advertises_password_and_cannot_open_an_account_file() {
    let (dir, state) = fixture();
    let account = SealProtection::AccountKeys(AccountKey {
        account_id: [0xcc; 16],
        epoch: 1,
        master_key: &[0xdd; 32],
    });
    let bytes = archive_bytes(ARCHIVE, 1, account, b"");
    seed_import(&dir, ARCHIVE, 1, "account_keys", false, &bytes);
    bind(&state, desktop_management_bind_frame()).await;
    assert_eq!(
        result(&state, "archive.list", json!({})).await,
        json!({
            "protection": "password", "archives": [{
                "archiveId": hex16(&ARCHIVE), "createdAt": 1, "size": bytes.len(),
                "protection": "account_keys", "spent": false, "locked": true,
                "reason": "protection_unavailable",
            }],
        })
    );
}

/// The keys of setups that were set aside go on opening their files, without a
/// setup and beside a new one of the same account.
#[tokio::test]
async fn list_opens_the_files_of_earlier_setups() {
    let _slot = kdf();
    let (dir, state) = fixture();
    let accounts = state.keystore.as_ref().unwrap();
    accounts.enroll_for_test();
    accounts.mark_cloud_account([0xaa; 16]).unwrap();
    let old = accounts.load().unwrap().unwrap();
    let file = |id: u8, master_key: &[u8; 32]| {
        let protection = SealProtection::AccountKeys(AccountKey {
            account_id: [0xaa; 16],
            epoch: 0,
            master_key,
        });
        let bytes = archive_bytes([id; 16], id.into(), protection, b"");
        seed_import(&dir, [id; 16], id.into(), "account_keys", false, &bytes);
    };
    let next = keystore_with([0x99; 16], [0x98; 32], &old);
    file(1, &old.bmks[0].1);
    file(2, &next.bmks[0].1);
    file(3, &[0x97; 32]);
    bind(&state, desktop_management_bind_frame()).await;
    let reasons = || async {
        let reply = result(&state, "archive.list", json!({})).await;
        let rows = reply["archives"].as_array().unwrap().iter();
        let mut rows: Vec<_> = rows
            .map(|row| {
                assert_eq!(row["locked"], row.get("label").is_none());
                (
                    row["createdAt"].as_u64(),
                    row["reason"].as_str().map(str::to_owned),
                )
            })
            .collect();
        rows.sort();
        rows.into_iter()
            .map(|(_, reason)| reason.unwrap_or_default())
            .collect::<Vec<_>>()
    };
    assert_eq!(reasons().await, ["", "damaged", "damaged"]);
    accounts.mark_cloud_purged().unwrap();
    state.set_old_setup_aside().unwrap();
    let locked = "protection_unavailable";
    assert_eq!(reasons().await, ["", locked, locked]);
    accounts.install(&next).unwrap();
    assert_eq!(reasons().await, ["", "", "damaged"]);
    // The current keys are read already. The vault with the earlier ones is off.
    accounts.test_vault().state().unreachable = Some(
        crate::keystore::vault::VaultError::Unavailable("injected: not running".into()),
    );
    assert_eq!(reasons().await, ["damaged", "", "damaged"]);
}

fn keystore_with(keyset_id: Id, bmk: [u8; 32], like: &Keystore) -> Keystore {
    let mut next = like.duplicate_for_setup();
    next.keyset_id = keyset_id;
    next.bmks[0].1 = bmk;
    next
}

#[tokio::test]
async fn the_old_archive_still_opens_after_setting_up_backup_in_the_new_account() {
    use crate::backup_join::ports::computers_test_transport::Computers;
    use crate::enrollment::account_change::tests::{apply, install, recording, NEW, OLD};

    let (dir, state) = fixture();
    install(&state, OLD);
    let keyset = state.enrollment().unwrap();
    let bmk = keyset.bmk_for_epoch(0).unwrap();
    let bytes = archive_bytes(
        ARCHIVE,
        1,
        SealProtection::AccountKeys(AccountKey {
            account_id: OLD,
            epoch: 0,
            master_key: &bmk,
        }),
        b"",
    );
    seed_import(&dir, ARCHIVE, 1, "account_keys", false, &bytes);
    bind(&state, desktop_management_bind_frame()).await;

    apply(&state, recording("in_another_account"));
    let other = Arc::clone(&state);
    tokio::task::spawn_blocking(move || {
        let computers = Computers::install();
        computers.answer(recording("in_another_account"));
        other.set_old_setup_aside_for(Some(NEW)).unwrap();
        assert_eq!(computers.calls(), 1);
        install(&other, NEW);
    })
    .await
    .unwrap();

    let reply = result(&state, "archive.list", json!({})).await;
    assert_eq!(reply["archives"][0]["locked"], false, "{reply}");
    assert_eq!(reply["archives"][0]["label"], label());
}

#[tokio::test]
async fn read_bounded_chunks_reassemble_to_the_record_hash() {
    const CHUNK: u64 = 1_048_576;
    let (dir, state) = fixture();
    let payload = vec![0x6a; CHUNK as usize + 11];
    let bytes = password_archive(ARCHIVE, 1, &payload);
    let size = bytes.len() as u64;
    assert!(size > CHUNK && size < 2 * CHUNK);
    seed_import(&dir, ARCHIVE, 1, "password", false, &bytes);
    bind(&state, desktop_management_bind_frame()).await;

    let first = result(&state, "archive.read", read_request(ARCHIVE, 0, CHUNK)).await;
    let second = result(&state, "archive.read", read_request(ARCHIVE, CHUNK, CHUNK)).await;
    let first_bytes =
        crate::enrollment::chain::hex_decode(first["bytes"].as_str().unwrap()).unwrap();
    let last_bytes =
        crate::enrollment::chain::hex_decode(second["bytes"].as_str().unwrap()).unwrap();
    assert_eq!(first_bytes.len() as u64, CHUNK);
    assert_eq!(last_bytes.len() as u64, size - CHUNK);
    let rebuilt = [first_bytes, last_bytes].concat();
    assert_eq!(rebuilt, bytes);
    let digest: [u8; 32] = Sha256::digest(&rebuilt).into();
    for reply in [first, second] {
        assert_eq!(reply["totalSize"], size);
        assert_eq!(reply["sha256"], hex32(&digest));
    }
    assert_eq!(
        result(&state, "archive.read", read_request(ARCHIVE, size, CHUNK)).await,
        json!({"bytes": "", "totalSize": size, "sha256": hex32(&digest)})
    );
    for params in [
        read_request(ARCHIVE, size + 1, 0),
        read_request(ARCHIVE, 0, CHUNK + 1),
    ] {
        refusal(&state, "archive.read", params, "invalid_request").await;
    }
    refusal(
        &state,
        "archive.read",
        read_request([0xff; 16], 0, CHUNK),
        "archive_not_found",
    )
    .await;
}

#[tokio::test]
async fn read_distinguishes_wrong_size_from_missing_file() {
    let (dir, state) = fixture();
    let bytes = password_archive(ARCHIVE, 1, b"");
    let path = seed_import(&dir, ARCHIVE, 1, "password", false, &bytes);
    bind(&state, desktop_management_bind_frame()).await;
    fs::write(&path, &bytes[..bytes.len() - 1]).unwrap();
    let reply = refusal(
        &state,
        "archive.read",
        read_request(ARCHIVE, 0, 1),
        "archive_unreadable",
    )
    .await;
    assert_eq!(
        reply["detail"],
        json!({"reason": "damaged", "causes":[{"code":"archive_unreadable","group":"other"}]})
    );
    fs::remove_file(path).unwrap();
    refusal(
        &state,
        "archive.read",
        read_request(ARCHIVE, 0, 1),
        "archive_not_found",
    )
    .await;
}

#[tokio::test]
async fn source_record_is_invisible_until_written_and_undeletable_until_release() {
    let (dir, state) = fixture();
    let store = state.store.as_ref().unwrap();
    let bytes = password_archive(ARCHIVE, 1, b"");
    let path = cleanup::Paths::new(&dir.0, ARCHIVE).published;
    store
        .seal_archive_session_cut(
            ARCHIVE,
            &[],
            ARCHIVE_NO_SENDING_BOX,
            &ArchiveSealRequest {
                protection: ArchiveSealProtection::Password {
                    ticket_fingerprint: [1; 32],
                },
                label_json: &label().to_string(),
                created_at: 1,
                owner: None,
            },
        )
        .unwrap();
    // The writer can link the file before verification creates the record.
    fs::write(&path, &bytes).unwrap();
    bind(&state, desktop_management_bind_frame()).await;
    let params = json!({"archiveId": hex16(&ARCHIVE)});
    assert_eq!(
        result(&state, "archive.list", json!({})).await["archives"],
        json!([])
    );
    refusal(
        &state,
        "archive.read",
        read_request(ARCHIVE, 0, 1),
        "archive_not_found",
    )
    .await;
    refusal(
        &state,
        "archive.delete",
        params.clone(),
        "archive_not_found",
    )
    .await;
    assert!(path.exists());

    assert!(store
        .finish_archive_write(ARCHIVE, bytes.len() as u64, Sha256::digest(&bytes).into())
        .unwrap());
    assert_eq!(
        result(&state, "archive.list", json!({})).await["archives"][0]["archiveId"],
        params["archiveId"]
    );
    refusal(&state, "archive.delete", params.clone(), "archive_in_use").await;
    assert!(path.exists());
    assert!(store.archive_record(ARCHIVE).unwrap().is_some());
    assert!(matches!(
        store.release_archive_source(ARCHIVE).unwrap(),
        engram_store::CutOutcome::Row(_)
    ));
    assert_eq!(
        result(&state, "archive.delete", params.clone()).await,
        json!({})
    );
    assert!(!path.exists());
    assert!(store.archive_record(ARCHIVE).unwrap().is_none());
    refusal(&state, "archive.delete", params, "archive_not_found").await;
}

#[tokio::test]
async fn delete_checks_every_live_restore_cut_and_does_not_remove_its_link() {
    let (dir, state) = fixture();
    let store = state.store.as_ref().unwrap();
    let path = seed_import(
        &dir,
        ARCHIVE,
        1,
        "password",
        false,
        &password_archive(ARCHIVE, 1, b""),
    );
    let link = ArchiveRestoreLink {
        archive_id: ARCHIVE,
        ticket_fingerprint: Some([0x83; 32]),
        agent_id: "agent-1".into(),
        participants_json: "[]".into(),
    };
    let importing = [0x21; 16];
    let accepted = [0x22; 16];
    bind(&state, desktop_management_bind_frame()).await;
    let params = json!({"archiveId": hex16(&ARCHIVE)});
    let (tx, mut rx) = start_call(&state, DELETE_OP, params.clone()).await;
    let prompt = next_frame(&mut rx).await;
    assert_eq!(prompt.header.ty, FrameType::Request);
    assert!(path.exists());
    assert!(store.archive_record(ARCHIVE).unwrap().is_some());
    assert!(state
        .hub_cuts
        .archive_locks
        .for_id(ARCHIVE)
        .try_lock()
        .is_ok());
    // A restore can start after the question is sent but before the operator answers.
    store
        .start_archive_restore(importing, [0x23; 16], &link, [0x24; 32])
        .unwrap();
    approve_delete(&state, &tx, prompt).await;
    let (ty, reply) = route_reply(next_frame(&mut rx).await);
    assert_eq!(ty, FrameType::Error, "{reply}");
    assert_eq!(reply["code"], "archive_in_use");
    store
        .start_archive_restore(accepted, [0x23; 16], &link, [0x24; 32])
        .unwrap();
    store.install_hub_manifest(accepted, &[], None).unwrap();
    store.accept_hub_takeover(accepted).unwrap();

    refusal(&state, "archive.delete", params.clone(), "archive_in_use").await;
    store.abort_hub_takeover(importing).unwrap();
    refusal(&state, "archive.delete", params.clone(), "archive_in_use").await;
    assert!(path.exists());
    assert!(store.archive_record(ARCHIVE).unwrap().is_some());
    store.release_hub_takeover(accepted).unwrap();
    assert_eq!(result(&state, "archive.delete", params).await, json!({}));
    assert!(!path.exists());
    assert!(store.archive_record(ARCHIVE).unwrap().is_none());
    for id in [accepted, importing] {
        assert_eq!(store.archive_restore_link(id).unwrap(), Some(link.clone()));
    }
    let error = store
        .start_archive_restore([0x25; 16], [0x23; 16], &link, [0x24; 32])
        .unwrap_err();
    assert!(matches!(error, EngramStoreError::Conflict(e) if e.reason == "archive_not_found"));
}

/// Windows refuses to delete a file that another program has open. A folder in its
/// place is refused by every system.
#[tokio::test]
async fn an_archive_whose_file_cannot_be_deleted_stays_and_can_be_deleted_later() {
    let (dir, state) = fixture();
    let bytes = password_archive(ARCHIVE, 1, b"");
    let path = seed_import(&dir, ARCHIVE, 1, "password", false, &bytes);
    fs::remove_file(&path).unwrap();
    fs::create_dir(&path).unwrap();
    bind(&state, desktop_management_bind_frame()).await;
    let params = json!({"archiveId": hex16(&ARCHIVE)});
    refusal(&state, "archive.delete", params.clone(), "internal_error").await;
    let store = state.store.as_ref().unwrap();
    assert!(store.archive_record(ARCHIVE).unwrap().is_some());

    // As after a crash between the two steps: the file is gone, its record isn't.
    fs::remove_dir(&path).unwrap();
    let listed = result(&state, "archive.list", json!({})).await;
    assert_eq!(listed["archives"][0]["reason"], "damaged");
    refusal(
        &state,
        "archive.read",
        read_request(ARCHIVE, 0, 1),
        "archive_not_found",
    )
    .await;
    assert_eq!(result(&state, "archive.delete", params).await, json!({}));
    let listed = result(&state, "archive.list", json!({})).await;
    assert_eq!(listed["archives"], json!([]));
}

/// The first deletion removes the file, but the folder can't be written to the disk.
/// After a power failure the file could be back, so its record has to stay until that
/// has worked, also if the file is already gone.
#[test]
fn an_archive_keeps_its_record_until_the_deletion_of_its_file_is_on_the_disk() {
    use engram_core::durability::set_test_barrier;
    let (dir, state) = fixture();
    let bytes = password_archive(ARCHIVE, 1, b"");
    let path = seed_import(&dir, ARCHIVE, 1, "password", false, &bytes);
    let params = json!({"archiveId": hex16(&ARCHIVE)});
    let record = || {
        let store = state.store.as_ref().unwrap();
        store.archive_record(ARCHIVE).unwrap()
    };
    set_test_barrier(Some(Box::new(|_| Err(io::Error::other("no disk")))));
    for _ in 0..2 {
        let refused = delete(&state, &params).map_err(|refusal| refusal.0);
        assert_eq!(refused, Err("internal_error".to_owned()));
        assert!(!path.exists());
        assert!(record().is_some());
    }
    set_test_barrier(None);
    delete(&state, &params).unwrap();
    assert!(record().is_none());

    // Without the whole folder there is nothing left that could come back.
    seed_import(&dir, ARCHIVE, 1, "password", false, &bytes);
    fs::remove_dir_all(dir.0.join("archives")).unwrap();
    delete(&state, &params).unwrap();
    assert!(record().is_none());
}

#[tokio::test]
async fn archive_operations_require_the_desktop_stamp() {
    use crate::archive::import;
    use crate::test_support::operator_app_bind_frame;

    let (dir, state) = fixture();
    let bytes = password_archive(ARCHIVE, 1, b"");
    let path = seed_import(&dir, ARCHIVE, 1, "password", false, &bytes);

    let upload_id = import::begin(&state, &json!({"callerKey":"existing", "size":1})).unwrap()
        ["uploadId"]
        .clone();
    let status_params = json!({"uploadId":upload_id});
    let before = import::status(&state, &status_params).unwrap();
    let requests = [
        (LIST_OP, json!({})),
        (READ_OP, read_request(ARCHIVE, 0, 1)),
        (DELETE_OP, json!({"archiveId":hex16(&ARCHIVE)})),
        (import::BEGIN_OP, json!({"callerKey":"new", "size":1})),
        (
            import::APPEND_OP,
            json!({"uploadId":upload_id, "offset":0, "bytes":"ff"}),
        ),
        (import::STATUS_OP, status_params.clone()),
        (
            import::COMMIT_OP,
            json!({"uploadId":upload_id, "sha256":"00".repeat(32)}),
        ),
        (
            crate::archive::tickets::TICKET_OP,
            json!({"purpose":"archive", "password":"test password"}),
        ),
    ];
    // Rebind the same slot so a new caller cannot inherit a previous stamp.
    bind(&state, desktop_management_bind_frame()).await;
    for frame in [
        management_bind_frame(json!({"kind":"direct"}), Value::Null),
        operator_app_bind_frame("other-app"),
    ] {
        bind(&state, frame).await;
        for (method, params) in &requests {
            let reply = refusal(&state, method, params.clone(), "operator_carrier_required").await;
            assert_eq!(
                reply["message"],
                "This app build is not trusted on this computer; trust it with `ck app trust`."
            );
        }
    }
    assert_eq!(fs::read(path).unwrap(), bytes);
    assert!(state
        .store
        .as_ref()
        .unwrap()
        .archive_record(ARCHIVE)
        .unwrap()
        .is_some());
    assert!(state
        .store
        .as_ref()
        .unwrap()
        .archive_upload_for_key("new")
        .unwrap()
        .is_none());
    assert_eq!(import::status(&state, &status_params).unwrap(), before);
}

#[tokio::test]
async fn archive_operations_refuse_a_relay_claim() {
    let (_dir, state) = fixture();
    bind(
        &state,
        management_bind_frame(
            json!({"kind": "reserved", "module_id": "callosum"}),
            Value::Null,
        ),
    )
    .await;
    for method in ["archive.list", "archive.read", "archive.delete"] {
        refusal(&state, method, json!({}), "caller_forbidden").await;
    }
}
