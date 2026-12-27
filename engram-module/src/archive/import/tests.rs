use super::*;

use crate::enrollment::chain::{hex32, hex_bytes};
use crate::session::TestDirectory;
use crate::test_support::{
    ceremony_test_state, ceremony_test_state_at, desktop_management_bind_frame,
};
use crate::{handle_frame, Flags, Frame, FrameType, Priority};
use engram_core::archive_file::{write_archive, AccountKey, ArchiveManifest, SealProtection};
use engram_core::hub_cut::{ManifestItem, Midstate};
use engram_core::session_index::RunningSha256;
use rusqlite::{params, Connection};
use tokio::sync::mpsc;

const ARCHIVE: Id = [0x51; 16];

fn fixture() -> (TestDirectory, EngramState) {
    let (path, state) = ceremony_test_state();
    (TestDirectory(path), state)
}

fn archive_bytes(id: Id, created_at: u64) -> Vec<u8> {
    let payload = b"archived bytes";
    let end = payload.len() as u64;
    let manifest = ArchiveManifest::new(
        id,
        vec![ManifestItem {
            digest: Sha256::digest(payload).into(),
            end_offset: end,
            floor: 0,
            index: 0,
            midstate: Midstate {
                chaining: RunningSha256::new().chaining_value(),
                tail: Vec::new(),
            },
            plain_length: end,
            records: vec![(1, end)],
            seq_head: 1,
            session_ref: [1; 16],
            stream: "reserved:prefrontal".into(),
        }],
        serde_json::from_value(json!({
            "agentId": "agent-1", "name": "Casey", "computerName": "Desk",
            "participants": [{"module": "prefrontal", "format": "prefrontal-agent/1"}],
        }))
        .unwrap(),
    );
    let mut bytes = vec![];
    write_archive(
        &mut bytes,
        &manifest,
        created_at,
        SealProtection::AccountKeys(AccountKey {
            account_id: [0x17; 16],
            epoch: 5,
            master_key: &[0x27; 32],
        }),
        |_, range| Ok(payload[range.start as usize..range.end as usize].to_vec()),
    )
    .unwrap();
    bytes
}

fn begin_params(key: &str, size: usize) -> Value {
    json!({"callerKey": key, "size": size})
}

fn status_params(id: &Value) -> Value {
    json!({"uploadId": id})
}

fn append_params(id: &Value, offset: usize, bytes: &[u8]) -> Value {
    json!({"uploadId": id, "offset": offset, "bytes": hex_bytes(bytes)})
}

fn commit_params(id: &Value, bytes: &[u8]) -> Value {
    json!({"uploadId": id, "sha256": hex32(&Sha256::digest(bytes).into())})
}

fn id(value: &Value) -> Id {
    wire_hex::decode(value.as_str().unwrap()).unwrap()
}

fn stage(state: &EngramState, key: &str, bytes: &[u8]) -> Value {
    let upload_id = begin(state, &begin_params(key, bytes.len())).unwrap()["uploadId"].clone();
    assert_eq!(
        append(state, &append_params(&upload_id, 0, bytes)).unwrap(),
        json!({"landed": bytes.len()})
    );
    upload_id
}

fn database(data_dir: &Path) -> Connection {
    Connection::open(data_dir.join("store.db")).unwrap()
}

fn finals(data_dir: &Path) -> Vec<PathBuf> {
    fs::read_dir(data_dir.join("archives"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "ckagent"))
        .collect()
}

async fn wire_call(state: &Arc<EngramState>, method: &str, params: Value) -> (FrameType, Value) {
    let (tx, mut rx) = mpsc::channel(2);
    handle_frame(
        Frame::build(
            FrameType::Request,
            Flags::new(false, Priority::Interactive, false),
            9,
            3,
            43,
            serde_json::to_vec(&json!({"method": method, "params": params})).unwrap(),
        )
        .unwrap(),
        &tx,
        state,
    )
    .await
    .unwrap();
    let reply = rx.recv().await.unwrap();
    assert_eq!(
        (reply.header.channel, reply.header.epoch, reply.header.corr),
        (9, 3, 43)
    );
    (
        reply.header.ty,
        serde_json::from_slice(&reply.body).unwrap(),
    )
}

#[tokio::test]
async fn commit_retry_requires_the_saved_hash_before_and_after_publication() {
    let (dir, state) = fixture();
    let state = Arc::new(state);
    let (tx, mut rx) = mpsc::channel(2);
    handle_frame(desktop_management_bind_frame(), &tx, &state)
        .await
        .unwrap();
    assert_eq!(rx.recv().await.unwrap().header.ty, FrameType::Response);

    let bytes = archive_bytes(ARCHIVE, 54);
    let upload_id = stage(&state, "retry", &bytes);
    let store = state.store.as_ref().unwrap();
    store
        .publish_archive_upload(id(&upload_id), ARCHIVE, Sha256::digest(&bytes).into())
        .unwrap();
    let wrong = commit_params(&upload_id, b"a different ciphertext hash");
    let right = commit_params(&upload_id, &bytes);
    for upload_state in ["publishing", "committed"] {
        let (ty, reply) = wire_call(&state, COMMIT_OP, wrong.clone()).await;
        assert_eq!(ty, FrameType::Error, "{upload_state}: {reply}");
        assert_eq!(reply["code"], "invalid_request");
        assert_eq!(reply["detail"]["reason"], "digest");
        let status = wire_call(&state, STATUS_OP, status_params(&upload_id)).await;
        assert_eq!(status.1["result"]["state"], upload_state);
        assert_eq!(
            wire_call(&state, COMMIT_OP, right.clone()).await,
            (
                FrameType::Response,
                json!({"result":{"archiveId":hex16(&ARCHIVE)}}),
            )
        );
    }
    assert_eq!(finals(&dir.0).len(), 1);
}

#[tokio::test]
async fn app_replays_land_one_file_and_preserve_wire_refusal_reasons() {
    let (dir, state) = fixture();
    let state = Arc::new(state);
    let (tx, mut rx) = mpsc::channel(2);
    handle_frame(desktop_management_bind_frame(), &tx, &state)
        .await
        .unwrap();
    assert_eq!(rx.recv().await.unwrap().header.ty, FrameType::Response);

    let bytes = archive_bytes(ARCHIVE, 54);
    let begin = begin_params("file picker", bytes.len());
    let first = wire_call(&state, BEGIN_OP, begin.clone()).await;
    assert_eq!(first.0, FrameType::Response, "{}", first.1);
    let upload_id = &first.1["result"]["uploadId"];
    assert_eq!(wire_call(&state, BEGIN_OP, begin).await, first);
    let (_, refusal) = wire_call(
        &state,
        BEGIN_OP,
        begin_params("file picker", bytes.len() + 1),
    )
    .await;
    assert_eq!(refusal["code"], "id_reused");
    assert_eq!(
        wire_call(&state, STATUS_OP, status_params(upload_id))
            .await
            .1["result"],
        json!({"landed": 0, "size": bytes.len(), "state": "open"})
    );

    let (_, incomplete) = wire_call(&state, COMMIT_OP, commit_params(upload_id, &bytes)).await;
    assert_eq!(incomplete["code"], "invalid_request");
    assert_eq!(incomplete["detail"]["reason"], "incomplete");
    let request = append_params(upload_id, 0, &bytes[..64]);
    let landed = wire_call(&state, APPEND_OP, request.clone()).await;
    assert_eq!(landed.1["result"], json!({"landed":64}));
    assert_eq!(wire_call(&state, APPEND_OP, request).await, landed);

    for (offset, chunk, reason) in [
        (bytes.len(), &b"a"[..], "past_size"),
        (65, &b"a"[..], "gap"),
        (4, &b"wrong"[..], "conflict"),
    ] {
        let (ty, reply) =
            wire_call(&state, APPEND_OP, append_params(upload_id, offset, chunk)).await;
        assert_eq!(ty, FrameType::Error);
        assert_eq!(reply["code"], "invalid_request");
        assert_eq!(reply["detail"]["reason"], reason);
    }
    let too_large = append_params(upload_id, bytes.len(), &vec![0; CHUNK_LIMIT + 1]);
    let (ty, reply) = wire_call(&state, APPEND_OP, too_large).await;
    assert_eq!(ty, FrameType::Error);
    assert_eq!(reply["code"], "invalid_request");
    assert_eq!(reply["detail"]["reason"], "too_large");

    let extension = append_params(upload_id, 32, &bytes[32..]);
    assert_eq!(
        wire_call(&state, APPEND_OP, extension).await.1["result"],
        json!({"landed":bytes.len()})
    );
    assert_eq!(fs::read(part(&dir.0, id(upload_id))).unwrap(), bytes);
    let (_, digest) = wire_call(&state, COMMIT_OP, commit_params(upload_id, b"other")).await;
    assert_eq!(digest["code"], "invalid_request");
    assert_eq!(digest["detail"]["reason"], "digest");

    let request = commit_params(upload_id, &bytes);
    let committed = wire_call(&state, COMMIT_OP, request.clone()).await;
    assert_eq!(committed.1["result"], json!({"archiveId":hex16(&ARCHIVE)}));
    assert_eq!(wire_call(&state, COMMIT_OP, request).await, committed);
    let paths = Paths::new(&dir.0, ARCHIVE);
    assert_eq!(finals(&dir.0), vec![paths.published.clone()]);
    assert_eq!(fs::read(&paths.published).unwrap(), bytes);
    assert!(!part(&dir.0, id(upload_id)).exists());
    let (_, refused) = wire_call(&state, APPEND_OP, append_params(upload_id, 0, b"")).await;
    assert_eq!(refused["code"], "invalid_request");
    assert_eq!(refused["detail"]["reason"], "committed");

    let bad_header = stage(&state, "bad", b"not an archive");
    let (_, refused) = wire_call(
        &state,
        COMMIT_OP,
        commit_params(&bad_header, b"not an archive"),
    )
    .await;
    assert_eq!(refused["code"], "archive_unreadable");
    assert_eq!(refused["detail"]["reason"], "damaged");
    assert_eq!(
        status(&state, &status_params(&bad_header)).unwrap()["state"],
        "open"
    );
}

#[test]
fn begin_disk_margin_checks_only_new_uploads() {
    let (dir, state) = fixture();
    let params = begin_params("file picker", 5);
    let offered = |bytes| move |_: &Path| Ok(bytes);
    assert_eq!(
        begin_with(&state, &params, offered(DISK_MARGIN + 4))
            .unwrap_err()
            .0,
        "receiver_disk_full"
    );
    assert_eq!(fs::read_dir(imports(&dir.0)).unwrap().count(), 0);
    let reply = begin_with(&state, &params, offered(DISK_MARGIN + 5)).unwrap();
    assert_eq!(
        begin_with(&state, &params, |_| panic!("replay checked free space")).unwrap(),
        reply
    );
}

#[test]
fn partial_enospc_and_sync_failure_roll_back_without_restarting() {
    let (dir, state) = fixture();
    let upload_id = begin(&state, &begin_params("file picker", 6)).unwrap()["uploadId"].clone();
    append(&state, &append_params(&upload_id, 0, b"abc")).unwrap();
    let path = part(&dir.0, id(&upload_id));
    for (length, kind, expected) in [
        (1, io::ErrorKind::StorageFull, "receiver_disk_full"),
        (3, io::ErrorKind::Other, "internal_error"),
    ] {
        let error = append_with(
            &state,
            &append_params(&upload_id, 2, b"cdef"),
            |file, tail| {
                assert_eq!(tail, b"def");
                file.write_all(&tail[..length])?;
                Err(kind.into())
            },
        )
        .unwrap_err();
        assert_eq!(error.0, expected);
        assert_eq!(fs::read(&path).unwrap(), b"abc");
        assert_eq!(
            status(&state, &status_params(&upload_id)).unwrap()["landed"],
            3
        );
    }
    assert_eq!(
        append(&state, &append_params(&upload_id, 2, b"cdef")).unwrap(),
        json!({"landed":6})
    );
    assert_eq!(fs::read(path).unwrap(), b"abcdef");
}

#[test]
fn same_id_rejects_different_file_and_repairs_identical_file_without_resetting_spent() {
    let (dir, state) = fixture();
    let store = state.store.as_ref().unwrap();
    let bytes = archive_bytes(ARCHIVE, 54);
    let original = stage(&state, "original", &bytes);
    let expected = commit(&state, &commit_params(&original, &bytes)).unwrap();
    let final_path = Paths::new(&dir.0, ARCHIVE).published;
    assert!(!store.archive_record(ARCHIVE).unwrap().unwrap().spent);
    database(&dir.0)
        .execute(
            "UPDATE session_archive_records SET spent=1 WHERE archive_id=?1",
            params![ARCHIVE],
        )
        .unwrap();
    let record = store.archive_record(ARCHIVE).unwrap().unwrap();
    assert_eq!(record.created_at, 54);
    assert_eq!(record.protection, "account_keys");
    assert!(record.spent);

    let different = archive_bytes(ARCHIVE, 55);
    let upload = stage(&state, "different", &different);
    assert_eq!(
        commit(&state, &commit_params(&upload, &different))
            .unwrap_err()
            .0,
        "id_reused"
    );
    assert_eq!(
        status(&state, &status_params(&upload)).unwrap()["state"],
        "open"
    );
    assert_eq!(fs::read(&final_path).unwrap(), bytes);

    for key in ["identical", "wrong size", "missing", "same size damage"] {
        match key {
            "wrong size" => fs::write(&final_path, b"truncated").unwrap(),
            "missing" => fs::remove_file(&final_path).unwrap(),
            "same size damage" => {
                let mut damaged = bytes.clone();
                let ciphertext = damaged.len() - 17;
                damaged[ciphertext] ^= 1;
                fs::write(&final_path, damaged).unwrap();
            }
            _ => {}
        }
        let upload = stage(&state, key, &bytes);
        assert_eq!(
            commit(&state, &commit_params(&upload, &bytes)).unwrap(),
            expected
        );
        assert!(!part(&dir.0, id(&upload)).exists());
        assert_eq!(fs::read(&final_path).unwrap(), bytes);
        assert_eq!(store.archive_record(ARCHIVE).unwrap().unwrap(), record);
    }
}

#[test]
fn expiry_only_removes_open_parts_after_two_idle_looks_a_day_apart() {
    let (dir, state) = fixture();
    let store = state.store.as_ref().unwrap();
    let finished = archive_bytes(ARCHIVE, 54);
    let finished_upload = stage(&state, "finished", &finished);
    let finished_params = commit_params(&finished_upload, &finished);
    let replay = commit(&state, &finished_params).unwrap();
    let idle = stage(&state, "idle", b"ab");
    let active = stage(&state, "active", b"ab");
    let repeated = stage(&state, "repeat", b"ab");
    let pending = stage(&state, "pending", b"ab");
    store
        .publish_archive_upload(id(&pending), [0x53; 16], Sha256::digest(b"ab").into())
        .unwrap();
    database(&dir.0)
        .execute(
            "UPDATE session_archive_import_uploads SET last_activity=0",
            [],
        )
        .unwrap();
    append(&state, &append_params(&active, 0, b"a")).unwrap();
    assert_eq!(
        begin(&state, &begin_params("repeat", 2)).unwrap()["uploadId"],
        repeated
    );

    expire_at(&state, store, &dir.0, IDLE_SECONDS - 1).unwrap();
    assert!(part(&dir.0, id(&idle)).exists());
    expire_at(&state, store, &dir.0, IDLE_SECONDS).unwrap();
    assert!(
        part(&dir.0, id(&idle)).exists(),
        "the first look cannot delete it"
    );
    expire_at(&state, store, &dir.0, 2 * IDLE_SECONDS - 1).unwrap();
    assert!(part(&dir.0, id(&idle)).exists());
    expire_at(&state, store, &dir.0, 2 * IDLE_SECONDS).unwrap();
    assert!(!part(&dir.0, id(&idle)).exists());
    assert_eq!(
        status(&state, &status_params(&idle)).unwrap_err().0,
        "not_found"
    );
    assert_ne!(
        begin(&state, &begin_params("idle", 2)).unwrap()["uploadId"],
        idle
    );
    for retained in [active, repeated, pending] {
        assert!(part(&dir.0, id(&retained)).exists());
    }
    assert_eq!(
        begin(&state, &begin_params("finished", finished.len())).unwrap()["uploadId"],
        finished_upload
    );
    assert_eq!(commit(&state, &finished_params).unwrap(), replay);

    crate::archive::ops::delete(&state, &replay).unwrap();
    assert_eq!(commit(&state, &finished_params).unwrap(), replay);
    assert!(finals(&dir.0).is_empty());
}

#[test]
fn startup_recovers_after_a_process_kill_at_each_upload_boundary() {
    const CHILD: &str = "ENGRAM_TEST_ARCHIVE_IMPORT_CRASH";
    const DIR: &str = "ENGRAM_TEST_ARCHIVE_IMPORT_DIR";
    const READY: &str = "upload-parked";
    const KEY: &str = "paused upload";

    if let Some(step) = std::env::var_os(CHILD) {
        let dir = PathBuf::from(std::env::var_os(DIR).unwrap());
        let (_, state) = ceremony_test_state_at(dir.clone());
        let bytes = fs::read(dir.join("expected")).unwrap();
        let upload_id = begin(&state, &begin_params(KEY, bytes.len())).unwrap()["uploadId"].clone();
        let park = || -> ! {
            fs::write(dir.join(READY), b"").unwrap();
            loop {
                std::thread::park();
            }
        };
        if step == "append" {
            append_with(
                &state,
                &append_params(&upload_id, 64, &bytes[64..]),
                |file, tail| {
                    file.write_all(tail)?;
                    file.sync_all()?;
                    park()
                },
            )
            .unwrap();
        } else {
            commit_with(&state, &commit_params(&upload_id, &bytes), |checkpoint| {
                if matches!(checkpoint, PublishStep::Reserved) && step == "reserve"
                    || matches!(checkpoint, PublishStep::Linked) && step == "link"
                {
                    park();
                }
            })
            .unwrap();
        }
        panic!("the child should have been killed before the op replied");
    }

    for step in ["append", "reserve", "link"] {
        let (dir, state) = fixture();
        let bytes = archive_bytes(ARCHIVE, 54);
        fs::write(dir.0.join("expected"), &bytes).unwrap();
        let upload_id = begin(&state, &begin_params(KEY, bytes.len())).unwrap()["uploadId"].clone();
        let prefix = if step == "append" { 64 } else { bytes.len() };
        append(&state, &append_params(&upload_id, 0, &bytes[..prefix])).unwrap();
        drop(state);

        let test = concat!(
            module_path!(),
            "::startup_recovers_after_a_process_kill_at_each_upload_boundary"
        );
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .env_clear()
            .args(["--exact", test.split_once("::").unwrap().1])
            .env(CHILD, step)
            .env(DIR, &dir.0)
            .spawn()
            .unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        let parked = loop {
            if dir.0.join(READY).exists() {
                break true;
            }
            if std::time::Instant::now() >= deadline || child.try_wait().unwrap().is_some() {
                break false;
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        let kill = child.kill();
        let exit = child.wait().unwrap();
        assert!(parked, "child did not reach {step}: {exit}");
        kill.unwrap();
        assert!(!exit.success());

        let path = part(&dir.0, id(&upload_id));
        let final_path = Paths::new(&dir.0, ARCHIVE).published;
        assert_eq!(fs::read(&path).unwrap(), bytes);
        assert_eq!(final_path.exists(), step == "link");
        let (_, state) = ceremony_test_state_at(dir.0.clone());
        let store = state.store.as_ref().unwrap();
        assert!(store.archive_records().unwrap().is_empty());
        let before = status(&state, &status_params(&upload_id)).unwrap();
        if step == "append" {
            assert_eq!(
                before,
                json!({"state":"open", "landed":prefix, "size":bytes.len()})
            );
        } else {
            assert_eq!(
                before,
                json!({"state":"publishing", "landed":bytes.len(), "size":bytes.len()})
            );
        }
        if step == "reserve" {
            // Correct size alone is not enough to trust a final name found on restart.
            fs::write(&final_path, vec![0; bytes.len()]).unwrap();
        }
        crate::hub_cut_jobs::archive::recover_startup(&state, store, &dir.0).unwrap();
        if step == "append" {
            assert_eq!(fs::read(&path).unwrap(), bytes[..prefix]);
            assert_eq!(
                append(&state, &append_params(&upload_id, prefix, &bytes[prefix..])).unwrap(),
                json!({"landed":bytes.len()})
            );
        } else {
            assert_eq!(
                status(&state, &status_params(&upload_id)).unwrap()["state"],
                "committed"
            );
            assert!(!path.exists());
            assert_eq!(fs::read(&final_path).unwrap(), bytes);
        }
        assert_eq!(
            commit(&state, &commit_params(&upload_id, &bytes)).unwrap(),
            json!({"archiveId":hex16(&ARCHIVE)})
        );
        assert_eq!(finals(&dir.0), vec![final_path.clone()]);
        assert_eq!(fs::read(&final_path).unwrap(), bytes);
        assert_eq!(store.archive_records().unwrap().len(), 1);
        assert!(!path.exists());
    }
}

#[test]
fn startup_retires_lost_parts_without_blocking_other_uploads() {
    let (dir, state) = fixture();
    let missing = stage(&state, "missing", b"ab");
    let truncated = stage(&state, "truncated", b"abc");
    let lost = stage(&state, "lost publishing", b"abcd");
    let kept = stage(&state, "kept", b"abcde");
    let store = state.store.as_ref().unwrap();
    let missing_part = part(&dir.0, id(&missing));
    let short_part = part(&dir.0, id(&truncated));
    fs::remove_file(missing_part).unwrap();
    fs::write(&short_part, b"a").unwrap();
    store
        .publish_archive_upload(id(&lost), [0x53; 16], Sha256::digest(b"abcd").into())
        .unwrap();
    fs::remove_file(part(&dir.0, id(&lost))).unwrap();
    let lost_final = Paths::new(&dir.0, [0x53; 16]).published;
    fs::write(&lost_final, b"bad!").unwrap();
    let bytes = archive_bytes(ARCHIVE, 54);
    let published = stage(&state, "record", &bytes);
    commit(&state, &commit_params(&published, &bytes)).unwrap();

    crate::hub_cut_jobs::archive::recover_startup(&state, store, &dir.0).unwrap();

    for (old, key, size) in [
        (missing, "missing", 2),
        (truncated, "truncated", 3),
        (lost, "lost publishing", 4),
    ] {
        assert!(store.archive_upload(id(&old)).unwrap().is_none());
        assert_ne!(
            begin(&state, &begin_params(key, size)).unwrap()["uploadId"],
            old
        );
    }
    assert!(!short_part.exists());
    assert!(!lost_final.exists());
    assert_eq!(store.archive_id_owner([0x53; 16]).unwrap(), None);
    assert_eq!(status(&state, &status_params(&kept)).unwrap()["landed"], 5);
    assert_eq!(
        fs::read(Paths::new(&dir.0, ARCHIVE).published).unwrap(),
        bytes
    );
}

#[test]
fn startup_unlinks_committed_and_orphan_parts_but_keeps_other_entries() {
    let (dir, state) = fixture();
    let bytes = archive_bytes(ARCHIVE, 54);
    let upload_id = stage(&state, "file picker", &bytes);
    commit(&state, &commit_params(&upload_id, &bytes)).unwrap();
    let final_path = Paths::new(&dir.0, ARCHIVE).published;
    let leftover = part(&dir.0, id(&upload_id));
    fs::hard_link(&final_path, &leftover).unwrap();
    let orphan = part(&dir.0, [0x73; 16]);
    fs::write(&orphan, b"no row").unwrap();
    let unrelated = imports(&dir.0).join("upload.part");
    fs::write(&unrelated, b"leave alone").unwrap();
    let uppercase = imports(&dir.0).join(format!("{}.part", "BA".repeat(16)));
    fs::write(&uppercase, b"not canonical").unwrap();
    let directory = part(&dir.0, [0x75; 16]);
    fs::create_dir(&directory).unwrap();
    #[cfg(unix)]
    let symlink = {
        let path = part(&dir.0, [0x76; 16]);
        std::os::unix::fs::symlink(&unrelated, &path).unwrap();
        path
    };

    let store = state.store.as_ref().unwrap();
    crate::hub_cut_jobs::archive::recover_startup(&state, store, &dir.0).unwrap();
    assert!(!leftover.exists());
    assert!(!orphan.exists());
    assert_eq!(fs::read(unrelated).unwrap(), b"leave alone");
    assert_eq!(fs::read(uppercase).unwrap(), b"not canonical");
    assert!(directory.is_dir());
    #[cfg(unix)]
    assert!(fs::symlink_metadata(symlink).unwrap().is_symlink());
    assert_eq!(fs::read(final_path).unwrap(), bytes);
}
