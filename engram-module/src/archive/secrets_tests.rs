use std::{
    fs,
    io::Cursor,
    path::{Path, PathBuf},
    process::Command,
    sync::{Arc, Mutex},
};

use base64::{engine::general_purpose, Engine as _};
use engram_core::{
    archive_file::{ArchiveReader, OpenKey, Protection},
    cut::CutItem,
    private_fs, wire_hex,
};
use engram_store::archives::ArchiveSealProtection;
use rusqlite::{params, Connection};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::{cleanup::Paths, import, tickets};
use crate::{
    cut_ops, handle_frame, hex16, hex_bytes, hub_cut_jobs,
    session::{records, TestDirectory},
    test_support, EngramState, Flags, Frame, FrameType, Priority,
};

type Id = [u8; 16];
const ARCHIVE: Id = [0x1d; 16];
const RESTORE: Id = [0x2d; 16];
const PASSWORD: &str = "archive-secret-test: violet gull / five copper bells";
const WRONG_PASSWORD: &str = "archive-secret-test: scarlet owl / seven silver bells";
const STREAM: &str = "reserved:prefrontal";
const PAYLOAD: &[u8] = b"an ordinary conversation, not any of the key material";
const CHILD: &str = "ENGRAM_ARCHIVE_SECRETS_CHILD_DIR";
const PROBE: &str = "archive secrets diagnostic capture is live";

#[derive(Default)]
struct Secrets(Vec<(&'static str, Zeroizing<Vec<u8>>)>);

impl Secrets {
    fn add(&mut self, kind: &'static str, bytes: &[u8]) {
        self.0.push((kind, Zeroizing::new(bytes.to_vec())));
    }

    fn scan(&self, artifact: &str, bytes: &[u8]) {
        for (kind, raw) in &self.0 {
            let hex = Zeroizing::new(hex_bytes(raw));
            let uppercase = Zeroizing::new(hex.to_ascii_uppercase());
            let encodings = [
                ("raw", &raw[..]),
                ("hex", hex.as_bytes()),
                ("uppercase hex", uppercase.as_bytes()),
            ];
            for (name, pattern) in encodings {
                assert!(
                    !contains(bytes, pattern),
                    "{artifact} contains {kind} in {name}"
                );
            }
            for (name, engine) in [
                ("base64", &general_purpose::STANDARD),
                ("unpadded base64", &general_purpose::STANDARD_NO_PAD),
                ("URL-safe base64", &general_purpose::URL_SAFE),
                (
                    "unpadded URL-safe base64",
                    &general_purpose::URL_SAFE_NO_PAD,
                ),
            ] {
                let encoded = Zeroizing::new(engine.encode(&raw[..]));
                assert!(
                    !contains(bytes, encoded.as_bytes()),
                    "{artifact} contains {kind} in {name}"
                );
            }
        }
    }
}

fn contains(bytes: &[u8], pattern: &[u8]) -> bool {
    bytes.windows(pattern.len()).any(|window| window == pattern)
}

fn store_reader(dir: &Path) -> Connection {
    Connection::open(dir.join("store.db")).unwrap()
}

fn pin_wal(dir: &Path) -> Connection {
    let db = store_reader(dir);
    // Keep the first snapshot open so a checkpoint cannot recycle any of the
    // frames written during the exercise, even if a job later deletes a row.
    db.execute_batch("BEGIN").unwrap();
    let _: i64 = db
        .query_row("SELECT count(*) FROM sqlite_schema", [], |row| row.get(0))
        .unwrap();
    db
}

fn scan_store(secrets: &Secrets, dir: &Path, fingerprint: &[u8; 32]) {
    let store = fs::read(dir.join("store.db")).unwrap();
    assert!(store.starts_with(b"SQLite format 3\0"));
    secrets.scan("store.db", &store);
    let wal = fs::read(dir.join("store.db-wal")).unwrap();
    assert!(
        contains(&wal, fingerprint),
        "live WAL must contain the admitted ticket fingerprint"
    );
    secrets.scan("live store WAL", &wal);
}

async fn management_call(state: &Arc<EngramState>, method: &str, params: Value) -> Value {
    let (writer, mut reader) = tokio::sync::mpsc::channel(1);
    let body = serde_json::to_vec(&json!({"method":method,"params":params})).unwrap();
    let frame = Frame::build(
        FrameType::Request,
        Flags::new(false, Priority::Interactive, false),
        9,
        3,
        43,
        body,
    )
    .unwrap();
    handle_frame(frame, &writer, state).await.unwrap();
    let reply = reader.recv().await.unwrap();
    serde_json::from_slice(&reply.body).unwrap()
}

async fn issue_ticket(
    state: &Arc<EngramState>,
    secrets: &mut Secrets,
    archive_id: Option<Id>,
) -> (Zeroizing<String>, [u8; 32]) {
    let params = match archive_id {
        Some(id) => json!({"purpose":"restore","archiveId":hex16(&id),"password":PASSWORD}),
        None => json!({"purpose":"archive","password":PASSWORD}),
    };
    let reply = management_call(state, tickets::TICKET_OP, params).await;
    let ticket = Zeroizing::new(
        reply["result"]["ticket"]
            .as_str()
            .expect("ticket issued")
            .to_owned(),
    );
    let raw = Zeroizing::new(wire_hex::decode::<32>(&ticket).unwrap());
    secrets.add("ticket handle", &raw[..]);
    let fingerprint = Sha256::digest(&raw[..]).into();
    (ticket, fingerprint)
}

fn cut(state: &EngramState, method: &str, params: &Value) -> Result<Value, Value> {
    cut_ops::execute_with_identity(state, "reserved:entorhinal", method, params, || {
        panic!("archive cuts do not resolve a hub box identity")
    })
}

fn cut_reply(secrets: &Secrets, reply: Result<Value, Value>, error: Option<&str>) -> Value {
    let checked = match reply {
        Ok(reply) if error.is_none() => reply,
        Err(reply) if error.is_some() => reply,
        _ => panic!("unexpected outcome from the cut door"),
    };
    secrets.scan(
        "cut reply or refusal",
        &serde_json::to_vec(&checked).unwrap(),
    );
    if let Some(code) = error {
        assert_eq!(checked["error"], code);
    }
    checked
}

async fn fixture(dir: &Path) -> Arc<EngramState> {
    let (_, state) = test_support::ceremony_test_state_at(dir.to_owned());
    let state = Arc::new(state);
    let (writer, mut reader) = tokio::sync::mpsc::channel(1);
    handle_frame(
        test_support::desktop_management_bind_frame(),
        &writer,
        &state,
    )
    .await
    .unwrap();
    assert_eq!(reader.recv().await.unwrap().header.ty, FrameType::Response);
    state
}

async fn write_archive(
    state: &Arc<EngramState>,
    secrets: &mut Secrets,
    dir: &Path,
    id: Id,
    fail_publish: bool,
) -> ([u8; 32], Vec<u8>) {
    let store = state.store.as_ref().unwrap();
    let session = id;
    store
        .append_session_record(session, STREAM, Some(0), PAYLOAD.len() as u64, |offset| {
            records::encode(&records::Record {
                stream: STREAM.into(),
                offset,
                bytes: PAYLOAD.to_vec(),
            })
        })
        .unwrap();
    let item = CutItem {
        session_ref: session,
        stream: STREAM.into(),
        end_offset: PAYLOAD.len() as u64,
        digest: Sha256::digest(PAYLOAD).into(),
    };
    let (ticket, fingerprint) = issue_ticket(state, secrets, None).await;
    let mut request = cut_ops::view([0; 16], &[item]);
    request["cutId"] = json!(hex16(&id));
    request["archive"] = json!({
        "label": {"agentId":"privacy-test-agent","name":"Casey","computerName":"Desk",
                  "participants":[{"module":"prefrontal","format":"prefrontal-agent/1"}]},
        "ticket": ticket.as_str(),
    });
    let reply = cut_reply(secrets, cut(state, "cut.seal", &request), None);
    assert_eq!(reply["archive"]["state"], "writing");
    let bound = state.archive_tickets.bound_key(fingerprint, id).unwrap();
    secrets.add("password-derived wrap key", &bound.wrap_key[..]);
    cut_reply(
        secrets,
        cut(state, "cut.release", &request),
        Some("archive_not_written"),
    );
    assert_eq!(
        store.archive_source(id).unwrap().unwrap().job.protection,
        ArchiveSealProtection::Password {
            ticket_fingerprint: fingerprint
        },
    );
    let paths = Paths::new(dir, id);
    if fail_publish {
        // A pre-existing final name exercises the real no-replace I/O error.
        fs::create_dir_all(&paths.folder).unwrap();
        fs::write(&paths.published, b"pre-existing name").unwrap();
    }
    let mut temporary = None;
    hub_cut_jobs::archive::write_and_observe_temp_for_test(state, dir, id, |path| {
        let bytes = fs::read(path).unwrap();
        let opened = ArchiveReader::read_header(Cursor::new(&bytes), Some(id))
            .unwrap()
            .open(OpenKey::PasswordKey(&bound.wrap_key))
            .unwrap();
        secrets.add("archive content key", opened.content_key());
        secrets.scan("live writer temporary file", &bytes);
        temporary = Some(bytes);
    });
    assert!(!paths.temp.exists());
    let status = cut_reply(secrets, cut(state, "cut.status", &request), None);
    let bytes = temporary.expect("the real writer created and synced a temporary file");
    if fail_publish {
        assert_eq!(
            status["archive"],
            json!({"state":"failed","code":"verify_failed","detail":"publish"})
        );
        cut_reply(secrets, cut(state, "cut.abort", &request), None);
        assert!(store.archive_record(id).unwrap().is_none());
    } else {
        assert_eq!(status["archive"]["state"], "written");
        let published = fs::read(&paths.published).unwrap();
        assert_eq!(published, bytes);
        secrets.scan("published archive file", &published);
        cut_reply(secrets, cut(state, "cut.release", &request), None);
    }
    (fingerprint, bytes)
}

async fn import_archive(state: &Arc<EngramState>, secrets: &Secrets, dir: &Path, bytes: &[u8]) {
    let begin = management_call(
        state,
        import::BEGIN_OP,
        json!({"callerKey":"secrets test","size":bytes.len()}),
    )
    .await;
    let id = begin["result"]["uploadId"].as_str().unwrap();
    let commit = json!({"uploadId":id,"sha256":hex_bytes(&Sha256::digest(bytes))});
    let incomplete = management_call(state, import::COMMIT_OP, commit.clone()).await;
    check_management_error(secrets, &incomplete, "invalid_request", Some("incomplete"));

    let path = dir.join("archives/.imports").join(format!("{id}.part"));
    let landed = management_call(
        state,
        import::APPEND_OP,
        json!({"uploadId":id,"offset":0,"bytes":hex_bytes(bytes)}),
    )
    .await;
    assert_eq!(landed["result"]["landed"], bytes.len());
    let part = fs::read(&path).unwrap();
    assert_eq!(part, bytes);
    secrets.scan("live import part", &part);

    let wrong = json!({"uploadId":id,"sha256":hex_bytes(&Sha256::digest(b"wrong digest"))});
    let digest = management_call(state, import::COMMIT_OP, wrong).await;
    check_management_error(secrets, &digest, "invalid_request", Some("digest"));
    let committed = management_call(state, import::COMMIT_OP, commit).await;
    assert_eq!(committed["result"]["archiveId"], hex16(&ARCHIVE));
    assert!(!path.exists());
    assert_eq!(fs::read(Paths::new(dir, ARCHIVE).published).unwrap(), bytes);

    let bad_begin = management_call(
        state,
        import::BEGIN_OP,
        json!({"callerKey":"missing part","size":1}),
    )
    .await;
    let bad_id = bad_begin["result"]["uploadId"].as_str().unwrap();
    let bad_part = dir.join("archives/.imports").join(format!("{bad_id}.part"));
    fs::remove_file(bad_part).unwrap();
    let io_error = management_call(
        state,
        import::APPEND_OP,
        json!({"uploadId":bad_id,"offset":0,"bytes":"20"}),
    )
    .await;
    check_management_error(secrets, &io_error, "internal_error", None);
}

fn check_management_error(secrets: &Secrets, reply: &Value, code: &str, reason: Option<&str>) {
    secrets.scan(
        "management error reply",
        &serde_json::to_vec(reply).unwrap(),
    );
    assert_eq!(reply["code"], code);
    if let Some(reason) = reason {
        assert_eq!(reply["detail"]["reason"], reason);
    }
}

fn assert_restore_sentinel(dir: &Path, id: Id) {
    let (author, key): (Vec<u8>, Vec<u8>) = store_reader(dir)
        .query_row(
            "SELECT author,sealed_key FROM session_staged_takeover_jobs WHERE cut_id=?1",
            params![id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(author, [0; 16]);
    assert_eq!(key, [0; 81]);
}

async fn restore_archive(
    state: &Arc<EngramState>,
    secrets: &mut Secrets,
    dir: &Path,
    bytes: &[u8],
) -> [u8; 32] {
    let store = state.store.as_ref().unwrap();
    let archive_name = hex16(&ARCHIVE);
    let reader = ArchiveReader::read_header(Cursor::new(bytes), Some(ARCHIVE)).unwrap();
    let Protection::Password(params) = reader.header().protection else {
        panic!("expected a password archive");
    };
    let wrong_key = params.derive_key(WRONG_PASSWORD.as_bytes()).unwrap();
    secrets.add("refused password-derived key", &wrong_key[..]);
    let wrong_password = management_call(
        state,
        tickets::TICKET_OP,
        json!({"purpose":"restore","archiveId":archive_name,"password":WRONG_PASSWORD}),
    )
    .await;
    check_management_error(
        secrets,
        &wrong_password,
        "archive_unreadable",
        Some("password"),
    );

    let mut request = json!({"cutId":hex16(&RESTORE),"archive":{"archiveId":archive_name}});
    cut_reply(
        secrets,
        cut(state, "cut.takeover", &request),
        Some("archive_ticket_unknown"),
    );

    let (ticket, fingerprint) = issue_ticket(state, secrets, Some(ARCHIVE)).await;
    request["archive"]["ticket"] = json!(ticket.as_str());
    let status = cut_reply(secrets, cut(state, "cut.takeover", &request), None);
    assert_eq!(status["takeover"], "in_progress");
    assert_restore_sentinel(dir, RESTORE);
    let link = store.archive_restore_link(RESTORE).unwrap().unwrap();
    assert_eq!(link.ticket_fingerprint, Some(fingerprint));

    let observed = Arc::new(Mutex::new(false));
    let observe = Arc::clone(&observed);
    hub_cut_jobs::takeover::import_and_observe_spool_for_test(state, dir, move |_| {
        *observe.lock().unwrap() = true;
    })
    .await;
    // A restore reads frames from the archive file in place; it writes no
    // spool, so no copy of the stream exists outside the archive and store.
    assert!(!*observed.lock().unwrap(), "restore wrote a spool");
    assert!(!dir.join("hub-import").exists());
    let reply = cut_reply(secrets, cut(state, "cut.status", &request), None);
    assert_eq!(reply["takeover"]["state"], "taken");
    cut_reply(secrets, cut(state, "cut.accept", &request), None);
    cut_reply(secrets, cut(state, "cut.release", &request), None);

    // Admission opens the manifest, not the stream. Damage the last frame
    // to exercise a failure in the importer after a password ticket is bound.
    let path = Paths::new(dir, ARCHIVE).published;
    let mut damaged = bytes.to_vec();
    *damaged.last_mut().unwrap() ^= 1;
    fs::write(&path, &damaged).unwrap();
    let failed_cut = [0x3d; 16];
    let (ticket, _) = issue_ticket(state, secrets, Some(ARCHIVE)).await;
    request["cutId"] = json!(hex16(&failed_cut));
    request["archive"]["ticket"] = json!(ticket.as_str());
    let status = cut_reply(secrets, cut(state, "cut.takeover", &request), None);
    assert_eq!(status["takeover"], "in_progress");
    hub_cut_jobs::takeover::import_and_observe_spool_for_test(state, dir, |_| {
        panic!("a damaged frame must not reach the flushed spool");
    })
    .await;
    let reply = cut_reply(secrets, cut(state, "cut.status", &request), None);
    assert_eq!(reply["takeover"]["state"], "failed");
    assert_eq!(reply["takeover"]["code"], "verify_failed");
    assert_restore_sentinel(dir, failed_cut);
    cut_reply(secrets, cut(state, "cut.abort", &request), None);
    fs::write(path, bytes).unwrap();
    fingerprint
}

async fn exercise(capture_dir: &Path) -> Secrets {
    println!("{PROBE}");
    eprintln!("{PROBE}");
    let mut secrets = Secrets::default();
    secrets.add("password", PASSWORD.as_bytes());
    secrets.add("refused password", WRONG_PASSWORD.as_bytes());

    let writer_dir = capture_dir.join("writer");
    let writer = fixture(&writer_dir).await;
    let _writer_wal = pin_wal(&writer_dir);
    let (writer_fp, bytes) =
        write_archive(&writer, &mut secrets, &writer_dir, ARCHIVE, false).await;
    write_archive(&writer, &mut secrets, &writer_dir, [0x4d; 16], true).await;
    let hub_upload_rows: i64 = store_reader(&writer_dir)
        .query_row("SELECT count(*) FROM session_hub_upload_jobs", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(
        hub_upload_rows, 0,
        "an archive never writes a hub sealed key"
    );

    let receiver_dir = capture_dir.join("receiver");
    let receiver = fixture(&receiver_dir).await;
    let _receiver_wal = pin_wal(&receiver_dir);
    import_archive(&receiver, &secrets, &receiver_dir, &bytes).await;
    let restore_fp = restore_archive(&receiver, &mut secrets, &receiver_dir, &bytes).await;

    scan_store(&secrets, &writer_dir, &writer_fp);
    scan_store(&secrets, &receiver_dir, &restore_fp);
    secrets
}

#[test]
fn archive_secrets_stay_out_of_durable_artifacts_and_diagnostics() {
    if let Some(dir) = std::env::var_os(CHILD) {
        let dir = PathBuf::from(dir);
        let original = std::panic::take_hook();
        let failure = dir.join("failure-location");
        std::panic::set_hook(Box::new(move |info| {
            if let Some(location) = info.location() {
                let _ = fs::write(&failure, location.to_string());
            }
            original(info);
        }));
        // The daemon's log, with every line of our own crates.
        let mut config = cortexkit_log::Config::in_dir(crate::DEFAULT_MODULE_ID, dir.join("logs"));
        config.spec = Some("trace".into());
        cortexkit_log::init_with_crates(config, crate::logging::crates()).unwrap();
        let secrets = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(exercise(&dir));
        // Include diagnostics emitted while dropping the stores and runtime.
        for channel in ["stdout", "stderr"] {
            let log = fs::read(dir.join(channel)).unwrap();
            assert!(
                contains(&log, PROBE.as_bytes()),
                "{channel} was not captured"
            );
            secrets.scan(channel, &log);
        }
        let mut logged = Vec::new();
        for file in fs::read_dir(dir.join("logs")).unwrap() {
            logged.extend(fs::read(file.unwrap().path()).unwrap());
        }
        assert!(
            contains(&logged, b"wrote and checked an archive"),
            "the archive exercise did not reach the log"
        );
        secrets.scan("log", &logged);
        return;
    }

    // Besides the log, scan both process streams: a panic or a library can
    // still write there, including from Tokio's blocking pool. Don't echo
    // unscanned diagnostics into the parent test's logs.
    let dir = TestDirectory(test_support::ceremony_test_dir());
    let private_capture = |name| {
        private_fs::open_options()
            .write(true)
            .create_new(true)
            .open(dir.0.join(name))
            .unwrap()
    };
    let status = Command::new(std::env::current_exe().unwrap())
        .env_clear()
        .args([
            "--exact",
            concat!(
                module_path!(),
                "::archive_secrets_stay_out_of_durable_artifacts_and_diagnostics"
            )
            .split_once("::")
            .unwrap()
            .1,
            "--nocapture",
        ])
        .env(CHILD, &dir.0)
        .stdout(private_capture("stdout"))
        .stderr(private_capture("stderr"))
        .status()
        .unwrap();
    assert!(
        status.success(),
        "archive exercise failed at {} ({status})",
        fs::read_to_string(dir.0.join("failure-location"))
            .unwrap_or_else(|_| "an unknown location".into())
    );
    assert!(
        contains(&fs::read(dir.0.join("stdout")).unwrap(), PROBE.as_bytes()),
        "archive exercise did not run"
    );
}
