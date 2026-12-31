use super::*;
use crate::{
    hub_cut_jobs::{
        archive, takeover,
        tests::{append, seal, FixtureHub, A, SESSION},
        CutIdentity, Driver, HubError, HubObjects, Midstate, TakeoverAccess,
    },
    session::TestDirectory,
    session_door, test_support,
};
use engram_core::{
    archive_file::{
        write_archive, AccountKey, ArchiveLabel, ArchiveManifest, PasswordParams, SealProtection,
    },
    hub_cut::SealedKey,
    session_index::RunningSha256,
};
use rusqlite::{params, Connection};
use sha2::{Digest, Sha256};
use std::time::Duration;

const ARCHIVE: Id = [0x11; 16];
const RESTORE: Id = [0x22; 16];
const OTHER: Id = [0x33; 16];
const WRAP_KEY: [u8; 32] = [0x42; 32];
const PAYLOAD: &[u8] = b"archived conversation";
const LONGER: &[u8] = b"another stream with more than twice as many bytes";
const B: &str = "reserved:b";

struct NoHub;

#[async_trait::async_trait]
impl TakeoverAccess for NoHub {
    async fn objects(&self) -> std::result::Result<&dyn HubObjects, HubError> {
        panic!("a restore must not fetch hub objects");
    }

    async fn open_key(
        &self,
        _: &SealedKey,
        _: &CutIdentity,
    ) -> std::result::Result<Zeroizing<[u8; 32]>, crate::hub_keys::KeyFailure> {
        panic!("a restore must not open a hub sealed key");
    }
}

fn setup() -> (TestDirectory, EngramState) {
    let (dir, state) = test_support::ceremony_test_state();
    (TestDirectory(dir), state)
}

fn store(state: &EngramState) -> &EngramStore {
    state.store.as_ref().unwrap()
}

fn password_params() -> PasswordParams {
    PasswordParams {
        salt: [0x66; 16],
        argon: Default::default(),
    }
}

fn issue(state: &EngramState, purpose: Purpose, wrap_key: [u8; 32]) -> Value {
    state.archive_tickets.issue_for_test(
        purpose,
        TicketKey {
            params: password_params(),
            wrap_key: Zeroizing::new(wrap_key),
        },
    )["ticket"]
        .clone()
}

fn ticket_hash(ticket: &Value) -> [u8; 32] {
    tickets::fingerprint(ticket.as_str().unwrap()).unwrap()
}

fn label() -> Value {
    json!({"agentId":"agent-1","name":"Casey","computerName":"Desk",
        "participants":[{"module":"prefrontal","format":"prefrontal-agent/1"}]})
}

fn request(cut_id: Id, archive_id: Id, ticket: Option<&Value>) -> Value {
    let mut params =
        json!({"cutId":crate::hex16(&cut_id),"archive":{"archiveId":crate::hex16(&archive_id)}});
    if let Some(ticket) = ticket {
        params["archive"]["ticket"] = ticket.clone();
    }
    params
}

fn call(state: &EngramState, method: &str, params: &Value) -> DoorResult<Value> {
    crate::cut_ops::execute_with_identity(state, "reserved:entorhinal", method, params, || {
        panic!("an archive restore does not need a hub box identity")
    })
}

async fn drive(state: &EngramState, dir: &Path, free: u64) {
    takeover::tick(state, store(state), &NoHub, &dir.join(SPOOL_FOLDER), |_| {
        Ok(free)
    })
    .await
    .unwrap();
}

async fn import_first_stream(state: &EngramState, dir: &Path, params: &Value) {
    // Keep the second stream pending in the in-memory scheduler while the first commits.
    state
        .hub_cuts
        .importing
        .start(RESTORE)
        .defer_stream(RESTORE, 1)
        .unwrap();
    drive(state, dir, u64::MAX).await;
    assert_eq!(
        call(state, "cut.status", params).unwrap()["takeover"],
        json!({"state":"in_progress","manifestVerified":true,"streams":[
            {"index":0,"state":"imported"},{"index":1,"state":"pending"},
        ]})
    );
}

fn database(dir: &Path) -> Connection {
    Connection::open(dir.join("store.db")).unwrap()
}

fn count(db: &Connection, sql: &str, cut: Id) -> i64 {
    db.query_row(sql, params![cut], |row| row.get(0)).unwrap()
}

fn assert_no_hub_objects(dir: &Path, cut: Id) {
    let db = database(dir);
    assert_eq!(
        count(
            &db,
            "SELECT count(*) FROM session_hub_object_receipts WHERE cut_id=?1",
            cut
        ),
        0
    );
    assert_eq!(
        count(
            &db,
            "SELECT count(*) FROM session_hub_outstanding_deletes WHERE cut_id=?1",
            cut
        ),
        0
    );
}

fn import_copy(dir: &Path, id: Id, bytes: &[u8], protection: &str) {
    let paths = Paths::new(dir, id);
    fs::create_dir_all(&paths.folder).unwrap();
    fs::write(&paths.published, bytes).unwrap();
    let digest: [u8; 32] = Sha256::digest(bytes).into();
    database(dir)
        .execute(
            "INSERT INTO session_archive_records (archive_id,size,sha256,created_at,protection)
         VALUES (?1,?2,?3,1,?4)",
            params![id, bytes.len() as i64, digest, protection],
        )
        .unwrap();
}

fn archive_bytes(id: Id, protection: SealProtection<'_>) -> Vec<u8> {
    archive_bytes_with_floors(id, protection, [0, 0])
}

fn archive_bytes_with_floors(
    id: Id,
    protection: SealProtection<'_>,
    floors: [usize; 2],
) -> Vec<u8> {
    let streams = [PAYLOAD, LONGER];
    let first_seq = if floors == [0, 0] { 1 } else { 3 };
    let items = [A, B]
        .into_iter()
        .zip(streams)
        .enumerate()
        .map(|(index, (stream, bytes))| {
            let len = bytes.len() as u64;
            let floor = floors[index];
            let mut prefix = RunningSha256::new();
            prefix.update(&bytes[..floor]);
            ManifestItem {
                digest: Sha256::digest(bytes).into(),
                end_offset: len,
                floor: floor as u64,
                index,
                midstate: Midstate {
                    chaining: prefix.chaining_value(),
                    tail: prefix.tail().to_vec(),
                },
                plain_length: len - floor as u64,
                records: vec![(index as u64 + first_seq, len)],
                seq_head: first_seq + 1,
                session_ref: SESSION,
                stream: stream.into(),
            }
        })
        .collect();
    let manifest = ArchiveManifest::new(
        id,
        items,
        serde_json::from_value::<ArchiveLabel>(label()).unwrap(),
    );
    let mut bytes = vec![];
    write_archive(&mut bytes, &manifest, 1, protection, |item, range| {
        Ok(streams[item.index][range.start as usize..range.end as usize].to_vec())
    })
    .unwrap();
    bytes
}

fn password_archive(id: Id) -> Vec<u8> {
    archive_bytes(
        id,
        SealProtection::Password {
            params: password_params(),
            wrap_key: &WRAP_KEY,
        },
    )
}

#[tokio::test(start_paused = true)]
async fn an_archive_restore_assigns_a_part_id_to_the_prefix_it_holds() {
    let _slot = test_support::kdf();
    let (dir, state) = setup();
    append(store(&state), A, &PAYLOAD[..2]);
    let bytes = archive_bytes_with_floors(
        ARCHIVE,
        SealProtection::Password {
            params: password_params(),
            wrap_key: &WRAP_KEY,
        },
        [4, 0],
    );
    import_copy(&dir.0, ARCHIVE, &bytes, "password");
    let ticket = issue(&state, Purpose::Restore(ARCHIVE), WRAP_KEY);
    let params = request(RESTORE, ARCHIVE, Some(&ticket));
    call(&state, "cut.takeover", &params).unwrap();
    drive(&state, &dir.0, u64::MAX).await;
    call(&state, "cut.accept", &params).unwrap();
    let (part, arrived, missing): (Vec<u8>, i64, i64) = database(&dir.0)
        .query_row(
            "SELECT fragment_part,h.arrived_end,h.missing_end FROM session_held_ranges h
           JOIN session_fragment_parts p ON h.fragment_part=p.part
          WHERE h.session_ref=?1 AND h.stream=?2 AND h.cut_id=?3",
            params![SESSION, A, RESTORE],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .unwrap();
    assert_eq!(part.len(), 16);
    assert_eq!((arrived, missing), (2, 4));
}

async fn write_source(state: &Arc<EngramState>, dir: &Path) -> Value {
    let items = [
        append(store(state), A, PAYLOAD),
        append(store(state), B, LONGER),
    ];
    let mut params = crate::cut_ops::view([0; 16], &items);
    params["cutId"] = json!(crate::hex16(&ARCHIVE));
    params["archive"] =
        json!({ "label":label(), "ticket":issue(state, Purpose::Archive, WRAP_KEY) });
    call(state, "cut.seal", &params).unwrap();
    let writer = tokio::spawn({
        let state = Arc::clone(state);
        let dir = dir.to_path_buf();
        async move { archive::run(&state, &dir).await }
    });
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let status = call(state, "cut.status", &params).unwrap();
            match status["archive"]["state"].as_str().unwrap() {
                "writing" => tokio::time::sleep(Duration::from_millis(5)).await,
                "written" => break,
                _ => panic!("archive writer reported {status}"),
            }
        }
    })
    .await
    .unwrap();
    writer.abort();
    assert!(writer.await.unwrap_err().is_cancelled());
    params
}

fn read(state: &EngramState, cut_id: Id, stream: &str) -> DoorResult<Value> {
    session_door::execute(
        state,
        stream,
        "session.read",
        &json!({
            "sessionRef":crate::hex16(&SESSION),"cutId":crate::hex16(&cut_id),"fromOffset":0,"limit":100,
        }),
    )
}

fn assert_archived_read(state: &EngramState, stream: &str, content: &[u8], archive_id: Id) {
    let reply = read(state, RESTORE, stream).unwrap();
    assert_eq!(reply["bytes"], crate::hex_bytes(content));
    assert_eq!(reply["digest"], crate::hex_bytes(&Sha256::digest(content)));
    assert_eq!(reply["sourceCutId"], crate::hex16(&archive_id));
}

#[cfg(unix)]
#[tokio::test(start_paused = true)]
async fn an_archive_restore_retries_a_failed_open_but_not_a_missing_file() {
    for missing in [false, true] {
        let (dir, state) = setup();
        import_copy(&dir.0, ARCHIVE, &password_archive(ARCHIVE), "password");
        let ticket = issue(&state, Purpose::Restore(ARCHIVE), WRAP_KEY);
        let params = request(RESTORE, ARCHIVE, Some(&ticket));
        call(&state, "cut.takeover", &params).unwrap();
        let path = Paths::new(&dir.0, ARCHIVE).published;
        let saved = path.with_extension("saved");
        fs::rename(&path, &saved).unwrap();
        if !missing {
            // A symlink loop makes open fail independently of the test user's
            // permissions; chmod would still let a privileged runner open it.
            std::os::unix::fs::symlink(&path, &path).unwrap();
        }
        assert_eq!(
            File::open(&path).unwrap_err().kind() == std::io::ErrorKind::NotFound,
            missing
        );

        let takeover = || call(&state, "cut.status", &params).unwrap()["takeover"].take();
        drive(&state, &dir.0, u64::MAX).await;
        if missing {
            assert_eq!(takeover()["state"], "failed");
            assert_eq!(takeover()["code"], "verify_failed");
        } else {
            assert_eq!(takeover()["state"], "in_progress");
            fs::rename(&saved, &path).unwrap();
            tokio::time::advance(Duration::from_secs(2)).await;
            drive(&state, &dir.0, u64::MAX).await;
            assert_eq!(takeover()["state"], "taken");
            assert_archived_read(&state, A, PAYLOAD, ARCHIVE);
        }
    }
}

#[tokio::test]
async fn password_restore_imports_without_enrollment_and_replays_after_release() {
    let (source_dir, source) = setup();
    write_source(&Arc::new(source), &source_dir.0).await;
    let bytes = fs::read(Paths::new(&source_dir.0, ARCHIVE).published).unwrap();
    let (dir, state) = setup();
    assert!(state.enrollment_checked().unwrap().is_none());
    import_copy(&dir.0, ARCHIVE, &bytes, "password");
    let ticket = issue(&state, Purpose::Restore(ARCHIVE), WRAP_KEY);
    let params = request(RESTORE, ARCHIVE, Some(&ticket));
    let fields = |phase| {
        json!({"takeover":phase,"index":null,"code":null,"detail":null,
        "agentId":label()["agentId"],"participants":label()["participants"]})
    };
    assert_eq!(
        call(&state, "cut.takeover", &params).unwrap(),
        fields("in_progress")
    );
    assert!(state
        .archive_tickets
        .bound_key(ticket_hash(&ticket), RESTORE)
        .is_ok());
    let db = database(&dir.0);
    let (author, sealed_key): (Vec<u8>, Vec<u8>) = db
        .query_row(
            "SELECT author,sealed_key FROM session_staged_takeover_jobs WHERE cut_id=?1",
            params![RESTORE],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert_eq!(author, [0; 16]);
    assert_eq!(sealed_key, [0; 81]);
    for (table, expected) in [
        ("session_staged_archive_restore_links", 1),
        ("session_archive_restore_links", 0),
        ("session_in_place_takeovers", 0),
    ] {
        assert_eq!(
            count(
                &db,
                &format!("SELECT count(*) FROM {table} WHERE cut_id=?1"),
                RESTORE
            ),
            expected,
        );
    }
    // Admission has not materialized the manifest's sessions or spool.
    assert!(store(&state)
        .session_wal_page(SESSION, 1, 10)
        .unwrap()
        .is_empty());
    assert!(!dir.0.join("hub-import").exists());
    drive(&state, &dir.0, u64::MAX).await;
    assert_eq!(
        call(&state, "cut.status", &params).unwrap()["takeover"]["state"],
        "taken"
    );
    for (stream, content) in [(A, PAYLOAD), (B, LONGER)] {
        assert_archived_read(&state, stream, content, ARCHIVE);
    }
    assert_eq!(
        call(&state, "cut.accept", &params).unwrap(),
        json!({"lifted":[]})
    );
    assert_eq!(
        call(&state, "cut.release", &params).unwrap(),
        json!({"outcome":"published","reservationDropped":true})
    );
    assert_eq!(
        read(&state, RESTORE, A).unwrap_err(),
        json!({"error":"cut_takeover_closed"})
    );
    assert_no_hub_objects(&dir.0, RESTORE);
    assert!(state
        .archive_tickets
        .bound_key(ticket_hash(&ticket), RESTORE)
        .is_err());
    let expected = call(&state, "cut.takeover", &params).unwrap();
    assert_eq!(expected, fields("taken"));
    fs::remove_file(Paths::new(&dir.0, ARCHIVE).published).unwrap();
    assert_eq!(call(&state, "cut.takeover", &params).unwrap(), expected);
    let another_ticket = issue(&state, Purpose::Restore(ARCHIVE), WRAP_KEY);
    assert_eq!(
        call(
            &state,
            "cut.takeover",
            &request(RESTORE, ARCHIVE, Some(&another_ticket))
        )
        .unwrap_err(),
        json!({"error":"id_reused"})
    );
}

#[tokio::test]
async fn same_computer_waits_for_release_and_accept_lifts_the_move_back_latch() {
    let (dir, state) = setup();
    let state = Arc::new(state);
    let seal = write_source(&state, &dir.0).await;
    let ticket = issue(&state, Purpose::Restore(ARCHIVE), WRAP_KEY);
    let restore = request(RESTORE, ARCHIVE, Some(&ticket));
    let before = store(&state).session_wal_page(SESSION, 1, 10).unwrap();
    assert_eq!(
        call(&state, "cut.takeover", &restore).unwrap_err(),
        json!({"error":"archive_not_found"})
    );
    call(&state, "cut.release", &seal).unwrap();
    assert_eq!(
        store(&state).session_cut_fence(SESSION).unwrap(),
        Some((ARCHIVE, true))
    );
    call(&state, "cut.takeover", &restore).unwrap();
    drive(&state, &dir.0, u64::MAX).await;
    assert_eq!(
        store(&state).session_cut_fence(SESSION).unwrap(),
        Some((RESTORE, false))
    );
    assert_eq!(
        store(&state).session_wal_page(SESSION, 1, 10).unwrap(),
        before
    );
    assert_eq!(
        call(&state, "cut.accept", &restore).unwrap(),
        json!({"lifted":[crate::hex16(&SESSION)]})
    );
    assert_eq!(store(&state).session_cut_fence(SESSION).unwrap(), None);
}

#[tokio::test(start_paused = true)]
async fn account_restore_resumes_at_the_archive_epoch_after_restart() {
    let _slot = test_support::kdf();
    let (dir, state) = setup();
    let accounts = state.keystore.as_ref().unwrap();
    accounts.enroll_for_test();
    let account_id = [0xaa; 16];
    accounts.mark_cloud_account(account_id).unwrap();
    let keys = state.enrollment_checked().unwrap().unwrap();
    let (epoch, bmk) = keys.write_key().unwrap();
    let bytes = archive_bytes(
        ARCHIVE,
        SealProtection::AccountKeys(AccountKey {
            account_id,
            epoch,
            master_key: &bmk,
        }),
    );
    import_copy(&dir.0, ARCHIVE, &bytes, "account_keys");
    let params = request(RESTORE, ARCHIVE, None);
    call(&state, "cut.takeover", &params).unwrap();
    import_first_stream(&state, &dir.0, &params).await;
    assert_archived_read(&state, A, PAYLOAD, ARCHIVE);

    // Keep the old master key but make a different one current before reopening.
    accounts
        .update_after_rotation(
            epoch + 1,
            [0x93; 32],
            keys.wrapper_locator,
            keys.wrapper_wire.clone(),
            keys.control_head,
            keys.control_seq,
            keys.roster_devices.clone(),
        )
        .unwrap();
    drop(keys);
    drop(state);

    let (_, reopened) = test_support::ceremony_test_state_at(dir.0.clone());
    assert_eq!(
        reopened.enrollment_checked().unwrap().unwrap().write_key(),
        Some((epoch + 1, [0x93; 32]))
    );
    drive(&reopened, &dir.0, u64::MAX).await;
    assert_eq!(
        call(&reopened, "cut.status", &params).unwrap()["takeover"]["state"],
        "taken"
    );
    assert_archived_read(&reopened, A, PAYLOAD, ARCHIVE);
    assert_archived_read(&reopened, B, LONGER, ARCHIVE);
}

#[tokio::test]
async fn after_a_purge_archives_take_a_password_and_both_questions_count_the_old_ones() {
    let _slot = test_support::kdf();
    let (dir, state) = setup();
    let accounts = state.keystore.as_ref().unwrap();
    accounts.enroll_for_test();
    let account_id = [0xaa; 16];
    accounts.mark_cloud_account(account_id).unwrap();
    let keys = state.enrollment_checked().unwrap().unwrap();
    let (epoch, bmk) = keys.write_key().unwrap();
    let sealed = |account_id| {
        archive_bytes(
            ARCHIVE,
            SealProtection::AccountKeys(AccountKey {
                account_id,
                epoch,
                master_key: &bmk,
            }),
        )
    };
    let protection = || {
        let door =
            |method| session_door::execute(&state, "reserved:entorhinal", method, &json!({}));
        let list = crate::archive::ops::list(&state).unwrap();
        (
            door("archive.protection").unwrap()["protection"].take(),
            list["protection"].clone(),
        )
    };
    let unenroll = || {
        let params = json!({"confirmPhrase":"delete my local engram enrollment"});
        crate::approval::prepare(&state, "engram.unenroll", &params)
            .unwrap()
            .unwrap()
    };
    let purge = || crate::approval::purge_effect(&state).unwrap();
    assert!(!purge().contains("archive file"), "{}", purge());
    // One file of this account; the others open without its keys, or never here.
    import_copy(&dir.0, ARCHIVE, &sealed(account_id), "account_keys");
    import_copy(&dir.0, OTHER, &password_archive(OTHER), "password");
    assert_eq!(protection(), (json!("account_keys"), json!("account_keys")));
    assert_eq!(
        purge(),
        "permanently purge the backup account and all cloud backups; 1 archive file here can't be \
         opened once this computer leaves the account; long conversations can't be moved or \
         archived afterwards"
    );

    accounts.mark_cloud_purged().unwrap();
    assert_eq!(
        protection(),
        (json!("password_required"), json!("password"))
    );
    let prompt = unenroll();
    assert!(
        prompt
            .contains("1 archive file here can't be opened and long conversations can't be moved"),
        "{prompt}"
    );
    let seal = |ticket: Option<&Value>| {
        let mut params =
            json!({"cutId":crate::hex16(&[0x55; 16]),"items":[],"archive":{"label":label()}});
        if let Some(ticket) = ticket {
            params["archive"]["ticket"] = ticket.clone();
        }
        call(&state, "cut.seal", &params)
    };
    assert_eq!(
        seal(None).unwrap_err()["error"],
        "archive_protection_unavailable"
    );
    let ticket = issue(&state, Purpose::Archive, WRAP_KEY);
    assert_eq!(seal(Some(&ticket)).unwrap()["archive"]["state"], "writing");
    // The keys are still here, so the older file still opens.
    call(&state, "cut.takeover", &request(RESTORE, ARCHIVE, None)).unwrap();
}

/// A computer that has restored the first of two streams of an archive sealed
/// with its account's keys.
async fn half_restored_account_archive() -> (TestDirectory, EngramState, Value) {
    let (dir, state) = setup();
    let accounts = state.keystore.as_ref().unwrap();
    accounts.enroll_for_test();
    let account_id = [0xaa; 16];
    accounts.mark_cloud_account(account_id).unwrap();
    let (epoch, bmk) = state
        .enrollment_checked()
        .unwrap()
        .unwrap()
        .write_key()
        .unwrap();
    let bytes = archive_bytes(
        ARCHIVE,
        SealProtection::AccountKeys(AccountKey {
            account_id,
            epoch,
            master_key: &bmk,
        }),
    );
    import_copy(&dir.0, ARCHIVE, &bytes, "account_keys");
    let params = request(RESTORE, ARCHIVE, None);
    call(&state, "cut.takeover", &params).unwrap();
    import_first_stream(&state, &dir.0, &params).await;
    (dir, state, params)
}

#[tokio::test(start_paused = true)]
async fn an_account_restore_waits_for_the_vault_and_then_finishes() {
    let _slot = test_support::kdf();
    let (dir, state, params) = half_restored_account_archive().await;
    let takeover = || call(&state, "cut.status", &params).unwrap()["takeover"].take();
    let halfway = takeover();

    let accounts = state.keystore.as_ref().unwrap();
    accounts.simulate_vault_outage();
    let mut tries = 0;
    // The driver looks at a running restore once a second.
    for _ in 0..1200 {
        tokio::time::advance(Duration::from_secs(1)).await;
        let retries = &state.hub_cuts.importing.retries;
        tries += u32::from(retries.lock().unwrap().due(RESTORE, KEYS));
        drive(&state, &dir.0, u64::MAX).await;
    }
    assert_eq!(takeover(), halfway);
    // After 1, 2, 4, 8, 16, 32, 64, 128, 256 and 512 seconds, then every
    // five minutes.
    assert_eq!(tries, 12);

    accounts.end_vault_outage();
    for _ in 0..600 {
        tokio::time::advance(Duration::from_secs(1)).await;
        drive(&state, &dir.0, u64::MAX).await;
    }
    assert_eq!(takeover()["state"], "taken");
    assert_archived_read(&state, A, PAYLOAD, ARCHIVE);
    assert_archived_read(&state, B, LONGER, ARCHIVE);
}

/// The account was deleted while a restore was half done, and this computer set
/// its old setup aside. Then a new setup of the same account came, whose first
/// key has the same number.
#[tokio::test(start_paused = true)]
async fn an_account_restore_goes_on_with_the_keys_of_an_earlier_setup() {
    let _slot = test_support::kdf();
    for new_setup in [false, true] {
        let (dir, state, params) = half_restored_account_archive().await;
        let accounts = state.keystore.as_ref().unwrap();
        let mut next = accounts.load().unwrap().unwrap();
        accounts.mark_cloud_purged().unwrap();
        state.set_old_setup_aside().unwrap();
        if new_setup {
            next.keyset_id = [0x99; 16];
            next.bmks[0].1 = [0x98; 32];
            accounts.install(&next).unwrap();
        }
        accounts.simulate_vault_outage();
        for _ in 0..10 {
            tokio::time::advance(Duration::from_secs(1)).await;
            drive(&state, &dir.0, u64::MAX).await;
        }
        let takeover = || call(&state, "cut.status", &params).unwrap()["takeover"].take();
        assert_ne!(takeover()["state"], "failed", "it waits for the vault");
        if new_setup {
            // After an outage, the setup waits by the real clock before it asks
            // the vault again. This test only moves the virtual one.
            accounts.end_vault_outage();
        } else {
            accounts.test_vault().state().unreachable = None;
        }
        for _ in 0..600 {
            tokio::time::advance(Duration::from_secs(1)).await;
            drive(&state, &dir.0, u64::MAX).await;
        }
        assert_eq!(takeover()["state"], "taken", "new setup: {new_setup}");
        assert_archived_read(&state, A, PAYLOAD, ARCHIVE);
        assert_archived_read(&state, B, LONGER, ARCHIVE);

        // A new restore opens the file as well, but not without those keys.
        let code = if new_setup {
            "archive_unreadable"
        } else {
            "archive_protection_unavailable"
        };
        let again = |id| call(&state, "cut.takeover", &request([id; 16], ARCHIVE, None));
        if let Err(refused) = again(0x44) {
            assert_ne!(refused["error"], code, "{refused}");
        }
        accounts.test_vault().remove_item("earlier-keys");
        let refused = again(0x45).unwrap_err();
        assert_eq!(refused["error"], code, "{refused}");
    }
}

#[tokio::test(start_paused = true)]
async fn an_account_restore_fails_when_the_keys_are_gone_for_good() {
    let _slot = test_support::kdf();
    let (dir, state, params) = half_restored_account_archive().await;
    let accounts = state.keystore.as_ref().unwrap();
    accounts.forget_cached_keys();
    accounts.test_vault().remove_item("keys");
    // The second stream waits a second after its first try.
    tokio::time::advance(Duration::from_secs(1)).await;
    drive(&state, &dir.0, u64::MAX).await;
    let takeover = call(&state, "cut.status", &params).unwrap()["takeover"].take();
    assert_eq!(takeover["state"], "failed");
    assert_eq!(takeover["code"], "verify_failed");
}

#[test]
fn pruned_cloud_prefix_can_be_archived_and_restored_real_worker() {
    use crate::hub_cut_jobs::tests::{folded_source, FoldedSource};
    use engram_worker_harness::proxy::{ProxyFault, RecordingProxy};

    let _kdf = test_support::kdf();
    let _serial = test_support::SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let Some(FoldedSource {
        worker,
        path,
        source,
        item,
        bytes,
        closed_slab,
        ..
    }) = folded_source()
    else {
        return;
    };
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    source.settings.test_cloud_url(&proxy.url());
    let marker = crate::hex16(&closed_slab);
    proxy.set_fault(Some(Box::new(move |request| {
        (request.method == "GET" && request.path.contains(&marker))
            .then_some(ProxyFault::Status(404))
    })));
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    // The computer slept: its lease ran out, and since everything is uploaded,
    // nothing asks for a new one.
    let mut row = store(&source).get_lease_state(SESSION).unwrap().unwrap();
    row.state = engram_store::LeaseState::LocalOnly;
    store(&source).put_lease_state(&row).unwrap();
    store(&source)
        .put_lease_loss_cause(SESSION, Some(engram_store::LeaseLossCause::Expired))
        .unwrap();
    let seal = |id| {
        let mut params = crate::cut_ops::view([0; 16], std::slice::from_ref(&item));
        params["cutId"] = json!(crate::hex16(&id));
        params["archive"] = json!({"label":label()});
        call(&source, "cut.seal", &params).unwrap();
        params
    };
    let wait = |params: &Value| {
        runtime.block_on(async {
            let state = Arc::clone(&source);
            let dir = path.clone();
            let writer = tokio::spawn(async move { archive::run(&state, &dir).await });
            let result = tokio::time::timeout(Duration::from_secs(30), async {
                loop {
                    let status = call(&source, "cut.status", params).unwrap();
                    if status["archive"]["state"] != "writing" {
                        break status;
                    }
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
            .await
            .unwrap();
            writer.abort();
            assert!(writer.await.unwrap_err().is_cancelled());
            result
        })
    };
    let missing = wait(&seal(OTHER));
    assert_eq!(missing["archive"]["state"], "failed", "{missing}");
    assert_eq!(
        store(&source)
            .archive_job(OTHER)
            .unwrap()
            .unwrap()
            .failure_code
            .as_deref(),
        Some("cut_range_not_local")
    );
    let marker = crate::hex16(&closed_slab);
    let mut fail_once = true;
    proxy.set_fault(Some(Box::new(move |request| {
        if request.method == "GET" && request.path.contains(&marker) && fail_once {
            fail_once = false;
            Some(ProxyFault::Status(503))
        } else {
            None
        }
    })));
    let params = seal(ARCHIVE);
    let saved = wait(&params);
    assert_eq!(saved["archive"]["state"], "written", "{saved}");
    assert!(proxy
        .take_requests()
        .iter()
        .any(|request| request.fault == Some(ProxyFault::Status(503))));
    assert_eq!(
        store(&source).session_wal_held_range(SESSION).unwrap(),
        Some((4, 4))
    );
    call(&source, "cut.release", &params).unwrap();

    let restore = request(RESTORE, ARCHIVE, None);
    call(&source, "cut.takeover", &restore).unwrap();
    runtime.block_on(drive(&source, &path, u64::MAX));
    let status = call(&source, "cut.status", &restore).unwrap();
    assert_eq!(status["takeover"]["state"], "taken", "{status}");
    for (page, expected) in bytes.chunks(900_000).enumerate() {
        let reply = session_door::execute(&source, A, "session.read", &json!({"sessionRef":crate::hex16(&SESSION),"cutId":crate::hex16(&RESTORE),"fromOffset":page * 900_000,"limit":expected.len()})).unwrap();
        assert_eq!(reply["bytes"], crate::hex_bytes(expected));
        assert_eq!(reply["digest"], crate::hex_bytes(&item.digest));
    }
    drop(source);
    std::fs::remove_dir_all(path).unwrap();
}

/// The chat was deleted and the cloud has signed that. Its container is still
/// there, for good if another stream in it lives on. A restore from the archive
/// brings the whole chat back, here and in the cloud, on the computer that
/// deleted it and on one that never had it.
#[test]
fn a_restore_after_a_signed_deletion_stays_whole_real_worker() {
    signed_deletion_restore(DeferredRestore::Resume);
}

#[test]
fn a_deferred_restore_does_not_take_a_chat_back_from_its_new_holder_real_worker() {
    signed_deletion_restore(DeferredRestore::ForeignHolder);
}

#[test]
fn discarding_a_deferred_restore_reaches_the_cloud_when_uploads_resume_real_worker() {
    signed_deletion_restore(DeferredRestore::Discard);
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DeferredRestore {
    Resume,
    ForeignHolder,
    Discard,
}

fn signed_deletion_restore(followup: DeferredRestore) {
    use crate::{test_support::*, IdleSessionRelease, ObjectReadCaller};
    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let cases = [false, true].into_iter().flat_map(|in_place| {
        [(true, true), (true, false), (false, false)]
            .map(move |(other_lives, elsewhere)| (in_place, other_lives, elsewhere))
    });
    for (in_place, other_lives, elsewhere) in cases {
        if followup != DeferredRestore::Resume && (in_place || !elsewhere) {
            continue;
        }
        let case =
            format!("in place={in_place} other stream lives={other_lives} elsewhere={elsewhere}");
        let Some((worker, path, source, target, _)) = session_fix_worker_with_bindings(
            SESSION,
            engram_worker_harness::HarnessBindings {
                cloud_plane_version: 3,
                ..Default::default()
            },
        ) else {
            return;
        };
        let source_dir = TestDirectory(path);
        source.settings.test_cloud_url(&worker.base_url());
        session_fix_acquire(&source, &target, SESSION);
        session_fix_pub(&source, SESSION, engram_store::LeasePubOk::Ok);
        append(store(&source), A, PAYLOAD);
        append(store(&source), B, LONGER);
        session_idle_settle(&source, &target, SESSION);
        let door = |state: &EngramState, stream: &str, method: &str, params: Value| {
            let mut request = json!({"sessionRef":crate::hex16(&SESSION)});
            request
                .as_object_mut()
                .unwrap()
                .extend(params.as_object().unwrap().clone());
            session_door::execute(state, stream, method, &request)
        };
        for stream in [A, B].into_iter().take(if other_lives { 1 } else { 2 }) {
            door(&source, stream, "session.discard", json!({})).unwrap();
        }
        let ks = source.enrollment().unwrap();
        let settle_discard = |state: &EngramState| {
            let ks = state.enrollment().unwrap();
            for _ in 0..8 {
                state
                    .drive_session_writer(&target, &ks, SESSION, false)
                    .unwrap();
            }
            assert!(
                !crate::session_trim_pending(store(state), SESSION).unwrap(),
                "{case}"
            );
            session_idle_settle(state, &target, SESSION);
        };
        settle_discard(&source);
        let deleted = store(&source)
            .session_confirmed_state(SESSION)
            .unwrap()
            .unwrap();
        assert_eq!(deleted.streams[0].floor, PAYLOAD.len() as u64, "{case}");

        // Where the chat is restored.
        let (dir, state, original) = if elsewhere {
            session_idle_age(&source, SESSION);
            assert_eq!(
                source.release_idle_session(&target, &ks, SESSION).unwrap(),
                IdleSessionRelease::Released
            );
            let keys = crate::fold_scale_worker::second_device(&worker, &source);
            let (dir, state) = setup();
            state
                .keystore
                .as_ref()
                .unwrap()
                .write_legacy_for_test(&keys);
            state.settings.test_cloud_url(&worker.base_url());
            target
                .ensure_worker_token(&state.enrollment().unwrap())
                .unwrap();
            (dir, state, Some((source_dir, source)))
        } else {
            (source_dir, source, None)
        };
        import_copy(&dir.0, ARCHIVE, &password_archive(ARCHIVE), "password");
        let ticket = {
            // The ticket's timer needs a runtime.
            let _runtime = runtime.enter();
            issue(&state, Purpose::Restore(ARCHIVE), WRAP_KEY)
        };
        let restore = request(RESTORE, ARCHIVE, Some(&ticket));
        call(&state, "cut.takeover", &restore).unwrap();
        if in_place {
            crate::hub_cut_jobs::receiver_test_fixtures::seed_in_place_job(
                &database(&dir.0),
                RESTORE,
            );
        }
        runtime.block_on(drive(&state, &dir.0, u64::MAX));
        assert_eq!(
            call(&state, "cut.status", &restore).unwrap()["takeover"]["state"],
            "taken",
            "{case}"
        );
        for (stream, content) in [(A, PAYLOAD), (B, LONGER)] {
            assert_archived_read(&state, stream, content, ARCHIVE);
        }
        let whole = |state: &EngramState, added: &[u8]| {
            for (stream, content) in [(A, [PAYLOAD, added].concat()), (B, LONGER.to_vec())] {
                let read = door(
                    state,
                    stream,
                    "session.read",
                    json!({"fromOffset":0,"limit":200}),
                );
                assert_eq!(
                    read.unwrap()["bytes"],
                    crate::hex_bytes(&content),
                    "{case} {stream}"
                );
            }
        };
        call(&state, "cut.accept", &restore).unwrap();
        whole(&state, b"");
        assert_eq!(
            store(&state).accepted_hub_import_cut(SESSION).unwrap(),
            Some(RESTORE)
        );
        drop(state);
        let (_, state) = ceremony_test_state_at(dir.0.clone());
        state.settings.test_cloud_url(&worker.base_url());
        target
            .ensure_worker_token(&state.enrollment().unwrap())
            .unwrap();
        let account = state.enrollment().unwrap().account_id;
        let pause = !in_place && elsewhere;
        if pause {
            store(&state)
                .with_backup_app_write(account, |write| {
                    write.put_pause(engram_store::BackupPause {
                        started_at_ms: crate::backup_app::now_ms(),
                        until_at_ms: None,
                    })
                })
                .unwrap();
        }
        // The background work can come before the release of the cut.
        let tick = |state: &EngramState| {
            state.session_writer_scheduler_tick(
                &target,
                &mut crate::SessionWriterScheduler::default(),
            )
        };
        tick(&state);
        whole(&state, b"");
        call(&state, "cut.release", &restore).unwrap();
        for _ in 0..8 {
            tick(&state);
        }
        if pause {
            assert!(
                store(&state)
                    .deferred_receiver_replacement(SESSION)
                    .unwrap()
                    .is_some(),
                "{case}"
            );
            assert_eq!(
                store(&state).accepted_hub_import_cut(SESSION).unwrap(),
                None,
                "{case}"
            );
            assert!(
                !store(&state)
                    .session_takeover_is_requested(SESSION)
                    .unwrap(),
                "{case}"
            );
            assert!(
                store(&state).has_archive_restore_proof(SESSION).unwrap(),
                "{case}"
            );
        }
        if followup == DeferredRestore::ForeignHolder {
            let (_source_dir, source) = original.unwrap();
            a_peer_writes_after_the_restore_lease_lapses(&state, &source, &target);
            return;
        }
        if followup == DeferredRestore::Discard {
            for stream in [A, B] {
                door(&state, stream, "session.discard", json!({})).unwrap();
            }
            assert!(!store(&state).has_archive_restore_proof(SESSION).unwrap());
            assert_eq!(
                store(&state)
                    .deferred_receiver_replacement(SESSION)
                    .unwrap(),
                None
            );
            store(&state)
                .with_backup_app_write(account, |write| write.clear_pause())
                .unwrap();
            settle_discard(&state);
            session_idle_age(&state, SESSION);
            let ks = state.enrollment().unwrap();
            assert_eq!(
                state.release_idle_session(&target, &ks, SESSION).unwrap(),
                IdleSessionRelease::Released
            );
            assert!(
                crate::session::device_lease::read(&target, ks.account_id, SESSION)
                    .unwrap()
                    .1
                    .is_none()
            );
            return;
        }
        let state = if pause {
            drop(state);
            let (_, state) = ceremony_test_state_at(dir.0.clone());
            state.settings.test_cloud_url(&worker.base_url());
            store(&state)
                .with_backup_app_write(account, |write| write.clear_pause())
                .unwrap();
            for _ in 0..8 {
                tick(&state);
            }
            state
        } else {
            state
        };
        let row = store(&state).get_lease_state(SESSION).unwrap().unwrap();
        assert_eq!(row.state, engram_store::LeaseState::Active, "{case}");
        whole(&state, b"");
        session_fix_pub(&state, SESSION, engram_store::LeasePubOk::Ok);
        let added = b" and what came later";
        door(
            &state,
            A,
            "session.admit",
            json!({"fromOffset":PAYLOAD.len(),"bytes":crate::hex_bytes(added)}),
        )
        .unwrap();
        session_idle_settle(&state, &target, SESSION);
        whole(&state, added);
        let ks = state.enrollment().unwrap();
        let (_, token) =
            crate::read_current_session_token(&target, &ks, SESSION, ObjectReadCaller::Other)
                .unwrap()
                .unwrap();
        let mut in_cloud = std::collections::BTreeMap::<String, Vec<u8>>::new();
        crate::session::state::visit_records(
            &target,
            &ks,
            &token.body,
            None,
            ObjectReadCaller::Other,
            |_, record| {
                let bytes = in_cloud.entry(record.stream).or_default();
                assert_eq!(record.offset, bytes.len() as u64, "{case}: from the start");
                bytes.extend(record.bytes);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(
            in_cloud.into_values().collect::<Vec<_>>(),
            [[PAYLOAD, added.as_slice()].concat(), LONGER.to_vec()],
            "{case}"
        );
        assert_eq!(
            store(&state).accepted_hub_import_cut(SESSION).unwrap(),
            None,
            "{case}"
        );
        call(&state, "cut.accept", &restore).unwrap();
        assert_eq!(
            store(&state).accepted_hub_import_cut(SESSION).unwrap(),
            None,
            "{case}: replay"
        );
        door(&state, A, "session.discard", json!({})).unwrap();
        settle_discard(&state);
        let signed = store(&state)
            .session_confirmed_state(SESSION)
            .unwrap()
            .unwrap();
        assert_eq!(
            signed.streams[0].floor,
            (PAYLOAD.len() + added.len()) as u64,
            "{case}: later discard"
        );
        drop(state);
        drop(dir);
    }
}

fn a_peer_writes_after_the_restore_lease_lapses(
    receiver: &EngramState,
    peer: &EngramState,
    target: &crate::cloud::CloudTarget,
) {
    use crate::{
        cloud,
        session::{device_lease, lease_driver},
        test_support::*,
    };
    use engram_store::{LeaseLossCause, LeaseState};

    struct ResetClock;
    impl Drop for ResetClock {
        fn drop(&mut self) {
            cloud::SESSION_TEST_NOW_MS.set(None);
        }
    }
    let _reset = ResetClock;
    let ks = receiver.enrollment().unwrap();
    let account = ks.account_id;
    let old = target.session_status(account, SESSION).unwrap();
    let (_, container) = device_lease::read(target, account, SESSION).unwrap();
    cloud::SESSION_TEST_NOW_MS.set(Some(container.unwrap().holder_lease_expires_at + 60_000));
    let (_, expired) = device_lease::read(target, account, SESSION).unwrap();
    assert!(!expired.unwrap().holder_lease_unexpired);

    release_store_device_leases(peer);
    let peer_target = cloud::CloudTarget::new(target.base_url.clone(), target.jwt.clone(), None);
    session_fix_acquire(peer, &peer_target, SESSION);
    session_fix_pub(peer, SESSION, engram_store::LeasePubOk::Ok);
    session_door::execute(
        peer,
        B,
        "session.admit",
        &json!({"sessionRef":crate::hex16(&SESSION),"fromOffset":LONGER.len(),"bytes":"21"}),
    )
    .unwrap();
    session_idle_settle(peer, &peer_target, SESSION);
    let continued = peer_target.session_status(account, SESSION).unwrap();
    assert_ne!(continued["currentObjectId"], old["currentObjectId"]);

    // The restarted receiver is recovering the binding recorded before sleep.
    let store = store(receiver);
    let mut row = store.get_lease_state(SESSION).unwrap().unwrap();
    row.state = LeaseState::TakeoverVerify;
    row.renewal_deadline_unix_ms = None;
    store.put_lease_state(&row).unwrap();
    let transport = lease_driver::CloudLeaseTransport {
        target: target.clone(),
        account_id: account,
        session_ref: SESSION,
        holder: ks.device_pseudonym,
    };
    let mut driver = lease_driver::LeaseDriver::load(store, SESSION, transport).unwrap();
    assert!(matches!(
        driver.recover_binding(),
        Err(lease_driver::DriverError::ForeignHolder)
    ));
    assert_eq!(
        store.get_lease_state(SESSION).unwrap().unwrap().state,
        LeaseState::LocalOnly
    );
    assert_eq!(
        store.lease_loss_cause(SESSION).unwrap(),
        Some(LeaseLossCause::ForeignHolder)
    );
    assert!(!store.has_archive_restore_proof(SESSION).unwrap());
    assert!(!store.session_takeover_is_requested(SESSION).unwrap());
    store
        .with_backup_app_write(account, |write| write.clear_pause())
        .unwrap();
    let mut scheduler = crate::SessionWriterScheduler::default();
    for _ in 0..3 {
        receiver.session_writer_scheduler_tick(target, &mut scheduler);
    }
    let after = peer_target.session_status(account, SESSION).unwrap();
    assert_eq!(after["holder"], continued["holder"]);
    assert_eq!(after["currentObjectId"], continued["currentObjectId"]);
}

#[tokio::test(start_paused = true)]
async fn password_restore_restart_refuses_reads_and_accept_until_abort() {
    password_restore_without_ticket(false).await;
}

#[tokio::test(start_paused = true)]
async fn staged_password_restore_without_ticket_stays_closed_until_abort() {
    password_restore_without_ticket(true).await;
}

async fn password_restore_without_ticket(staged: bool) {
    let (dir, state) = setup();
    let bytes = password_archive(ARCHIVE);
    import_copy(&dir.0, ARCHIVE, &bytes, "password");
    let ticket = issue(&state, Purpose::Restore(ARCHIVE), WRAP_KEY);
    let params = request(RESTORE, ARCHIVE, Some(&ticket));
    call(&state, "cut.takeover", &params).unwrap();
    if !staged {
        crate::hub_cut_jobs::receiver_test_fixtures::seed_in_place_job(&database(&dir.0), RESTORE);
    }
    import_first_stream(&state, &dir.0, &params).await;
    assert!(call(&state, "cut.read", &params).is_ok());
    if staged {
        let db = database(&dir.0);
        for (table, count) in [
            ("session_archive_restore_links", 0),
            ("session_staged_archive_restore_links", 1),
            (engram_store::test_history_tables().records, 0),
        ] {
            assert_eq!(
                db.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| row
                    .get::<_, i64>(0))
                    .unwrap(),
                count
            );
        }
    }
    drop(state);

    // A kill can leave ciphertext on disk because the spool guard never drops.
    let spool = dir.0.join(SPOOL_FOLDER).join(crate::hex16(&RESTORE));
    fs::create_dir_all(&spool).unwrap();
    fs::write(spool.join("stream.frames"), &bytes[bytes.len() - 16..]).unwrap();
    let (_, reopened) = test_support::ceremony_test_state_at(dir.0.clone());
    let mut worker = std::pin::pin!(takeover::run(&reopened, store(&reopened), &dir.0));
    tokio::select! {
        _ = &mut worker => panic!("the takeover worker exited"),
        result = tokio::time::timeout(Duration::from_secs(5), async {
            while call(&reopened, "cut.status", &params).unwrap()["takeover"]["state"] == "in_progress" {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }) => result.expect("password restore did not reach a failure"),
    }
    assert_eq!(
        call(&reopened, "cut.status", &params).unwrap()["takeover"],
        json!({"state":"failed","manifestVerified":true,"index":null,
               "code":"archive_ticket_unknown","detail":null})
    );
    let refused = Err(json!({"error":"archive_ticket_unknown"}));
    assert_eq!(
        ["cut.read", "cut.accept"].map(|method| call(&reopened, method, &params)),
        [refused.clone(), refused]
    );
    assert_eq!(
        call(&reopened, "cut.release", &params).unwrap_err(),
        json!({"error":"cut_takeover_closed"})
    );
    assert_eq!(
        call(&reopened, "cut.abort", &params).unwrap(),
        json!({"outcome":"aborted","reservationDropped":true})
    );
    assert_eq!(
        call(&reopened, "cut.status", &params).unwrap()["takeover"]["state"],
        "aborted"
    );
    assert_eq!(
        read(&reopened, RESTORE, A).unwrap_err(),
        json!({"error":"cut_takeover_closed"})
    );
    assert!(!spool.exists());
    assert_no_hub_objects(&dir.0, RESTORE);
}

#[tokio::test]
async fn restore_accept_and_spent_commit_together_and_spent_does_not_block_restore() {
    let (dir, state) = setup();
    import_copy(&dir.0, ARCHIVE, &password_archive(ARCHIVE), "password");
    let ticket = issue(&state, Purpose::Restore(ARCHIVE), WRAP_KEY);
    let params = request(RESTORE, ARCHIVE, Some(&ticket));
    call(&state, "cut.takeover", &params).unwrap();
    drive(&state, &dir.0, u64::MAX).await;

    let db = database(&dir.0);
    let spent = || {
        count(
            &db,
            "SELECT spent FROM session_archive_records WHERE archive_id=?1",
            ARCHIVE,
        )
    };
    assert_eq!(spent(), 0);
    db.execute_batch(
        "CREATE TRIGGER reject_spent BEFORE UPDATE OF spent ON session_archive_records
         BEGIN SELECT RAISE(ABORT, 'fixture rejected spent'); END;",
    )
    .unwrap();
    assert_eq!(
        call(&state, "cut.accept", &params).unwrap_err()["error"],
        "unavailable"
    );
    assert_eq!(spent(), 0);
    assert_eq!(
        store(&state).hub_takeover(RESTORE).unwrap().unwrap().phase,
        engram_store::HubTakeoverPhase::Taken
    );
    assert_eq!(
        store(&state).session_cut_fence(SESSION).unwrap(),
        Some((RESTORE, false))
    );
    db.execute_batch("DROP TRIGGER reject_spent").unwrap();

    let accepted = call(&state, "cut.accept", &params).unwrap();
    assert_eq!(spent(), 1);
    assert_eq!(call(&state, "cut.accept", &params).unwrap(), accepted);
    call(&state, "cut.release", &params).unwrap();

    let ticket = issue(&state, Purpose::Restore(ARCHIVE), WRAP_KEY);
    let later = request(OTHER, ARCHIVE, Some(&ticket));
    assert_eq!(
        call(&state, "cut.takeover", &later).unwrap()["takeover"],
        "in_progress"
    );
    drive(&state, &dir.0, u64::MAX).await;
    assert_eq!(
        call(&state, "cut.status", &later).unwrap()["takeover"]["state"],
        "taken"
    );
    call(&state, "cut.accept", &later).unwrap();
    assert_eq!(spent(), 1);
}

#[tokio::test]
async fn hub_cut_read_omits_source_cut_id() {
    let (_dir, state) = setup();
    let item = append(store(&state), A, PAYLOAD);
    seal(&state, OTHER, &[item]).unwrap();
    Driver::default()
        .tick(store(&state), &FixtureHub::default())
        .await
        .unwrap();
    let reply = read(&state, OTHER, A).unwrap();
    assert_eq!(reply["bytes"], crate::hex_bytes(PAYLOAD));
    assert!(reply.get("sourceCutId").is_none());
}

#[tokio::test(start_paused = true)]
async fn password_admission_checks_replay_header_and_tickets_before_open_or_disk() {
    let (dir, state) = setup();
    let valid = issue(&state, Purpose::Restore(ARCHIVE), WRAP_KEY);
    let params = request(RESTORE, ARCHIVE, Some(&valid));
    let path = Paths::new(&dir.0, ARCHIVE).published;
    let refuse = |params: &Value, error| {
        assert_eq!(call(&state, "cut.takeover", params).unwrap_err(), error);
        assert!(store(&state).session_cut(RESTORE).unwrap().is_none());
        assert!(store(&state)
            .archive_restore_link(RESTORE)
            .unwrap()
            .is_none());
        assert!(store(&state)
            .session_wal_page(SESSION, 1, 10)
            .unwrap()
            .is_empty());
        assert!(state
            .archive_tickets
            .bound_key(ticket_hash(&valid), RESTORE)
            .is_err());
        assert!(!dir.0.join("hub-import").exists());
    };
    refuse(&params, json!({"error":"archive_not_found"}));
    let bytes = password_archive(ARCHIVE);
    import_copy(&dir.0, ARCHIVE, &bytes, "password");
    fs::remove_file(&path).unwrap();
    refuse(&params, json!({"error":"archive_not_found"}));

    let damaged = json!({"error":"archive_unreadable","reason":"damaged"});
    fs::write(&path, password_archive(OTHER)).unwrap();
    // Even the absence of a required ticket must not hide a wrong header id.
    refuse(&request(RESTORE, ARCHIVE, None), damaged.clone());
    fs::write(&path, b"short header").unwrap();
    refuse(&params, damaged.clone());
    fs::write(&path, &bytes[..bytes.len() - 1]).unwrap();
    refuse(&params, damaged.clone());
    let mut trailing = bytes.clone();
    trailing.push(0);
    fs::write(&path, trailing).unwrap();
    refuse(&params, damaged);

    let unknown = json!({"error":"archive_ticket_unknown"});
    // Keep trailing bytes for these cases: ticket lookup comes before the length walk.
    refuse(&request(RESTORE, ARCHIVE, None), unknown.clone());
    let expired = issue(&state, Purpose::Restore(ARCHIVE), WRAP_KEY);
    tokio::time::advance(Duration::from_secs(15 * 60)).await;
    refuse(&request(RESTORE, ARCHIVE, Some(&expired)), unknown.clone());
    let unknown_ticket = json!("0".repeat(64));
    let wrong_purpose = issue(&state, Purpose::Archive, WRAP_KEY);
    let wrong_archive = issue(&state, Purpose::Restore(OTHER), WRAP_KEY);
    for ticket in [&unknown_ticket, &wrong_purpose, &wrong_archive] {
        refuse(&request(RESTORE, ARCHIVE, Some(ticket)), unknown.clone());
    }
    fs::write(&path, &bytes).unwrap();
    let wrong_key = issue(&state, Purpose::Restore(ARCHIVE), [0x55; 32]);
    refuse(
        &request(RESTORE, ARCHIVE, Some(&wrong_key)),
        json!({"error":"archive_unreadable","reason":"password"}),
    );
    let bound = issue(&state, Purpose::Restore(ARCHIVE), WRAP_KEY);
    let admitted = request(OTHER, ARCHIVE, Some(&bound));
    call(&state, "cut.takeover", &admitted).unwrap();
    refuse(
        &request(RESTORE, ARCHIVE, Some(&bound)),
        json!({"error":"id_reused"}),
    );
    call(&state, "cut.abort", &admitted).unwrap();
    refuse(&request(RESTORE, ARCHIVE, Some(&bound)), unknown);
    assert_no_hub_objects(&dir.0, OTHER);
}

#[tokio::test]
async fn disk_check_needs_room_for_the_whole_archive_and_restore_writes_no_spool() {
    let (dir, state) = setup();
    let store = store(&state);
    import_copy(&dir.0, ARCHIVE, &password_archive(ARCHIVE), "password");
    let ticket = issue(&state, Purpose::Restore(ARCHIVE), WRAP_KEY);
    let params = request(RESTORE, ARCHIVE, Some(&ticket));
    // A restore reads frames from the archive file itself, so only the
    // database grows: by both streams and the rows around them. The rows take
    // more than 1 KiB for each stream, so 2 KiB are enough for one but not for both.
    let contents = (LONGER.len() + PAYLOAD.len()) as u64 + 16 * 1024 * 1024;
    let one_stream = contents + 2 * 1024;
    let enough = contents + 64 * 1024;
    assert_eq!(
        admit(&state, store, RESTORE, &params, |path| {
            // Windows can spell the store's folder in two ways.
            let path = fs::canonicalize(path).unwrap();
            assert!(path.starts_with(fs::canonicalize(&dir.0).unwrap()));
            Ok(one_stream)
        })
        .unwrap_err(),
        json!({"error":"receiver_disk_full"})
    );
    assert!(store.session_cut(RESTORE).unwrap().is_none());
    assert!(store.session_wal_page(SESSION, 1, 10).unwrap().is_empty());
    assert!(!dir.0.join("hub-import").exists());
    assert!(state
        .archive_tickets
        .bound_key(ticket_hash(&ticket), RESTORE)
        .is_err());
    admit(&state, store, RESTORE, &params, |_| Ok(enough)).unwrap();
    crate::hub_cut_jobs::receiver_test_fixtures::seed_in_place_job(&database(&dir.0), RESTORE);
    assert!(!dir.0.join("hub-import").exists());

    drive(&state, &dir.0, 0).await;
    assert_eq!(
        call(&state, "cut.status", &params).unwrap()["takeover"],
        json!({
            "state":"failed","manifestVerified":true,"index":0,"code":"receiver_disk_full","detail":null,
        })
    );
    for method in ["cut.accept", "cut.release"] {
        assert_eq!(
            call(&state, method, &params).unwrap_err(),
            json!({"error":"cut_takeover_incomplete"})
        );
    }
    assert!(store.session_wal_page(SESSION, 1, 10).unwrap().is_empty());
    assert!(!dir
        .0
        .join("hub-import")
        .join(crate::hex16(&RESTORE))
        .exists());
    assert_eq!(
        call(&state, "cut.takeover", &params).unwrap()["code"],
        "receiver_disk_full"
    );
    drive(&state, &dir.0, enough).await;
    assert_eq!(
        call(&state, "cut.status", &params).unwrap()["takeover"]["state"],
        "taken"
    );
    assert!(!dir.0.join("hub-import").exists());
    call(&state, "cut.abort", &params).unwrap();
    assert_no_hub_objects(&dir.0, RESTORE);
}

#[tokio::test]
async fn account_ticket_fit_precedes_account_and_epoch_checks() {
    let _slot = test_support::kdf();
    let (dir, state) = setup();
    let store = store(&state);
    let account_id = [0xaa; 16];
    let bytes = |account_id, epoch| {
        archive_bytes(
            ARCHIVE,
            SealProtection::AccountKeys(AccountKey {
                account_id,
                epoch,
                master_key: &WRAP_KEY,
            }),
        )
    };
    let foreign = bytes([0xab; 16], 1);
    import_copy(&dir.0, ARCHIVE, &foreign, "account_keys");
    let params = request(RESTORE, ARCHIVE, None);
    let ticket = issue(&state, Purpose::Restore(ARCHIVE), WRAP_KEY);
    let with_ticket = request(RESTORE, ARCHIVE, Some(&ticket));
    for params in [&params, &with_ticket] {
        assert_eq!(
            call(&state, "cut.takeover", params).unwrap_err(),
            json!({"error":"archive_protection_unavailable"})
        );
    }
    let accounts = state.keystore.as_ref().unwrap();
    accounts.enroll_for_test();
    accounts.mark_cloud_account(account_id).unwrap();
    assert_eq!(
        call(&state, "cut.takeover", &with_ticket).unwrap_err(),
        invalid_field("archive.ticket")
    );
    let account_error = json!({"error":"archive_unreadable","reason":"account"});
    assert_eq!(
        call(&state, "cut.takeover", &params).unwrap_err(),
        account_error
    );
    let path = Paths::new(&dir.0, ARCHIVE).published;
    fs::write(&path, bytes(account_id, 999)).unwrap();
    assert_eq!(
        call(&state, "cut.takeover", &params).unwrap_err(),
        account_error
    );
    assert!(store.session_cut(RESTORE).unwrap().is_none());
    assert!(state
        .archive_tickets
        .bound_key(ticket_hash(&ticket), RESTORE)
        .is_err());

    let keys = state.enrollment_checked().unwrap().unwrap();
    let (epoch, _) = keys.write_key().unwrap();
    fs::write(&path, bytes(account_id, epoch)).unwrap();
    call(&state, "cut.takeover", &params).unwrap();
    drive(&state, &dir.0, u64::MAX).await;
    assert_eq!(
        call(&state, "cut.status", &params).unwrap()["takeover"]["state"],
        "taken"
    );
}

#[tokio::test]
async fn stream_damage_is_detected_during_import_and_manifest_hash_is_pinned() {
    let (dir, state) = setup();
    let bytes = password_archive(ARCHIVE);
    let mut damaged = bytes.clone();
    *damaged.last_mut().unwrap() ^= 1;
    import_copy(&dir.0, ARCHIVE, &damaged, "password");
    let ticket = issue(&state, Purpose::Restore(ARCHIVE), WRAP_KEY);
    let params = request(RESTORE, ARCHIVE, Some(&ticket));
    assert_eq!(
        call(&state, "cut.takeover", &params).unwrap()["takeover"],
        "in_progress"
    );
    drive(&state, &dir.0, u64::MAX).await;
    assert_eq!(
        call(&state, "cut.status", &params).unwrap()["takeover"],
        json!({
            "state":"failed","manifestVerified":true,"index":1,"code":"verify_failed","detail":null,
        })
    );
    for method in ["cut.accept", "cut.release"] {
        assert_eq!(
            call(&state, method, &params).unwrap_err(),
            json!({"error":"cut_takeover_closed"})
        );
    }
    call(&state, "cut.abort", &params).unwrap();
    assert_no_hub_objects(&dir.0, RESTORE);

    fs::write(Paths::new(&dir.0, ARCHIVE).published, bytes).unwrap();
    let ticket = issue(&state, Purpose::Restore(ARCHIVE), WRAP_KEY);
    let params = request(OTHER, ARCHIVE, Some(&ticket));
    call(&state, "cut.takeover", &params).unwrap();
    database(&dir.0)
        .execute(
            "UPDATE session_staged_takeover_jobs SET manifest_sha256=zeroblob(32) WHERE cut_id=?1",
            params![OTHER],
        )
        .unwrap();
    drive(&state, &dir.0, u64::MAX).await;
    assert_eq!(
        call(&state, "cut.status", &params).unwrap()["takeover"],
        json!({
            "state":"failed","manifestVerified":false,"index":null,"code":"verify_failed","detail":null,
        })
    );
}

/// A chat that is in use here is restored from an archive, and Agents and Projects
/// gives the restore up. The chat goes on as if nothing had happened.
#[tokio::test]
async fn an_aborted_restore_leaves_a_chat_in_use_writable() {
    aborted_restore(true).await;
}

#[tokio::test]
async fn staged_aborted_restore_leaves_a_chat_in_use_writable_and_does_not_latch_an_empty_receiver()
{
    aborted_restore(false).await;
}

async fn aborted_restore(in_place: bool) {
    // Unchanged since the archive, gone on in the second stream, or not here.
    for (here, went_on) in [(true, false), (true, true), (false, false)] {
        let case = format!("here={here} went_on={went_on}");
        let (dir, state) = setup();
        let door = |stream: &str, method: &str, params: Value| {
            let mut request = json!({"sessionRef":crate::hex16(&SESSION)});
            request
                .as_object_mut()
                .unwrap()
                .extend(params.as_object().unwrap().clone());
            session_door::execute(&state, stream, method, &request)
        };
        let write = |stream: &str, from: usize, bytes: &[u8]| {
            door(
                stream,
                "session.admit",
                json!({"fromOffset":from,"bytes":crate::hex_bytes(bytes)}),
            )
        };
        if here {
            write(A, 0, PAYLOAD).unwrap();
            write(B, 0, LONGER).unwrap();
        }
        if went_on {
            write(B, LONGER.len(), b" and more").unwrap();
        }
        import_copy(&dir.0, ARCHIVE, &password_archive(ARCHIVE), "password");
        let restore = |cut_id| {
            let ticket = issue(&state, Purpose::Restore(ARCHIVE), WRAP_KEY);
            let params = request(cut_id, ARCHIVE, Some(&ticket));
            call(&state, "cut.takeover", &params).unwrap();
            if in_place {
                crate::hub_cut_jobs::receiver_test_fixtures::seed_in_place_job(
                    &database(&dir.0),
                    cut_id,
                );
            }
            params
        };
        for cut_id in [RESTORE, OTHER] {
            let params = restore(cut_id);
            drive(&state, &dir.0, u64::MAX).await;
            let takeover = call(&state, "cut.status", &params).unwrap()["takeover"].take();
            if went_on {
                assert_eq!(takeover["code"], "cut_import_conflict", "{case}");
            } else {
                assert_eq!(takeover["state"], "taken", "{case}");
            }
            assert_eq!(
                write(A, PAYLOAD.len(), b"!").unwrap_err()["error"],
                "cut_pending_handoff",
                "{case}"
            );
            call(&state, "cut.abort", &params).unwrap();
        }
        let written = write(A, PAYLOAD.len(), b" goes on");
        if here {
            written.unwrap_or_else(|refused| panic!("{case}: {refused}"));
            let read = door(A, "session.read", json!({"fromOffset":0,"limit":100})).unwrap();
            let whole = [PAYLOAD, b" goes on"].concat();
            assert_eq!(read["bytes"], crate::hex_bytes(&whole), "{case}");
        } else if in_place {
            assert_eq!(
                written.unwrap_err()["error"],
                "container_handed_off",
                "{case}"
            );
        } else {
            assert_eq!(written.unwrap_err()["error"], "offset_mismatch", "{case}");
            assert_eq!(
                write(A, 0, b"a fresh chat").unwrap()["durableOffset"],
                12,
                "{case}"
            );
        }
    }
}
