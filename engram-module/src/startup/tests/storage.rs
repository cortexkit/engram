use std::{path::Path, time::Duration};

use cortexkit_store_types::{Isolation, StorageBackend, StorageDescriptor};
use engram_store::EngramStore;
use serde_json::Value;
use tokio::io::{AsyncWriteExt, DuplexStream};

use crate::{test_support, *};

const DAMAGED_SENTENCE: &str = "The database of Backup and Restore is damaged, so nothing is backed up right now. Your backups in the cloud are safe. It can be repaired.";
const LOCAL_SENTENCE: &str = "The database of Backup and Restore is damaged, so nothing is backed up right now. It can be repaired.";
const RUNTIME_DAMAGE: &str = "The database of Backup and Restore is damaged. New backups may fail. Your backups in the cloud are safe. It can be repaired.";
const LOCAL_RUNTIME_DAMAGE: &str =
    "The database of Backup and Restore is damaged. New backups may fail. It can be repaired.";

struct Fixture {
    dir: session::TestDirectory,
    descriptor: StorageDescriptor,
    path: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let dir = session::TestDirectory(test_support::ceremony_test_dir());
        let path = dir.0.join("store.db");
        let descriptor = StorageDescriptor {
            module_id: "engram".into(),
            storage_namespace: "default".into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: path.to_str().unwrap().into(),
            },
        };
        Self {
            dir,
            descriptor,
            path,
        }
    }

    fn migrated(&self) {
        drop(EngramStore::open(&self.descriptor).unwrap());
    }
}

fn hashes(path: &Path) -> [Option<blake3::Hash>; 3] {
    ["store.db", "store.db-wal", "store.db-shm"].map(|file| {
        match std::fs::read(path.with_file_name(file)) {
            Ok(bytes) => Some(blake3::hash(&bytes)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => panic!("{file}: {error}"),
        }
    })
}

struct Wire {
    daemon: DuplexStream,
    output: mpsc::Receiver<Frame>,
    task: tokio::task::JoinHandle<Result<(), ModuleError>>,
    next: u64,
}

fn frame(
    ty: FrameType,
    channel: u16,
    epoch: u32,
    corr: u64,
    subscription: bool,
    body: Value,
) -> Frame {
    let mut flags = control_flags();
    if subscription {
        flags.0 |= subc_protocol::FLAG_SUBSCRIPTION;
    }
    Frame::build(
        ty,
        flags,
        channel,
        epoch,
        corr,
        serde_json::to_vec(&body).unwrap(),
    )
    .unwrap()
}

impl Wire {
    async fn start(fixture: &Fixture) -> Self {
        let config = ModuleConfig {
            connection_file_path: fixture.dir.0.join("connection.json"),
            module_id: "engram".into(),
        };
        let (mut module, daemon) = tokio::io::duplex(64 * 1024);
        let (sender, output) = mpsc::channel(EGRESS_BUFFER);
        let task = tokio::spawn(async move {
            module_loop(&mut module, sender, &config, std::time::Instant::now()).await
        });
        let mut wire = Self {
            daemon,
            output,
            task,
            next: 100,
        };
        let hello = wire.receive().await;
        assert_eq!(hello.header.ty, FrameType::Hello);
        let body: Value = serde_json::from_slice(&hello.body).unwrap();
        assert_eq!(body["manifest"]["ready"], false);
        wire.send(frame(
            FrameType::HelloAck,
            0,
            0,
            hello.header.corr,
            false,
            json!({
                "negotiated_ver": PROTOCOL_VERSION,
                "subc_ops": ["operator.confirm"],
                "subc_capabilities": [],
                "storage": fixture.descriptor,
            }),
        ))
        .await;
        wire
    }

    async fn send(&mut self, frame: Frame) {
        write_frame(&mut self.daemon, &frame).await.unwrap();
    }

    async fn receive(&mut self) -> Frame {
        tokio::time::timeout(Duration::from_secs(15), self.output.recv())
            .await
            .expect("module did not answer")
            .expect("module disconnected")
    }

    async fn ready(&mut self) {
        let frame = self.receive().await;
        assert_eq!((frame.header.channel, frame.header.corr), (0, READY_CORR));
        let body: Value = serde_json::from_slice(&frame.body).unwrap();
        assert_eq!(body["op"], "catalog.update");
        assert_eq!(body["ready"], true);
    }

    async fn request(
        &mut self,
        channel: u16,
        subscription: bool,
        body: Value,
    ) -> (FrameType, Value) {
        let corr = self.next;
        self.next += 1;
        let epoch = if channel == 0 { 0 } else { 3 };
        self.send(frame(
            FrameType::Request,
            channel,
            epoch,
            corr,
            subscription,
            body,
        ))
        .await;
        let frame = self.receive().await;
        // A confirmation request on channel 0 would fail here, before any
        // reply from an operator was needed.
        assert_eq!((frame.header.channel, frame.header.corr), (channel, corr));
        (
            frame.header.ty,
            serde_json::from_slice(&frame.body).unwrap(),
        )
    }

    async fn health(&mut self) -> Value {
        let (ty, health) = self
            .request(0, false, json!(ModuleControlRequest::HealthCheck {}))
            .await;
        assert_eq!(ty, FrameType::Response);
        health
    }

    async fn bind_management(&mut self) {
        self.send(test_support::management_bind_frame(
            json!({"kind":"direct"}),
            Value::Null,
        ))
        .await;
        assert_eq!(self.receive().await.header.ty, FrameType::Response);
    }

    async fn bind_door(&mut self, wait_for_boot: bool) {
        tokio::time::timeout(Duration::from_secs(60), async {
            loop {
                let (ty, reply) = self.request(0, false, json!({
                    "op":"route.bind", "route_channel":10, "epoch":3,
                    "target":{"kind":"internal_service","module_id":"engram","service_id":"session-door"},
                    "identity":subc_protocol::BindIdentity::new("engram-test", "session-1"),
                    "principal":{"kind":"reserved", "module_id":"entorhinal"},
                })).await;
                if ty == FrameType::Response {
                    break;
                }
                assert!(wait_for_boot && reply["code"] == "busy", "{reply}");
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }).await.unwrap();
    }

    async fn call(&mut self, channel: u16, method: &str, params: Value) -> (FrameType, Value) {
        self.request(channel, false, json!({"method":method,"params":params}))
            .await
    }

    async fn stop(mut self) {
        self.daemon.shutdown().await.unwrap();
        self.task.await.unwrap().unwrap();
    }
}

async fn assert_damaged(fixture: &Fixture, sentence: &str) {
    let before = hashes(&fixture.path);
    let mut wire = Wire::start(fixture).await;
    wire.ready().await;
    let health = wire.health().await;
    assert_eq!(health["status"], "failing", "{health}");
    assert_eq!(health["summary"], sentence);
    assert!(health["detail"]
        .as_str()
        .unwrap()
        .contains(fixture.path.to_str().unwrap()));
    assert_eq!(health["metrics"]["storeReady"], false);
    assert_eq!(
        health["causes"],
        json!([{"code":"store_damaged","group":"disk"}])
    );
    let findings = doctor::check_store_for_test(&fixture.dir.0);
    let repair = findings
        .iter()
        .find(|f| f.id().as_str() == "store.corrupt")
        .unwrap();
    assert_eq!(repair.fix().class(), cortexkit_doctor::FixClass::Risky);
    assert!(repair.fix().needs_stop());
    // The failed open must drop the lease even while the module stays up.
    drop(cortexkit_store::acquire_store_lease(&fixture.descriptor).unwrap());
    wire.bind_management().await;
    wire.bind_door(false).await;
    let (ty, management) = wire.call(9, "engram.backup_wipe", json!({})).await;
    assert_eq!(ty, FrameType::Error);
    assert_eq!(management["code"], "store_damaged");
    assert_eq!(management["message"], sentence);
    assert_eq!(management["detail"]["retryable"], false);
    for (method, params) in [
        (
            "session.offsets",
            json!({"sessionRef":"00000000000000000000000000000001"}),
        ),
        (
            "cut.status",
            json!({"cutId":"00000000000000000000000000000001"}),
        ),
    ] {
        let (ty, door) = wire.call(10, method, params).await;
        assert_eq!(ty, FrameType::Error, "{door}");
        assert_eq!(door["code"], "unavailable", "{door}");
        assert_eq!(door["detail"]["cause"], "store_damaged", "{door}");
        assert_eq!(door["message"], sentence);
    }
    let shape = json!({"causes":[{"code":"store_damaged","group":"disk"}],"state":"failing","code":"store_damaged","sentence":sentence});
    let (ty, overview) = wire.call(9, "backup.overview", json!({})).await;
    assert_eq!(ty, FrameType::Response, "{overview}");
    assert_eq!(overview["result"], shape);
    let (ty, watch) = wire
        .request(
            9,
            true,
            json!({"method":"backup.overview_watch", "params":{}}),
        )
        .await;
    assert_eq!(ty, FrameType::StreamData, "{watch}");
    assert_eq!(watch, shape);
    wire.stop().await;
    assert_eq!(hashes(&fixture.path), before);
}

#[tokio::test]
async fn random_bytes_refuse_but_keep_the_module_ready() {
    let fixture = Fixture::new();
    std::fs::write(&fixture.path, [0x9d; 4096]).unwrap();
    assert_damaged(&fixture, DAMAGED_SENTENCE).await;
}

#[tokio::test]
async fn lost_commits_stand_in_the_numbers_without_a_warning_that_nobody_can_act_on() {
    use cortexkit_store::repair::kit::{damage_wal, wal_entries, Random};

    let fixture = Fixture::new();
    fixture.migrated();
    let mut clean = Wire::start(&fixture).await;
    clean.ready().await;
    let before = clean.health().await;
    assert!(before["metrics"]["storeLostCommits"].is_null());
    clean.stop().await;
    // The stopped daemon's last threads can still hold the database.
    crate::test_support::wait_for_lease(&fixture.descriptor);

    let store = EngramStore::open(&fixture.descriptor).unwrap();
    for phase in ["staging", "sealing", "writing"] {
        store.record_capture_phase(phase).unwrap();
    }
    let database = std::fs::read(&fixture.path).unwrap();
    let wal = fixture.path.with_file_name("store.db-wal");
    let log = std::fs::read(&wal).unwrap();
    drop(store);
    std::fs::write(&fixture.path, database).unwrap();
    std::fs::write(&wal, log).unwrap();
    let entries = wal_entries(&fixture.path).unwrap();
    assert!(entries.iter().filter(|entry| entry.commits).count() >= 3);
    damage_wal(
        &fixture.path,
        entries[0].content.clone(),
        &mut Random::new(1),
    )
    .unwrap();

    let mut wire = Wire::start(&fixture).await;
    wire.ready().await;
    let health = wire.health().await;
    assert_eq!(health["status"], before["status"], "{health}");
    assert_eq!(health["detail"], before["detail"]);
    assert_eq!(health["metrics"]["storeLostCommits"], true);
    assert!(health["metrics"]["sessionDoor"].is_object());
    wire.stop().await;
    let copies = cortexkit_store::repair::kept_damaged_copies(&fixture.descriptor).unwrap();
    assert_eq!(copies.len(), 1);
    let acknowledged = fixture
        .dir
        .0
        .join("damaged-store")
        .join(&copies[0].name)
        .join("acknowledged.json");
    assert!(acknowledged.is_file());

    let mut restarted = Wire::start(&fixture).await;
    restarted.ready().await;
    assert!(restarted.health().await["metrics"]["storeLostCommits"].is_null());
    restarted.stop().await;
    crate::test_support::wait_for_lease(&fixture.descriptor);

    // As if the program had ended between the open and its acknowledgement. The
    // log is gone by now, so only the kept copy knows of the loss.
    std::fs::rename(
        &acknowledged,
        acknowledged.with_file_name("lost-commits.json"),
    )
    .unwrap();
    assert!(!std::fs::metadata(&wal).is_ok_and(|log| log.len() > 0));
    let store = EngramStore::open(&fixture.descriptor).unwrap();
    assert!(store.lost_commits_seen());
    drop(store);
    assert!(acknowledged.is_file());
}

#[tokio::test]
async fn expired_damaged_copies_are_removed_again_without_a_restart() {
    fn add_copy(fixture: &Fixture, name: &str) -> PathBuf {
        let dir = fixture.dir.0.join("damaged-store").join(name);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::copy(&fixture.path, dir.join("store.db")).unwrap();
        dir
    }

    async fn wait_until_deleted(dir: &Path) {
        tokio::time::timeout(Duration::from_secs(5), async {
            while dir.exists() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("a running module should delete the expired copy");
    }

    let fixture = Fixture::new();
    fixture.migrated();
    let first = add_copy(&fixture, "20200101T010000Z");
    let mut wire = Wire::start(&fixture).await;
    wire.ready().await;
    wait_until_deleted(&first).await;

    tokio::time::pause();
    let second = add_copy(&fixture, "20200102T010000Z");
    tokio::time::advance(Duration::from_secs(23 * 60 * 60)).await;
    assert!(second.is_dir());
    tokio::time::advance(Duration::from_secs(2 * 60 * 60)).await;
    tokio::time::resume();
    wait_until_deleted(&second).await;
    wire.stop().await;
}

#[tokio::test]
async fn a_sound_replacement_is_used_only_after_module_restart() {
    let fixture = Fixture::new();
    let replacement = Fixture::new();
    replacement.migrated();
    std::fs::write(&fixture.path, [0x9d; 4096]).unwrap();
    let mut wire = Wire::start(&fixture).await;
    wire.ready().await;
    assert_eq!(wire.health().await["status"], "failing");
    std::fs::remove_file(&fixture.path).unwrap();
    std::fs::rename(&replacement.path, &fixture.path).unwrap();
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(60)).await;
    assert_eq!(wire.health().await["status"], "failing");
    wire.stop().await;
    let mut wire = Wire::start(&fixture).await;
    wire.ready().await;
    wire.bind_management().await;
    let (ty, status) = wire.call(9, "backup.status", json!({})).await;
    assert_eq!(ty, FrameType::Response);
    assert_eq!(status["result"]["storeReady"], true);
    assert!(!doctor::repair::has_damage_note(&fixture.dir.0));
    wire.stop().await;
}

#[tokio::test]
async fn truncated_store_is_refused_without_wal_side_effects() {
    let fixture = Fixture::new();
    fixture.migrated();
    let file = std::fs::OpenOptions::new()
        .write(true)
        .open(&fixture.path)
        .unwrap();
    file.set_len(file.metadata().unwrap().len() / 2).unwrap();
    drop(file);
    assert_damaged(&fixture, DAMAGED_SENTENCE).await;
}

#[tokio::test]
async fn a_gap_in_the_migration_ledger_is_not_a_valid_prefix() {
    let fixture = Fixture::new();
    fixture.migrated();
    let conn = rusqlite::Connection::open(&fixture.path).unwrap();
    assert_eq!(
        conn.execute(
            "DELETE FROM cortexkit_schema_version WHERE namespace='engram' AND version=2",
            []
        )
        .unwrap(),
        1
    );
    // Without an early check, opening this rollback-mode database would switch
    // it to WAL before Engram notices the inconsistent ledger.
    let mode: String = conn
        .query_row("PRAGMA journal_mode=DELETE", [], |row| row.get(0))
        .unwrap();
    assert_eq!(mode, "delete");
    drop(conn);
    assert_damaged(&fixture, DAMAGED_SENTENCE).await;
}

#[tokio::test]
async fn unreadable_hub_upload_recovery_refuses_without_committing_the_fence() {
    let fixture = Fixture::new();
    fixture.migrated();
    let conn = rusqlite::Connection::open(&fixture.path).unwrap();
    assert_eq!(conn.execute(
        "INSERT INTO session_cuts (cut_id, data, route, hub_work) VALUES (zeroblob(16), x'ff', 'hub', 1)",
        [],
    ).unwrap(), 1);
    drop(conn);
    assert_damaged(&fixture, DAMAGED_SENTENCE).await;
}

#[tokio::test]
async fn local_only_damage_does_not_claim_cloud_backups() {
    let fixture = Fixture::new();
    let state = test_support::startup_restore_state(&fixture.dir.0, &fixture.descriptor);
    test_support::enroll_local_only(&state);
    drop(state);
    std::fs::write(&fixture.path, [0x9d; 4096]).unwrap();
    assert_damaged(&fixture, LOCAL_SENTENCE).await;
}

async fn wait_for_store(wire: &mut Wire, sentence: &str) {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let health = wire.health().await;
            if health["metrics"]["backupProblem"]["code"] == "store_waiting" {
                assert_eq!(health["status"], "degraded");
                let summary = health["summary"].as_str().unwrap();
                assert!(summary.contains(sentence), "{health}");
                assert!(summary.ends_with("It tries again by itself."), "{health}");
                assert!(health["detail"].as_str().unwrap().contains("store.db"));
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_lease_released_after_two_seconds_allows_a_quick_restart() {
    let fixture = Fixture::new();
    fixture.migrated();
    let lock = cortexkit_store::acquire_store_lease(&fixture.descriptor).unwrap();
    let before = hashes(&fixture.path);
    let mut wire = Wire::start(&fixture).await;
    wait_for_store(&mut wire, "database to become available").await;
    assert_eq!(hashes(&fixture.path), before);
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(2)).await;
    let health = wire.health().await;
    assert_eq!(health["status"], "degraded");
    assert_eq!(hashes(&fixture.path), before);
    drop(lock);
    tokio::time::timeout(Duration::from_secs(3), wire.ready())
        .await
        .expect("a two-second lease hold must not delay readiness by thirty seconds");
    wire.bind_management().await;
    let (ty, status) = wire.call(9, "backup.status", json!({})).await;
    assert_eq!(ty, FrameType::Response);
    assert_eq!(status["result"]["storeReady"], true);
    wire.stop().await;
}

#[test]
fn the_first_open_answers_neutral_health_even_after_a_minute() {
    let fixture = Fixture::new();
    fixture.migrated();
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .max_blocking_threads(1)
        .build()
        .unwrap()
        .block_on(async {
            // Hold the only blocking worker so the database open cannot finish
            // while we advance the clock and probe the frame loop.
            let (occupied, ready) = tokio::sync::oneshot::channel();
            let (release, parked) = std::sync::mpsc::channel();
            let blocker = tokio::task::spawn_blocking(move || {
                occupied.send(()).unwrap();
                parked.recv_timeout(Duration::from_secs(15)).unwrap();
            });
            ready.await.unwrap();
            let mut wire = Wire::start(&fixture).await;
            for (seconds, sentence) in [
                (0, "Starting up."),
                (59, "Starting up."),
                (1, "Starting up. A large database can take a few minutes."),
            ] {
                tokio::time::advance(Duration::from_secs(seconds)).await;
                assert_eq!(
                    wire.health().await,
                    json!({
                        "op":"health.check", "status":"ok", "summary":sentence,
                        "detail":sentence, "metrics":{},
                    })
                );
            }
            release.send(()).unwrap();
            blocker.await.unwrap();
            wire.ready().await;
            assert_ne!(
                wire.health().await["summary"],
                "Starting up. A large database can take a few minutes."
            );
            wire.stop().await;
        });
}

#[cfg(unix)]
#[tokio::test]
async fn no_write_permission_is_degraded_and_keeps_database_bytes() {
    use std::os::unix::fs::PermissionsExt;

    let fixture = Fixture::new();
    fixture.migrated();
    let db = rusqlite::Connection::open(&fixture.path).unwrap();
    db.pragma_update(None, "journal_mode", "DELETE").unwrap();
    drop(db);
    std::fs::set_permissions(&fixture.path, std::fs::Permissions::from_mode(0o400)).unwrap();
    // Privileged test processes can bypass Unix file modes.
    if std::fs::OpenOptions::new()
        .write(true)
        .open(&fixture.path)
        .is_ok()
    {
        eprintln!("skipped file-permission check: the test process can write to a 0400 file");
        return;
    }
    let before = hashes(&fixture.path);
    let mut wire = Wire::start(&fixture).await;
    wait_for_store(&mut wire, "permission to open its database").await;
    wire.stop().await;
    assert_eq!(hashes(&fixture.path), before);
}

#[tokio::test]
async fn a_page_first_read_by_the_door_latches_damage_without_closing_the_store() {
    let fixture = Fixture::new();
    fixture.migrated();
    assert!(!doctor::repair::has_damage_note(&fixture.dir.0));
    assert_late_damage(&fixture, RUNTIME_DAMAGE).await;
    assert!(
        doctor::repair::has_damage_note(&fixture.dir.0),
        "a quick check of the doctor can't find this damage by itself"
    );
}

#[tokio::test]
async fn late_damage_omits_the_cloud_sentence_for_local_only_backup() {
    let fixture = Fixture::new();
    let state = test_support::startup_restore_state(&fixture.dir.0, &fixture.descriptor);
    test_support::enroll_local_only(&state);
    drop(state);
    assert_late_damage(&fixture, LOCAL_RUNTIME_DAMAGE).await;
}

#[test]
fn a_boot_recovery_that_found_damage_starts_no_scheduled_work() {
    let failed = || Ok(Err(ModuleError::Message("boot recovery failed".into())));
    let fixture = Fixture::new();
    fixture.migrated();
    damage_wal_index(&fixture);
    let state = test_support::startup_restore_state(&fixture.dir.0, &fixture.descriptor);
    // Without damage the program ends, and the service starts it again.
    assert!(boot_outcome(&state, failed()).is_err());

    let store = state.store.as_ref().unwrap();
    assert!(store.session_wal_watermark([1; 16]).is_err());
    assert!(store.damage_seen());
    assert!(!boot_outcome(&state, failed()).unwrap());
}

#[test]
fn a_store_that_a_newer_version_has_used_still_opens() {
    let fixture = Fixture::new();
    fixture.migrated();
    let conn = rusqlite::Connection::open(&fixture.path).unwrap();
    conn.execute(
        "INSERT INTO cortexkit_schema_version(namespace, version, applied_at_unix)
         SELECT namespace, MAX(version) + 1, 1 FROM cortexkit_schema_version GROUP BY namespace",
        [],
    )
    .unwrap();
    drop(conn);
    EngramStore::open(&fixture.descriptor).unwrap();
}

/// Damage a page that no start reads: the first read of saved records finds it.
fn damage_wal_index(fixture: &Fixture) {
    let conn = rusqlite::Connection::open(&fixture.path).unwrap();
    let page_size: u32 = conn
        .query_row("PRAGMA page_size", [], |row| row.get(0))
        .unwrap();
    let root_page: u32 = conn
        .query_row(
            "SELECT rootpage FROM sqlite_schema WHERE name='sqlite_autoindex_session_original_wal_records_1'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    drop(conn);
    let offset = usize::try_from(u64::from(root_page - 1) * u64::from(page_size)).unwrap();
    let mut bytes = std::fs::read(&fixture.path).unwrap();
    bytes[offset] = 0xff; // Not a legal SQLite b-tree page type.
    std::fs::write(&fixture.path, bytes).unwrap();
}

async fn assert_late_damage(fixture: &Fixture, sentence: &str) {
    damage_wal_index(fixture);
    let mut wire = Wire::start(fixture).await;
    wire.ready().await;
    wire.bind_management().await;
    wire.bind_door(true).await;
    assert_ne!(
        wire.health().await["status"],
        "failing",
        "this page must not be read at startup"
    );
    let before = hashes(&fixture.path)[0];
    let (ty, error) = wire
        .call(
            10,
            "session.read",
            json!({
                "sessionRef":"00000000000000000000000000000001", "fromOffset":0, "limit":1,
            }),
        )
        .await;
    assert_eq!(ty, FrameType::Error, "{error}");
    assert_eq!(error["code"], "unavailable", "{error}");
    assert!(
        error["message"].as_str().unwrap().contains("malformed"),
        "{error}"
    );
    let health = wire.health().await;
    assert_eq!(health["status"], "failing", "{health}");
    assert_eq!(health["summary"], sentence);
    assert_eq!(health["metrics"]["storeReady"], true);
    assert!(cortexkit_store::acquire_store_lease(&fixture.descriptor).is_err());
    let (ty, cut) = wire
        .call(
            10,
            "cut.status",
            json!({"cutId":"00000000000000000000000000000001"}),
        )
        .await;
    assert_eq!(ty, FrameType::Error, "{cut}");
    assert_eq!(cut["code"], "not_found", "{cut}");
    let (ty, _) = wire.call(9, "backup.status", json!({})).await;
    assert_eq!(ty, FrameType::Response);
    let (ty, overview) = wire.call(9, "backup.overview", json!({})).await;
    assert_eq!(ty, FrameType::Response);
    assert_eq!(overview["result"]["code"], "store_damaged");
    assert_eq!(overview["result"]["sentence"], sentence);
    assert_eq!(wire.health().await["status"], "failing");
    assert_eq!(hashes(&fixture.path)[0], before);
    wire.stop().await;
}
