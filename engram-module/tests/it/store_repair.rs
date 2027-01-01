use std::{
    fs,
    path::PathBuf,
    process::{Command, Output},
    time::Duration,
};

use cortexkit_doctor::{runner, CheckOutput, Finding, FixClass, FixOutput, FixResult, Mode};
use cortexkit_store::{
    acquire_store_lease,
    repair::{
        kept_damaged_copies,
        kit::{Damager, PageUse, FIRST_IN_EXCHANGE, STOPPED, STOPS, STOP_AT},
    },
};
use cortexkit_store_types::{Isolation, StorageBackend, StorageDescriptor};
use engram_store::EngramStore;
use serde_json::{json, Value};
use subc_protocol::{BindIdentity, Flags, Frame, FrameType, Priority, PROTOCOL_VERSION};
use subc_transport::{
    authenticate_server, generate_daemon_id, generate_key, write_atomic, write_frame,
    ConnectionInfo, Endpoint, SCHEMA_VERSION,
};

use crate::{
    startup_readiness_e2e::{control_frame, next_frame_where},
    support,
};

const SESSION: [u8; 16] = [1; 16];
const STREAM: &str = "reserved:entorhinal";
const CORRUPT: &str = "store.corrupt";

struct Fixture {
    _temp: tempfile::TempDir,
    root: PathBuf,
    data: PathBuf,
    db: PathBuf,
    descriptor: StorageDescriptor,
}

impl Fixture {
    fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        fs::create_dir(root.join("config")).unwrap();
        let data = root.join("data/cortexkit/engram");
        engram_core::private_fs::create_dir_all(&data).unwrap();
        let db = data.join("store.db");
        let descriptor = StorageDescriptor {
            module_id: "engram".into(),
            storage_namespace: "default".into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: db.to_str().unwrap().into(),
            },
        };
        let store = EngramStore::open(&descriptor).unwrap();
        let bytes = b"before";
        let appended = store
            .append_session_local_record(SESSION, STREAM, 0, bytes.len() as u64, |offset| {
                engram_core::session_index::encode_record_frame(STREAM, offset, bytes)
                    .map_err(|error| error.to_string())
            })
            .unwrap();
        assert!(matches!(
            appended,
            engram_store::DoorAppend::Record(engram_store::SessionRecordAppend::Appended { .. })
        ));
        drop(store);
        Self {
            _temp: temp,
            root,
            data,
            db,
            descriptor,
        }
    }

    fn break_page(&self, name: &str) {
        let mut pages = Damager::new(&self.db, 1).unwrap();
        let page = pages.any_page_of(name, PageUse::Leaf).unwrap();
        pages.zeros(page).unwrap();
    }

    fn damage(&self) {
        self.break_page("session_generation_record_index_stream");
    }

    fn command(&self) -> Command {
        let mut command = Command::new(cortexkit_test_support::ckdev_binary(env!(
            "CARGO_BIN_EXE_ck-engram"
        )));
        command
            .env("XDG_DATA_HOME", self.root.join("data"))
            .env("XDG_CONFIG_HOME", self.root.join("config"))
            .env("CORTEXKIT_DOCTOR_CONFORMANCE", "1")
            .env("CORTEXKIT_DOCTOR_READS", "fix-sentence/v1,fix-progress/v1")
            .env_remove(STOP_AT)
            .arg("doctor");
        command
    }

    fn check(&self) -> CheckOutput {
        self.check_mode(true)
    }

    fn check_mode(&self, full: bool) -> CheckOutput {
        runner::check(
            env!("CARGO_BIN_EXE_ck-engram"),
            if full { Mode::Full } else { Mode::Quick },
            &runner::Options::new()
                .with_data_home(self.root.join("data"))
                .with_config_home(self.root.join("config")),
        )
        .unwrap()
    }

    fn repair_finding(&self) -> Finding {
        self.check()
            .findings()
            .iter()
            .find(|f| f.id().as_str() == CORRUPT)
            .expect("damaged store finding")
            .clone()
    }

    fn fix(&self, finding: &Finding, presence: &str, stop: Option<&str>) -> Output {
        self.fix_mode(finding, presence, stop, true)
    }

    fn fix_mode(
        &self,
        finding: &Finding,
        presence: &str,
        stop: Option<&str>,
        full: bool,
    ) -> Output {
        let mut command = self.command();
        command
            .env("CORTEXKIT_DOCTOR_TEST_PRESENCE", presence)
            .args([
                "fix",
                finding.id().as_str(),
                "--digest",
                finding.fix().plan().unwrap().digest(),
            ]);
        if full {
            command.arg("--full");
        }
        if let Some(point) = stop {
            command.env(STOP_AT, point);
        }
        command.output().unwrap()
    }

    fn copy(&self) -> PathBuf {
        let copies = kept_damaged_copies(&self.descriptor).unwrap();
        assert_eq!(copies.len(), 1);
        self.data
            .join("damaged-store")
            .join(&copies[0].name)
            .join("store.db")
    }
}

/// What the finished repair tells the person.
fn told(output: &Output) -> String {
    let result = FixOutput::decode(&output.stdout).unwrap();
    result.sentence().expect("a sentence for the person").into()
}

/// The service chooses this name, and nothing in this crate would notice if the
/// doctor looked for another one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_doctor_knows_the_database_that_the_real_service_had_made() {
    if support::run_as_ckdev_test() {
        return;
    }
    let daemon = support::start_daemon_with_storage().await;
    let module = support::spawn_supervised_engram(&daemon);
    support::wait_for_registration(
        &daemon.registry,
        support::MODULE_ID,
        Duration::from_secs(60),
    )
    .await;
    let data = daemon.temp_dir.join("data");
    let path = data
        .join("cortexkit")
        .join(support::MODULE_ID)
        .join("store.db");
    let owner = |path: &std::path::Path| -> (String, String) {
        rusqlite::Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .unwrap()
            .query_row(
                "SELECT module_id, storage_namespace FROM cortexkit_owner WHERE id = 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap()
    };
    let named = owner(&path);
    drop(module);

    let ours = Fixture::new();
    assert_eq!(named, owner(&ours.db));
    let found = ours.check();
    assert!(
        !found
            .findings()
            .iter()
            .any(|finding| finding.id().as_str() == "store.foreign"),
        "{found:?}"
    );
}

#[test]
fn a_quick_fix_clears_an_old_damage_note_without_changing_a_healthy_database() {
    let fixture = Fixture::new();
    let original = fs::read(&fixture.db).unwrap();
    fixture.damage();
    let note = fixture.data.join("newest-backup.json");
    fs::write(&note, b"not JSON").unwrap();
    let stopped = fixture.fix(&fixture.repair_finding(), "approved", None);
    assert_eq!(
        FixOutput::decode(&stopped.stdout).unwrap().code(),
        Some("repair_note_unreadable")
    );
    fs::remove_file(note).unwrap();
    fs::write(&fixture.db, &original).unwrap();
    let check = fixture.check_mode(false);
    let hinted = check
        .findings()
        .iter()
        .find(|f| f.id().as_str() == CORRUPT)
        .expect("quick repair plan");
    let fixed = fixture.fix_mode(hinted, "approved", None, false);
    assert_eq!(
        FixOutput::decode(&fixed.stdout).unwrap().result(),
        FixResult::Fixed,
        "{fixed:?}"
    );
    assert_eq!(told(&fixed), "The database isn't damaged.");
    assert_eq!(fs::read(&fixture.db).unwrap(), original);
    assert!(!fixture
        .check_mode(false)
        .findings()
        .iter()
        .any(|f| f.id().as_str() == CORRUPT));
}

#[tokio::test]
async fn doctor_runs_a_confirmed_stopped_repair_and_keeps_the_damaged_bytes() {
    let fixture = Fixture::new();
    fixture.damage();
    let damaged = fs::read(&fixture.db).unwrap();
    let finding = fixture.repair_finding();
    assert_eq!(finding.fix().class(), FixClass::Risky);
    assert!(finding.fix().needs_stop());
    let declined = fixture.fix(&finding, "declined", None);
    assert_eq!(
        FixOutput::decode(&declined.stdout).unwrap().code(),
        Some("not_confirmed")
    );
    assert_eq!(fs::read(&fixture.db).unwrap(), damaged);
    assert!(kept_damaged_copies(&fixture.descriptor).unwrap().is_empty());

    let lease = acquire_store_lease(&fixture.descriptor).unwrap();
    let busy = fixture.fix(&finding, "approved", None);
    assert_eq!(
        FixOutput::decode(&busy.stdout).unwrap().code(),
        Some("module_running")
    );
    assert!(told(&busy).starts_with("Backup and Restore is still running"));
    assert_eq!(fs::read(&fixture.db).unwrap(), damaged);
    drop(lease);

    let note = fixture.data.join("store-damage.json");
    fs::write(note, br#"{"noticed_at_ms":1,"last_end":null}"#).unwrap();
    let output = fixture.fix(&finding, "approved", None);
    assert_eq!(
        FixOutput::decode(&output.stdout).unwrap().result(),
        FixResult::Fixed,
        "{output:?}"
    );
    assert_eq!(told(&output), "Repaired. Nothing was lost.");
    let steps = String::from_utf8_lossy(&output.stderr);
    assert!(
        steps
            .lines()
            .last()
            .is_some_and(|step| step.contains("Putting the new database in place.")),
        "{steps}"
    );
    // The command line ends a repair that reports nothing new for ten minutes.
    assert!(
        steps
            .lines()
            .any(|step| step.contains("Checking what is missing.") && step.contains("\"of\":")),
        "{steps}"
    );
    assert_eq!(fs::read(fixture.copy()).unwrap(), damaged);
    // A quick check goes by the note, a full one by the database.
    for full in [false, true] {
        let check = fixture.check_mode(full);
        assert!(!check.findings().iter().any(|f| f.id().as_str() == CORRUPT));
    }
    let check = fixture.check();
    let copy = check
        .findings()
        .iter()
        .find(|f| f.id().as_str().starts_with("store.damaged_copy."))
        .unwrap();
    assert!(copy.summary().contains("Nothing was lost."));
    assert!(copy.summary().contains("kept until"));
    assert_eq!(copy.fix().class(), FixClass::Risky);
    accept_chat_after_start(&fixture).await;
    let output = fixture.fix(copy, "approved", None);
    assert_eq!(
        FixOutput::decode(&output.stdout).unwrap().result(),
        FixResult::Fixed,
        "{output:?}"
    );
    assert!(kept_damaged_copies(&fixture.descriptor).unwrap().is_empty());
}

#[tokio::test]
async fn startup_finishes_a_repair_cut_at_each_exchange_step() {
    let first = STOPS
        .iter()
        .position(|point| *point == FIRST_IN_EXCHANGE)
        .unwrap();
    for point in &STOPS[first..] {
        let fixture = Fixture::new();
        fixture.damage();
        let damaged = fs::read(&fixture.db).unwrap();
        let output = fixture.fix(&fixture.repair_finding(), "approved", Some(point));
        assert_eq!(output.status.code(), Some(STOPPED), "{point}: {output:?}");
        assert!(
            fixture.data.join("store.db.cortexkit-repair").is_dir(),
            "{point}"
        );
        accept_chat_after_start(&fixture).await;
        assert!(
            !fixture.data.join("store.db.cortexkit-repair").exists(),
            "{point}: startup did not acknowledge the repair"
        );
        let copy = fixture.copy();
        assert_eq!(fs::read(&copy).unwrap(), damaged, "{point}");
        assert!(
            copy.with_file_name("engram-repair.json").is_file(),
            "{point}: startup did not preserve the result"
        );
    }
}

#[test]
fn doctor_refuses_unreadable_inputs_before_starting_the_repair() {
    for (file, code, sentence) in [
        (
            "keystore.json",
            "repair_state_unreadable",
            "The setup file can't be read.",
        ),
        // The account is being removed or replaced, and keystore.json may not say so.
        (
            "keystore.erasing.json",
            "repair_state_unreadable",
            "The setup file can't be read.",
        ),
        (
            "keystore.replacing.json",
            "repair_state_unreadable",
            "The setup file can't be read.",
        ),
        (
            "newest-backup.json",
            "repair_note_unreadable",
            "The note about the newest uploaded backup can't be read.",
        ),
    ] {
        let fixture = Fixture::new();
        fixture.damage();
        fs::write(fixture.data.join(file), b"not json").unwrap();
        let damaged = fs::read(&fixture.db).unwrap();
        let output = fixture.fix(&fixture.repair_finding(), "approved", None);
        assert_eq!(
            FixOutput::decode(&output.stdout).unwrap().code(),
            Some(code)
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(told(&output).starts_with(sentence), "{output:?}");
        assert!(
            !stderr.contains("Copying the damaged database."),
            "{stderr}"
        );
        assert!(fixture.repair_finding().summary().starts_with(sentence));
        assert_eq!(fs::read(&fixture.db).unwrap(), damaged);
        assert!(kept_damaged_copies(&fixture.descriptor).unwrap().is_empty());
    }
}

#[test]
fn doctor_explains_a_refused_repair_without_touching_the_damaged_file() {
    let fixture = Fixture::new();
    fixture.break_page("cortexkit_schema_version");
    let damaged = fs::read(&fixture.db).unwrap();
    let finding = fixture.repair_finding();
    let output = fixture.fix(&finding, "approved", None);
    assert_eq!(
        FixOutput::decode(&output.stdout).unwrap().code(),
        Some("repair_not_possible"),
        "{output:?}"
    );
    let sentence = "This can't be repaired without a loss that nobody can judge. Nothing was changed. Write to help@cortexkit.io.";
    assert_eq!(told(&output), sentence);
    assert_eq!(fixture.repair_finding().summary(), sentence);
    assert_eq!(fs::read(&fixture.db).unwrap(), damaged);
    assert!(kept_damaged_copies(&fixture.descriptor).unwrap().is_empty());
}

/// This program can't repair it, however often the person tries. A newer one may.
#[test]
fn a_repair_that_ended_at_a_newer_database_is_offered_again_only_after_an_update() {
    for (head, offered) in [(1, FixClass::Risky), (1_000_000, FixClass::None)] {
        let fixture = Fixture::new();
        fixture.damage();
        let note = json!({"noticed_at_ms":1,"last_end":{"Newer":{"schema_head":head}}});
        let path = fixture.data.join("store-damage.json");
        fs::write(path, note.to_string()).unwrap();
        let finding = fixture.repair_finding();
        assert_eq!(finding.fix().class(), offered, "{}", finding.summary());
    }
}

#[test]
fn doctor_offers_no_repair_for_foreign_newer_or_busy_stores() {
    for (sql, id) in [
        (
            "UPDATE cortexkit_owner SET module_id='another-module'",
            "store.foreign",
        ),
        ("PRAGMA user_version=10000", "store.newer_than_program"),
    ] {
        let fixture = Fixture::new();
        rusqlite::Connection::open(&fixture.db)
            .unwrap()
            .execute_batch(sql)
            .unwrap();
        fixture.damage();
        let check = fixture.check();
        assert!(check
            .findings()
            .iter()
            .any(|f| f.id().as_str() == id && f.fix().class() == FixClass::None));
        assert!(!check.findings().iter().any(|f| f.id().as_str() == CORRUPT));
        if id == "store.newer_than_program" {
            // With the note of a newer version, a quick check finds the newer database
            // and the damage. Only the first counts.
            let note = fixture.data.join("store-damage.json");
            fs::write(note, br#"{"noticed_at_ms":1,"last_end":null}"#).unwrap();
            let check = fixture.check_mode(false);
            assert!(check.findings().iter().any(|f| f.id().as_str() == id));
            assert!(!check.findings().iter().any(|f| f.id().as_str() == CORRUPT));
        }
    }
    let fixture = Fixture::new();
    let active = EngramStore::open(&fixture.descriptor).unwrap();
    active.record_capture_phase("staging").unwrap();
    let check = fixture.check();
    assert!(check
        .findings()
        .iter()
        .any(|f| f.id().as_str() == "store.in_use" && f.fix().class() == FixClass::None));
    assert!(!check.findings().iter().any(|f| f.id().as_str() == CORRUPT));
}

async fn accept_chat_after_start(fixture: &Fixture) {
    let info = ConnectionInfo {
        schema: SCHEMA_VERSION,
        endpoints: vec![Endpoint {
            host: "127.0.0.1".into(),
            port: 1,
        }],
        key: generate_key().unwrap(),
        daemon_id: generate_daemon_id().unwrap(),
        pid: std::process::id(),
        daemon_ver: "engram-repair-stand-in".into(),
        wire_version: Some(PROTOCOL_VERSION),
    };
    // On Windows, the name of this folder is part of a pipe's name, which two starts
    // in one test mustn't share.
    let root = fixture.root.file_name().unwrap().to_str().unwrap();
    let run = fixture.root.join(format!("run{root}"));
    engram_core::private_fs::create_dir_all(&run).unwrap();
    let connection = run.join("connection.json");
    write_atomic(&connection, &info).unwrap();
    let (_module, mut stream) = support::spawn_engram_on_registration(&connection).await;
    authenticate_server(
        &mut stream,
        &info.key,
        &info.daemon_id,
        &info.daemon_ver,
        Duration::from_secs(10),
    )
    .await
    .unwrap();
    let hello = next_frame_where(&mut stream, |frame| frame.header.ty == FrameType::Hello).await;
    let ack = control_frame(
        FrameType::HelloAck,
        hello.header.corr,
        &json!({
            "negotiated_ver": PROTOCOL_VERSION, "subc_ops": [], "subc_capabilities": [], "storage": fixture.descriptor,
        }),
    );
    write_frame(&mut stream, &ack).await.unwrap();
    let ready = next_frame_where(&mut stream, |frame| {
        frame.header.channel == 0 && frame.header.ty == FrameType::Request
    })
    .await;
    let body: Value = serde_json::from_slice(&ready.body).unwrap();
    assert_eq!(body["op"], "catalog.update");
    write_frame(
        &mut stream,
        &control_frame(
            FrameType::Response,
            ready.header.corr,
            &json!({"op":"catalog.update"}),
        ),
    )
    .await
    .unwrap();
    tokio::time::timeout(Duration::from_secs(10), async {
        for corr in 100.. {
            let bind = control_frame(FrameType::Request, corr, &json!({
                "op":"route.bind", "route_channel":10, "epoch":3,
                "target":{"kind":"internal_service","module_id":"engram","service_id":"session-door"},
                "identity":BindIdentity::new("engram-test", "repaired-chat"),
                "principal":{"kind":"reserved", "module_id":"entorhinal"},
            }));
            write_frame(&mut stream, &bind).await.unwrap();
            let bound = next_frame_where(&mut stream, |frame| frame.header.corr == corr).await;
            if bound.header.ty == FrameType::Response { break; }
            let body: Value = serde_json::from_slice(&bound.body).unwrap();
            assert_eq!(body["code"], "busy", "{body}");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }).await.unwrap();
    let admit = Frame::build(
        FrameType::Request,
        Flags::new(false, Priority::Passive, false),
        10,
        3,
        92,
        serde_json::to_vec(&json!({"method":"session.admit","params":{
            "sessionRef": "01".repeat(16), "fromOffset": 6, "bytes": "6166746572",
        }}))
        .unwrap(),
    )
    .unwrap();
    write_frame(&mut stream, &admit).await.unwrap();
    let answer = next_frame_where(&mut stream, |frame| frame.header.corr == 92).await;
    let reply: Value = serde_json::from_slice(&answer.body).unwrap();
    assert_eq!(reply["result"]["durableOffset"], 11, "{reply}");
}
