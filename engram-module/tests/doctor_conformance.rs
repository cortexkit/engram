#![cfg(all(any(unix, windows), debug_assertions))]

use std::{fs, io, path::Path, process::Command};

use cortexkit_doctor::{runner, CheckOutput, FindingId, FixResult, Mode};
use cortexkit_doctor_conformance::{Adapter, Outcome};
use cortexkit_store_types::{Isolation, StorageBackend, StorageDescriptor};
use sha2::{Digest, Sha256};

#[path = "support/doctor_fixtures.rs"]
#[cfg_attr(
    unix,
    allow(
        dead_code,
        reason = "the Unix adapter seeds its permission fix instead of a sparse freelist"
    )
)]
mod fixtures;

const PROGRAM: &str = env!("CARGO_BIN_EXE_ck-engram");
const COMPACT: &str = "store.free_space";
#[cfg(unix)]
const QUICK_FIX: &str = "permissions.not_owner_only";
#[cfg(windows)]
const QUICK_FIX: &str = COMPACT;

struct Engram(FindingId);

impl Adapter for Engram {
    fn program(&self) -> &Path {
        Path::new(PROGRAM)
    }

    fn seed(&mut self, data: &Path, _config: &Path) -> io::Result<()> {
        let dir = data.join("cortexkit/engram");
        engram_core::private_fs::create_dir_all(&dir)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let db = dir.join("store.db");
            let conn = rusqlite::Connection::open(&db).map_err(io::Error::other)?;
            conn.execute_batch("PRAGMA journal_mode=WAL; CREATE TABLE fixture(id INTEGER);")
                .map_err(io::Error::other)?;
            drop(conn);
            fs::set_permissions(db, fs::Permissions::from_mode(0o644))
        }
        #[cfg(windows)]
        {
            // Permissions are report-only on Windows, so use a sparse store to
            // trigger database compaction without writing a large fixture body.
            fixtures::sparse_freelist(&dir.join("store.db"))
        }
    }

    fn fixable_id(&self) -> Option<&FindingId> {
        Some(&self.0)
    }

    fn non_prompting(&self) -> bool {
        true
    }
}

#[test]
fn doctor_conforms() {
    let rules = cortexkit_doctor_conformance::run(&mut Engram(FindingId::new(QUICK_FIX).unwrap()));
    assert!(!rules.is_empty());
    for rule in rules {
        println!("{}: {:?}", rule.name, rule.outcome);
        match rule.name {
            "fix.module_running" => {
                // A bare flock cannot model SQLite sidecars in preflight.
                // doctor_cli_refuses_running_engram_before_confirmation and
                // doctor_apply_refuses_held_maintenance_lease_without_sidecars
                // cover advisory refusal and actual lease contention separately.
                assert!(matches!(rule.outcome, Outcome::Skipped { .. }));
            }
            // The kit only looks at refused fixes. For the sentence and the progress,
            // it can find a mistake there but never confirm that they're right.
            // store_repair.rs reads both after a finished repair.
            "fix.full_recheck"
            | "fix.unasked_sentence"
            | "fix.unasked_progress"
            | "fix.progress_stderr_only" => {
                assert!(
                    matches!(rule.outcome, Outcome::Skipped { .. }),
                    "{}",
                    rule.name
                )
            }
            _ => assert_eq!(rule.outcome, Outcome::Passed, "{}", rule.name),
        }
    }
}

#[test]
fn doctor_dispatches_before_normal_startup_with_no_home_or_daemon() {
    let scratch = tempfile::tempdir().unwrap();
    let root = scratch.path().canonicalize().unwrap();
    let data = root.join("data");
    let config = root.join("config");
    fs::create_dir(&data).unwrap();
    fs::create_dir(&config).unwrap();
    let command = || {
        let mut cmd = Command::new(PROGRAM);
        cmd.env_clear()
            .env("XDG_DATA_HOME", &data)
            .env("XDG_CONFIG_HOME", &config)
            // An empty development cloud address keeps this Engram offline.
            .env("ENGRAM_DEV_CLOUD_URL", "");
        cmd
    };
    let output = command()
        .args(["doctor", "check", "--json"])
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(output.stderr.is_empty());
    let check = CheckOutput::decode(&output.stdout).unwrap();
    assert!(check
        .findings()
        .iter()
        .any(|f| f.id().as_str() == "store.missing"));
    assert!(fs::read_dir(&data).unwrap().next().is_none());
    assert!(fs::read_dir(&config).unwrap().next().is_none());
    let manifest = command().arg("--manifest").output().unwrap();
    assert!(manifest.status.success());
    let manifest: serde_json::Value = serde_json::from_slice(&manifest.stdout).unwrap();
    assert!(manifest["capabilities"]["provides"]
        .as_array()
        .unwrap()
        .iter()
        .any(|value| value == "doctor/v1"));
    for flag in ["--help", "--version"] {
        let output = command().arg(flag).output().unwrap();
        assert!(output.status.success() && !output.stdout.is_empty());
    }
}

#[test]
fn doctor_cli_refuses_running_engram_before_confirmation() {
    let scratch = tempfile::tempdir().unwrap();
    let root = scratch.path().canonicalize().unwrap();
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
    drop(engram_store::EngramStore::open(&descriptor).unwrap());
    fixtures::real_freelist(&db);
    let running = engram_store::EngramStore::open(&descriptor).unwrap();
    running.record_capture_phase("staging").unwrap();
    assert!(data.join("store.db-wal").exists());
    let signature = || {
        use io::Read;

        let mut hash = Sha256::new();
        let mut file = fs::File::open(&db).unwrap();
        let mut chunk = [0; 64 * 1024];
        loop {
            let len = file.read(&mut chunk).unwrap();
            if len == 0 {
                break;
            }
            hash.update(&chunk[..len]);
        }
        hash.finalize()
    };
    let before = signature();

    let options = runner::Options::new()
        .with_data_home(root.join("data"))
        .with_config_home(root.join("config"))
        .with_force_setsid(true)
        .with_conformance_fix_marker();
    let check = runner::check(PROGRAM, Mode::Quick, &options).unwrap();
    let finding = check
        .findings()
        .iter()
        .find(|f| f.id().as_str() == COMPACT)
        .unwrap();
    let plan = finding.fix().plan().unwrap();
    let fix = runner::fix(
        PROGRAM,
        finding.id(),
        plan.digest(),
        plan.timeout_ms(),
        Mode::Quick,
        &options,
    )
    .unwrap();
    assert_eq!(fix.result(), FixResult::Refused);
    assert_eq!(fix.code(), Some("module_running"));
    assert!(signature() == before, "doctor refusal changed store.db");
    drop(running);
}
