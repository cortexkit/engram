use std::fs;

use cortexkit_doctor::{CheckOutput, FixClass};
use engram_store::EngramStore;
use rusqlite::Connection;

use super::*;

#[path = "../../tests/support/doctor_fixtures.rs"]
mod fixtures;

struct Sandbox {
    _tmp: tempfile::TempDir,
    homes: Homes,
}

impl Sandbox {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        let homes = Homes::new(&root.join("data"), &root.join("config"));
        engram_core::private_fs::create_dir_all(&homes.data).unwrap();
        fs::create_dir_all(&homes.config).unwrap();
        Self { _tmp: tmp, homes }
    }

    fn db(&self) -> PathBuf {
        self.homes.data.join(store::DB)
    }

    fn check(&self, mode: Mode) -> Vec<Finding> {
        self.homes.check_with_space(mode, |_| Ok(room())).unwrap()
    }

    fn finding(&self, id: &str) -> Finding {
        self.check(Mode::Quick)
            .into_iter()
            .find(|f| f.id().as_str() == id)
            .unwrap()
    }
}

fn room() -> disk::Space {
    disk::Space {
        available: 20 * 1024 * disk::MIB,
    }
}

fn has(findings: &[Finding], id: &str) -> bool {
    findings.iter().any(|f| f.id().as_str() == id)
}

#[cfg(unix)]
#[test]
fn a_data_folder_behind_a_link_is_checked_as_well() {
    let env = Sandbox::new();
    drop(EngramStore::open(&store::descriptor(&env.homes.data).unwrap()).unwrap());
    let moved = env._tmp.path().join("linked");
    std::os::unix::fs::symlink(env._tmp.path().join("data"), &moved).unwrap();
    let homes = Homes::new(&moved, &env._tmp.path().join("config"));
    let healthy = homes.check_with_space(Mode::Full, |_| Ok(room())).unwrap();
    assert!(!has(&healthy, repair::CORRUPT));

    let page = Connection::open(env.db())
        .unwrap()
        .query_row(
            "SELECT rootpage FROM sqlite_schema WHERE name = 'generations_created_at'",
            [],
            |row| row.get::<_, i64>(0),
        )
        .unwrap() as usize;
    let mut bytes = fs::read(env.db()).unwrap();
    let size = usize::from(u16::from_be_bytes([bytes[16], bytes[17]]));
    bytes[(page - 1) * size..page * size].fill(0);
    fs::write(env.db(), bytes).unwrap();
    let damaged = homes.check_with_space(Mode::Full, |_| Ok(room())).unwrap();
    assert!(has(&damaged, repair::CORRUPT), "{damaged:?}");
}

#[test]
fn doctor_header_findings_and_wal_never_open_sqlite() {
    let env = Sandbox::new();
    assert!(has(&env.check(Mode::Quick), "store.missing"));
    fs::write(env.db(), b"not SQLite").unwrap();
    assert!(!has(&env.check(Mode::Quick), "store.missing"));
    let finding = env.finding("store.not_sqlite");
    assert!(finding.summary().contains("can't be read"));
    assert!(finding.summary().contains("help@cortexkit.io"));
    assert_eq!(fs::read(env.db()).unwrap(), b"not SQLite");

    fixtures::sparse_freelist(&env.db()).unwrap();
    let quick = env.check(Mode::Quick);
    assert!(has(&quick, store::FREE_SPACE));
    assert!(!has(&quick, "store.not_sqlite"));
    assert!(!has(&quick, "store.in_use"));
    for companion in ["store.db-wal", "store.db-shm"] {
        let companion = env.homes.data.join(companion);
        fs::write(&companion, []).unwrap();
        let full = env.check(Mode::Full);
        assert!(has(&full, "store.in_use"));
        assert!(!has(&full, "store.corrupt"));
        assert!(full
            .iter()
            .find(|f| f.id().as_str() == store::FREE_SPACE)
            .unwrap()
            .evidence()
            .iter()
            .any(
                |item| item.name() == "store_in_use" && item.value() == &EvidenceValue::Bool(true)
            ));
        assert_eq!(fs::metadata(&companion).unwrap().len(), 0);
        fs::remove_file(companion).unwrap();
    }

    use std::io::{Seek, SeekFrom, Write};
    let mut file = fs::OpenOptions::new().write(true).open(env.db()).unwrap();
    file.seek(SeekFrom::Start(36)).unwrap();
    file.write_all(&4095_u32.to_be_bytes()).unwrap();
    assert!(
        !has(&env.check(Mode::Quick), store::FREE_SPACE),
        "under 256 MiB"
    );
    file.seek(SeekFrom::Start(36)).unwrap();
    file.write_all(&4096_u32.to_be_bytes()).unwrap();
    file.set_len(4 * 256 * disk::MIB + 1).unwrap();
    assert!(
        !has(&env.check(Mode::Quick), store::FREE_SPACE),
        "under 25 percent"
    );
}

#[test]
fn doctor_key_names_only_across_the_whole_document() {
    let env = Sandbox::new();
    assert!(!has(&env.check(Mode::Quick), "keys.on_disk"));
    let secret = "doctor-test-seeded-value-used-only-in-the-fixture";
    let file = env.homes.data.join(local::KEYSTORE);
    fs::write(
        &file,
        format!(r#"{{"device_\u0073eed":"{secret}","pending_device_seed":[],"bmks":[]}}"#),
    )
    .unwrap();
    let check = CheckOutput::new(env.check(Mode::Quick)).unwrap();
    let raw = serde_json::to_string(&check).unwrap();
    assert!(
        !raw.contains(secret),
        "the seeded seed leaked into a doctor document"
    );
    let finding = check
        .findings()
        .iter()
        .find(|f| f.id().as_str() == "keys.on_disk")
        .unwrap();
    assert_eq!(
        finding
            .evidence()
            .iter()
            .map(|e| e.name())
            .collect::<Vec<_>>(),
        ["device_seed", "pending_device_seed", "bmks"]
    );
    fs::write(file, b"{}").unwrap();
    assert!(!has(&env.check(Mode::Quick), "keys.on_disk"));
}

#[test]
fn doctor_warns_about_no_recovery_key_from_the_state_file() {
    use crate::enrollment::recovery_seal::{vault_genesis, RecoverySealKey};
    use serde_json::json;

    let env = Sandbox::new();
    let seal = RecoverySealKey {
        id: [1; 16],
        key: zeroize::Zeroizing::new([2; 32]),
    };
    let mut ks = vault_genesis([3; 16], Some(10_000_000), seal).unwrap();
    ks.cloud_account = true;
    let file = env.homes.data.join(local::KEYSTORE);
    let mut state = serde_json::to_value(ks.persisted()).unwrap();
    let id = "keys.recovery_key_none";

    fs::write(&file, state.to_string()).unwrap();
    assert!(!has(&env.check(Mode::Quick), id));
    state["completed_recovery_check"] = json!({"at_ms": 1, "local_key_id": null});
    let bytes = state.to_string();
    fs::write(&file, &bytes).unwrap();
    let finding = env.finding(id);
    assert_eq!(finding.severity(), Severity::Warning);
    assert_eq!(finding.fix().class(), FixClass::None);
    assert!(finding.summary().contains("This computer has no recovery key. If it's lost, its sign-ins and saved keys can't come back from the backup."));
    assert!(finding
        .summary()
        .ends_with(" Get your recovery key from another computer, or enter it here."));
    assert_eq!(
        finding.commands(),
        [
            "ck auth recovery-key import --from-other-computer",
            "ck auth recovery-key import"
        ]
    );
    assert!(has(&env.check(Mode::Full), id));
    assert_eq!(fs::read_to_string(&file).unwrap(), bytes);
    // While the enrollment is being erased, this advice would lead nowhere.
    let erasure = crate::keystore::erasure_path(&file);
    fs::write(&erasure, "").unwrap();
    assert!(!has(&env.check(Mode::Quick), id));
    fs::remove_file(&erasure).unwrap();

    state["completed_recovery_check"] = json!({"at_ms": 2, "local_key_id": vec![1; 16]});
    fs::write(&file, state.to_string()).unwrap();
    assert!(!has(&env.check(Mode::Quick), id));
}

#[test]
fn doctor_warns_about_a_wrong_recovery_lock_without_an_import_command() {
    use crate::enrollment::recovery_lock::{record_for_test, LockState};
    use crate::enrollment::recovery_seal::{vault_genesis, RecoverySealKey};

    let env = Sandbox::new();
    let kf = crate::keystore::KeystoreFile::new(&env.homes.data);
    let mut ks = vault_genesis(
        [3; 16],
        Some(10_000_000),
        RecoverySealKey {
            id: [1; 16],
            key: zeroize::Zeroizing::new([2; 32]),
        },
    )
    .unwrap();
    ks.cloud_account = true;
    kf.install(&ks).unwrap();
    kf.record_completed_recovery_check(
        ks.account_id,
        ks.device_pseudonym,
        ks.keyset_id,
        crate::keystore::CompletedRecoveryCheck {
            at_ms: 1,
            local_key_id: None,
        },
    )
    .unwrap();
    record_for_test(&kf, LockState::WrongEntry, Vec::new());
    let id = "keys.recovery_lock_wrong";
    let finding = env.finding(id);
    assert_eq!(finding.severity(), Severity::Warning);
    assert_eq!(finding.fix().class(), FixClass::None);
    assert_eq!(finding.summary(), "The entry for your recovery key in the cloud backup isn't yours. Somebody may control one of your computers. Check the computers in your backup, and remove any that you don't know.");
    assert!(!has(&env.check(Mode::Full), "keys.recovery_key_none"));
    record_for_test(&kf, LockState::Covered, vec![[1; 16]]);
    assert!(!has(&env.check(Mode::Quick), id));
}

#[test]
fn doctor_detects_unfinished_erase_and_restore_work() {
    let env = Sandbox::new();
    let restore = env.homes.data.join("restore");
    fs::create_dir(&restore).unwrap();
    assert!(!has(&env.check(Mode::Quick), "restore.leftovers"));
    assert!(!has(&env.check(Mode::Quick), "unenroll.unfinished"));
    fs::write(
        crate::keystore::erasure_path(&env.homes.data.join(local::KEYSTORE)),
        b"{}",
    )
    .unwrap();
    fs::create_dir(restore.join("incomplete")).unwrap();
    let findings = env.check(Mode::Quick);
    assert!(has(&findings, "restore.leftovers"));
    assert!(has(&findings, "unenroll.unfinished"));
    fs::remove_dir(restore.join("incomplete")).unwrap();
    // A finished restore keeps the replaced files here for a week.
    fs::create_dir_all(env.homes.data.join("restore-backups/finished")).unwrap();
    assert!(!has(&env.check(Mode::Quick), "restore.leftovers"));
}

#[test]
fn doctor_validates_settings_without_rewriting_the_file() {
    let env = Sandbox::new();
    let file = env.homes.config.join("engram.jsonc");

    let removed_key = b"{/* comment */\"jwtPath\":\"token-file\",\"backupHour\":4}";
    fs::write(&file, removed_key).unwrap();
    let finding = env.finding("settings.invalid");
    assert!(finding
        .evidence()
        .iter()
        .any(|e| e.value() == &EvidenceValue::Ref("/jwtPath".into())));
    assert_eq!(fs::read(&file).unwrap(), removed_key);

    let worker_url = br#"{"workerUrl":"https://old.example"}"#;
    fs::write(&file, worker_url).unwrap();
    let finding = env.finding("settings.invalid");
    assert!(finding
        .evidence()
        .iter()
        .any(|e| e.value() == &EvidenceValue::Ref("/workerUrl".into())));
    assert_eq!(fs::read(&file).unwrap(), worker_url);

    fs::write(&file, br#"{"backupHour":24}"#).unwrap();
    let finding = env.finding("settings.invalid");
    assert!(finding
        .evidence()
        .iter()
        .any(|e| e.value() == &EvidenceValue::Ref("/backupHour".into())));

    fs::write(&file, br#"{"mystery":true}"#).unwrap();
    let finding = env.finding("settings.invalid");
    assert!(finding
        .evidence()
        .iter()
        .any(|e| e.value() == &EvidenceValue::Ref("/mystery".into())));

    let broken = b"{ not json";
    fs::write(&file, broken).unwrap();
    assert!(has(&env.check(Mode::Quick), "settings.invalid"));
    assert_eq!(fs::read(&file).unwrap(), broken);

    fs::write(&file, b"{/* comment */\"backupHour\":4}").unwrap();
    assert!(!has(&env.check(Mode::Quick), "settings.invalid"));
}

#[test]
fn doctor_reports_each_rejected_catalog_and_skips_an_enrolled_modules_copy() {
    let env = Sandbox::new();
    let write = |name, body| {
        let module = env.homes.fleet.join(name);
        fs::create_dir_all(&module).unwrap();
        fs::write(module.join("engram-catalog.json"), body).unwrap();
    };
    let valid = r#"{"schema_version":1,"module_id":"valid","entries":[]}"#;
    write("valid", valid);
    write("copy", valid);
    write("bad", "{}");
    write(
        "other",
        r#"{"schema_version":1,"module_id":"absent","entries":[]}"#,
    );
    let findings = env.check(Mode::Quick);
    assert!(has(&findings, "catalog.rejected.bad"));
    assert!(has(&findings, "catalog.rejected.other"));
    assert!(!has(&findings, "catalog.rejected.valid"));
    assert!(!has(&findings, "catalog.rejected.copy"));
}

#[test]
fn doctor_disk_low_uses_free_space_alone_and_not_equality() {
    let mut findings = Vec::new();
    // Free space alone decides: 151 GiB free on a 3.6 TiB disk is plenty,
    // though only 4 % of it is free.
    for (available, low) in [(10, false), (9, true), (151, false)] {
        findings.clear();
        disk::check_space(
            disk::Space {
                available: available * 1024 * disk::MIB,
            },
            &mut findings,
        )
        .unwrap();
        assert_eq!(has(&findings, "disk.low"), low);
    }
}

#[test]
fn doctor_full_reports_newer_header_or_recorded_engram_schema() {
    let env = Sandbox::new();
    let descriptor = store::descriptor(&env.homes.data).unwrap();
    drop(EngramStore::open(&descriptor).unwrap());
    let head = i64::try_from(EngramStore::binary_schema_head()).unwrap();
    assert!(!has(&env.check(Mode::Full), "store.newer_than_program"));
    assert!(!has(&env.check(Mode::Full), "store.corrupt"));
    let conn = Connection::open(env.db()).unwrap();
    conn.pragma_update(None, "user_version", head + 1).unwrap();
    drop(conn);
    assert!(has(&env.check(Mode::Full), "store.newer_than_program"));
    let conn = Connection::open(env.db()).unwrap();
    conn.pragma_update(None, "user_version", 0).unwrap();
    conn.execute("UPDATE cortexkit_schema_version SET version = ? WHERE namespace = 'engram' AND version = ?", [head + 1, head]).unwrap();
    drop(conn);
    assert!(has(&env.check(Mode::Full), "store.newer_than_program"));
    assert!(!has(&env.check(Mode::Quick), "store.newer_than_program"));
}

#[test]
fn doctor_full_quick_check_detects_corruption_without_sidecars() {
    let env = Sandbox::new();
    let path = env.db();
    let conn = Connection::open(&path).unwrap();
    conn.execute_batch("PRAGMA journal_mode=WAL; CREATE TABLE fixture(id INTEGER PRIMARY KEY);")
        .unwrap();
    drop(conn);
    let mut bytes = fs::read(&path).unwrap();
    assert!(!has(&env.check(Mode::Full), "store.corrupt"));
    bytes[100] = 0xff; // Invalid b-tree page type on page one.
    fs::write(&path, &bytes).unwrap();
    assert!(has(&env.check(Mode::Full), "store.corrupt"));
    assert!(!has(&env.check(Mode::Quick), "store.corrupt"));
    assert!(!env.homes.data.join("store.db-wal").exists());
    assert!(!env.homes.data.join("store.db-shm").exists());
    assert_eq!(fs::read(path).unwrap(), bytes);
}

#[test]
fn a_full_check_of_a_healthy_database_clears_the_damage_note() {
    let env = Sandbox::new();
    drop(EngramStore::open(&store::descriptor(&env.homes.data).unwrap()).unwrap());
    repair::notice_damage(&env.homes.data);
    assert!(has(&env.check(Mode::Quick), repair::CORRUPT));
    assert!(!has(&env.check(Mode::Full), repair::CORRUPT));
    assert!(!has(&env.check(Mode::Quick), repair::CORRUPT));
}

#[test]
fn doctor_full_finds_unrecovered_runs_and_missing_staging_only() {
    let env = Sandbox::new();
    let conn = Connection::open(env.db()).unwrap();
    conn.execute_batch(
        "CREATE TABLE restore_journal (restore_id BLOB, state TEXT);
        CREATE TABLE generations (pub_id BLOB, published INT);
        INSERT INTO restore_journal VALUES (zeroblob(16), 'committed');
        INSERT INTO generations VALUES (zeroblob(16), 1);",
    )
    .unwrap();
    drop(conn);
    let full = env.check(Mode::Full);
    assert!(!has(&full, "restore.unrecovered"));
    assert!(!has(&full, "staging.missing"));
    let conn = Connection::open(env.db()).unwrap();
    conn.execute_batch(
        "UPDATE restore_journal SET state = 'installed'; UPDATE generations SET published = 0;",
    )
    .unwrap();
    drop(conn);
    let full = env.check(Mode::Full);
    assert!(has(&full, "restore.unrecovered"));
    assert!(has(&full, "staging.missing"));
    let quick = env.check(Mode::Quick);
    assert!(!has(&quick, "restore.unrecovered"));
    assert!(!has(&quick, "staging.missing"));
    fs::create_dir_all(
        env.homes
            .data
            .join("staging/00000000000000000000000000000000"),
    )
    .unwrap();
    assert!(!has(&env.check(Mode::Full), "staging.missing"));
}

#[test]
fn doctor_compaction_reclaims_space_and_preserves_rows_and_schema() {
    let env = Sandbox::new();
    fixtures::real_freelist(&env.db());
    let before = fs::metadata(env.db()).unwrap().len();
    let fix = env.finding(store::FREE_SPACE);
    assert!(fix.fix().needs_stop());
    assert_eq!(fix.fix().class(), FixClass::Safe);
    let applied = store::compact(&env.homes.data, |_| Ok(room()));
    let after = fs::metadata(env.db()).unwrap().len();
    assert!(before - after >= 256 * disk::MIB);
    assert_eq!(
        applied,
        FixOutcome::fixed(vec![
            evidence("before_bytes", EvidenceValue::Bytes(before)).unwrap(),
            evidence("after_bytes", EvidenceValue::Bytes(after)).unwrap(),
        ])
        .unwrap()
    );
    assert!(!has(&env.check(Mode::Quick), store::FREE_SPACE));
    let conn = Connection::open(env.db()).unwrap();
    assert_eq!(
        conn.query_row("SELECT data FROM doctor_fixture", [], |row| row
            .get::<_, Vec<u8>>(0))
            .unwrap(),
        [0x2a]
    );
    assert_eq!(
        conn.query_row("SELECT count(*) FROM sqlite_schema", [], |row| row
            .get::<_, i64>(0))
            .unwrap(),
        1
    );
}

#[test]
fn doctor_compaction_disk_full_leaves_database_untouched() {
    let env = Sandbox::new();
    let db = env.db();
    fixtures::sparse_freelist(&db).unwrap();
    let before = fs::metadata(&db).unwrap();
    assert_eq!(
        store::compact(&env.homes.data, |_| Ok(disk::Space { available: 0 })),
        failed("disk_full")
    );
    assert_eq!(
        fs::metadata(db).unwrap().modified().unwrap(),
        before.modified().unwrap()
    );
    assert!(!store::in_use(&env.homes.data).unwrap());
}

/// Free most of a store the way the daemon's own does: rows are written and
/// later deleted, and SQLite keeps their pages.
fn bloat(db: &Path) {
    let conn = Connection::open(db).unwrap();
    conn.execute_batch(
        "PRAGMA synchronous=OFF;
        CREATE TABLE doctor_fixture(data BLOB);
        INSERT INTO doctor_fixture VALUES (x'2A'), (zeroblob(270532608));
        DELETE FROM doctor_fixture WHERE length(data) > 1;",
    )
    .unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn startup_compacts_the_daemons_own_store_before_serving() {
    let env = Sandbox::new();
    let descriptor = store::descriptor(&env.homes.data).unwrap();
    drop(EngramStore::open(&descriptor).unwrap());
    bloat(&env.db());
    assert!(fs::metadata(env.db()).unwrap().len() > 256 * disk::MIB);

    crate::test_support::drive_production_startup(&descriptor).await;

    assert!(fs::metadata(env.db()).unwrap().len() < 8 * disk::MIB);
    let conn = Connection::open(env.db()).unwrap();
    let row: Vec<u8> = conn
        .query_row("SELECT data FROM doctor_fixture", [], |row| row.get(0))
        .unwrap();
    assert_eq!(row, [0x2a]);
}

#[test]
fn startup_compaction_keeps_the_lease_and_says_what_it_did() {
    let env = Sandbox::new();
    let data = &env.homes.data;
    let store = EngramStore::open(&store::descriptor(data).unwrap()).unwrap();
    assert_eq!(
        store::startup_compaction(&store, data, |_| Ok(room())),
        None
    );
    bloat(&env.db());

    let short = store::startup_compaction(&store, data, |_| Ok(disk::Space { available: 0 }));
    let Some(store::StartupCompaction::Skipped(reason)) = short else {
        panic!("a full disk must skip the compaction: {short:?}");
    };
    assert!(reason.starts_with("it needs"), "{reason}");
    // The space check runs just before the rewrite, while the lease is held.
    let done = store::startup_compaction(&store, data, |data| {
        assert_eq!(
            store::lease(data).err(),
            Some(FixOutcome::refused(FixRefusal::ModuleRunning))
        );
        Ok(room())
    })
    .unwrap();
    let after = fs::metadata(env.db()).unwrap().len();
    assert!(
        matches!(done, store::StartupCompaction::Done { after_bytes, .. } if after_bytes == after),
        "{done:?}"
    );
    assert!(after < 8 * disk::MIB, "{done:?}");
    assert_eq!(
        fs::metadata(data.join("store.db-wal")).unwrap().len(),
        0,
        "{done:?}"
    );
    assert_eq!(
        store::lease(data).err(),
        Some(FixOutcome::refused(FixRefusal::ModuleRunning))
    );
    assert_eq!(
        store::startup_compaction(&store, data, |_| Ok(room())),
        None
    );
}

#[test]
fn doctor_apply_refuses_held_maintenance_lease_without_sidecars() {
    let env = Sandbox::new();
    fixtures::sparse_freelist(&env.db()).unwrap();
    let finding = env.finding(store::FREE_SPACE);
    let _lease = store::lease(&env.homes.data).unwrap();
    assert!(env.homes.preflight(&finding).is_ok());
    let lease_file = fs::read_dir(&env.homes.data)
        .unwrap()
        .flatten()
        .map(|entry| entry.path())
        .find(|path| path.extension().is_some_and(|ext| ext == "lease"))
        .unwrap();
    let lease_modified = fs::metadata(&lease_file).unwrap().modified().unwrap();
    let modified = fs::metadata(env.db()).unwrap().modified().unwrap();
    assert_eq!(
        env.homes.fix(finding),
        FixOutcome::refused(FixRefusal::ModuleRunning)
    );
    assert_eq!(
        fs::metadata(lease_file).unwrap().modified().unwrap(),
        lease_modified
    );
    assert_eq!(
        fs::metadata(env.db()).unwrap().modified().unwrap(),
        modified
    );
    assert!(!store::in_use(&env.homes.data).unwrap());
}

#[cfg(unix)]
#[test]
fn doctor_permission_fix_narrows_only_confirmed_paths_and_respects_the_lease() {
    use std::os::unix::fs::PermissionsExt;
    let env = Sandbox::new();
    let data = &env.homes.data;
    let listed = data.join("device-name.json");
    let later = data.join("engram-catalog.json");
    let dir = data.join("restore/run");
    engram_core::private_fs::create_dir_all(&dir).unwrap();
    assert!(!has(&env.check(Mode::Quick), permissions::NOT_OWNER_ONLY));
    fs::write(&listed, b"device").unwrap();
    fs::set_permissions(&listed, fs::Permissions::from_mode(0o444)).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    let finding = env.finding(permissions::NOT_OWNER_ONLY);
    assert!(!finding.fix().needs_stop());
    fs::write(&later, b"catalog").unwrap();
    fs::set_permissions(&later, fs::Permissions::from_mode(0o644)).unwrap();
    let mode = |path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
    let lease = store::lease(data).unwrap();
    assert_eq!(
        env.homes.fix(finding.clone()),
        FixOutcome::refused(FixRefusal::ModuleRunning)
    );
    assert_eq!(mode(&listed), 0o444);
    drop(lease);
    for _ in 0..2 {
        assert_eq!(
            env.homes.fix(finding.clone()),
            FixOutcome::fixed(vec![]).unwrap()
        );
        assert_eq!(mode(&listed), 0o400);
        assert_eq!(mode(&dir), 0o700);
        assert_eq!(mode(&later), 0o644);
    }
    assert_eq!(
        env.homes.fix(env.finding(permissions::NOT_OWNER_ONLY)),
        FixOutcome::fixed(vec![]).unwrap()
    );
    assert!(!has(&env.check(Mode::Quick), permissions::NOT_OWNER_ONLY));
}

#[cfg(unix)]
#[test]
fn doctor_permissions_do_not_change_files_linked_outside_the_data_dir() {
    use std::os::unix::fs::PermissionsExt;
    let env = Sandbox::new();
    let path = env.homes.data.join("device-name.json");
    fs::write(&path, b"device").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    let original = env.finding(permissions::NOT_OWNER_ONLY);
    let outside = env._tmp.path().join("linked");
    fs::hard_link(&path, &outside).unwrap();
    assert_eq!(
        env.finding(permissions::NOT_OWNER_ONLY).fix().class(),
        FixClass::None
    );
    assert_eq!(
        env.homes.fix(original),
        FixOutcome::refused(FixRefusal::PlanChanged)
    );
    assert_eq!(
        fs::metadata(outside).unwrap().permissions().mode() & 0o777,
        0o644
    );
}

#[cfg(unix)]
#[test]
fn doctor_does_not_read_through_symlinks_in_the_homes() {
    use std::os::unix::fs::symlink;
    let env = Sandbox::new();
    let outside = env._tmp.path().join("outside");
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("engram-catalog.json"), b"malformed").unwrap();
    fs::write(outside.join("keystore.json"), br#"{"device_seed":[]}"#).unwrap();
    symlink(&outside, env.homes.fleet.join("other")).unwrap();
    symlink(
        outside.join("keystore.json"),
        env.homes.data.join(local::KEYSTORE),
    )
    .unwrap();
    symlink(&outside, env.homes.data.join("restore")).unwrap();
    let findings = env.check(Mode::Quick);
    assert!(!has(&findings, "catalog.rejected.other"));
    assert!(!has(&findings, "keys.on_disk"));
    assert!(!has(&findings, "restore.leftovers"));
}

#[cfg(windows)]
#[test]
fn doctor_reports_broad_windows_permissions_without_a_fix() {
    let env = Sandbox::new();
    assert!(!has(&env.check(Mode::Quick), permissions::NOT_OWNER_ONLY));
    let directory = env.homes.data.join("staging");
    engram_core::private_fs::create_dir_all(&directory).unwrap();
    cortexkit_lease::test_support::grant_everyone(&directory);
    let report = env.finding(permissions::NOT_OWNER_ONLY);
    assert_eq!(report.fix().class(), FixClass::None);
    assert!(cortexkit_lease::verify_private(&directory).is_err());
}

#[cfg(windows)]
#[test]
fn sqlite_side_files_are_private_through_their_folder() {
    let env = Sandbox::new();
    // Keep ownership fixed while testing inherited access. An elevated test
    // process may otherwise create files owned by the Administrators group.
    let inherited = |path: &std::path::Path| {
        drop(engram_core::private_fs::create_file(path).unwrap());
        engram_core::private_fs::verify_private(path).unwrap();
        engram_core::private_fs::reset_to_inherited(path, false).unwrap();
    };
    let side = env.homes.data.join("store.db-wal");
    inherited(&side);
    let result = cortexkit_lease::verify_private(&side);
    assert!(
        matches!(result, Err(cortexkit_lease::NotPrivate::Unprotected)),
        "expected inherited permissions: {result:?}"
    );
    assert!(!has(&env.check(Mode::Quick), permissions::NOT_OWNER_ONLY));

    // The database itself must have its own list.
    inherited(&env.db());
    let named = |finding: &Finding| finding.evidence().len();
    assert_eq!(named(&env.finding(permissions::NOT_OWNER_ONLY)), 1);

    // An open folder makes all three readable.
    cortexkit_lease::test_support::grant_everyone(&env.homes.data);
    assert_eq!(named(&env.finding(permissions::NOT_OWNER_ONLY)), 3);
}
