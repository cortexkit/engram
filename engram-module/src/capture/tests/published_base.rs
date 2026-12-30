//! The previous backup is read from its signed contents list, because its journal
//! is gone here.

use crate::capture::published_base::Contents;
use crate::https::test_proxy::{server_without, Listener};
use crate::test_support::*;
use crate::*;
use engram_core::staging::StagedItem;

/// The files of three modules in an uploaded backup, whose journal is gone. The
/// database `spending` has a page map, which the cloud doesn't have any more.
struct Uploaded {
    home: PathBuf,
    state: EngramState,
    params: serde_json::Value,
    row: engram_store::GenerationRow,
    page_map: PathBuf,
    cloud: Listener,
    worker: engram_worker_harness::WorkerHarness,
}

impl Uploaded {
    fn new(marker: u8) -> Option<Self> {
        let (worker, home, state, mut params) = fleet_worker_fixture([marker; 16])?;
        write_modules(&home);
        let run = state.backup_run_management(&params).unwrap();
        assert_eq!(run["published"], true, "{run}");
        let store = state.store.as_ref().unwrap();
        let row = store.newest_published_generation().unwrap().unwrap();
        let folder = staging_dir_of(&state, &row);
        let tip = staged_page_map_tip(&state, &row, "spending/store").object_id;
        std::fs::remove_file(folder.join("journal.bin")).unwrap();
        let data_dir = state.keystore.as_ref().unwrap().data_dir();
        std::fs::remove_dir_all(data_dir.join(PAGE_MAP_CACHE_DIR)).unwrap();
        let address = worker.base_url();
        let address = address.strip_prefix("http://").unwrap().parse().unwrap();
        let cloud = server_without(address, hex16(&tip));
        params["workerUrl"] = json!(format!("http://{}", cloud.address));
        Some(Self {
            page_map: folder.join(hex16(&tip)),
            home,
            state,
            params,
            row,
            cloud,
            worker,
        })
    }

    /// Take over what a backup of one project doesn't read itself.
    fn for_one_project(&self) -> Result<CarriedModules, (String, String)> {
        let ks = self.state.enrollment().unwrap();
        let verifier = VerifierCell::new();
        let target = cloud::CloudTarget::new(
            self.params["workerUrl"].as_str().unwrap().into(),
            self.params["accountJwt"].as_str().unwrap().into(),
            None,
        );
        target.ensure_worker_token(&ks).unwrap();
        let cloud = || Some(target.clone());
        let base = PublishedBase::new(
            self.state.keystore.as_ref().unwrap(),
            &ks,
            Some(&self.row),
            &cloud,
            &verifier,
        );
        self.state.carry_forward_other_projects(
            self.state.store.as_ref().unwrap(),
            &ks,
            &base,
            &[PathBuf::from("/project")],
            &mut None,
        )
    }

    fn close(self) {
        assert!(!self.cloud.requests().is_empty());
        drop(self.state);
        drop(self.worker);
        std::fs::remove_dir_all(self.home).unwrap();
    }
}

fn write_modules(home: &Path) {
    write_fleet_module(home, "alpha", "alpha/tree", 0x11);
    write_fleet_module(home, "notes", "notes/tree", 0x22);
    drop(write_fleet_sparse_page_db_module(home, "spending", 60, 60));
}

fn sorted(mut items: Vec<StagedItem>) -> Vec<StagedItem> {
    for item in &mut items {
        item.closure_only.sort_by_key(|object| object.object_id);
    }
    items
}

#[test]
fn an_unreadable_page_map_costs_only_its_own_database() {
    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(uploaded) = Uploaded::new(0xdc) else {
        return;
    };
    std::fs::write(&uploaded.page_map, b"damaged").unwrap();
    for module in ["notes", "spending"] {
        write_fleet_descriptor(&uploaded.home, module, "{");
    }
    let run = uploaded
        .state
        .backup_run_management(&uploaded.params)
        .unwrap();
    let made = run_journal(&uploaded.state, &run);
    let entries: Vec<_> = made.entries.keys().map(String::as_str).collect();
    assert!(entries.contains(&"alpha/tree"), "{entries:?}");
    assert!(entries.contains(&"notes/tree"), "{entries:?}");
    assert!(!entries.contains(&"spending/store"), "{entries:?}");
    let reason = |module: &str| {
        let skips = run["skipped"].as_array().unwrap();
        let skip = skips.iter().find(|skip| skip["entry"] == module).unwrap();
        skip["reason"].as_str().unwrap().to_owned()
    };
    let (kept, missing) = (reason("notes"), reason("spending"));
    assert!(
        missing.contains("spending/store is missing, because its copy in generation 1"),
        "{missing}"
    );
    assert!(!kept.contains("is missing"), "{kept}");
    uploaded.close();
}

#[test]
fn capture_rebuilds_dedup_from_the_cloud_when_a_staged_index_piece_is_damaged() {
    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some((worker, home, state, params)) = fleet_worker_fixture([0xde; 16]) else {
        return;
    };
    write_fleet_module(&home, "alpha", "alpha/tree", 0x11);
    let first = state.backup_run_management(&params).unwrap();
    assert_eq!(first["published"], true, "{first}");
    let recorded = run_journal(&state, &first);
    let store = state.store.as_ref().unwrap();
    let row = store.newest_published_generation().unwrap().unwrap();
    let root = pieced_root_for_row(&state, &row);
    let piece = root.pieces.first().expect("the backup has an index piece");
    std::fs::write(
        staging_dir_of(&state, &row).join(hex16(&piece.object_id)),
        b"damaged",
    )
    .unwrap();

    let second = state
        .backup_run_management(&params)
        .expect("a healthy cloud copy must not stop the next backup");
    assert_eq!(second["published"], true, "{second}");
    let made = run_journal(&state, &second);
    assert_eq!(
        made.entries["alpha/tree"],
        carried_items(&recorded.entries["alpha/tree"], row.key_epoch)
    );

    drop(state);
    drop(worker);
    std::fs::remove_dir_all(home).unwrap();
}

/// It becomes the newest backup, so nothing may be missing from it without a trace.
#[test]
fn a_backup_of_one_project_refuses_if_it_cannot_take_everything_else_over() {
    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(uploaded) = Uploaded::new(0xdd) else {
        return;
    };
    let carried = uploaded.for_one_project().unwrap();
    for entry in ["alpha/tree", "notes/tree", "spending/store"] {
        assert!(carried.entries.contains_key(entry), "{entry}");
    }
    std::fs::write(&uploaded.page_map, b"damaged").unwrap();
    let (code, detail) = uploaded.for_one_project().err().unwrap();
    assert_eq!(code, "carry_forward_unavailable", "{detail}");
    assert!(detail.contains("spending/store"), "{detail}");
    uploaded.close();
}

/// Damaged files here say nothing about the cloud's copy, and a cloud that can't be
/// reached says nothing about the backup.
#[test]
fn damaged_files_are_read_from_the_cloud_and_an_outage_is_no_failure() {
    let _kdf = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some((worker, home, state, params)) = fleet_worker_fixture([0xdb; 16]) else {
        return;
    };
    write_modules(&home);
    let run = state.backup_run_management(&params).unwrap();
    assert_eq!(run["published"], true, "{run}");
    let store = state.store.as_ref().unwrap();
    let row = store.newest_published_generation().unwrap().unwrap();
    let recorded = run_journal(&state, &run);
    let folder = staging_dir_of(&state, &row);
    std::fs::remove_file(folder.join("journal.bin")).unwrap();
    let mut damaged = 0;
    for file in std::fs::read_dir(&folder).unwrap() {
        std::fs::write(file.unwrap().path(), b"damaged").unwrap();
        damaged += 1;
    }
    assert!(damaged >= 3, "the root, an index piece and a page map");
    let kf = state.keystore.as_ref().unwrap();
    let _ = std::fs::remove_dir_all(kf.data_dir().join(PAGE_MAP_CACHE_DIR));

    let ks = state.enrollment().unwrap();
    let read = |target: cloud::CloudTarget| {
        let verifier = VerifierCell::new();
        let target = || Some(target.clone());
        let base = PublishedBase::new(kf, &ks, Some(&row), &target, &verifier);
        base.contents(&row)
    };
    let target = cloud::CloudTarget::new(
        worker.base_url(),
        params["accountJwt"].as_str().unwrap().into(),
        None,
    );
    target.ensure_worker_token(&ks).unwrap();
    let Contents {
        journal,
        unreadable,
    } = read(target).unwrap();
    assert!(unreadable.is_empty(), "{unreadable:?}");
    for entry in ["alpha/tree", "notes/tree", "spending/store"] {
        assert_eq!(
            sorted(journal.entries[entry].clone()),
            sorted(carried_items(&recorded.entries[entry], row.key_epoch)),
            "{entry}"
        );
    }

    const NOBODY: &str = "http://127.0.0.1:9";
    let nobody = cloud::CloudTarget::new(NOBODY.into(), String::new(), None);
    let failure = read(nobody).err().unwrap();
    assert!(failure.outage, "{failure:?}");
    write_fleet_descriptor(&home, "notes", "{");
    let mut offline = params.clone();
    offline["workerUrl"] = json!(NOBODY);
    offline["captureOnly"] = json!(true);
    let (code, detail) = state.backup_run_management(&offline).unwrap_err();
    assert_eq!(code, engram_store::TRANSIENT_DEDUP_READ_CODE, "{detail}");
    let attempt = store.capture_attempt().unwrap().unwrap();
    assert_eq!(attempt.consecutive_failures, 0, "{attempt:?}");
    drop(state);
    drop(worker);
    std::fs::remove_dir_all(home).unwrap();
}
