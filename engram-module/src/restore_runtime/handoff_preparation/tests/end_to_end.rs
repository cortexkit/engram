use super::*;
use crate::{
    restore_runtime::private_target::handoff_publication::{with_fault, Point},
    test_support::{fleet_worker_fixture, SESSION_FIX_TESTS},
};
use engram_worker_harness::{proxy::RecordingProxy, WorkerHarness};
use std::{
    cell::Cell,
    collections::BTreeMap,
    io,
    panic::{catch_unwind, panic_any, AssertUnwindSafe},
    rc::Rc,
    sync::mpsc,
    time::Duration,
};

const SELECTED: &[&str] = &["configs/second", "configs/first"];
const PREVIOUS: [u8; 16] = [0x99; 16];

type Tree = BTreeMap<PathBuf, Option<Vec<u8>>>;
type Pins = Vec<Vec<Option<String>>>;

fn snapshot(root: &Path) -> Tree {
    fn walk(root: &Path, dir: &Path, tree: &mut Tree) {
        for entry in fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let kind = entry.file_type().unwrap();
            let path = entry.path();
            let relative = path.strip_prefix(root).unwrap().to_path_buf();
            if kind.is_dir() {
                tree.insert(relative, None);
                walk(root, &path, tree);
            } else {
                assert!(kind.is_file());
                tree.insert(relative, Some(fs::read(path).unwrap()));
            }
        }
    }
    let mut tree = Tree::new();
    walk(root, root, &mut tree);
    tree
}

fn first_file() -> Tree {
    [
        ("configs_first".into(), None),
        ("configs_first/data.bin".into(), Some(vec![0x11; 96_000])),
    ]
    .into()
}

fn payloads() -> Tree {
    let mut tree = first_file();
    tree.extend([
        (
            Path::new("configs_first").join(FILE),
            Some(CONTENT.to_vec()),
        ),
        ("configs_second".into(), None),
        ("configs_second/data.bin".into(), Some(vec![0x22; 96_000])),
    ]);
    tree
}

fn assert_complete(root: &Path, selection: &TrustedSelection<'_>) {
    let mut tree = snapshot(root);
    assert!(tree.remove(Path::new("restore.json")).flatten().is_some());
    let descriptor = Handoff::open(root, "configs").unwrap();
    descriptor.verify().unwrap();
    assert_eq!(descriptor.run.as_deref(), Some(selection.request.run));
    assert_eq!(descriptor.computer.unwrap().name.as_deref(), Some(COMPUTER));
    assert!(!descriptor.this_computer);
    assert_eq!(
        descriptor
            .entries
            .iter()
            .map(|entry| (entry.id.as_str(), entry.path.as_str()))
            .collect::<Vec<_>>(),
        [
            ("configs/first", "configs_first"),
            ("configs/second", "configs_second")
        ]
    );
    assert!(
        tree == payloads(),
        "handoff payloads differ from the selected backup"
    );
    assert_private(root);
    assert_private(&root.join("restore.json"));
    for path in tree.keys() {
        assert_private(&root.join(path));
    }
}

fn object_route(id: [u8; 16]) -> String {
    format!("/o/{}", hex16(&id))
}

struct ReadRoutes {
    indexes: BTreeSet<String>,
    all: BTreeSet<String>,
    unrelated_piece: String,
}

fn read_routes(backup: &Backup<'_>) -> ReadRoutes {
    let root = pieced_root_for_row(backup.state, &backup.row);
    let piece_routes = |entry| {
        root.entries
            .iter()
            .find(|e| e.entry_id == entry)
            .unwrap()
            .spans
            .iter()
            .map(|span| object_route(root.pieces[span.piece as usize].object_id))
    };
    let mut indexes: BTreeSet<_> = SELECTED.iter().copied().flat_map(&piece_routes).collect();
    let unrelated_piece = piece_routes("other/files")
        .find(|path| !indexes.contains(path))
        .expect("the other module needs its own index piece");
    indexes.insert(object_route(backup.row.manifest_object_id));
    let entries = backup.entries();
    let payload_routes = |id| {
        entries
            .iter()
            .find(|entry| entry.entry_id == id)
            .unwrap()
            .items
            .iter()
            .flat_map(|item| &item.data)
            .map(|data| object_route(item_object_id(data)))
    };
    let all: BTreeSet<_> = indexes
        .iter()
        .cloned()
        .chain(SELECTED.iter().copied().flat_map(&payload_routes))
        .collect();
    for id in ["configs/unselected", "other/files"] {
        assert!(payload_routes(id).any(|path| !all.contains(&path)));
    }
    assert!(!all.contains(&unrelated_piece));
    ReadRoutes {
        indexes,
        all,
        unrelated_piece,
    }
}

fn pin_rows(worker: &mut WorkerHarness, account: [u8; 16]) -> Pins {
    worker
        .account_rows(
            account,
            "SELECT pin_id, device, rank, expires_at, scope FROM v2_pins ORDER BY pin_id",
        )
        .unwrap()
}

struct Proof<'a> {
    backup: &'a Backup<'a>,
    selection: &'a TrustedSelection<'a>,
    worker: &'a mut WorkerHarness,
    proxy: &'a RecordingProxy,
    target: CloudTarget,
    run_pin: CloudRestorePin,
    initial_pins: Pins,
    releases: mpsc::Receiver<()>,
    live: BTreeMap<PathBuf, Tree>,
}

impl Proof<'_> {
    fn attempt<T>(
        &mut self,
        parent: &Parent,
        expected_reads: &BTreeSet<String>,
        work: impl FnOnce(&dyn Fn() -> Result<PreparedHandoff, PrepareError>) -> T,
    ) -> T {
        let invoke = || {
            self.backup.invoke(
                self.selection,
                parent,
                &self.run_pin,
                &self.target,
                &installed_destinations(),
            )
        };
        let mut outcome = None;
        let logs = captured_log(|| outcome = Some(work(&invoke)));
        assert_redacted(&logs.join("\n"));
        self.assert_cloud_operations(expected_reads);
        assert_eq!(
            self.backup
                .state
                .store
                .as_ref()
                .unwrap()
                .restored_authors("configs")
                .unwrap(),
            BTreeSet::from([PREVIOUS])
        );
        for (root, tree) in &self.live {
            assert!(snapshot(root) == *tree, "preparation changed live data");
        }
        outcome.unwrap()
    }

    fn assert_cloud_operations(&mut self, expected_reads: &BTreeSet<String>) {
        let account = self.selection.account_id;
        // The guard releases on a detached thread. Wait for the proxy to
        // receive the reply: WorkerHarness stops the runtime to read pin rows.
        self.releases
            .recv_timeout(Duration::from_secs(10))
            .expect("the Worker did not answer the preparation pin release");
        assert_eq!(pin_rows(self.worker, account), self.initial_pins);

        let prefix = format!("/a/{}", hex16(&account));
        let requests = self.proxy.take_requests();
        let (set, remaining) = requests.split_first().unwrap();
        let (release, reads) = remaining.split_last().unwrap();
        let restore_route = format!("{prefix}/restore");
        for request in [set, release] {
            assert_eq!(request.method, "POST");
            assert_eq!(request.path, restore_route);
            assert!(!request.refused);
        }
        let set = set.json_body.as_ref().unwrap();
        let release = release.json_body.as_ref().unwrap();
        assert_eq!(set["operation"], "pin_set");
        assert_eq!(set["device"], json!(self.selection.device));
        assert_eq!(set["rank"], self.selection.rank);
        assert_ne!(set["pin_id"], json!(self.run_pin.id_for_test()));
        assert_eq!(release["operation"], "pin_release");
        assert_eq!(release["pin_id"], set["pin_id"]);

        let (metadata, objects): (Vec<_>, Vec<_>) = reads
            .iter()
            .map(|request| {
                assert_eq!(request.method, "GET");
                assert!(!request.refused && request.fault.is_none());
                request.path.split('?').next().unwrap()
            })
            .partition(|path| !path.starts_with("/o/"));
        assert_eq!(
            metadata,
            [format!("{prefix}/generations"), format!("{prefix}/chain")]
        );
        assert_eq!(
            objects.into_iter().collect::<BTreeSet<_>>(),
            expected_reads.iter().map(String::as_str).collect()
        );
    }
}

fn assert_prepared(
    outcome: Result<PreparedHandoff, PrepareError>,
    selection: &TrustedSelection<'_>,
    parent: &Parent,
) {
    let prepared = outcome.unwrap_or_else(|error| panic!("handoff failed: {error}"));
    assert_eq!(prepared.destination, parent.path.join(DEST));
    assert_eq!(prepared.manifest_id, selection.manifest_id);
    assert_eq!(prepared.commit_hash, selection.commit_hash);
    assert_eq!(prepared.signer, selection.device);
    assert_eq!(prepared.module, "configs");
    assert_eq!(prepared.entry_count, 2);
    assert_eq!(prepared.item_bytes, 192_000 + CONTENT.len() as u64);
    assert!(prepared.warnings.is_empty());
    assert_complete(&prepared.destination, selection);
}

fn assert_error(
    result: Result<PreparedHandoff, PrepareError>,
    expected: PublicationError<ContentError>,
) {
    let error = result.err().expect("handoff should refuse publication");
    assert_redacted(&format!("{error} {error:?}"));
    assert_eq!(error, expected.into());
}

fn interrupt_and_retry(proof: &mut Proof<'_>, expected_reads: &BTreeSet<String>, stop: Point) {
    let parent = Parent::new();
    let destination = parent.path.join(DEST);
    // Unwind at the actual publication point to skip normal rollback. This is
    // not a process kill: scratch and pin guards still run their destructors.
    let interruption = proof.attempt(&parent, expected_reads, |invoke| {
        catch_unwind(AssertUnwindSafe(|| {
            with_fault(
                Box::new(move |point| {
                    if point == stop {
                        assert!(!destination.exists());
                        panic_any(point);
                    }
                    Ok(())
                }),
                invoke,
            )
        }))
    });
    let panic = interruption
        .err()
        .expect("handoff did not reach checkpoint");
    assert_eq!(panic.downcast_ref::<Point>(), Some(&stop));
    let abandoned = fs::read_dir(&parent.path)
        .unwrap()
        .map(|child| child.unwrap().file_name().into_string().unwrap())
        .find(|name| name.starts_with(".engram-handoff-"))
        .expect("interrupted attempt left no staging directory");
    parent.assert_children(&[&abandoned, "sibling"]);
    let left = parent.path.join(&abandoned);
    let before = snapshot(&left);
    let modified = fs::metadata(&left).unwrap().modified().unwrap();
    match stop {
        Point::FileCopied => assert!(
            before == first_file(),
            "expected only the first copied file"
        ),
        Point::DescriptorCreated => {
            let mut expected = payloads();
            expected.insert("restore.json".into(), Some(Vec::new()));
            assert!(
                before == expected,
                "expected verified payloads and an empty descriptor"
            );
        }
        Point::BeforeRename => assert_complete(&left, proof.selection),
        _ => unreachable!(),
    }

    let retry = proof.attempt(&parent, expected_reads, |invoke| invoke());
    assert_prepared(retry, proof.selection, &parent);
    parent.assert_children(&[DEST, &abandoned, "sibling"]);
    assert!(snapshot(&left) == before, "retry changed abandoned staging");
    assert_eq!(fs::metadata(&left).unwrap().modified().unwrap(), modified);
}

fn fail_parent_flush_and_retry(proof: &mut Proof<'_>, routes: &ReadRoutes) {
    let parent = Parent::new();
    let failed = Rc::new(Cell::new(false));
    let observed = failed.clone();
    let outcome = proof.attempt(&parent, &routes.all, |invoke| {
        with_fault(
            Box::new(move |point| {
                if point == Point::BeforeParentFlush {
                    observed.set(true);
                    return Err(io::Error::other("injected parent flush failure"));
                }
                Ok(())
            }),
            invoke,
        )
    });
    assert!(failed.get());
    assert_error(outcome, PublicationError::PublishedDurabilityUnconfirmed);
    parent.assert_children(&[DEST, "sibling"]);
    let destination = parent.path.join(DEST);
    assert_complete(&destination, proof.selection);
    let before = snapshot(&destination);

    let retry = proof.attempt(&parent, &routes.indexes, |invoke| invoke());
    assert_error(retry, PublicationError::Occupied);
    assert!(
        snapshot(&destination) == before,
        "retry changed completed handoff"
    );
    parent.assert_children(&[DEST, "sibling"]);
}

#[test]
fn prepares_pinned_older_backup_and_survives_publication_interruptions_with_a_real_worker() {
    let _slot = kdf();
    let _serial = SESSION_FIX_TESTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some((mut worker, home, state, params)) = fleet_worker_fixture([0x97; 16]) else {
        return;
    };
    let _cleanup = ProvisionalDirectory::new(home.clone());
    write_backup_files(&home);
    let publish_generation = || {
        let reply = state.backup_run_management(&params).unwrap();
        assert_eq!(reply["published"], true);
        assert_eq!(reply["skipped"], json!([]));
    };
    publish_generation();
    let backup = Backup::captured(&state);
    let selection = backup.selection("configs", SELECTED);
    let routes = read_routes(&backup);

    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let target = CloudTarget::new(proxy.url(), String::new(), None);
    crate::ensure_worker_token_resyncing(&target, &backup.keystore, state.keystore.as_ref())
        .unwrap();
    let run_pin = CloudRestorePin::acquire_generation(
        target.clone(),
        selection.account_id,
        selection.device,
        selection.rank,
    )
    .unwrap();
    let initial_pins = pin_rows(&mut worker, selection.account_id);
    assert_eq!(initial_pins.len(), 1);
    assert_eq!(initial_pins[0][0], Some(hex16(&run_pin.id_for_test())));

    fs::write(home.join("configs/first/data.bin"), vec![0x55; 96_000]).unwrap();
    publish_generation();
    let newer = Backup::captured(&state);
    assert!(newer.row.device_seq > selection.rank);
    assert_ne!(newer.row.manifest_object_id, selection.manifest_id);
    assert_eq!(selection.device, backup.keystore.device_pseudonym);
    assert!(!selection.request.this_computer);

    let store = state.store.as_ref().unwrap();
    assert_ne!(PREVIOUS, selection.device);
    store.record_restored_author(["configs"], PREVIOUS).unwrap();
    let live = [home.join("configs"), home.join("other")]
        .into_iter()
        .map(|root| {
            let tree = snapshot(&root);
            (root, tree)
        })
        .collect();

    // Remove every staged read source so the proxy can see every object
    // request. The unrelated piece will be unreadable if it is ever requested.
    let staging = backup.data_dir().join("staging");
    let parked = staging.with_file_name("parked-test-staging");
    fs::rename(&staging, &parked).unwrap();
    fs::create_dir(&staging).unwrap();
    let unrelated_piece = routes.unrelated_piece.clone();
    proxy.set_refusal(Some(Box::new(move |request| {
        request.path == unrelated_piece
    })));
    let (release_confirmed, releases) = mpsc::channel();
    proxy.hold_responses(Box::new(move |request| {
        let body = request.json_body.as_ref()?;
        if body["operation"] != "pin_release" {
            return None;
        }
        let release_confirmed = release_confirmed.clone();
        Some(Box::new(move || {
            let _ = release_confirmed.send(());
        }))
    }));
    proxy.take_requests();
    let mut proof = Proof {
        backup: &backup,
        selection: &selection,
        worker: &mut worker,
        proxy: &proxy,
        target,
        run_pin,
        initial_pins,
        releases,
        live,
    };
    for stop in [
        Point::FileCopied,
        Point::DescriptorCreated,
        Point::BeforeRename,
    ] {
        interrupt_and_retry(&mut proof, &routes.all, stop);
    }
    fail_parent_flush_and_retry(&mut proof, &routes);
    assert_redacted(&proof.worker.logs());
    drop(proof);

    fs::remove_dir(&staging).unwrap();
    fs::rename(&parked, &staging).unwrap();
    let ordinary_parent = Parent::new();
    let ordinary = ordinary_parent.path.join("ordinary");
    engram_core::private_fs::create_dir(&ordinary).unwrap();
    let mut request = params;
    request["generation"] = json!(selection.rank);
    request["targetRoot"] = json!(ordinary);
    request["privateTarget"] = json!(true);
    request["paths"] = json!(SELECTED);
    state.restore_run(&request).unwrap();
    assert!(snapshot(&ordinary) == payloads());
    assert_eq!(
        store.restored_authors("configs").unwrap(),
        BTreeSet::from([PREVIOUS, selection.device])
    );
}
