use std::{collections::BTreeSet, fs};

use engram_core::{
    commit::{CommitHeader, DataRef, Entry, Item, ObjRef, SignedCommit},
    envelope::{seal, Encoding, ObjectContext, ObjectType},
    restore_handoff::{HandoffMetadata, HandoffRequest},
};
use serde_json::{json, Value};

use super::*;
use crate::{
    capture::local_generation_manifest_entries,
    cloud::tests::{json_step, scripted_server, with_cached_worker_token, Step},
    hex16, hex32,
    restore_runtime::tests::damaged::backed_up,
    test_support::{
        captured_log, fleet_backup_test_fixture, kdf, pieced_root_for_row, upload_retry_fixture,
        write_fleet_module_entries,
    },
    EngramState, ProvisionalDirectory,
};

const COMPUTER: &str = "handoff_computer_canary";
const FILE: &str = "handoff_item_canary";
const CONTENT: &[u8] = b"handoff_content_canary";
const DEST: &str = "module-handoff";

struct Parent {
    _temp: tempfile::TempDir,
    path: PathBuf,
}

impl Parent {
    fn new() -> Self {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().canonicalize().unwrap().join("handoffs");
        engram_core::private_fs::create_dir(&path).unwrap();
        fs::write(path.join("sibling"), b"already here").unwrap();
        Self { _temp: temp, path }
    }

    fn assert_children(&self, names: &[&str]) {
        let actual: BTreeSet<_> = fs::read_dir(&self.path)
            .unwrap()
            .map(|child| child.unwrap().file_name().into_string().unwrap())
            .collect();
        assert_eq!(actual, names.iter().map(|name| (*name).into()).collect());
        assert_eq!(
            fs::read(self.path.join("sibling")).unwrap(),
            b"already here"
        );
    }

    fn refused(&self, result: Result<PreparedHandoff, PrepareError>, expected: PrepareError) {
        let error = result.err().expect("handoff should refuse the content");
        assert_eq!(error, expected);
        assert_redacted(&format!("{error} {error:?}"));
        self.assert_children(&["sibling"]);
        assert!(!self.path.join(DEST).exists());
    }
}

fn assert_redacted(text: &str) {
    for canary in [COMPUTER, FILE, std::str::from_utf8(CONTENT).unwrap()] {
        assert!(!text.contains(canary), "diagnostic contained {canary}");
    }
}

struct Backup<'a> {
    state: &'a EngramState,
    keystore: Arc<Keystore>,
    row: engram_store::GenerationRow,
}

impl<'a> Backup<'a> {
    fn captured(state: &'a EngramState) -> Self {
        let row = state
            .store
            .as_ref()
            .unwrap()
            .generation(None)
            .unwrap()
            .unwrap();
        Self {
            state,
            keystore: Arc::new(state.enrollment().unwrap()),
            row,
        }
    }

    fn data_dir(&self) -> PathBuf {
        self.state.keystore.as_ref().unwrap().data_dir()
    }

    fn object_path(&self, object_id: &[u8; 16]) -> PathBuf {
        self.data_dir()
            .join("staging")
            .join(hex16(&self.row.pub_id))
            .join(hex16(object_id))
    }

    fn entries(&self) -> Vec<Entry> {
        local_generation_manifest_entries(
            &self.row,
            self.state.keystore.as_ref().unwrap(),
            &self.keystore,
        )
        .unwrap()
    }

    fn selection<'b>(&self, module: &'b str, ids: &'b [&'b str]) -> TrustedSelection<'b> {
        let ks = &self.keystore;
        TrustedSelection {
            account_id: ks.account_id,
            keyset_id: ks.keyset_id,
            device: ks.device_pseudonym,
            rank: self.row.device_seq,
            manifest_id: self.row.manifest_object_id,
            commit_hash: self.row.commit_hash,
            request: HandoffRequest {
                module,
                run: "approved-run",
                computer_name: COMPUTER,
                machine_id: Some("verified-machine-id"),
                this_computer: false,
            },
            entry_ids: ids,
        }
    }

    fn legacy_manifest(&self, selection: &mut TrustedSelection<'_>, entries: &[Entry]) {
        let ks = &self.keystore;
        let key_epoch = self.row.key_epoch;
        let commit = SignedCommit::build(
            CommitHeader {
                fmt_features: 0,
                writer_device_id: selection.device,
                writer_device_seq: selection.rank,
                control_head: ks.control_head,
                parents: vec![],
                key_epoch,
                entries_hash: [0; 32],
                state_root: [0; 32],
                checkpoint: false,
                checkpoint_anchors: vec![],
                header_archives: vec![],
            },
            entries,
            &ed25519_dalek::SigningKey::from_bytes(&ks.device_seed),
        )
        .unwrap();
        selection.manifest_id = [0x73; 16];
        selection.commit_hash = commit.commit_hash();
        let wire = seal(
            ks.bmk_ref_for_epoch(key_epoch).unwrap(),
            &ObjectContext {
                account_id: ks.account_id,
                keyset_id: ks.keyset_id,
                object_id: selection.manifest_id,
                object_type: ObjectType::Manifest,
                key_epoch,
                encoding: Encoding::Zstd,
            },
            &[0x25; 24],
            &commit.to_manifest_plaintext(entries).unwrap(),
        )
        .unwrap();
        let directory = self.data_dir().join("staging").join(format!(
            "cloud-{}-{}",
            hex16(&selection.device),
            selection.rank
        ));
        fs::create_dir_all(&directory).unwrap();
        fs::write(directory.join(hex16(&selection.manifest_id)), wire).unwrap();
    }

    fn prepare(
        &self,
        selection: &TrustedSelection<'_>,
        parent: &Parent,
        reads: Vec<Step>,
    ) -> Result<PreparedHandoff, PrepareError> {
        let ks = &self.keystore;
        let store = self.state.store.as_ref().unwrap();
        let module = selection.request.module;
        let previous = [0x99; 16];
        store.record_restored_author([module], previous).unwrap();
        let mut chain = (ks.genesis_wire.len() as u32).to_le_bytes().to_vec();
        chain.extend_from_slice(&ks.genesis_wire);
        let row = json!({
            "device": hex16(&selection.device), "rank": selection.rank,
            "manifest_id": hex16(&selection.manifest_id), "commit_hash": hex32(&selection.commit_hash),
            "state": "retained",
        });
        let pin_reply = || json_step(200, json!({}));
        let read_count = reads.len();
        let (target, server) = scripted_server(
            [
                pin_reply(),
                pin_reply(),
                json_step(200, json!({"rows": [row]})),
                Step::Reply(200, chain),
            ]
            .into_iter()
            .chain(reads)
            .chain([pin_reply(), pin_reply()])
            .collect(),
        );
        with_cached_worker_token(&target);
        let run_pin = CloudRestorePin::acquire_generation(
            target.clone(),
            selection.account_id,
            selection.device,
            selection.rank,
        )
        .unwrap();
        let mut outcome = None;
        let logs =
            captured_log(|| outcome = Some(self.invoke(selection, parent, &run_pin, &target)));
        assert_redacted(&logs.join("\n"));
        assert_eq!(
            store.restored_authors(module).unwrap(),
            BTreeSet::from([previous])
        );
        if let Ok(scratch) = fs::read_dir(self.data_dir().join("restore")) {
            assert_eq!(
                scratch.count(),
                0,
                "scratch from this attempt was not removed"
            );
        }
        let run_id = json!(run_pin.id_for_test());
        drop(run_pin);

        let seen = server.join().unwrap();
        assert_eq!(seen.len(), 6 + read_count);
        assert!(seen[2..4 + read_count]
            .iter()
            .all(|(method, _, _)| method == "GET"));
        let pins: Vec<Value> = seen
            .iter()
            .filter(|(method, path, _)| method == "POST" && path.ends_with("/restore"))
            .map(|(_, _, body)| serde_json::from_slice(body).unwrap())
            .collect();
        assert_eq!(pins.len(), 4);
        assert_eq!(pins[0]["operation"], "pin_set");
        assert_eq!(pins[0]["pin_id"], run_id);
        assert_eq!(pins[1]["operation"], "pin_set");
        assert_ne!(pins[1]["pin_id"], run_id);
        assert!(pins[2..]
            .iter()
            .all(|pin| pin["operation"] == "pin_release"));
        assert!(pins[2..]
            .iter()
            .any(|pin| pin["pin_id"] == pins[1]["pin_id"]));
        assert!(pins[2..].iter().any(|pin| pin["pin_id"] == run_id));
        outcome.unwrap()
    }

    fn invoke(
        &self,
        selection: &TrustedSelection<'_>,
        parent: &Parent,
        run_pin: &CloudRestorePin,
        target: &CloudTarget,
    ) -> Result<PreparedHandoff, PrepareError> {
        prepare(Request {
            selection,
            run_pin: Some(run_pin),
            target: Some(target),
            keystore: self.keystore.clone(),
            store: self.state.store.as_ref().unwrap(),
            data_dir: &self.data_dir(),
            parent: &parent.path,
            name: OsStr::new(DEST),
        })
    }
}

fn files() -> (ProvisionalDirectory, EngramState) {
    let (home, state) = fleet_backup_test_fixture();
    write_fleet_module_entries(
        &home,
        "configs",
        &[
            ("configs/first", "first", 0x11),
            ("configs/second", "second", 0x22),
            ("configs/unselected", "unselected", 0x33),
        ],
    );
    write_fleet_module_entries(&home, "other", &[("other/files", "tree", 0x44)]);
    fs::write(home.join("configs/first").join(FILE), CONTENT).unwrap();
    let reply = state
        .backup_run_management(&json!({"captureOnly": true}))
        .unwrap();
    assert_eq!(reply["skipped"], json!([]));
    (ProvisionalDirectory::new(home), state)
}

fn assert_private(path: &Path) {
    let metadata = fs::symlink_metadata(path).unwrap();
    assert!(!metadata.is_symlink());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let expected = if metadata.is_dir() { 0o700 } else { 0o600 };
        assert_eq!(metadata.permissions().mode() & 0o7777, expected);
    }
    #[cfg(windows)]
    engram_core::private_fs::verify_private(path).unwrap();
}

fn item_object_id(data: &DataRef) -> [u8; 16] {
    match data {
        DataRef::Whole { obj } => obj.object_id,
        DataRef::Slice { slab, .. } => slab.object_id,
    }
}

#[test]
fn prepares_exact_entries_from_current_and_legacy_backups_beside_an_unreadable_piece() {
    let _slot = kdf();
    let (_cleanup, state) = files();
    let backup = Backup::captured(&state);
    let mut entries = backup.entries();
    let root = pieced_root_for_row(&state, &backup.row);
    let other = root
        .entries
        .iter()
        .find(|entry| entry.entry_id == "other/files")
        .unwrap();
    let piece = other.spans[0].piece;
    assert!(root
        .entries
        .iter()
        .filter(|entry| entry.entry_id.starts_with("configs/"))
        .all(|entry| entry.spans.iter().all(|span| span.piece != piece)));
    let unreadable = backup.object_path(&root.pieces[piece as usize].object_id);
    fs::remove_file(&unreadable).unwrap();
    fs::create_dir(&unreadable).unwrap();

    let selected_objects: BTreeSet<_> = entries
        .iter()
        .filter(|entry| matches!(entry.entry_id.as_str(), "configs/first" | "configs/second"))
        .flat_map(|entry| &entry.items)
        .flat_map(|item| &item.data)
        .map(item_object_id)
        .collect();
    for id in ["configs/unselected", "other/files"] {
        let entry = entries.iter().find(|entry| entry.entry_id == id).unwrap();
        let unselected_objects: BTreeSet<_> = entry
            .items
            .iter()
            .flat_map(|item| &item.data)
            .map(item_object_id)
            .collect();
        assert!(unselected_objects
            .difference(&selected_objects)
            .next()
            .is_some());
        for object in unselected_objects.difference(&selected_objects) {
            fs::remove_file(backup.object_path(object)).unwrap();
        }
    }

    for legacy in [false, true] {
        let mut selection = backup.selection("configs", &["configs/second", "configs/first"]);
        if legacy {
            for entry in &mut entries {
                if selection.entry_ids.contains(&entry.entry_id.as_str()) {
                    entry.items[0].mode = 0o6755;
                }
            }
            backup.legacy_manifest(&mut selection, &entries);
        }
        let parent = Parent::new();
        let prepared = backup
            .prepare(&selection, &parent, vec![])
            .unwrap_or_else(|error| panic!("handoff should succeed: {error:?}"));
        let destination = parent.path.join(DEST);
        assert_eq!(prepared.destination, destination);
        assert_eq!(prepared.manifest_id, selection.manifest_id);
        assert_eq!(prepared.commit_hash, selection.commit_hash);
        assert_eq!(prepared.signer, selection.device);
        assert_eq!(prepared.module, "configs");
        assert_eq!(prepared.entry_count, 2);
        assert_eq!(prepared.item_bytes, 192_000 + CONTENT.len() as u64);
        assert_eq!(
            prepared.warnings,
            if legacy {
                vec![Warning {
                    code: WarningCode::DroppedPrivilegedModeBits,
                    count: 2,
                }]
            } else {
                vec![]
            }
        );
        assert_redacted(&format!("{:?}", prepared.warnings));

        let descriptor_path = destination.join("restore.json");
        let descriptor: HandoffMetadata =
            serde_json::from_slice(&fs::read(&descriptor_path).unwrap()).unwrap();
        assert_eq!(descriptor.run, "approved-run");
        assert_eq!(descriptor.computer.name, COMPUTER);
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
        assert_eq!(
            fs::read(destination.join("configs_first/data.bin")).unwrap(),
            vec![0x11; 96_000]
        );
        assert_eq!(
            fs::read(destination.join("configs_first").join(FILE)).unwrap(),
            CONTENT
        );
        assert_eq!(
            fs::read(destination.join("configs_second/data.bin")).unwrap(),
            vec![0x22; 96_000]
        );
        assert_eq!(fs::read_dir(&destination).unwrap().count(), 3);
        assert_eq!(
            fs::read_dir(destination.join("configs_first"))
                .unwrap()
                .count(),
            2
        );
        assert_eq!(
            fs::read_dir(destination.join("configs_second"))
                .unwrap()
                .count(),
            1
        );
        for path in [
            destination.clone(),
            descriptor_path,
            destination.join("configs_first"),
            destination.join("configs_first/data.bin"),
        ] {
            assert_private(&path);
        }
        parent.assert_children(&[DEST, "sibling"]);
    }
}

#[test]
fn refuses_missing_selected_piece_and_corrupt_payload_as_distinct_cases() {
    let _slot = kdf();
    let (_cleanup, state) = files();
    let backup = Backup::captured(&state);
    let selection = backup.selection("configs", &["configs/first"]);
    let entries = backup.entries();
    let entry = entries
        .iter()
        .find(|entry| entry.entry_id == selection.entry_ids[0])
        .unwrap();
    let item = entry.items.iter().find(|item| item.path == FILE).unwrap();
    let path = backup.object_path(&item_object_id(&item.data[0]));
    let mut wire = fs::read(&path).unwrap();
    wire[0] ^= 1;
    fs::write(&path, wire).unwrap();
    let parent = Parent::new();
    parent.refused(
        backup.prepare(&selection, &parent, vec![]),
        PublicationError::Content(ContentError::CorruptObject).into(),
    );

    let root = pieced_root_for_row(&state, &backup.row);
    let entry = root
        .entries
        .iter()
        .find(|entry| entry.entry_id == selection.entry_ids[0])
        .unwrap();
    fs::remove_file(backup.object_path(&root.pieces[entry.spans[0].piece as usize].object_id))
        .unwrap();
    parent.refused(
        backup.prepare(&selection, &parent, vec![json_step(404, json!({}))]),
        PrepareError::MissingSelectedPiece,
    );
}

#[test]
fn refuses_links_before_materializing_on_any_platform() {
    let _slot = kdf();
    let (_cleanup, state) = files();
    let backup = Backup::captured(&state);
    let mut selection = backup.selection("configs", &["configs/first"]);
    let mut entries = backup.entries();
    let entry = entries
        .iter_mut()
        .find(|entry| entry.entry_id == selection.entry_ids[0])
        .unwrap();
    let item = entry
        .items
        .iter_mut()
        .find(|item| item.path == FILE)
        .unwrap();
    item.kind = ItemKind::Symlink;
    item.data.clear();
    let parent = Parent::new();
    for target in ["data.bin", "../outside"] {
        let item = entries
            .iter_mut()
            .find(|entry| entry.entry_id == selection.entry_ids[0])
            .unwrap()
            .items
            .iter_mut()
            .find(|item| item.path == FILE)
            .unwrap();
        item.symlink_target = target.into();
        item.raw_len = target.len() as u64;
        item.digest = *blake3::hash(target.as_bytes()).as_bytes();
        backup.legacy_manifest(&mut selection, &entries);
        parent.refused(
            backup.prepare(&selection, &parent, vec![]),
            PrepareError::SymlinkItem,
        );
    }
}

fn legacy_database_entry(backup: &Backup<'_>, bytes: &[u8], id: &str) -> Entry {
    let ks = &backup.keystore;
    let digest = *blake3::hash(bytes).as_bytes();
    let raw_len = bytes.len() as u64;
    let key_epoch = backup.row.key_epoch;
    let object_id = [0x34; 16];
    let wire = seal(
        ks.bmk_ref_for_epoch(key_epoch).unwrap(),
        &ObjectContext {
            account_id: ks.account_id,
            keyset_id: ks.keyset_id,
            object_id,
            object_type: ObjectType::Slab,
            key_epoch,
            encoding: Encoding::Raw,
        },
        &[0x35; 24],
        bytes,
    )
    .unwrap();
    fs::write(backup.object_path(&object_id), &wire).unwrap();
    Entry {
        entry_id: id.into(),
        adapter_version: 1,
        class: 0,
        capture_stamp: 1_234,
        cursor_authority: 0,
        items: vec![Item {
            path: FILE.into(),
            kind: ItemKind::Db,
            mode: 0o600,
            raw_len,
            digest,
            // Legacy databases use chunk/slab ranges, not a single page-map tip.
            data: vec![DataRef::Slice {
                slab: ObjRef {
                    object_id,
                    digest,
                    encoding_id: Encoding::Raw as u8,
                    key_epoch,
                    raw_len,
                    wire_len: wire.len() as u64,
                    wire_b3: *blake3::hash(&wire).as_bytes(),
                },
                offset: 0,
                len: raw_len,
            }],
            symlink_target: String::new(),
        }],
    }
}

#[test]
fn refuses_damaged_and_uncheckable_databases_as_distinct_cases_for_pages_and_slabs() {
    let _slot = kdf();
    for (definition, checked) in [("b", true), ("a COLLATE handoff_item_canary", false)] {
        let fixture = backed_up(definition);
        let _cleanup = ProvisionalDirectory::new(fixture.home.clone());
        let backup = Backup::captured(&fixture.state);
        let mut selection = backup.selection("cingulate", &["cingulate/approvals"]);
        let parent = Parent::new();
        let expected = || {
            PublicationError::Content(if checked {
                ContentError::DatabaseDamaged
            } else {
                ContentError::DatabaseUnchecked
            })
            .into()
        };
        parent.refused(backup.prepare(&selection, &parent, vec![]), expected());

        let bytes = fs::read(fixture.home.join("cingulate/approvals.db")).unwrap();
        let entry = legacy_database_entry(&backup, &bytes, selection.entry_ids[0]);
        backup.legacy_manifest(&mut selection, &[entry]);
        parent.refused(backup.prepare(&selection, &parent, vec![]), expected());
        drop(fixture);
    }
}

#[test]
fn verifies_the_signed_page_database_length_and_map_digest() {
    let _slot = kdf();
    let fixture = backed_up("a");
    let _cleanup = ProvisionalDirectory::new(fixture.home.clone());
    let backup = Backup::captured(&fixture.state);
    let mut selection = backup.selection("cingulate", &["cingulate/approvals"]);
    let parent = Parent::new();
    let before = backup.entries();
    for wrong_length in [true, false] {
        let mut entries = before.clone();
        let item = &mut entries
            .iter_mut()
            .find(|entry| entry.entry_id == selection.entry_ids[0])
            .unwrap()
            .items[0];
        if wrong_length {
            item.raw_len += 1;
        } else {
            item.digest[0] ^= 1;
        }
        backup.legacy_manifest(&mut selection, &entries);
        parent.refused(
            backup.prepare(&selection, &parent, vec![]),
            PublicationError::Content(ContentError::CorruptObject).into(),
        );
    }
    drop(fixture);
}

#[test]
fn preparation_with_a_real_worker_leaves_the_run_pin_and_live_data_alone() {
    let _slot = kdf();
    let Some((mut worker, home, state, capture)) = upload_retry_fixture([0x97; 16]) else {
        return;
    };
    let _cleanup = ProvisionalDirectory::new(home);
    assert_eq!(
        state.backup_run_management(&capture).unwrap()["published"],
        true
    );
    let backup = Backup::captured(&state);
    let selection = backup.selection("configs", &["configs/tree"]);
    let target = CloudTarget::new(worker.base_url(), String::new(), None);
    crate::ensure_worker_token_resyncing(&target, &backup.keystore, state.keystore.as_ref())
        .unwrap();
    let run_pin = CloudRestorePin::acquire_generation(
        target.clone(),
        selection.account_id,
        selection.device,
        selection.rank,
    )
    .unwrap();
    let pins = |worker: &mut engram_worker_harness::WorkerHarness| {
        worker
            .account_rows(
                selection.account_id,
                "SELECT pin_id, device, rank, expires_at, scope FROM v2_pins ORDER BY pin_id",
            )
            .unwrap()
    };
    let before = pins(&mut worker);
    assert_eq!(before.len(), 1);
    assert_eq!(before[0][0], Some(hex16(&run_pin.id_for_test())));

    let parent = Parent::new();
    let prepared = backup
        .invoke(&selection, &parent, &run_pin, &target)
        .unwrap_or_else(|error| panic!("handoff should succeed: {error:?}"));
    let file = prepared.destination.join("configs_tree/data.bin");
    assert_eq!(fs::read(file).unwrap(), vec![0x5a; 96_000]);
    assert!(pins(&mut worker).contains(&before[0]));

    // A retry must refuse the completed folder without changing its bytes.
    let refused = backup
        .invoke(&selection, &parent, &run_pin, &target)
        .err()
        .unwrap();
    assert_eq!(refused, PublicationError::Occupied.into());
    assert_eq!(
        fs::read(prepared.destination.join("configs_tree/data.bin")).unwrap(),
        vec![0x5a; 96_000]
    );
    assert!(pins(&mut worker).contains(&before[0]));
    assert!(state
        .store
        .as_ref()
        .unwrap()
        .restored_authors("configs")
        .unwrap()
        .is_empty());
    let source = Path::new(capture["sourceRoot"].as_str().unwrap());
    assert_eq!(
        fs::read(source.join("tree/data.bin")).unwrap(),
        vec![0x5a; 96_000]
    );
    drop(run_pin);
    drop(state);
}
