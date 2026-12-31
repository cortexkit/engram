use super::*;
use cortexkit_restore::folder::{FolderError, DOCUMENT_NAME};
use sha2::{Digest, Sha256};

#[test]
fn published_module_handoffs_roundtrip_through_shared_codec() {
    let _slot = kdf();
    let (_cleanup, state) = files();
    let backup = Backup::captured(&state);
    let db_dir = tempfile::tempdir().unwrap();
    let db = db_dir.path().join("backup.db");
    rusqlite::Connection::open(&db)
        .unwrap()
        .execute_batch(
            "CREATE TABLE fixture (id INTEGER PRIMARY KEY); INSERT INTO fixture VALUES (7);",
        )
        .unwrap();
    let bytes = fs::read(&db).unwrap();
    let mut store = legacy_database_entry(&backup, &bytes, "astrocyte/store");
    store.items[0].path = "old-location.db".into();
    let mut vault_store = store.clone();
    vault_store.entry_id = "claustrum/store".into();

    let mut recovery = backup
        .entries()
        .into_iter()
        .find(|entry| entry.entry_id == "configs/second")
        .unwrap();
    recovery.entry_id = "claustrum/recovery".into();
    recovery.items.push(recovery.items[0].clone());
    recovery.items[0].path = "nested-z.txt".into();
    recovery.items[1].path = "nested/file.txt".into();
    let mut unselected = recovery.clone();
    unselected.entry_id = "claustrum/not-selected".into();
    let entries = [store, unselected, recovery, vault_store];

    for (module, ids, expected) in [
        (
            "astrocyte",
            &["astrocyte/store"][..],
            &[("astrocyte/store", Destination::File("store.db"))][..],
        ),
        (
            "claustrum",
            &["claustrum/store", "claustrum/recovery"][..],
            &[
                ("claustrum/recovery", Destination::Folder("recovery")),
                ("claustrum/store", Destination::File("store.db")),
            ][..],
        ),
    ] {
        let mut selection = backup.selection(module, ids);
        backup.legacy_manifest(&mut selection, &entries);
        let mut destinations: BTreeMap<_, _> = expected.iter().copied().collect();
        destinations.insert(
            "claustrum/not-selected",
            Destination::Folder("not-selected"),
        );
        let parent = Parent::new();
        let prepared = backup
            .prepare_to(&selection, &parent, vec![], &destinations)
            .unwrap();
        let doc = Handoff::open(&prepared.destination, module).unwrap();
        doc.verify().unwrap();
        let published = fs::read(prepared.destination.join(DOCUMENT_NAME)).unwrap();
        assert_eq!(
            format!("{:x}", Sha256::digest(published)),
            prepared.document_sha256
        );
        assert_eq!(doc.document_sha256().unwrap(), prepared.document_sha256);
        assert_eq!(doc.run.as_deref(), Some(BACKUP_RUN));
        assert_eq!(doc.restore_run.as_deref(), Some(RESTORE_RUN));
        assert_eq!(doc.undo.as_deref(), parent.undo.to_str());
        assert_eq!(fs::read_dir(&parent.undo).unwrap().count(), 0);
        assert_eq!(prepared.entry_count, ids.len());
        assert_eq!(
            fs::read_dir(&prepared.destination).unwrap().count(),
            ids.len() + 1
        );
        assert_eq!(doc.entries.len(), expected.len());
        for (entry, (id, to)) in doc.entries.iter().zip(expected) {
            assert_eq!(entry.id, *id);
            assert_eq!(entry.destination(), Some(*to));
            assert!(entry.digest.is_some());
            let folder = doc.entry(id).unwrap();
            if matches!(to, Destination::File(_)) {
                assert_eq!(fs::read_dir(&folder).unwrap().count(), 1);
                assert_eq!(fs::read(folder.join("store.db")).unwrap(), bytes);
            } else {
                assert_eq!(
                    fs::read(folder.join("nested/file.txt")).unwrap(),
                    vec![0x22; 96_000]
                );
                assert_eq!(
                    fs::read(folder.join("nested-z.txt")).unwrap(),
                    vec![0x22; 96_000]
                );
            }
        }

        let file = doc.entry(ids[0]).unwrap().join("store.db");
        fs::write(file, b"modified after publication").unwrap();
        assert!(matches!(
            doc.verify(),
            Err(FolderError::DigestMismatch { .. })
        ));
    }
}

#[test]
fn refuses_missing_or_unsafe_installed_destinations_without_publication() {
    let _slot = kdf();
    let (_cleanup, state) = files();
    let backup = Backup::captured(&state);
    let selection = backup.selection("configs", &["configs/first"]);
    let parent = Parent::new();
    for (facts, expected) in [
        (BTreeMap::new(), PrepareError::MissingDestination),
        (
            BTreeMap::from([("configs/first", Destination::Folder("../escape"))]),
            PrepareError::InvalidDescriptor,
        ),
        (
            BTreeMap::from([("configs/first", Destination::File("store.db"))]),
            PublicationError::Content(ContentError::FileDestinationShape).into(),
        ),
    ] {
        parent.refused(
            backup.prepare_to(&selection, &parent, vec![], &facts),
            expected,
        );
    }
}

#[test]
fn a_file_that_was_backed_up_by_itself_is_handed_over_as_a_file() {
    let _slot = kdf();
    let (home, state) = fleet_backup_test_fixture();
    let _cleanup = ProvisionalDirectory::new(home.clone());
    write_backup_files(&home);
    let module = home.join("configs");
    let catalog = module.join("engram-catalog.json");
    let mut declared: Value = serde_json::from_slice(&fs::read(&catalog).unwrap()).unwrap();
    for (id, path) in [
        ("configs/note", "notes.jsonl"),
        ("configs/lease", "of-the-lost-computer.lease"),
        ("configs/same-name", "same-name"),
        ("configs/one-inside", "one-inside"),
    ] {
        declared["entries"].as_array_mut().unwrap().push(json!({
            "entry_id": id, "class": "portable", "mechanism": "filetree", "path": path,
        }));
    }
    fs::write(&catalog, serde_json::to_vec(&declared).unwrap()).unwrap();
    fs::write(module.join("notes.jsonl"), b"").unwrap();
    fs::write(module.join("of-the-lost-computer.lease"), b"lease").unwrap();
    for (folder, file) in [("same-name", "same-name"), ("one-inside", "other")] {
        fs::create_dir(module.join(folder)).unwrap();
        fs::write(module.join(folder).join(file), b"inside").unwrap();
    }
    let reply = state
        .backup_run_management(&json!({"captureOnly": true}))
        .unwrap();
    assert_eq!(reply["skipped"], json!([]));

    let backup = Backup::captured(&state);
    let ids = [
        "configs/first",
        "configs/lease",
        "configs/note",
        "configs/one-inside",
        "configs/same-name",
    ];
    let selection = backup.selection("configs", &ids);
    let parent = Parent::new();
    // On this computer the lease has another name, `same-name` is a folder here as it
    // was there, and there are no notes yet.
    fs::create_dir_all(parent.data_here.join("same-name")).unwrap();
    fs::write(parent.data_here.join("here.lease"), b"here").unwrap();
    let destinations = BTreeMap::from([
        ("configs/first", Destination::Folder("first")),
        ("configs/lease", Destination::Folder("here.lease")),
        ("configs/note", Destination::Folder("kept/notes.jsonl")),
        ("configs/one-inside", Destination::Folder("one-inside")),
        ("configs/same-name", Destination::Folder("same-name")),
    ]);
    let prepared = backup
        .prepare_to(&selection, &parent, vec![], &destinations)
        .unwrap();
    let handed_over = Handoff::open(&prepared.destination, "configs").unwrap();
    handed_over.verify().unwrap();
    let kinds: Vec<_> = handed_over
        .entries
        .iter()
        .map(|entry| (entry.id.as_str(), entry.destination().unwrap()))
        .collect();
    assert_eq!(
        kinds,
        [
            ("configs/first", Destination::Folder("first")),
            ("configs/lease", Destination::File("here.lease")),
            ("configs/note", Destination::File("kept/notes.jsonl")),
            ("configs/one-inside", Destination::Folder("one-inside")),
            ("configs/same-name", Destination::Folder("same-name")),
        ]
    );
    let folder = |id| handed_over.entry(id).unwrap();
    assert_eq!(
        fs::read(folder("configs/lease").join("here.lease")).unwrap(),
        b"lease"
    );
    assert_eq!(
        fs::read(folder("configs/note").join("notes.jsonl")).unwrap(),
        b""
    );
}
