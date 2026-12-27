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
                assert_eq!(fs::read(folder.join("old-location.db")).unwrap(), bytes);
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

        let file = doc.entry(ids[0]).unwrap().join("old-location.db");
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
