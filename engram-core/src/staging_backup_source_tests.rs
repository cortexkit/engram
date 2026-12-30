use std::{
    cell::Cell,
    fs::{self, File},
    path::{Path, PathBuf},
};

use super::*;

type Flush = fn(&File) -> io::Result<()>;

thread_local! {
    static FLUSH_OVERRIDE: Cell<Option<Flush>> = const { Cell::new(None) };
}

pub(super) fn flush_override(writer: &File) -> Option<io::Result<()>> {
    FLUSH_OVERRIDE.take().map(|flush| flush(writer))
}

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let mut suffix = [0; 16];
        getrandom::getrandom(&mut suffix).unwrap();
        let root = std::env::temp_dir().join(format!(
            "engram-staging-backup-source-{}",
            crate::private_fs::hex(&suffix)
        ));
        fs::create_dir(&root).unwrap();
        Self(root)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn staged_generation(root: &Path) -> Staging<'static> {
    let dir = root.join("generation");
    fs::create_dir(&dir).unwrap();
    Staging {
        bmk: &[1; 32],
        chunker_bmk_epoch0: &[1; 32],
        account_id: [2; 16],
        keyset_id: [3; 16],
        key_epoch: 0,
        dir,
    }
}

fn complete_journal() -> Journal {
    Journal {
        module_id: "backup-source".into(),
        complete: true,
        ..Journal::default()
    }
}

const OPAQUE_SOURCE: [u8; crate::backup_source::SEALED_LEN] =
    [0x93; crate::backup_source::SEALED_LEN];

#[test]
fn missing_expected_source_prevents_journal_publication() {
    let root = Scratch::new();
    let staging = staged_generation(&root.0);
    let journal = complete_journal();

    let error = staging
        .write_journal_with_backup_source(&journal, &mut || panic!("started journal write"), &[])
        .unwrap_err();
    assert!(matches!(error, StageError::Io(error) if error.kind() == io::ErrorKind::NotFound));
    assert!(!staging.dir.join("journal.bin").exists());

    // The ordinary barrier does not require the file or attempt to flush an
    // entry under that name if it is present.
    staging
        .write_journal(&journal, &mut || [4; 16], &[])
        .unwrap();
    fs::create_dir(staging.dir.join(BACKUP_SOURCE_FILE)).unwrap();
    staging
        .write_journal(&journal, &mut || [5; 16], &[])
        .unwrap();
    assert_eq!(staging.resume().unwrap(), journal);
}

#[test]
fn source_flush_error_prevents_journal_publication() {
    let root = Scratch::new();
    let staging = staged_generation(&root.0);
    fs::write(staging.dir.join(BACKUP_SOURCE_FILE), OPAQUE_SOURCE).unwrap();
    FLUSH_OVERRIDE.set(Some(|writer| {
        assert!(writer.metadata().unwrap().is_file());
        Err(io::Error::other("injected backup source flush failure"))
    }));

    let error = staging
        .write_journal_with_backup_source(
            &complete_journal(),
            &mut || panic!("started journal write"),
            &[],
        )
        .unwrap_err();
    assert!(
        matches!(error, StageError::Io(error) if error.to_string() == "injected backup source flush failure")
    );
    assert!(!staging.dir.join("journal.bin").exists());
}

#[test]
fn complete_staging_keeps_source_without_adding_it_to_the_journal() {
    let root = Scratch::new();
    let staging = staged_generation(&root.0);
    let source = staging.dir.join(BACKUP_SOURCE_FILE);
    fs::write(&source, OPAQUE_SOURCE).unwrap();
    let journal = complete_journal();
    let journal_bytes = staging
        .write_journal_with_backup_source(&journal, &mut || [4; 16], &[])
        .unwrap();
    assert_eq!(
        journal_bytes,
        fs::metadata(staging.dir.join("journal.bin")).unwrap().len()
    );

    let removed = Staging::sweep_staging_root(
        &root.0,
        staging.bmk,
        staging.account_id,
        staging.keyset_id,
        staging.key_epoch,
    );
    assert!(removed.is_empty());
    assert_eq!(fs::read(&source).unwrap(), OPAQUE_SOURCE);
    assert_eq!(staging.resume().unwrap(), journal);
}
