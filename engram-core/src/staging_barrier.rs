use std::{collections::BTreeSet, fs, io, path::Path};

use super::{Journal, StageError, Staging};
use crate::{durability::flush_writer, private_fs::hex};

/// File beside the staged manifest holding the encrypted backup-source record.
pub const BACKUP_SOURCE_FILE: &str = "backup-source.bin";

impl Staging<'_> {
    /// Like [`Self::write_journal`], but also require and flush the sealed
    /// backup source before publishing the journal. Use this only after writing
    /// the source file for this generation.
    pub fn write_journal_with_backup_source(
        &self,
        journal: &Journal,
        mint_object_id: &mut dyn FnMut() -> [u8; 16],
        additional_object_ids: &[[u8; 16]],
    ) -> Result<u64, StageError> {
        self.write_journal_with_handoff(
            journal,
            mint_object_id,
            additional_object_ids,
            true,
            || Ok(()),
        )
    }

    /// Additional ids let the generation owner add artifacts such as the
    /// manifest without inventing a second durability path. Skipped chunks are
    /// published cloud objects and therefore have no local file to sync.
    pub(super) fn sync_staged_files(
        &self,
        journal: &Journal,
        additional_object_ids: &[[u8; 16]],
        backup_source_expected: bool,
    ) -> Result<(), StageError> {
        let mut object_ids: BTreeSet<[u8; 16]> = journal
            .entries
            .values()
            .flatten()
            .flat_map(|item| item.chunks.iter().chain(&item.closure_only))
            .filter(|chunk| chunk.staged_locally)
            .map(|chunk| chunk.object_id)
            .collect();
        object_ids.extend(additional_object_ids.iter().copied());
        for object_id in object_ids {
            flush_writer(&open_staged_file_for_sync(&self.dir.join(hex(&object_id)))?)?;
        }
        if backup_source_expected {
            sync_backup_source(&self.dir)?;
        }
        Ok(())
    }
}

fn sync_backup_source(dir: &Path) -> io::Result<()> {
    let writer = open_staged_file_for_sync(&dir.join(BACKUP_SOURCE_FILE))?;
    #[cfg(test)]
    if let Some(result) = tests::flush_override(&writer) {
        return result;
    }
    flush_writer(&writer)
}

pub(super) fn open_staged_file_for_sync(path: &Path) -> io::Result<fs::File> {
    // FlushFileBuffers requires a writable handle on Windows, even when the
    // caller only needs to make bytes written by a previous handle durable.
    fs::OpenOptions::new().write(true).open(path)
}

#[cfg(test)]
#[path = "staging_backup_source_tests.rs"]
mod tests;
