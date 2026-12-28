use std::{io, path::Path};

use super::{open_staged_file_for_sync, Journal, StageError, Staging};

/// File next to the staged manifest holding only the sealed backup source.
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
}

pub(super) fn sync(dir: &Path) -> io::Result<()> {
    let writer = open_staged_file_for_sync(&dir.join(BACKUP_SOURCE_FILE))?;
    #[cfg(test)]
    if let Some(result) = tests::flush_override(&writer) {
        return result;
    }
    crate::durability::flush_writer(&writer)
}

#[cfg(test)]
#[path = "staging_backup_source_tests.rs"]
mod tests;
