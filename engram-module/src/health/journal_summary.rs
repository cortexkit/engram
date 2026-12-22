//! What `backup.status` needs from a staging journal, kept between calls.

use crate::*;
use std::collections::BTreeMap;
use std::time::SystemTime;

/// A status call looks at the latest and at the published generation.
const KEPT: usize = 2;

/// The few values status shows from a journal, which can itself be tens of
/// megabytes and lists every staged object.
pub(crate) struct JournalSummary {
    pub(crate) page_db: BTreeMap<String, engram_core::staging::PageDbStatus>,
    pub(crate) page_db_exclusions: BTreeMap<String, engram_core::staging::PageDbExclusionStatus>,
    /// Entries stored as page maps, including those carried forward.
    pub(crate) page_map_entries: Vec<String>,
    pub(crate) sizes: engram_core::staging::JournalSizes,
}

/// Which journal a summary was read from. A committed journal never changes,
/// so its file's length and time only differ if it was replaced. Reading them
/// also means a journal that has since been deleted is reported as unavailable
/// and not answered from memory.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Key {
    generation: u64,
    pub_id: [u8; 16],
    length: u64,
    modified: SystemTime,
}

#[derive(Default)]
pub(crate) struct JournalSummaries(pub(crate) std::sync::Mutex<Vec<(Key, Arc<JournalSummary>)>>);

impl EngramState {
    /// The generation's journal summary, decoding the journal only the first
    /// time. A failed read is returned and never kept.
    pub(crate) fn journal_summary(
        &self,
        row: &engram_store::GenerationRow,
        ks: &keystore::Keystore,
    ) -> Result<Arc<JournalSummary>, String> {
        // The file is examined before it is read. If it is replaced in between,
        // the kept key no longer matches and the next call reads it again.
        let key = self
            .keystore
            .as_ref()
            .map(|kf| {
                kf.data_dir()
                    .join("staging")
                    .join(hex16(&row.pub_id))
                    .join("journal.bin")
            })
            .and_then(|path| std::fs::metadata(path).ok())
            .and_then(|meta| {
                Some(Key {
                    generation: row.device_seq,
                    pub_id: row.pub_id,
                    length: meta.len(),
                    modified: meta.modified().ok()?,
                })
            })
            .filter(|_| ks.bmk_for_epoch(row.key_epoch).is_some());
        let kept = || {
            self.journal_summaries
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        };
        if let Some(key) = &key {
            if let Some((_, summary)) = kept().iter().find(|(kept, _)| kept == key) {
                return Ok(Arc::clone(summary));
            }
        }
        let summary = {
            let (journal, sizes) = self.resume_generation_journal(row, ks)?;
            Arc::new(JournalSummary {
                page_map_entries: page_db_head_deaths(&journal).entries.into_iter().collect(),
                page_db: journal.page_db,
                page_db_exclusions: journal.page_db_exclusions,
                sizes,
            })
        };
        // The journal just dropped can have taken hundreds of megabytes, and
        // no other call this large may follow until the next backup.
        engram_core::allocator::release_free_memory();
        if let Some(key) = key {
            let mut kept = kept();
            // One summary per generation, newest read first.
            kept.retain(|(old, _)| old.generation != key.generation);
            kept.insert(0, (key, Arc::clone(&summary)));
            kept.truncate(KEPT);
        }
        Ok(summary)
    }
}
