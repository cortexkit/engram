//! Entries left out of a backup because their own data couldn't be read.
//!
//! One backup covers every module on the computer, so a switched-off or damaged
//! module must not cost the others theirs. Its entry is left out, the copy from
//! the last good backup takes its place, and the backup's list of skipped entries
//! and health name it.

use crate::*;
use engram_core::staging::{SourceFault, SourceFaults, StageError, StagedItem};

struct UnreadableSource {
    module_id: String,
    entry_id: String,
    fault: String,
    /// The generation whose copy stands in for the entry.
    copy_from: Option<u64>,
}

pub(crate) struct SetAside<'a> {
    state: &'a EngramState,
    store: &'a engram_store::EngramStore,
    ks: &'a keystore::Keystore,
    published: Option<&'a engram_store::GenerationRow>,
    /// Off for a capture that names one module: it asked for exactly that one.
    allowed: bool,
    /// The backup the copies come from, read when the first entry needs it.
    base: Option<Option<CarryBase>>,
    sources: Vec<UnreadableSource>,
    /// Why no copy could be looked up, which ends the capture: a backup
    /// without the entry would otherwise replace the last one that has it.
    failure: Option<(String, String)>,
}

impl<'a> SetAside<'a> {
    pub(crate) fn new(
        state: &'a EngramState,
        store: &'a engram_store::EngramStore,
        ks: &'a keystore::Keystore,
        published: Option<&'a engram_store::GenerationRow>,
        allowed: bool,
    ) -> Self {
        Self {
            state,
            store,
            ks,
            published,
            allowed,
            base: None,
            sources: Vec::new(),
            failure: None,
        }
    }

    pub(crate) fn failed(&self) -> bool {
        self.failure.is_some()
    }

    pub(crate) fn take_failure(&mut self) -> Option<(String, String)> {
        self.failure.take()
    }

    /// One generation skip row per entry left out: whose data it is, what is
    /// wrong with it, and whether its last good copy stands in.
    pub(crate) fn skips(&self) -> Vec<engram_store::GenerationCaptureSkip> {
        self.sources
            .iter()
            .map(|source| engram_store::GenerationCaptureSkip {
                entry_id: source.entry_id.clone(),
                repo_limit: None,
                cause: engram_store::GenerationCaptureSkipCause::PortableSourceUnreadable,
                reason: format!(
                    "data of module {} could not be read: {}; {}",
                    source.module_id,
                    source.fault,
                    match source.copy_from {
                        Some(generation) =>
                            format!("last good copy carried unchanged from generation {generation}"),
                        None => NEVER_BACKED_UP.into(),
                    }
                ),
            })
            .collect()
    }
}

impl SourceFaults for SetAside<'_> {
    fn set_aside(&mut self, fault: SourceFault) -> Result<Option<Vec<StagedItem>>, StageError> {
        if !self.allowed {
            return Err(fault.error);
        }
        let base = match &mut self.base {
            Some(base) => base,
            unread => {
                let entry = [fault.entry_id.as_str()];
                match self
                    .state
                    .carry_base_journal(self.store, self.ks, self.published, &entry)
                {
                    Ok(base) => unread.insert(base),
                    Err(failure) => {
                        self.failure = Some(failure);
                        return Err(fault.error);
                    }
                }
            }
        };
        let copy = base.as_ref().and_then(|base| {
            let items = base.journal.entries.get(&fault.entry_id)?;
            Some((base.generation, carried_items(items, base.key_epoch)))
        });
        let text = fault.error.source_fault_text();
        if copy.is_some() {
            tracing::warn!(
                module_id = %fault.module_id,
                entry_id = %fault.entry_id,
                detail = %text,
                "a module's data could not be read; this backup keeps its earlier copy"
            );
        } else {
            tracing::warn!(
                module_id = %fault.module_id,
                entry_id = %fault.entry_id,
                detail = %text,
                "a module's data could not be read; it has never been backed up yet"
            );
        }
        self.sources.push(UnreadableSource {
            module_id: fault.module_id,
            entry_id: fault.entry_id,
            fault: text,
            copy_from: copy.as_ref().map(|(generation, _)| *generation),
        });
        Ok(copy.map(|(_, items)| items))
    }
}
