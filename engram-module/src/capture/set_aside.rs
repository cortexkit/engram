//! Entries left out of a backup because their own data couldn't be read.
//!
//! One backup covers every module on the computer, so a locked or damaged
//! module must not cost the others theirs. Its entry is left out, the copy from
//! the last good backup takes its place, and the backup's list of skipped entries
//! and health name it.

use crate::*;
use engram_core::staging::{SettingsExclusions, SourceFault, SourceFaults, StageError, StagedItem};

/// Why nothing stands in for a folder that people fill, although there is a copy.
pub(crate) const COPY_WITHOUT_ROOM: &str = "its last copy does not fit into this backup either";
pub(super) const SETTINGS_ENTRY: &str = "engram/settings";
/// What an unfinished restore calls the whole CortexKit settings folder.
pub(crate) const RESTORED_SETTINGS: &str = "settings";

/// Keep just the unread settings alongside the freshly captured shared tree.
pub(super) fn keep_half_placed_settings(
    journal: &mut engram_core::staging::Journal,
    settings_exclusions: &SettingsExclusions,
    earlier: Vec<StagedItem>,
    times: &CarriedTimes<'_>,
) {
    let has_fresh_settings = journal
        .entries
        .get(SETTINGS_ENTRY)
        .is_some_and(|items| !items.is_empty());
    let earlier = earlier
        .into_iter()
        .filter(|item| settings_exclusions.keeps_half_placed_item(item))
        .collect();
    if journal.keep_earlier_items(SETTINGS_ENTRY, earlier) > 0 && !has_fresh_settings {
        times.note(journal, SETTINGS_ENTRY);
    }
}

struct UnreadableSource {
    module_id: String,
    entry_id: String,
    fault: String,
    /// The generation whose copy stands in for the entry.
    copy_from: Option<u64>,
    /// Why its copy in the last backup can't stand in for it.
    unreadable_copy: Option<String>,
}

/// Parts of the skip reason for a backup made without the list of projects.
/// Health tells by them whether there is anything to report: a computer
/// without projects, or without Agents and Projects, has nothing to miss.
pub(crate) const PROJECTS_KEPT: &str = "the last copies of all projects are carried unchanged";
pub(crate) const PROJECTS_LOST: &str = "the last copies of the projects could not be read";

/// Keep the projects of the last backup when Agents and Projects gave no list.
/// Its silence says nothing about them, and a backup without them would leave
/// a restore of the newest backup without any project.
pub(crate) fn keep_projects_without_a_list(
    base: Result<Option<CarryBase>, (String, String)>,
    outage: &mut engram_store::GenerationCaptureSkip,
    omitted: &std::collections::BTreeMap<String, (u64, bool)>,
    carried: &mut CarriedModules,
) {
    let base = match base {
        Ok(Some(base)) => base,
        Ok(None) => return,
        Err((_, reason)) => {
            tracing::warn!(
                detail = %reason,
                "this backup has no project files, because the previous backup could not be read"
            );
            outage.reason.push_str("; ");
            outage.reason.push_str(PROJECTS_LOST);
            return;
        }
    };
    let mut any = false;
    for (entry_id, items) in &base.journal.entries {
        if entry_id.starts_with("repo/") {
            any = true;
            // One that was left out for its size stays out.
            if !omitted.contains_key(entry_id) {
                carried.entries.insert(
                    entry_id.clone(),
                    ("engram".into(), carried_items(items, base.key_epoch)),
                );
            }
        }
    }
    if any {
        outage.reason.push_str(&format!(
            "; {PROJECTS_KEPT} from generation {}",
            base.generation
        ));
    }
}

/// Fill in the earlier copies of single files that couldn't be read, but of none
/// that a module keeps out of backups by now. Then report which modules' settings
/// folders no backup has.
pub(crate) fn keep_unreadable_files(
    journal: &mut engram_core::staging::Journal,
    settings_exclusions: &SettingsExclusions,
    base: impl FnOnce(&[&str]) -> Result<Option<CarryBase>, (String, String)>,
) {
    let known = fill_in_earlier_copies(journal, settings_exclusions, base);
    journal.report_settings_without_a_copy(known);
}

/// `false` if the previous backup couldn't be read.
fn fill_in_earlier_copies(
    journal: &mut engram_core::staging::Journal,
    settings_exclusions: &SettingsExclusions,
    base: impl FnOnce(&[&str]) -> Result<Option<CarryBase>, (String, String)>,
) -> bool {
    use engram_core::staging::CaptureSkipCause::FileUnreadable;
    let entries: Vec<String> = journal.unreadable_items.keys().cloned().collect();
    if entries.is_empty() {
        return true;
    }
    let base = match base(&entries.iter().map(String::as_str).collect::<Vec<_>>()) {
        Ok(Some(base)) => base,
        Ok(None) => return true,
        Err((_, reason)) => {
            tracing::warn!(
                detail = %reason,
                "files that could not be read are left out without an earlier copy, because the \
                previous backup could not be read"
            );
            return false;
        }
    };
    for entry_id in entries {
        let Some(earlier) = base.journal.entries.get(&entry_id) else {
            continue;
        };
        let mut earlier = carried_items(earlier, base.key_epoch);
        settings_exclusions.remove_from(&entry_id, &mut earlier);
        let kept = journal.keep_unreadable_items(&entry_id, earlier);
        let report = journal
            .skip_reports
            .get_mut(&entry_id)
            .into_iter()
            .flatten()
            .find(|(cause, _)| *cause == FileUnreadable);
        if let (1.., Some((_, reason))) = (kept, report) {
            // Without a number: the kept copies can also belong to a settings
            // folder that isn't read because its module's list was rejected.
            reason.push_str("; earlier copies that exist are kept");
        }
    }
    true
}

pub(crate) struct SetAside<'a> {
    state: &'a EngramState,
    store: &'a engram_store::EngramStore,
    ks: &'a keystore::Keystore,
    published: &'a PublishedBase<'a>,
    /// Off for a capture that names one module: it asked for exactly that one.
    allowed: bool,
    settings_exclusions: SettingsExclusions,
    /// The backup the copies come from, read when the first entry needs it.
    base: Option<Option<CarryBase>>,
    sources: Vec<UnreadableSource>,
    /// Folders without room for anything new whose last copy stands in.
    without_room: Vec<String>,
    /// Why no copy could be looked up, which ends the capture: a backup
    /// without the entry would otherwise replace the last one that has it.
    failure: Option<(String, String)>,
}

impl<'a> SetAside<'a> {
    pub(crate) fn new(
        state: &'a EngramState,
        store: &'a engram_store::EngramStore,
        ks: &'a keystore::Keystore,
        published: &'a PublishedBase<'a>,
        allowed: bool,
    ) -> Self {
        Self {
            state,
            store,
            ks,
            published,
            allowed,
            settings_exclusions: SettingsExclusions::default(),
            base: None,
            sources: Vec::new(),
            without_room: Vec::new(),
            failure: None,
        }
    }

    /// Leave these out of the copies as well.
    pub(crate) fn without(mut self, settings_exclusions: SettingsExclusions) -> Self {
        self.settings_exclusions = settings_exclusions;
        self
    }

    pub(crate) fn failed(&self) -> bool {
        self.failure.is_some()
    }

    pub(crate) fn take_failure(&mut self) -> Option<(String, String)> {
        self.failure.take()
    }

    /// The entries for which an earlier copy stands in.
    pub(crate) fn copied(&self) -> impl Iterator<Item = &str> {
        self.sources
            .iter()
            .filter(|source| source.copy_from.is_some())
            .map(|source| source.entry_id.as_str())
            .chain(self.without_room.iter().map(String::as_str))
    }

    /// Read the backup that the copies come from, if it isn't read yet.
    /// `None` if that failed, which ends the capture.
    fn load_base(&mut self, entry_id: &str) -> Option<&Option<CarryBase>> {
        if self.base.is_none() {
            match self
                .state
                .carry_base_journal(self.store, self.ks, self.published, &[entry_id])
            {
                Ok(base) => self.base = Some(base),
                Err(failure) => self.failure = Some(failure),
            }
        }
        self.base.as_ref()
    }

    /// The last good copy of an entry and the generation it is from.
    fn copy_of(&self, entry_id: &str) -> Option<(u64, Vec<StagedItem>)> {
        let base = self.base.as_ref()?.as_ref()?;
        let mut items = carried_items(base.journal.entries.get(entry_id)?, base.key_epoch);
        self.settings_exclusions.remove_from(entry_id, &mut items);
        Some((base.generation, items))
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
                    match (source.copy_from, &source.unreadable_copy) {
                        (Some(generation), _) =>
                            format!("last good copy carried unchanged from generation {generation}"),
                        (None, Some(why)) => why.clone(),
                        (None, None) => NEVER_BACKED_UP.into(),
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
        let Some(base) = self.load_base(&fault.entry_id) else {
            return Err(fault.error);
        };
        let unreadable_copy = base
            .as_ref()
            .and_then(|base| base.why_unreadable(&fault.entry_id));
        let copy = self.copy_of(&fault.entry_id);
        let text = fault.error.source_fault_text();
        if copy.is_some() {
            tracing::warn!(
                module_id = %fault.module_id,
                entry_id = %fault.entry_id,
                detail = %text,
                "a module's data could not be read; this backup keeps its earlier copy"
            );
        } else if let Some(why) = &unreadable_copy {
            tracing::warn!(
                module_id = %fault.module_id,
                entry_id = %fault.entry_id,
                detail = %text,
                earlier_copy = %why,
                "neither a module's data nor its copy in the previous backup could be read"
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
            unreadable_copy,
        });
        Ok(copy.map(|(_, items)| items))
    }

    fn last_copy(&mut self, entry_id: &str) -> Result<Option<Vec<StagedItem>>, StageError> {
        if self.load_base(entry_id).is_none() {
            // The capture ends with `failure`; this error is never shown.
            return Err(StageError::Incomplete);
        }
        let copy = self.copy_of(entry_id);
        if copy.is_some() {
            self.without_room.push(entry_id.to_owned());
        }
        Ok(copy.map(|(_, items)| items))
    }

    fn copy_left_out(&mut self, entry_id: &str) {
        self.without_room.retain(|kept| kept != entry_id);
        for source in &mut self.sources {
            if source.entry_id == entry_id {
                source.copy_from = None;
                source.unreadable_copy = Some(COPY_WITHOUT_ROOM.into());
            }
        }
    }
}
