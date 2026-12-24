//! What the latest full backup left out, in the words health uses for it.

use super::{decode_repo_entry_id, skips_with_cause, AbsentPortableSourceMetric, HealthReason};
use crate::*;
use engram_store::{GenerationCaptureSkip, GenerationCaptureSkipCause as Cause, GenerationRow};

/// Omissions whose data was there to back up but could not be used.
#[derive(Clone, Default)]
pub(crate) struct LeftOut {
    /// Entries of modules whose data couldn't be read. Any one degrades health:
    /// at best an earlier copy stands in for it.
    pub(crate) sources: Vec<AbsentPortableSourceMetric>,
    /// (entry id, report) of folders that were backed up without some files.
    /// Health names them but stays as it is, as for files over the size limit.
    pub(crate) files: Vec<(String, String)>,
}

/// How a person knows the folder behind an entry id.
pub(crate) fn entry_label(entry_id: &str) -> String {
    if let Some((checkout, included, kind)) = decode_repo_entry_id(entry_id) {
        let name = Path::new(&checkout)
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        return if kind == "file" {
            format!("repo {name}")
        } else {
            format!("repo {name}/{included}")
        };
    }
    entry_id.to_owned()
}

fn unreadable_sources(skips: &[GenerationCaptureSkip]) -> Vec<AbsentPortableSourceMetric> {
    skips_with_cause(skips, Cause::PortableSourceUnreadable)
        .into_iter()
        .map(|(entry_id, reason)| AbsentPortableSourceMetric {
            ever_captured: !reason.contains(NEVER_BACKED_UP),
            entry_id,
            reason,
        })
        .collect()
}

fn sources_json(sources: &[AbsentPortableSourceMetric]) -> serde_json::Value {
    sources
        .iter()
        .map(|source| {
            json!({
                "entryId": source.entry_id,
                "reason": source.reason,
                "everCaptured": source.ever_captured,
            })
        })
        .collect()
}

/// `backup.status.unreadablePortableSources`: null when the generation records
/// no skips at all, which is not the same as none.
pub(crate) fn unreadable_portable_sources_json(row: Option<&GenerationRow>) -> serde_json::Value {
    row.and_then(|row| row.capture_skips.as_ref())
        .map_or(serde_json::Value::Null, |skips| {
            sources_json(&unreadable_sources(skips))
        })
}

impl LeftOut {
    pub(crate) fn of(skips: &[GenerationCaptureSkip]) -> Self {
        Self {
            sources: unreadable_sources(skips),
            files: skips_with_cause(skips, Cause::FileUnreadable),
        }
    }

    pub(crate) fn degrades_health(&self) -> bool {
        !self.sources.is_empty()
    }

    pub(super) fn add_metrics(&self, metrics: &mut serde_json::Value) {
        metrics["unreadablePortableSources"] = sources_json(&self.sources);
        metrics["unreadableFiles"] = self
            .files
            .iter()
            .map(|(entry_id, reason)| json!({"entryId": entry_id, "reason": reason}))
            .collect();
    }

    pub(super) fn reasons(&self) -> Vec<HealthReason> {
        let mut reasons = Vec::new();
        reasons.extend(self.sources_reason());
        reasons.extend(self.files_reason());
        reasons
    }

    fn sources_reason(&self) -> Option<HealthReason> {
        // A module with two unreadable databases is one thing to look at.
        let mut owners = std::collections::BTreeMap::<&str, bool>::new();
        for source in &self.sources {
            let owner = match source.entry_id.as_str() {
                settings @ "engram/settings" => settings,
                id => id.split_once('/').map_or(id, |(module, _)| module),
            };
            *owners.entry(owner).or_insert(true) &= source.ever_captured;
        }
        let (first, copied) = owners.first_key_value()?;
        let name = |owner: &str| match owner {
            "engram/settings" => "the CortexKit settings folder".to_owned(),
            module => format!("{module}'s data"),
        };
        let never = owners.values().filter(|copied| !**copied).count();
        let detail = match (owners.len(), copied) {
            (1, true) => format!(
                "Left out of the backup: {} couldn't be read; its last copy is kept",
                name(first)
            ),
            (1, false) => format!(
                "Left out of the backup: {} couldn't be read and has never been backed up yet",
                name(first)
            ),
            (count, _) => {
                let rest = match never {
                    0 => "their last copies are kept".into(),
                    1 => "1 of them has never been backed up yet".into(),
                    never => format!("{never} of them have never been backed up yet"),
                };
                format!(
                    "Left out of the backup: {} and {} more couldn't be read; {rest}",
                    name(first),
                    count - 1
                )
            }
        };
        let summary = if never == 0 {
            "Some data couldn't be read, so the backup keeps its last copy."
        } else {
            "Some data couldn't be read and has never been backed up yet."
        };
        Some(HealthReason::operator(detail, summary))
    }

    fn files_reason(&self) -> Option<HealthReason> {
        let (entry, reason) = self.files.first()?;
        let more = match self.files.len() - 1 {
            0 => String::new(),
            1 => ", and 1 more folder".into(),
            count => format!(", and {count} more folders"),
        };
        Some(HealthReason::operator(
            format!("Files in {} {reason}{more}", entry_label(entry)),
            "Some files couldn't be read and weren't backed up; the rest of the backup is fine.",
        ))
    }
}
