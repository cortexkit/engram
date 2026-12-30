//! What the latest full backup left out, in the words health uses for it.

use super::{
    absent_source_ever_captured, module_names::module_name, skips_with_cause,
    AbsentPortableSourceMetric, HealthReason, Names, REPO_LIMIT_HEALTH_SUMMARY,
    REPO_ROOT_UNREADABLE_HEALTH_SUMMARY,
};
use crate::capture::set_aside::{PROJECTS_KEPT, PROJECTS_LOST};
use crate::*;
use engram_core::staging::{settings_without_a_copy, SettingsMissing};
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
    /// The same for files that had to give way to another file's name.
    same_names: Vec<(String, String)>,
    /// The same for files that didn't fit under the object limit.
    files_without_room: Vec<(String, String)>,
    /// (entry id, report) of folders of which nothing new fitted. Any one
    /// degrades health: its backup stands still.
    folders_without_room: Vec<(String, String)>,
    files_without_disk_room: Vec<(String, String)>,
    folders_without_disk_room: Vec<(String, String)>,
    /// Modules whose settings folder isn't in any backup. Health names them and
    /// stays as it is: nothing is broken, but after a lost disk it is missing.
    settings_without_a_copy: Vec<(String, SettingsMissing)>,
}

/// The name of a project's folder and the listed path in it, which is empty for
/// the folder as a whole.
fn repo_name(entry_id: &str) -> Option<(String, String)> {
    let mut parts = entry_id.strip_prefix("repo/")?.split('/');
    let text = |part: Option<&str>| String::from_utf8(hex_decode(part?)?).ok();
    let checkout = text(parts.next())?;
    let included = text(parts.nth(1))?;
    let name = Path::new(&checkout).file_name()?.to_string_lossy();
    let included = if included == "." {
        String::new()
    } else {
        included
    };
    Some((name.into_owned(), included))
}

/// How a person knows the folder behind an entry id.
pub(crate) fn entry_label(entry_id: &str) -> String {
    match repo_name(entry_id) {
        // The report about a single listed file names that file itself.
        Some((name, included)) if included.is_empty() || entry_id.contains("/file/") => {
            format!("the project {name}")
        }
        Some((name, included)) => format!("the project {name}/{included}"),
        None => owner_label(owner(entry_id)),
    }
}

/// Whose data an entry is: a module, or the person's own settings folder.
fn owner(entry_id: &str) -> &str {
    match entry_id {
        "engram/settings" => entry_id,
        id => id.split_once('/').map_or(id, |(module, _)| module),
    }
}

fn owner_label(owner: &str) -> String {
    match owner {
        "engram/settings" => "the CortexKit settings folder".into(),
        module => format!("the data of {}", module_name(module)),
    }
}

/// Why something a person listed for backup isn't in it, as a sentence and as a
/// summary without names. `None` for what needs no attention: a folder that is
/// gone has nothing new to lose, and the cloud keeps its last copy. Folders over
/// the size limit have a sentence of their own.
pub(crate) fn repo_problem(skip: &GenerationCaptureSkip) -> Option<(String, &'static str)> {
    let reason = skip.reason.as_str();
    if skip.entry_id == "repo" {
        let projects = match skip.cause {
            Cause::EntorhinalUnavailable => "didn't answer",
            Cause::EntorhinalRefused => "didn't list them",
            Cause::EntorhinalMalformed => "sent a list that can't be read",
            _ => return None,
        };
        let copies = if reason.contains(PROJECTS_KEPT) {
            "their last copies are kept"
        } else if reason.contains(PROJECTS_LOST) {
            "their last copies couldn't be read either"
        } else {
            return None;
        };
        return Some((
            format!("Projects weren't backed up: Fonsos and Projects {projects}, and {copies}"),
            "Projects weren't backed up, because there was no list of them.",
        ));
    }
    let words = match skip.cause {
        Cause::RepoRootUnreadable => {
            return Some((reason.to_owned(), REPO_ROOT_UNREADABLE_HEALTH_SUMMARY))
        }
        Cause::RepoUntrackedInclude => "its .engram file isn't added to Git".into(),
        Cause::RepoInvalidInclude => match line_number(reason) {
            Some(line) => format!("line {line} of its .engram file can't be used"),
            None => ".engram isn't a normal file".into(),
        },
        Cause::GitUnavailable => {
            "Git isn't installed, so its .engram file couldn't be checked".into()
        }
        Cause::RepoGitRefused if reason.contains("dubious ownership") => {
            "Git refuses the folder because another user owns it".into()
        }
        Cause::RepoGitRefused => "Git couldn't read the folder".into(),
        Cause::WorkspaceSymlink => "its path contains a link, and links are not followed".into(),
        Cause::WorkspaceInvalidName => {
            "it has file names that other computers can't tell apart or can't use".into()
        }
        Cause::WorkspaceUnreadable => "it couldn't be read".into(),
        Cause::WorkspaceUnavailable | Cause::WorkspaceRootKindChanged => {
            "it was moved or replaced while the backup ran".into()
        }
        _ => return None,
    };
    let (name, included) = repo_name(&skip.entry_id)?;
    let sentence = if included.is_empty() {
        format!("The project {name} wasn't backed up: {words}")
    } else {
        format!("In the project {name}, {included} wasn't backed up: {words}")
    };
    Some((
        sentence,
        "A project folder wasn't backed up; the rest of the backup is fine.",
    ))
}

/// Whether the backup lacks something that a person expects in it. Nobody misses
/// what was never meant to be backed up, is gone from this computer, or had
/// nothing in it yet.
fn is_missed(skip: &GenerationCaptureSkip) -> bool {
    match skip.cause {
        Cause::ExcludedRootSymlink
        | Cause::ExcludedPathAbsent
        | Cause::NonRegularFilesystemEntry
        | Cause::SettingsSourceAbsent
        | Cause::RepoRootMissing
        | Cause::RepoPathMissing => false,
        Cause::NonPortablePathPruned => {
            settings_without_a_copy(&skip.entry_id, &skip.reason).is_some()
        }
        Cause::PortableSourceAbsent => absent_source_ever_captured(&skip.reason),
        _ => true,
    }
}

/// The project folders and files that didn't fit into a backup.
#[derive(Clone, Default)]
pub(crate) struct OverLimit {
    pub(crate) skips: Vec<GenerationCaptureSkip>,
    /// The backup is uploaded and has everything except the one entry in `skips`.
    pub(crate) rest_was_saved: bool,
    /// When the first entry in `skips` was last read for an uploaded backup that
    /// still has it, in Unix milliseconds.
    pub(crate) last_saved_at: Option<u64>,
}

impl OverLimit {
    pub(crate) fn of(row: &GenerationRow) -> Self {
        let skips = row.capture_skips.as_deref().unwrap_or_default();
        let (over_limit, others): (Vec<_>, Vec<_>) = skips
            .iter()
            .partition(|skip| skip.cause == Cause::RepoOverBackupLimit);
        Self {
            rest_was_saved: row.published
                && over_limit.len() == 1
                && !others.into_iter().any(is_missed),
            skips: over_limit.into_iter().cloned().collect(),
            last_saved_at: None,
        }
    }

    pub(super) fn reasons(&self) -> impl Iterator<Item = HealthReason> + '_ {
        self.skips.iter().map(|skip| {
            // Not the stored text: older builds wrote another one.
            let detail = crate::repo_budget::left_out_sentence(&skip.entry_id)
                .unwrap_or_else(|| skip.reason.clone());
            HealthReason {
                names: Names::FolderOverLimit,
                ending: if self.rest_was_saved {
                    ". Everything else was saved"
                } else {
                    ""
                },
                ..HealthReason::operator(detail, REPO_LIMIT_HEALTH_SUMMARY)
            }
        })
    }
}

fn line_number(reason: &str) -> Option<&str> {
    let rest = reason.split("line ").nth(1)?;
    let digits = rest
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(rest.len());
    (digits > 0).then(|| &rest[..digits])
}

/// One line per folder, or the count and the first one when that would bury
/// everything else health has to say.
pub(super) fn repo_reasons(skips: &[GenerationCaptureSkip]) -> Vec<HealthReason> {
    let mut problems: Vec<_> = skips.iter().filter_map(repo_problem).collect();
    let count = problems.len();
    if count > 2 {
        problems.truncate(1);
        problems[0].0 = format!(
            "{count} project folders weren't backed up. {}",
            problems[0].0
        );
    }
    problems
        .into_iter()
        .map(|(sentence, summary)| HealthReason {
            names: Names::OtherFolder,
            ..HealthReason::operator(sentence, summary)
        })
        .collect()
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
            same_names: skips_with_cause(skips, Cause::NamePairLeftOut),
            files_without_room: skips_with_cause(skips, Cause::FilesOverBackupLimit),
            folders_without_room: skips_with_cause(skips, Cause::FolderOverBackupLimit),
            files_without_disk_room: skips_with_cause(skips, Cause::FilesOverDiskSpace),
            folders_without_disk_room: skips_with_cause(skips, Cause::FolderOverDiskSpace),
            settings_without_a_copy: skips_with_cause(skips, Cause::NonPortablePathPruned)
                .iter()
                .filter_map(|(entry_id, report)| settings_without_a_copy(entry_id, report))
                .map(|(module, why)| (module.to_owned(), why))
                .collect(),
        }
    }

    pub(crate) fn degrades_health(&self) -> bool {
        !self.sources.is_empty()
            || !self.folders_without_room.is_empty()
            || !self.folders_without_disk_room.is_empty()
    }

    pub(super) fn add_metrics(&self, metrics: &mut serde_json::Value) {
        metrics["unreadablePortableSources"] = sources_json(&self.sources);
        for (name, skips) in [
            ("unreadableFiles", &self.files),
            ("sameNameFiles", &self.same_names),
            ("filesOverBackupLimit", &self.files_without_room),
            ("foldersOverBackupLimit", &self.folders_without_room),
            ("filesOverDiskSpace", &self.files_without_disk_room),
            ("foldersOverDiskSpace", &self.folders_without_disk_room),
        ] {
            metrics[name] = skips
                .iter()
                .map(|(entry_id, reason)| json!({"entryId": entry_id, "reason": reason}))
                .collect();
        }
    }

    pub(super) fn reasons(&self) -> Vec<HealthReason> {
        let mut reasons = Vec::new();
        reasons.extend(self.sources_reason());
        reasons.extend(folders_reason(
            &self.folders_without_room,
            |label, reason| {
                // The report's last part says what became of the last copy.
                let copy = reason.rsplit("; ").next().unwrap_or(reason);
                format!("The backup has no room for a folder in {label}; {copy}")
            },
            "A folder doesn't fit into the backup, so nothing new of it was backed up.",
        ));
        reasons.extend(folders_reason(
            &self.folders_without_disk_room,
            |label, reason| {
                let copy = reason.rsplit("; ").next().unwrap_or(reason);
                format!("This computer's disk has no room for a folder in {label}; {copy}")
            },
            "This computer's disk has no room for a folder, so nothing new of it was backed up.",
        ));
        let files = |label: &str, reason: &str| format!("Files in {label} {reason}");
        reasons.extend(folders_reason(
            &self.files,
            files,
            "Some files couldn't be read and weren't backed up; the rest of the backup is fine.",
        ));
        reasons.extend(folders_reason(
            &self.files_without_room,
            files,
            "Some files didn't fit into the backup; the rest of the backup is fine.",
        ));
        reasons.extend(folders_reason(
            &self.files_without_disk_room,
            files,
            "This computer's disk has no room for some files; the rest of the backup is fine.",
        ));
        reasons.extend(folders_reason(
            &self.same_names,
            files,
            "Some files weren't backed up because of their names; the rest of the backup is fine.",
        ));
        reasons.extend(self.settings_reason());
        reasons
    }

    fn settings_reason(&self) -> Option<HealthReason> {
        let ((first, why), more) = self.settings_without_a_copy.split_first()?;
        let first = module_name(first);
        let detail = match more {
            [] => {
                let why = match why {
                    SettingsMissing::ListRejected => "the module's backup list was rejected",
                    SettingsMissing::KeptHere => "the module keeps it on this computer",
                };
                format!("The settings folder of {first} isn't in any backup: {why}")
            }
            [(second, _)] => format!(
                "The settings folders of {first} and {} aren't in any backup",
                module_name(second)
            ),
            more => format!(
                "The settings folders of {first} and {} more modules aren't in any backup",
                more.len()
            ),
        };
        Some(HealthReason::operator(
            detail,
            "The settings folder of a module isn't in any backup.",
        ))
    }

    #[cfg(test)]
    pub(crate) fn details(&self) -> Vec<String> {
        self.reasons()
            .into_iter()
            .map(|reason| reason.detail)
            .collect()
    }

    fn sources_reason(&self) -> Option<HealthReason> {
        // A module with two unreadable databases is one thing to look at.
        let mut owners = std::collections::BTreeMap::<&str, bool>::new();
        for source in &self.sources {
            *owners.entry(owner(&source.entry_id)).or_insert(true) &= source.ever_captured;
        }
        let (first, copied) = owners.first_key_value()?;
        let never = owners.values().filter(|copied| !**copied).count();
        let detail = match (owners.len(), copied) {
            (1, true) => format!(
                "Left out of the backup: {} couldn't be read; its last copy is kept",
                owner_label(first)
            ),
            (1, false) => format!(
                "Left out of the backup: {} couldn't be read and has never been backed up yet",
                owner_label(first)
            ),
            (count, _) => {
                let rest = match never {
                    0 => "their last copies are kept".into(),
                    1 => "1 of them has never been backed up yet".into(),
                    never => format!("{never} of them have never been backed up yet"),
                };
                format!(
                    "Left out of the backup: {} and {} more couldn't be read; {rest}",
                    owner_label(first),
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
}

/// One sentence about the first folder, with the number of the others.
fn folders_reason(
    skips: &[(String, String)],
    sentence: impl Fn(&str, &str) -> String,
    summary: &'static str,
) -> Option<HealthReason> {
    let (entry, reason) = skips.first()?;
    let more = match skips.len() - 1 {
        0 => String::new(),
        1 => ", and 1 more folder".into(),
        count => format!(", and {count} more folders"),
    };
    Some(HealthReason::operator(
        format!("{}{more}", sentence(&entry_label(entry), reason)),
        summary,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_folders_without_a_copy_share_one_sentence() {
        let skip = |path: &str, rest: &str| GenerationCaptureSkip {
            entry_id: "engram/settings".into(),
            cause: Cause::NonPortablePathPruned,
            reason: format!("path '{path}' {rest}"),
            repo_limit: None,
        };
        let kept = "declared non-portable and not walked; no backup has a copy of it";
        let vault = skip("/home/ada/.config/cortexkit/claustrum", kept);
        let notes = skip("/home/ada/.config/cortexkit/notes", kept);
        // Only a part of the folder, one with a copy, and somebody else's folder.
        let quiet = [
            skip("/home/ada/.config/cortexkit/aft/local", kept),
            skip(
                "/home/ada/.config/cortexkit/basal",
                "declared non-portable and not walked",
            ),
            GenerationCaptureSkip {
                entry_id: "notes/tree".into(),
                ..notes.clone()
            },
        ];
        assert_eq!(LeftOut::of(&quiet).details(), Vec::<String>::new());
        for (skips, sentence) in [
            (
                vec![vault.clone()],
                "The settings folder of Credential Vault isn't in any backup: the module keeps it \
                 on this computer",
            ),
            (
                vec![vault.clone(), notes.clone()],
                "The settings folders of Credential Vault and notes aren't in any backup",
            ),
            (
                vec![vault, notes.clone(), notes],
                "The settings folders of Credential Vault and 2 more modules aren't in any backup",
            ),
        ] {
            let left_out = LeftOut::of(&skips);
            assert!(!left_out.degrades_health());
            assert_eq!(left_out.details(), [sentence]);
        }
    }

    #[test]
    fn each_reason_reads_as_a_sentence_about_the_project() {
        let root = Path::new(if cfg!(windows) {
            r"C:\w\shop"
        } else {
            "/w/shop"
        });
        let sentence = |entry_id: String, cause, reason: &str| {
            repo_problem(&GenerationCaptureSkip {
                entry_id,
                cause,
                reason: reason.into(),
                repo_limit: None,
            })
            .map(|(sentence, _)| sentence)
        };
        let whole = |cause, reason| sentence(repos::entry_id(root, ""), cause, reason);
        for (cause, reason, words) in [
            (
                Cause::RepoInvalidInclude,
                "engram_traversal_refused: line 12",
                "line 12 of its .engram file can't be used",
            ),
            (
                Cause::RepoInvalidInclude,
                ".engram must be a regular file",
                ".engram isn't a normal file",
            ),
            (
                Cause::GitUnavailable,
                "git rev-parse: No such file or directory (os error 2)",
                "Git isn't installed, so its .engram file couldn't be checked",
            ),
            (
                Cause::RepoGitRefused,
                "checking Git checkout: fatal: detected dubious ownership in repository",
                "Git refuses the folder because another user owns it",
            ),
        ] {
            assert_eq!(
                whole(cause, reason).unwrap(),
                format!("The project shop wasn't backed up: {words}")
            );
        }
        assert_eq!(
            sentence(
                repos::file_entry_id(root, "docs/plan.md"),
                Cause::WorkspaceUnreadable,
                ""
            )
            .unwrap(),
            "In the project shop, docs/plan.md wasn't backed up: it couldn't be read"
        );
        assert_eq!(entry_label(&repos::entry_id(root, ".")), "the project shop");
        for quiet in [Cause::RepoRootMissing, Cause::RepoPathMissing] {
            assert_eq!(whole(quiet, "absent"), None);
        }
    }
}
