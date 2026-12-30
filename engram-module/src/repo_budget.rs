use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use engram_core::staging::GenerationClosureOverCap;
use engram_store::{
    EarlierCopy, GenerationCaptureSkip, GenerationCaptureSkipCause, RepoBackupLimitSkip,
};

mod entries;
mod exact;
mod filled;
pub(crate) use entries::fit_entry_count;
pub(crate) use exact::{fit_index, PackedCaptureIndex};
pub(crate) use filled::{leave_out_largest, refresh_skips};

/// A fresh object can be shared by an omitted entry and a retained one. Only
/// remove staged files absent from every retained entry, including copies
/// carried forward from the previous head.
pub(crate) fn prune_evicted_objects(
    staging_dir: &Path,
    journal: &engram_core::staging::Journal,
    mut evicted: BTreeSet<[u8; 16]>,
) -> std::io::Result<()> {
    for items in journal.entries.values() {
        for reference in engram_core::staging::entry_closure(items) {
            evicted.remove(&reference.object_id);
        }
    }
    for id in evicted {
        let path = staging_dir.join(crate::hex16(&id));
        match std::fs::remove_file(&path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(std::io::Error::new(
                    error.kind(),
                    format!("{}: {error}", path.display()),
                ))
            }
        }
    }
    Ok(())
}

/// Where [`run`] reports project files it left out to stay under the object
/// limit, so tests can read the reports.
pub(crate) trait OmissionLog {
    fn omitted(&mut self, restarting: bool, attempt: u64, detail: &str);
}

pub(crate) struct DaemonLog;

impl OmissionLog for DaemonLog {
    fn omitted(&mut self, restarting: bool, attempt: u64, detail: &str) {
        if restarting {
            tracing::info!(
                n_attempt = attempt,
                detail,
                "project files do not fit in this backup; starting it again without them"
            );
        } else {
            tracing::info!(
                n_attempt = attempt,
                detail,
                "project files do not fit in this backup; going on without them"
            );
        }
    }
}

#[cfg(test)]
impl OmissionLog for Vec<u8> {
    fn omitted(&mut self, restarting: bool, attempt: u64, detail: &str) {
        let what = if restarting {
            "restarting capture"
        } else {
            "without restarting"
        };
        self.extend_from_slice(format!("{what}: attempt={attempt} {detail}\n").as_bytes());
    }
}

pub(crate) fn run<T>(
    log: &mut dyn OmissionLog,
    mut capture: impl FnMut(&mut RepoBudget) -> T,
) -> T {
    let mut budget = RepoBudget::default();
    let mut attempt = 0;
    loop {
        attempt += 1;
        budget.changed = false;
        let result = capture(&mut budget);
        for omitted in budget.in_place.drain(..) {
            log.omitted(false, attempt, &omitted);
        }
        if !budget.changed {
            return result;
        }
        budget.log_replan(attempt, log);
    }
}

/// Replanning only removes repo entries (or their optional carried copies).
/// Every retry makes progress, while module-only refusals keep their original
/// diagnostic and still count as capture failures.
#[derive(Default)]
pub(crate) struct RepoBudget {
    /// Original projected object count and whether the entry's last good
    /// copy is carried in its place.
    pub skipped: BTreeMap<String, (u64, bool)>,
    /// Distinct closure objects of each repo entry's last good copy in the
    /// generation this capture builds on: what carrying that copy forward
    /// adds. `None` until the capture has read that generation; an entry with
    /// no figure has no copy to carry. Read once per run and kept across
    /// attempts.
    pub carry_objects: Option<BTreeMap<String, u64>>,
    /// Currently selected lists must describe this capture, not an earlier one.
    pub(crate) implicit_lists: BTreeSet<String>,
    /// Entries outside a targeted capture are mandatory, not candidates for
    /// repo eviction. The new restore point must still contain them unchanged.
    pub(crate) protected_entries: BTreeSet<String>,
    /// Folders that people fill. They only get the room that everything else
    /// leaves, so their files go before any project folder.
    pub(crate) filled_by_people: BTreeSet<String>,
    pub changed: bool,
    replan: Option<String>,
    /// Diagnostics of omissions made in place, without a restart, written by
    /// [`run`] once the attempt returns.
    in_place: Vec<String>,
}

/// The gate whose refusal omitted repo entries, named in the diagnostic.
/// Every gate charges captured entries their exact closure and entries not
/// captured yet only their proven floor, never an estimate, so each omission
/// and each restart it causes is backed by proof (`evidence=proof`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RefusalGate {
    /// Before staging: carried copies exactly, every budgeted entry at its floor.
    Preflight,
    /// After the whole databases and other unbudgeted entries were captured.
    AfterUnbudgeted,
    /// One entry's own capture could not fit beside the exact captures before
    /// it and the floors of the entries after it.
    EntryCapture,
    /// The captured journal, every count exact.
    FinalPayload,
}

impl RefusalGate {
    fn as_str(self) -> &'static str {
        match self {
            RefusalGate::Preflight => "preflight",
            RefusalGate::AfterUnbudgeted => "after_unbudgeted",
            RefusalGate::EntryCapture => "entry_capture",
            RefusalGate::FinalPayload => "final_payload",
        }
    }
}

/// What one refusal decided: each omitted repo entry with whether its last
/// good copy is carried instead, the projection left after those decisions,
/// and a one-line summary for the log (`None` when nothing was omitted).
struct Omissions {
    entries: Vec<(String, bool)>,
    remaining: u64,
    summary: Option<String>,
}

impl RepoBudget {
    pub(crate) fn may_omit(&self, id: &str) -> bool {
        id.starts_with("repo/") && !self.protected_entries.contains(id)
    }

    pub(crate) fn record_exact_omission(&mut self, entries: &[(String, u64)], saving: u64) {
        for (id, support) in entries {
            self.skipped
                .entry(id.clone())
                .and_modify(|(_, carry)| *carry = false)
                .or_insert((*support, false));
        }
        self.in_place.push(format!(
            "gate=index_pieces evidence=proof dropped_entries={} freed_objects={saving}",
            entries.len()
        ));
    }

    /// Omit repo entries until `projection` fits `error.limit`, with a
    /// restart: the capture is refused, and [`run`] captures again without
    /// them. `projection` holds exact counts for captured entries and proven
    /// floors for the rest, so a repo is omitted only for objects it really
    /// adds; a repo whose count is zero (one not captured yet) can never make
    /// room and is never omitted.
    pub fn refusal(
        &mut self,
        gate: RefusalGate,
        projection: &BTreeMap<String, u64>,
        captured: &BTreeMap<String, u64>,
        error: GenerationClosureOverCap,
    ) -> (String, String) {
        let omissions = self.omit(gate, projection, captured, &error);
        if let Some(summary) = omissions.summary {
            self.changed = true;
            self.replan = Some(summary);
        }
        ("generation_closure_over_cap".into(), error.to_string())
    }

    /// Once the filetree pass has finished, each checkout with items has
    /// charged one index piece. Only dropping the whole group frees that slot.
    pub(crate) fn omit_repo_pieces(
        &mut self,
        journal: &engram_core::staging::Journal,
        needed: u64,
    ) {
        if self.changed || needed == 0 {
            return;
        }
        let mut groups = BTreeMap::<_, Vec<&String>>::new();
        for (id, items) in &journal.entries {
            let (repo, group) = engram_core::commit::pieced_group_key(id);
            if repo && !items.is_empty() {
                groups.entry(group).or_default().push(id);
            }
        }
        groups.retain(|_, ids| ids.iter().all(|id| self.may_omit(id)));
        if (groups.len() as u64) < needed {
            return;
        }
        let mut smallest: Vec<_> = groups.into_iter().collect();
        smallest.sort_unstable_by_key(|(group, ids)| (ids.len(), *group));
        let mut entries = 0;
        for (_, ids) in smallest.into_iter().take(needed as usize) {
            entries += ids.len();
            for id in ids {
                self.skipped.insert(id.clone(), (0, false));
            }
        }
        self.changed = true;
        self.replan = Some(format!(
            "gate=entry_capture evidence=proof dropped_entries={entries} freed_pieces={needed}"
        ));
    }

    /// Omit repo entries until `projection`, every count of it exact, fits
    /// `error.limit`, without a restart: the caller removes the returned
    /// entries from the journal it already captured and, for each one marked
    /// `true`, puts the entry's last good copy in its place. `slack` is the
    /// closure the captured PageDb entries kept beyond their content minimums,
    /// logged so a later decision can tell whether a harder repack would have
    /// kept the omitted entries. Refused, with nothing to apply, when omitting
    /// every eligible repo entry still leaves the projection over the limit:
    /// module entries are never omitted.
    pub fn evict_in_place(
        &mut self,
        projection: &BTreeMap<String, u64>,
        error: GenerationClosureOverCap,
        slack: u64,
    ) -> Result<Vec<(String, bool)>, (String, String)> {
        let omissions = self.omit(RefusalGate::FinalPayload, projection, projection, &error);
        match omissions.summary {
            Some(summary) if omissions.remaining <= error.limit => {
                self.in_place
                    .push(format!("{summary} fragmentation_slack={slack}"));
                Ok(omissions.entries)
            }
            _ => Err(("generation_closure_over_cap".into(), error.to_string())),
        }
    }

    /// One pass over the repo entries of `projection` in a fixed order:
    /// carried copies first (an optional old copy must never displace a fresh
    /// entry that fits), then the largest fresh entries, ties by entry id.
    /// Each omitted fresh entry's last good copy is carried in its place only
    /// when it fits in what the omissions so far have freed, so the same pass
    /// decides both and no later refusal has to take the copy back out.
    fn omit(
        &mut self,
        gate: RefusalGate,
        projection: &BTreeMap<String, u64>,
        captured: &BTreeMap<String, u64>,
        error: &GenerationClosureOverCap,
    ) -> Omissions {
        let repos = projection.iter().filter(|(id, objects)| {
            self.may_omit(id)
                && **objects > 0
                && self.skipped.get(*id).is_none_or(|(_, carry)| *carry)
        });
        let mut repos: Vec<_> = repos.collect();
        repos.sort_by(|(a_id, a_count), (b_id, b_count)| {
            self.skipped
                .contains_key(*b_id)
                .cmp(&self.skipped.contains_key(*a_id))
                .then_with(|| b_count.cmp(a_count))
                .then_with(|| a_id.cmp(b_id))
        });
        let mut remaining = error.used;
        let mut entries = Vec::new();
        let mut dropped_objects = 0u64;
        let mut carried_entries = 0;
        let mut carried_objects = 0u64;
        for (id, &objects) in repos {
            if remaining <= error.limit {
                break;
            }
            remaining = remaining.saturating_sub(objects);
            dropped_objects = dropped_objects.saturating_add(objects);
            let carry = match self.skipped.get_mut(id) {
                Some((_, carry)) => {
                    // A carried copy is optional too: it must not consume room
                    // the remaining entries need in order to publish.
                    *carry = false;
                    false
                }
                None => {
                    let copy = self
                        .carry_objects
                        .as_ref()
                        .filter(|_| !self.implicit_lists.contains(id))
                        .and_then(|copies| copies.get(id))
                        .copied();
                    let carry = copy.is_some_and(|copy| {
                        remaining
                            .checked_add(copy)
                            .is_some_and(|total| total <= error.limit)
                    });
                    if let (true, Some(copy)) = (carry, copy) {
                        remaining += copy;
                        carried_entries += 1;
                        carried_objects = carried_objects.saturating_add(copy);
                    }
                    self.skipped.insert(id.clone(), (objects, carry));
                    carry
                }
            };
            entries.push((id.clone(), carry));
        }
        let summary = (!entries.is_empty()).then(|| {
            let mut contributors: Vec<_> = projection.iter().collect();
            contributors.sort_by(|(a_id, a_count), (b_id, b_count)| {
                b_count.cmp(a_count).then_with(|| a_id.cmp(b_id))
            });
            let contributors = contributors
                .into_iter()
                .take(8)
                .map(|(id, objects)| {
                    let actual = captured.get(id).copied().unwrap_or(0);
                    let reserved = if captured.contains_key(id) {
                        0
                    } else {
                        *objects
                    };
                    format!("{id}:captured={actual},reserved={reserved}")
                })
                .collect::<Vec<_>>()
                .join("; ");
            format!(
                "projected={} limit={} dropped_entries={} dropped_objects={dropped_objects} carried_entries={carried_entries} carried_objects={carried_objects} gate={} evidence=proof contributors=[{contributors}] reason={}",
                error.used, error.limit, entries.len(), gate.as_str(), error.detail,
            )
        });
        Omissions {
            entries,
            remaining,
            summary,
        }
    }

    pub fn log_replan(&self, attempt: u64, log: &mut dyn OmissionLog) {
        if let Some(replan) = &self.replan {
            log.omitted(true, attempt, replan);
        }
    }

    /// `earlier_copy` finds the newest uploaded backup that has an entry.
    pub fn skips(
        &self,
        journal: &engram_core::staging::Journal,
        limit: u64,
        earlier_copy: impl Fn(&str) -> Option<EarlierCopy>,
    ) -> Vec<GenerationCaptureSkip> {
        self.skipped
            .iter()
            .filter_map(|(id, (objects, _))| {
                let (checkout, included, _) = decode_entry_id(id)?;
                Some(GenerationCaptureSkip {
                    entry_id: id.clone(),
                    cause: GenerationCaptureSkipCause::RepoOverBackupLimit,
                    reason: left_out_sentence(id)?,
                    repo_limit: Some(RepoBackupLimitSkip {
                        checkout_path: checkout,
                        included_path: included,
                        projected_objects: *objects,
                        limit,
                        carried: journal.entries.contains_key(id),
                        earlier_copy: earlier_copy(id),
                    }),
                })
            })
            .collect()
    }
}

/// The project, the path in it and its kind. The path is `.` for a folder that
/// was backed up as a whole because it has no list; no list can say that.
fn decode_entry_id(entry_id: &str) -> Option<(String, String, String)> {
    crate::decode_repo_entry_id(entry_id).or_else(|| {
        let checkout = entry_id.strip_prefix("repo/")?.split('/').next()?;
        let checkout = String::from_utf8(crate::hex_decode(checkout)?).ok()?;
        let whole = crate::repos::entry_id(Path::new(&checkout), crate::repos::WHOLE_FOLDER);
        (entry_id == whole).then(|| (checkout, crate::repos::WHOLE_FOLDER.into(), "tree".into()))
    })
}

/// What a person reads about a project folder or file that didn't fit into the
/// backup, without a full stop. It has no numbers and doesn't speak of a limit:
/// people would raise their storage limit, which doesn't help.
pub(crate) fn left_out_sentence(entry_id: &str) -> Option<String> {
    let (checkout, included, kind) = decode_entry_id(entry_id)?;
    let name = Path::new(&checkout)
        .file_name()
        .unwrap_or_default()
        .to_string_lossy();
    let what = match (included.as_str(), kind.as_str()) {
        (crate::repos::WHOLE_FOLDER, _) => format!("The project {name}"),
        (_, "file") => format!("The file {included} in {name}"),
        _ => format!("The folder {included} in {name}"),
    };
    Some(format!(
        "{what} wasn't in the last backup, because there is more data here than one backup can hold"
    ))
}

pub(crate) fn skip_json(skip: &GenerationCaptureSkip) -> serde_json::Value {
    let mut value = serde_json::json!({
        "entryId": skip.entry_id, "cause": skip.cause.as_str(), "reason": skip.reason,
    });
    if let Some(details) = &skip.repo_limit {
        let mut details = serde_json::to_value(details).unwrap();
        let details = details.as_object_mut().unwrap();
        // Only a note for the next backup. Nothing here has checked it.
        details.remove("earlierCopy");
        value.as_object_mut().unwrap().append(details);
    }
    value
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn largest_repo_first_ties_by_entry_id_never_modules() {
        let mut budget = RepoBudget::default();
        let mut projection = BTreeMap::from([
            ("module/state".into(), 100),
            ("repo/b".into(), 20),
            ("repo/a".into(), 20),
            ("repo/c".into(), 10),
        ]);
        let error = engram_core::staging::generation_closure_within(&projection, 130).unwrap_err();
        budget.refusal(RefusalGate::Preflight, &projection, &BTreeMap::new(), error);
        assert_eq!(
            budget
                .skipped
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            ["repo/a"]
        );
        projection.remove("repo/a");
        while engram_core::staging::generation_closure_within(&projection, 110).is_err() {
            let error =
                engram_core::staging::generation_closure_within(&projection, 110).unwrap_err();
            budget.refusal(RefusalGate::Preflight, &projection, &BTreeMap::new(), error);
            projection.retain(|id, _| !budget.skipped.contains_key(id));
        }
        assert_eq!(
            budget
                .skipped
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            ["repo/a", "repo/b"]
        );
        assert!(projection.contains_key("module/state"));
    }

    #[test]
    fn optional_carry_does_not_displace_a_fresh_repo_entry() {
        let mut budget = RepoBudget::default();
        budget.skipped.insert("repo/old".into(), (200, true));
        let projection = BTreeMap::from([
            ("module/state".into(), 5),
            ("repo/fresh".into(), 86),
            ("repo/old".into(), 10),
        ]);
        let error = engram_core::staging::generation_closure_within(&projection, 95).unwrap_err();
        budget.refusal(RefusalGate::Preflight, &projection, &BTreeMap::new(), error);
        assert_eq!(budget.skipped["repo/old"], (200, false));
        assert!(!budget.skipped.contains_key("repo/fresh"));
    }

    #[test]
    fn drops_multiple_carried_copies_before_fresh_entries_and_logs_charges() {
        let mut budget = RepoBudget::default();
        budget.skipped.insert("repo/old-a".into(), (200, true));
        budget.skipped.insert("repo/old-b".into(), (200, true));
        let projection = BTreeMap::from([
            ("module/db".into(), 80),
            ("module/tree".into(), 10),
            ("repo/fresh".into(), 90),
            ("repo/old-a".into(), 6),
            ("repo/old-b".into(), 5),
        ]);
        let captured = BTreeMap::from([("module/db".into(), 80)]);
        let error = engram_core::staging::generation_closure_within(&projection, 180).unwrap_err();
        budget.refusal(RefusalGate::Preflight, &projection, &captured, error);
        assert_eq!(budget.skipped["repo/old-a"], (200, false));
        assert_eq!(budget.skipped["repo/old-b"], (200, false));
        assert!(!budget.skipped.contains_key("repo/fresh"));
        let mut log = Vec::new();
        budget.log_replan(3, &mut log);
        let log = String::from_utf8(log).unwrap();
        assert!(
            log.contains("attempt=3 projected=191 limit=180 dropped_entries=2 dropped_objects=11"),
            "{log}"
        );
        assert!(log.contains("module/db:captured=80,reserved=0"), "{log}");
        assert!(log.contains("module/tree:captured=0,reserved=10"), "{log}");
    }

    fn over(projection: &BTreeMap<String, u64>, limit: u64) -> GenerationClosureOverCap {
        engram_core::staging::generation_closure_within(projection, limit).unwrap_err()
    }

    #[test]
    fn implicit_project_list_never_carries_a_previous_copy_when_omitted() {
        let id = "repo/2f70726f6a656374/file/2e656e6772616d";
        let projection = BTreeMap::from([("module/state".into(), 2), (id.into(), 4)]);
        let budget = || RepoBudget {
            carry_objects: Some(BTreeMap::from([(id.into(), 1)])),
            implicit_lists: BTreeSet::from([id.into()]),
            ..Default::default()
        };
        let mut restarting = budget();
        restarting.refusal(
            RefusalGate::EntryCapture,
            &projection,
            &projection,
            over(&projection, 3),
        );
        assert!(restarting.changed);
        assert_eq!(restarting.skipped[id], (4, false));
        let mut in_place = budget();
        let omitted = in_place
            .evict_in_place(&projection, over(&projection, 3), 0)
            .unwrap();
        assert_eq!(omitted, vec![(id.into(), false)]);
        assert!(!in_place.changed);
    }

    /// A dropped fresh entry's last good copy is carried only when the same
    /// refusal can prove it fits, so the next attempt never has to take the
    /// copy back out with a second restart.
    #[test]
    fn one_refusal_decides_the_fresh_drop_and_its_carry() {
        let projection = BTreeMap::from([
            ("module/state".to_string(), 100),
            ("repo/big".to_string(), 80),
            ("repo/small".to_string(), 10),
        ]);
        // 190 over 150: dropping repo/big frees 80, leaving 110.
        let mut fits = RepoBudget {
            carry_objects: Some(BTreeMap::from([("repo/big".to_string(), 30)])),
            ..Default::default()
        };
        fits.refusal(
            RefusalGate::EntryCapture,
            &projection,
            &projection,
            over(&projection, 150),
        );
        assert_eq!(fits.skipped["repo/big"], (80, true), "110 + 30 fits 150");
        assert!(!fits.skipped.contains_key("repo/small"));
        let mut log = Vec::new();
        fits.log_replan(1, &mut log);
        let log = String::from_utf8(log).unwrap();
        assert!(
            log.contains(
                "dropped_entries=1 dropped_objects=80 carried_entries=1 carried_objects=30 \
                 gate=entry_capture evidence=proof"
            ),
            "{log}"
        );

        let mut too_big = RepoBudget {
            carry_objects: Some(BTreeMap::from([("repo/big".to_string(), 50)])),
            ..Default::default()
        };
        too_big.refusal(
            RefusalGate::EntryCapture,
            &projection,
            &projection,
            over(&projection, 150),
        );
        assert_eq!(
            too_big.skipped["repo/big"],
            (80, false),
            "110 + 50 is over 150, so the copy is not carried"
        );
        assert!(!too_big.skipped.contains_key("repo/small"));

        // The copy that was decided to fit is what the next attempt charges,
        // and that attempt passes the same gate without another omission.
        let next = BTreeMap::from([
            ("module/state".to_string(), 100),
            ("repo/big".to_string(), 30),
            ("repo/small".to_string(), 10),
        ]);
        assert!(engram_core::staging::generation_closure_within(&next, 150).is_ok());
    }

    #[test]
    fn a_copy_from_a_larger_backup_cannot_displace_fresh_entries() {
        let projects = Path::new(if cfg!(windows) {
            r"C:\projects"
        } else {
            "/projects"
        });
        let large = crate::repos::entry_id(&projects.join("large"), "data");
        let small = crate::repos::entry_id(&projects.join("small"), "docs");
        let limit = 120;
        let projection = BTreeMap::from([
            ("module/state".into(), 5),
            (large.clone(), limit + 100),
            (small.clone(), 10),
        ]);
        let mut budget = RepoBudget {
            // This copy fitted in a generation the service accepts. Adding it
            // to the current backup would take one too many objects.
            carry_objects: Some(BTreeMap::from([(large.clone(), limit - 14)])),
            ..Default::default()
        };
        let omitted = budget
            .evict_in_place(&projection, over(&projection, limit), 0)
            .unwrap();
        assert_eq!(omitted, [(large.clone(), false)]);
        assert!(!budget.skipped.contains_key(&small));
        let skips = budget.skips(&Default::default(), limit, |_| None);
        assert_eq!(skips.len(), 1);
        assert_eq!(skips[0].entry_id, large);
        let skip = skip_json(&skips[0]);
        assert_eq!(skip["cause"], "repo_over_backup_limit");
        assert_eq!(skip["projectedObjects"], limit + 100);
        assert_eq!(skip["carried"], false);
        assert_eq!(skip["limit"], limit);
    }

    /// A repo the projection charges nothing for (one not captured yet, whose
    /// floor is zero) cannot make room, so a module-only overflow omits no
    /// repo and asks for no restart.
    #[test]
    fn repos_charged_nothing_are_never_omitted() {
        let mut budget = RepoBudget::default();
        let projection = BTreeMap::from([
            ("module/db".to_string(), 120),
            ("repo/a".to_string(), 0),
            ("repo/b".to_string(), 0),
        ]);
        let (code, _) = budget.refusal(
            RefusalGate::Preflight,
            &projection,
            &BTreeMap::new(),
            over(&projection, 100),
        );
        assert_eq!(code, "generation_closure_over_cap");
        assert!(budget.skipped.is_empty(), "{:?}", budget.skipped);
        assert!(!budget.changed);
    }

    #[test]
    fn in_place_omission_does_not_restart_and_logs_the_slack() {
        let projection = BTreeMap::from([
            ("module/db".to_string(), 100),
            ("repo/a".to_string(), 40),
            ("repo/b".to_string(), 30),
        ]);
        let mut attempts = 0;
        let mut log = Vec::new();
        let omitted = run(&mut log, |budget| {
            attempts += 1;
            budget.carry_objects = Some(BTreeMap::from([("repo/a".to_string(), 25)]));
            budget.evict_in_place(&projection, over(&projection, 135), 7)
        })
        .unwrap();
        assert_eq!(attempts, 1);
        // 170 over 135: dropping repo/a leaves 130, and its 25-object copy
        // would make 155, so it is not carried.
        assert_eq!(omitted, [("repo/a".to_string(), false)]);
        let log = String::from_utf8(log).unwrap();
        assert!(!log.contains("restarting capture"), "{log}");
        assert_eq!(log.lines().count(), 1, "{log}");
        assert!(
            log.contains("without restarting: attempt=1 projected=170 limit=135 dropped_entries=1"),
            "{log}"
        );
        assert!(log.contains("fragmentation_slack=7"), "{log}");
        assert!(log.contains("gate=final_payload evidence=proof"), "{log}");
    }

    #[test]
    fn in_place_omission_refuses_a_module_only_overflow() {
        let mut budget = RepoBudget::default();
        let projection =
            BTreeMap::from([("module/db".to_string(), 200), ("repo/a".to_string(), 10)]);
        let refused = budget
            .evict_in_place(&projection, over(&projection, 100), 0)
            .unwrap_err();
        assert_eq!(refused.0, "generation_closure_over_cap");
        assert!(refused.1.contains("module/db"), "{}", refused.1);
        assert!(budget.in_place.is_empty());
        assert!(!budget.changed);
    }
}
