use std::collections::BTreeMap;

use engram_core::staging::GenerationClosureOverCap;
use engram_store::{GenerationCaptureSkip, GenerationCaptureSkipCause, RepoBackupLimitSkip};

pub(crate) fn run<T>(
    log: &mut dyn std::io::Write,
    mut capture: impl FnMut(&mut RepoBudget) -> T,
) -> T {
    let mut budget = RepoBudget::default();
    let mut attempt = 0;
    loop {
        attempt += 1;
        budget.changed = false;
        let result = capture(&mut budget);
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
    /// Original projected object count and permission to try a last-good copy.
    pub skipped: BTreeMap<String, (u64, bool)>,
    pub changed: bool,
    replan: Option<String>,
}

impl RepoBudget {
    /// Before capture, filetree packs and PageDb entries reserve their fully
    /// consolidated object counts. Captured counts replace those estimates as
    /// each pass completes.
    pub fn refusal(
        &mut self,
        projection: &BTreeMap<String, u64>,
        captured: &BTreeMap<String, u64>,
        error: GenerationClosureOverCap,
    ) -> (String, String) {
        let repos = projection.iter().filter(|(id, _)| {
            id.starts_with("repo/") && self.skipped.get(*id).is_none_or(|(_, carry)| *carry)
        });
        // An optional old copy must never displace a fresh entry that fits.
        let mut repos: Vec<_> = repos.collect();
        repos.sort_by(|(a_id, a_count), (b_id, b_count)| {
            self.skipped
                .contains_key(*b_id)
                .cmp(&self.skipped.contains_key(*a_id))
                .then_with(|| b_count.cmp(a_count))
                .then_with(|| a_id.cmp(b_id))
        });
        let mut remaining = error.used;
        let mut dropped_entries = 0;
        let mut dropped_objects = 0u64;
        for (id, &objects) in repos {
            if remaining <= error.limit {
                break;
            }
            match self.skipped.get_mut(id) {
                Some((_, carry)) => {
                    // A carried copy is optional too: it must not consume room
                    // the remaining entries need in order to publish.
                    *carry = false;
                }
                None => {
                    self.skipped.insert(id.clone(), (objects, true));
                }
            }
            self.changed = true;
            dropped_entries += 1;
            dropped_objects = dropped_objects.saturating_add(objects);
            remaining = remaining.saturating_sub(objects);
        }
        if dropped_entries > 0 {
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
            self.replan = Some(format!(
                "projected={} limit={} dropped_entries={dropped_entries} dropped_objects={dropped_objects} contributors=[{contributors}] reason={}",
                error.used, error.limit, error.detail,
            ));
        }
        ("generation_closure_over_cap".into(), error.to_string())
    }

    pub fn log_replan(&self, attempt: u64, log: &mut dyn std::io::Write) {
        if let Some(replan) = &self.replan {
            let _ = writeln!(log, "engram: restarting capture after repo object-cap replan: attempt={attempt} {replan}");
        }
    }

    pub fn skips(
        &self,
        journal: &engram_core::staging::Journal,
        limit: u64,
    ) -> Vec<GenerationCaptureSkip> {
        self.skipped.iter().filter_map(|(id, (objects, _))| {
            let (checkout, included, kind) = crate::decode_repo_entry_id(id)?;
            let name = std::path::Path::new(&checkout).file_name()
                .unwrap_or_default().to_string_lossy();
            let label = if kind == "file" { "file" } else { "folder" };
            let count = crate::format_thousands(*objects);
            let cap = crate::format_thousands(limit);
            let reason = if *objects > limit {
                format!("Repo {label} {name}/{included} wasn't backed up: it needs {count} objects, over the backup limit of {cap}")
            } else {
                let unit = if *objects == 1 { "object" } else { "objects" };
                format!("Repo {label} {name}/{included} wasn't backed up: its {count} {unit} would put the backup over the {cap}-object limit")
            };
            Some(GenerationCaptureSkip {
                entry_id: id.clone(),
                cause: GenerationCaptureSkipCause::RepoOverBackupLimit,
                reason,
                repo_limit: Some(RepoBackupLimitSkip {
                    checkout_path: checkout,
                    included_path: included,
                    projected_objects: *objects,
                    limit,
                    carried: journal.entries.contains_key(id),
                }),
            })
        }).collect()
    }
}

pub(crate) fn skip_json(skip: &GenerationCaptureSkip) -> serde_json::Value {
    let mut value = serde_json::json!({
        "entryId": skip.entry_id, "cause": skip.cause.as_str(), "reason": skip.reason,
    });
    if let Some(details) = &skip.repo_limit {
        value.as_object_mut().unwrap().extend(
            serde_json::to_value(details)
                .unwrap()
                .as_object()
                .unwrap()
                .clone(),
        );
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
        budget.refusal(&projection, &BTreeMap::new(), error);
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
            budget.refusal(&projection, &BTreeMap::new(), error);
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
        budget.refusal(&projection, &BTreeMap::new(), error);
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
        budget.refusal(&projection, &captured, error);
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
}
