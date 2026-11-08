use std::collections::BTreeMap;

use engram_core::staging::GenerationClosureOverCap;
use engram_store::{GenerationCaptureSkip, GenerationCaptureSkipCause, RepoBackupLimitSkip};

/// Replanning only removes repo entries (or their optional carried copies).
/// Every retry makes progress, while module-only refusals keep their original
/// diagnostic and still count as capture failures.
#[derive(Default)]
pub(crate) struct RepoBudget {
    /// Original projected object count and permission to try a last-good copy.
    pub skipped: BTreeMap<String, (u64, bool)>,
    pub changed: bool,
}

impl RepoBudget {
    /// Before capture, filetree packs and PageDb entries reserve their fully
    /// consolidated object counts. Captured counts replace those estimates as
    /// each pass completes.
    pub fn refusal(
        &mut self,
        projection: &BTreeMap<String, u64>,
        error: GenerationClosureOverCap,
    ) -> (String, String) {
        let repos = projection.iter().filter(|(id, _)| {
            id.starts_with("repo/") && self.skipped.get(*id).is_none_or(|(_, carry)| *carry)
        });
        let rank = |(a_id, a_count): &(&String, &u64), (b_id, b_count): &(&String, &u64)| {
            a_count.cmp(b_count).then_with(|| b_id.cmp(a_id))
        };
        // An optional old copy must never displace a fresh entry that fits.
        let largest = repos
            .clone()
            .filter(|(id, _)| self.skipped.contains_key(*id))
            .max_by(rank)
            .or_else(|| repos.max_by(rank));
        if let Some((id, &objects)) = largest {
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
        }
        ("generation_closure_over_cap".into(), error.to_string())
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
        let error = engram_core::staging::generation_closure_within(&projection, 110).unwrap_err();
        budget.refusal(&projection, error);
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
            budget.refusal(&projection, error);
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
        budget.refusal(&projection, error);
        assert_eq!(budget.skipped["repo/old"], (200, false));
        assert!(!budget.skipped.contains_key("repo/fresh"));
    }
}
