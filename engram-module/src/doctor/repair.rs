use std::{
    fs, io,
    io::{Read, Write},
    path::Path,
};

use cortexkit_doctor::{
    module::{CheckError, FixOutcome, FixRefusal},
    Evidence, EvidenceValue, Finding, PathCategory, Severity,
};
use cortexkit_store::{
    repair::{acknowledge_repair, refusal, RepairPhase, RepairStep},
    StoreError,
};
use engram_store::repair::{
    notices::{self, SavedRepair},
    repair_store, Circumstances, Counts, StoreRepair, NEWER_DATABASE,
};

use super::{evidence, failed, path_evidence, report, risky, store, summaries};

pub(super) mod copies;
pub(crate) use copies::expire;

pub(super) const CORRUPT: &str = "store.corrupt";
const STEPS: &[&str] = &[
    "Backing up pauses for a few minutes",
    "The database is built anew from what can still be read",
    "A chat can lose an earlier part here if this computer had the only copy",
    "The damaged database is kept for 30 days",
];
const DAMAGE_NOTE: &str = "store-damage.json";
const NOT_POSSIBLE: &str = "This can't be repaired without a loss that nobody can judge. Nothing was changed. Write to help@cortexkit.io.";
const NEWER: &str = "This database is from a newer version of Backup and Restore. Update CortexKit and try again. Nothing was changed.";

#[derive(Clone, Copy, Debug, serde::Serialize, serde::Deserialize)]
enum End {
    StateUnreadable,
    NoteUnreadable,
    NotPossible,
    Newer { schema_head: u64 },
    NoSpace { needed_bytes: u64, free_bytes: u64 },
}

#[derive(Clone, Copy, Debug, serde::Serialize, serde::Deserialize)]
struct DamageNote {
    noticed_at_ms: u64,
    last_end: Option<End>,
}

impl End {
    fn code(self) -> &'static str {
        match self {
            Self::StateUnreadable => "repair_state_unreadable",
            Self::NoteUnreadable => "repair_note_unreadable",
            Self::NotPossible => "repair_not_possible",
            Self::Newer { .. } => "repair_newer_database",
            Self::NoSpace { .. } => "repair_no_space",
        }
    }

    fn sentence(self) -> String {
        match self {
            Self::StateUnreadable => "The setup file can't be read. The repair did not start. Nothing was changed.".into(),
            Self::NoteUnreadable => "The note about the newest uploaded backup can't be read. The repair did not start. Nothing was changed.".into(),
            Self::NotPossible => NOT_POSSIBLE.into(),
            Self::Newer { .. } => NEWER.into(),
            Self::NoSpace { needed_bytes, free_bytes } => format!(
                "There isn't enough free space: the repair needs {:.3} GB, and {:.3} GB are free. Nothing was changed.",
                needed_bytes as f64 / 1e9,
                free_bytes as f64 / 1e9,
            ),
        }
    }

    fn evidence(self) -> Vec<Evidence> {
        match self {
            Self::NoSpace {
                needed_bytes,
                free_bytes,
            } => [
                ("needed_bytes", EvidenceValue::Bytes(needed_bytes)),
                ("free_bytes", EvidenceValue::Bytes(free_bytes)),
            ]
            .into_iter()
            .filter_map(|(name, value)| evidence(name, value).ok())
            .collect(),
            _ => Vec::new(),
        }
    }

    fn finish(self, data: &Path) -> FixOutcome {
        say(&self.sentence());
        if write_note(data, Some(self)).is_err() {
            say("The repair result couldn't be saved for the next check.");
        }
        FixOutcome::failed(self.code(), self.evidence()).expect("fixed repair result code")
    }
}

fn note(data: &Path) -> Option<DamageNote> {
    let mut bytes = Vec::new();
    super::disk::open(&data.join(DAMAGE_NOTE))
        .ok()??
        .take(4096)
        .read_to_end(&mut bytes)
        .ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn write_note(data: &Path, last_end: Option<End>) -> io::Result<()> {
    let noted = note(data);
    let damage = DamageNote {
        noticed_at_ms: noted.map_or_else(
            || (crate::unix_now_secs().max(0) as u64).saturating_mul(1000),
            |note| note.noticed_at_ms,
        ),
        last_end,
    };
    let bytes = serde_json::to_vec(&damage)?;
    let temp = data.join("store-damage.json.tmp");
    match fs::remove_file(&temp) {
        Ok(()) => (),
        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
        Err(error) => return Err(error),
    }
    engram_core::durability::replace(&temp, &data.join(DAMAGE_NOTE), |file| {
        file.write_all(&bytes)
    })
}

pub(crate) fn notice_damage(data: &Path) {
    if note(data).is_none() && write_note(data, None).is_err() {
        tracing::warn!("could not note the damage to the local database");
    }
}

pub(crate) fn clear_damage_note(data: &Path) {
    let _ = fs::remove_file(data.join(DAMAGE_NOTE));
}

pub(crate) fn has_damage_note(data: &Path) -> bool {
    note(data).is_some()
}

pub(super) fn finding(
    data: &Path,
    path: &Path,
    bytes: u64,
    eligible: bool,
) -> Result<Finding, CheckError> {
    let note = note(data);
    let last = note.and_then(|note| note.last_end).filter(|end| {
        // After an update the newer program can make its own decision.
        !matches!(end, End::Newer { schema_head } if engram_store::EngramStore::binary_schema_head() > *schema_head)
    });
    let mut fields = vec![path_evidence("store_file", PathCategory::Data, path)?];
    if let Some(note) = note {
        fields.push(evidence(
            "noticed_at_ms",
            EvidenceValue::TimestampMs(note.noticed_at_ms),
        )?);
    }
    let summary = last.map_or_else(
        || {
            if eligible {
                "Backup and Restore's database is damaged. It can be repaired.".into()
            } else {
                summaries::STORE_CORRUPT.to_owned()
            }
        },
        End::sentence,
    );
    if let Some(last) = last {
        fields.extend(last.evidence());
    }
    if !eligible || matches!(last, Some(End::Newer { .. })) {
        return report(CORRUPT, Severity::Error, &summary, fields);
    }
    // The rebuild reads, writes and checks the database several times. Allow
    // two minutes per GB on top of setup time, up to the doctor's limit.
    let timeout = 90_000 + bytes.div_ceil(1_000_000_000).min(5) * 120_000;
    risky(
        CORRUPT,
        Severity::Error,
        &summary,
        fields,
        true,
        STEPS,
        timeout.min(600_000),
    )
}

pub(super) fn say(sentence: &str) {
    // The doctor owns stdout for its single JSON result. Stderr is useful to
    // a direct caller but can be closed or discarded by the caller of the fix.
    let _ = writeln!(io::stderr().lock(), "{sentence}");
}

pub(super) fn apply(data: &Path) -> FixOutcome {
    let Some(descriptor) = store::descriptor(data) else {
        return failed("invalid_store_path");
    };
    let Ok(enrolled) = crate::keystore::KeystoreFile::repair_enrollment(data) else {
        return End::StateUnreadable.finish(data);
    };
    let Ok(newest_backup) = crate::publication::newest_backup::for_repair(data) else {
        return End::NoteUnreadable.finish(data);
    };
    let result = repair_store(
        &descriptor,
        Circumstances {
            enrolled,
            newest_backup,
        },
        &mut progress(),
    );
    match result {
        Ok(StoreRepair::NotDamaged) => {
            clear_damage_note(data);
            say("The database isn't damaged.");
            FixOutcome::fixed(Vec::new()).expect("no evidence")
        }
        Ok(StoreRepair::Repaired {
            counts,
            is_anything_missing,
            kept_copy,
        }) => {
            clear_damage_note(data);
            let saved = SavedRepair {
                counts,
                is_anything_missing,
            };
            say(&repair_sentence(saved));
            if notices::save_repair(data, &kept_copy, saved).is_err()
                || acknowledge_repair(&descriptor, &kept_copy).is_err()
            {
                say(
                    "The repair report will be read again the next time Backup and Restore starts.",
                );
            }
            FixOutcome::fixed(count_evidence(counts)).expect("the count evidence is validated")
        }
        Ok(StoreRepair::Ended(end)) if end.code == refusal::FILES_IN_USE => {
            // The repair library uses one refusal for both the module lease
            // and other SQLite connections. Ask the lease to distinguish them.
            let running = FixOutcome::refused(FixRefusal::ModuleRunning);
            if matches!(store::lease(data), Err(outcome) if outcome == running) {
                say("Backup and Restore is running. Stop it before repairing its database.");
                running
            } else {
                say("The database files are in use. Close any program that has them open, then try again.");
                FixOutcome::refused(FixRefusal::FilesInUse)
            }
        }
        Ok(StoreRepair::Ended(end)) if end.code == NEWER_DATABASE => End::Newer {
            schema_head: engram_store::EngramStore::binary_schema_head(),
        }
        .finish(data),
        Ok(StoreRepair::Ended(_)) => End::NotPossible.finish(data),
        Ok(StoreRepair::NoSpace {
            needed_bytes,
            free_bytes,
        }) => End::NoSpace {
            needed_bytes,
            free_bytes,
        }
        .finish(data),
        Err(StoreError::Lease(cortexkit_lease::LeaseError::Held { .. })) => {
            say("Backup and Restore is running. Stop it before repairing its database.");
            FixOutcome::refused(FixRefusal::ModuleRunning)
        }
        Err(_) => {
            say("The repair could not finish. Try it again, or write to help@cortexkit.io.");
            failed("repair_failed")
        }
    }
}

#[cfg(test)]
pub(crate) fn apply_for_test(data: &Path) -> FixOutcome {
    apply(data)
}

fn progress() -> impl FnMut(RepairStep) {
    let mut last_phase = None;
    move |step| {
        if last_phase.replace(step.phase) != Some(step.phase) {
            say(match step.phase {
                RepairPhase::Copying => "Copying the damaged database.",
                RepairPhase::Checking => "Checking which parts can still be read.",
                RepairPhase::Reading => "Reading into the new database.",
                RepairPhase::Indexing => "Building and comparing indexes.",
                RepairPhase::Settling => "Checking what is missing.",
                RepairPhase::Verifying => "Checking the new database.",
                RepairPhase::Exchanging => "Putting the new database in place.",
                _ => "Repairing the database.",
            });
        }
    }
}

fn outcomes(counts: Counts) -> [(&'static str, u64); 4] {
    [
        ("only_in_cloud", counts.only_in_cloud),
        ("compared_with_cloud", counts.compared_with_cloud),
        ("sent_again", counts.sent_again),
        ("missing_earlier_part", counts.missing_earlier_part),
    ]
}

fn count_evidence(counts: Counts) -> Vec<Evidence> {
    outcomes(counts)
        .into_iter()
        .filter(|(_, n)| *n != 0)
        .filter_map(|(name, n)| evidence(name, EvidenceValue::Count(n)).ok())
        .collect()
}

fn repair_sentence(repair: SavedRepair) -> String {
    if !repair.is_anything_missing {
        return "Repaired. Nothing was lost.".into();
    }
    let mut lines = vec!["Repaired.".to_owned()];
    let endings = [
        (
            "fetched again from the cloud backup.",
            "fetched again from the cloud backup.",
        ),
        (
            "compared with its copy in the cloud backup before it goes on.",
            "compared with their copy in the cloud backup before they go on.",
        ),
        (
            "sent again from where the damage begins, by the part that keeps it.",
            "sent again from where the damage begins, by the part that keeps them.",
        ),
        (
            "missing an earlier part here.",
            "missing an earlier part here.",
        ),
    ];
    for ((_, n), (singular, plural)) in outcomes(repair.counts).into_iter().zip(endings) {
        match n {
            0 => (),
            1 => lines.push(format!("1 chat is {singular}")),
            n => lines.push(format!("{n} chats are {plural}")),
        }
    }
    if lines.len() == 1 {
        lines.push("No chat was lost.".into());
    }
    lines.join(" ")
}

#[cfg(test)]
mod tests;
