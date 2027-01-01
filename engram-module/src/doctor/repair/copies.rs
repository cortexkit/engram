use std::{
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use cortexkit_doctor::{
    module::{CheckError, FixOutcome, FixRefusal},
    EvidenceValue, Finding, Severity,
};
use cortexkit_store::{
    repair::{delete_damaged_copy, delete_expired_damaged_copies, kept_damaged_copies, KeptCopy},
    StoreError,
};
use cortexkit_store_types::StorageDescriptor;
use engram_store::repair::notices::{self, SavedRepair};

use super::{count_evidence, evidence, failed, outcomes, risky, store};

const PREFIX: &str = "store.damaged_copy.";
const RETENTION: Duration = Duration::from_secs(30 * 24 * 60 * 60);

fn id(copy: &KeptCopy) -> String {
    format!("{PREFIX}{}", copy.name.to_ascii_lowercase())
}

pub(in crate::doctor) fn is_copy(finding: &Finding) -> bool {
    finding.id().as_str().starts_with(PREFIX)
}

pub(in crate::doctor) fn check(data: &Path, findings: &mut Vec<Finding>) -> Result<(), CheckError> {
    let descriptor = store::descriptor(data).ok_or(CheckError)?;
    let now = SystemTime::now();
    for copy in kept_damaged_copies(&descriptor).map_err(|_| CheckError)? {
        let expires = copy.made_at + RETENTION;
        if expires < now {
            continue;
        }
        let result = notices::saved_repair(data, &copy.name);
        let mut fields = result.map_or_else(Vec::new, |repair| count_evidence(repair.counts));
        fields.push(evidence("kept_bytes", EvidenceValue::Bytes(copy.bytes))?);
        let kept_at = copy
            .made_at
            .duration_since(UNIX_EPOCH)
            .map_err(|_| CheckError)?;
        fields.push(evidence(
            "kept_at_ms",
            EvidenceValue::TimestampMs(kept_at.as_millis() as u64),
        )?);
        findings.push(risky(
            &id(&copy),
            Severity::Info,
            &summary(copy.made_at, copy.bytes, result),
            fields,
            false,
            &["Delete this copy of the damaged database files. It can't be brought back."],
            60_000,
        )?);
    }
    Ok(())
}

fn summary(made: SystemTime, bytes: u64, result: Option<SavedRepair>) -> String {
    fn date(time: SystemTime, format: &str) -> String {
        chrono::DateTime::<chrono::Utc>::from(time)
            .format(format)
            .to_string()
    }
    let expires = made + RETENTION;
    let size = if bytes < 1_000_000 {
        format!("{} KB", bytes.div_ceil(1_000))
    } else if bytes < 1_000_000_000 {
        format!("{} MB", bytes.div_ceil(1_000_000))
    } else {
        format!("{:.1} GB", bytes as f64 / 1e9)
    };
    let kept = format!(
        "The damaged copy ({size}) is kept until {}.",
        date(expires, "%-d %B %Y")
    );
    let made_date = date(made, "%-d %B %Y");
    let Some(result) = result else {
        return format!("Damaged files were kept on {made_date}. {kept}");
    };
    let outcomes = outcomes(result.counts);
    let labels = [
        "fetched from the cloud",
        "compared with it",
        "sent again",
        "missing an earlier part",
    ];
    let parts: Vec<_> = outcomes
        .into_iter()
        .zip(labels)
        .filter(|((_, n), _)| *n != 0)
        .map(|((_, n), clause)| format!("{n} {clause}"))
        .collect();
    let outcome = if !result.is_anything_missing {
        "Nothing was lost.".into()
    } else if parts.is_empty() {
        "No chat was lost.".into()
    } else {
        format!("Chats: {}.", parts.join(", "))
    };
    let text = format!("Repaired on {made_date}. {outcome} {kept}");
    if text.chars().count() <= 200 {
        return text;
    }
    // Keep every outcome visible even with large counts. Do not cut a sentence.
    let labels = ["from cloud", "compared", "resent", "missing earlier part"];
    let parts: Vec<_> = outcomes
        .into_iter()
        .zip(labels)
        .filter(|((_, n), _)| *n != 0)
        .map(|((_, n), clause)| format!("{n} {clause}"))
        .collect();
    let compact = format!(
        "Repaired {}. Chats: {}. Copy ({size}) kept until {}.",
        date(made, "%F"),
        parts.join(", "),
        date(expires, "%F")
    );
    if compact.chars().count() <= 200 {
        compact
    } else {
        format!(
            "Repaired {}. See the chat counts. Copy ({size}) kept until {}.",
            date(made, "%F"),
            date(expires, "%F")
        )
    }
}

pub(in crate::doctor) fn delete(data: &Path, finding: &Finding) -> FixOutcome {
    let Some(descriptor) = store::descriptor(data) else {
        return failed("invalid_store_path");
    };
    let Ok(copies) = kept_damaged_copies(&descriptor) else {
        return failed("damaged_copy_unreadable");
    };
    let Some(copy) = copies
        .into_iter()
        .find(|copy| id(copy) == finding.id().as_str())
    else {
        return FixOutcome::refused(FixRefusal::PlanChanged);
    };
    match delete_damaged_copy(&descriptor, &copy.name) {
        Ok(true) => {
            notices::remove_saved_repair(data, &copy.name);
            FixOutcome::fixed(Vec::new()).expect("no evidence")
        }
        Ok(false) => FixOutcome::refused(FixRefusal::PlanChanged),
        Err(_) => failed("damaged_copy_not_deleted"),
    }
}

pub(crate) fn expire(
    descriptor: &StorageDescriptor,
    data: &Path,
    now: SystemTime,
) -> Result<usize, StoreError> {
    let before = kept_damaged_copies(descriptor)?;
    let deleted = delete_expired_damaged_copies(descriptor, now);
    if let Ok(after) = kept_damaged_copies(descriptor) {
        for copy in before {
            if !after.iter().any(|kept| kept.name == copy.name) {
                notices::remove_saved_repair(data, &copy.name);
            }
        }
    }
    deleted
}

#[cfg(test)]
mod tests {
    use super::*;
    use engram_store::repair::Counts;

    #[test]
    fn a_kept_copy_summary_names_the_date_size_and_every_chat_outcome_without_cutting_it() {
        let made = UNIX_EPOCH
            + Duration::from_secs(
                chrono::DateTime::parse_from_rfc3339("2027-09-30T12:00:00Z")
                    .unwrap()
                    .timestamp() as u64,
            );
        let summary = summary(
            made,
            999_000_000,
            Some(SavedRepair {
                is_anything_missing: true,
                counts: Counts {
                    only_in_cloud: 111_111,
                    compared_with_cloud: 222_222,
                    sent_again: 333_333,
                    missing_earlier_part: 444_444,
                    ..Counts::default()
                },
            }),
        );
        for expected in [
            "2027-09-30",
            "2027-10-30",
            "999 MB",
            "111111 from cloud",
            "222222 compared",
            "333333 resent",
            "444444 missing earlier part",
        ] {
            assert!(summary.contains(expected), "{summary}");
        }
        assert!(
            summary.chars().count() <= 200 && summary.ends_with('.'),
            "{summary}"
        );
    }
}
