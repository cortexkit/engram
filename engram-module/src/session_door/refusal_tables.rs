use std::collections::BTreeSet;

use super::*;

const CONTRACT: &str = include_str!("../../../SESSION_WRITER_CONTRACT.md");

fn table_rows(title: &str) -> Vec<&'static str> {
    let (_, section) = CONTRACT
        .split_once(&format!("\n### {title}\n"))
        .unwrap_or_else(|| panic!("missing heading: {title}"));
    let mut table = section
        .lines()
        .take_while(|line| !line.starts_with('#'))
        .skip_while(|line| !line.starts_with("| "))
        .take_while(|line| line.starts_with("| "));
    assert!(table.next().is_some(), "missing table: {title}");
    assert!(table.next().is_some(), "missing separator: {title}");
    table.collect()
}

fn assert_refusal_table(title: &str, rows: &[RetentionRefusal]) {
    let expected: Vec<_> = rows
        .iter()
        .map(|row| {
            let methods = row
                .methods
                .iter()
                .map(|method| format!("`{method}`"))
                .collect::<Vec<_>>()
                .join(", ");
            format!(
                "| `{}` | {} | {} | {:?} |",
                row.code, methods, row.meaning, row.next
            )
        })
        .collect();
    assert_eq!(table_rows(title), expected, "{title}");
}

#[test]
fn stream_and_retention_refusals_match_their_tables() {
    assert_refusal_table("Stream method refusals", STREAM_REFUSALS);
    assert_refusal_table("Retention method refusals", RETENTION_REFUSALS);
    assert!(!STREAM_REFUSALS
        .iter()
        .any(|row| row.code == "cloud_backup_off"));
    assert_eq!(
        RETENTION_REFUSALS
            .iter()
            .find(|row| row.code == "cloud_backup_off")
            .map(|row| (row.methods, row.next)),
        Some((&[CHECKPOINT, TRIM][..], RefusalNext::NoOp))
    );
}

#[test]
fn cut_refusals_match_their_table_and_cover_every_cut_method() {
    assert_refusal_table("Cut method refusals", CUT_REFUSALS);
    let mut codes = BTreeSet::new();
    let mut methods = BTreeSet::new();
    for row in CUT_REFUSALS {
        assert!(
            codes.insert(row.code),
            "duplicate cut refusal: {}",
            row.code
        );
        assert!(!row.methods.is_empty() && !row.meaning.is_empty());
        methods.extend(row.methods.iter().copied());
    }
    assert_eq!(
        methods,
        METHODS
            .iter()
            .copied()
            .filter(|method| method.starts_with("cut."))
            .collect()
    );
    for method in [CUT_READ, CUT_STATUS, CUT_ABORT] {
        assert!(CUT_REFUSALS
            .iter()
            .any(|row| row.code == "not_found" && row.methods.contains(&method)));
    }
    assert!(CUT_REFUSALS
        .iter()
        .any(|row| row.code == "cut_not_published" && row.methods.contains(&CUT_READ)));
    assert!(!STREAM_REFUSALS.iter().any(|row| row.code == "not_found"));
}

#[test]
fn archive_management_refusals_match_their_table() {
    assert_refusal_table("Archive management refusals", ARCHIVE_MANAGEMENT_REFUSALS);
}

#[test]
fn cut_job_outcomes_match_their_table_and_caller_actions() {
    use engram_store::HubTakeoverFailure;

    let mut expected = BTreeSet::new();
    let mut row = |job, code, class, action| {
        assert!(
            expected.insert((job, code, class, action)),
            "duplicate outcome {job}: {code}"
        );
    };
    for code in ["cut_store_full", "hub_unavailable"] {
        row(
            "Source upload",
            code,
            "Retry",
            "Call `cut.abort`, then wait before sealing with a new cut ID.",
        );
    }
    for code in ["cut_upload_interrupted", "unavailable"] {
        row(
            "Source upload",
            code,
            "Retry",
            "Call `cut.abort`, then seal with a new cut ID.",
        );
    }
    for code in [
        "cut_range_not_local",
        "cut_history_lost",
        "cut_history_untrusted",
        "cut_digest_mismatch",
        "hub_message_too_large",
        crate::hub_cut_jobs::MOVE_TOO_LARGE,
        "hub_not_granted",
        "receiver_key_unavailable",
    ] {
        row(
            "Source upload",
            code,
            "Stop",
            "Call `cut.abort`; do not reseal.",
        );
    }
    row(
        "Source handoff",
        "unavailable",
        "Retry",
        "No action required; the job retries. Resend `cut.handoff` to retry at once.",
    );
    for code in [
        "archive_ticket_unknown",
        "cut_object_missing",
        "cut_import_conflict",
        "hub_not_granted",
        "hub_unavailable",
        "receiver_disk_full",
        "receiver_key_unavailable",
        "unavailable",
        "verify_failed",
    ] {
        let failure = HubTakeoverFailure {
            index: None,
            code: code.into(),
            detail: None,
        };
        let (class, action) = match (failure.retryable(), code) {
            (true, "receiver_disk_full") => (
                "Retry",
                "Free space on the receiver and repeat the identical `cut.takeover` request.",
            ),
            (true, _) => ("Retry", "Repeat the identical `cut.takeover` request."),
            (false, "archive_ticket_unknown") => (
                "Stop",
                "Call `cut.abort`, then obtain a new password ticket to restore with a new cut ID.",
            ),
            (false, _) => ("Stop", "Call `cut.abort` on both computers."),
        };
        row("Receiver takeover", code, class, action);
    }

    let mut documented = BTreeSet::new();
    for line in table_rows("Cut job outcomes") {
        let cells: Vec<_> = line.trim_matches('|').split('|').map(str::trim).collect();
        let [job, code, class, meaning, action] = cells.as_slice() else {
            panic!("invalid cut job outcome row: {line}");
        };
        assert!(!meaning.is_empty(), "missing meaning: {line}");
        let code = code
            .strip_prefix('`')
            .and_then(|code| code.strip_suffix('`'))
            .unwrap();
        assert!(
            documented.insert((*job, code, *class, *action)),
            "duplicate cut job outcome row: {line}"
        );
    }
    assert_eq!(documented, expected);
}
