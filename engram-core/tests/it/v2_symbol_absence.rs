use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;

fn joined(parts: &[&str]) -> String {
    parts.concat()
}

fn deleted_symbols() -> Vec<String> {
    vec![
        joined(&["Cache", "State"]),
        joined(&["Gateway", "Cache"]),
        joined(&["checkout_wide_", "gateway"]),
        joined(&["load_wide_", "state"]),
        joined(&["persist_", "state"]),
        joined(&["persist_state_", "with_meter"]),
        joined(&["sql_state::", "load"]),
        joined(&["sql_state::", "persist"]),
        joined(&["migration_", "decision"]),
        joined(&["migrate_", "v2"]),
        joined(&["migrate_v3_", "schema"]),
        joined(&["Gateway::", "load"]),
        joined(&["Gateway", "State"]),
        joined(&["PlannedPageDb", "Geometry"]),
        joined(&["select_region_", "geometry"]),
        joined(&["SelectedRegion", "Geometry"]),
        joined(&["RegionCold", "Reason"]),
        joined(&["region_bytes_", "for"]),
        joined(&["PageDbReupload", "Reason"]),
        joined(&["plan_page_db_", "geometries"]),
        joined(&["PageDbSource", "Geometry"]),
        joined(&["PAGE_DB_ITEM_", "REFERENCE_LIMIT"]),
        joined(&["capture_page_db_", "with_budget"]),
        joined(&["capture_page_db_with_", "manifest_budget"]),
        joined(&["capture_page_db_with_budget_", "policy"]),
        joined(&["region_pages_", "for"]),
        joined(&["check_page_db_run_", "budget"]),
        joined(&["Page", "Fragmentation"]),
        joined(&["PageDbCannotFit", "ManifestBudget"]),
        joined(&["seal_", "region"]),
        joined(&["MANIFEST_REFERENCE_", "BUDGET"]),
        joined(&["PAGE_DB_RUN_", "BUDGET"]),
        joined(&["plan_manifest_", "references"]),
        joined(&["ManifestReference", "Plan"]),
        joined(&["ManifestReference", "Plan", "Error"]),
        joined(&["manifest_over_", "budget"]),
        joined(&["manifestReference", "Budget"]),
        joined(&["manifest_", "references"]),
        joined(&["manifest_entry_", "references_json"]),
        joined(&["object_", "reserve"]),
        joined(&["manifest_head_", "cas"]),
        joined(&["journal_intent_", "append"]),
        joined(&["operation_credential_", "denial"]),
    ]
}

fn is_changelog_file(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.to_ascii_lowercase().contains("changelog"))
}

fn markdown_heading(line: &str) -> Option<(usize, &str)> {
    let trimmed = line.trim_start();
    let level = trimmed.bytes().take_while(|byte| *byte == b'#').count();
    (level > 0 && trimmed.as_bytes().get(level) == Some(&b' '))
        .then(|| (level, trimmed[level + 1..].trim()))
}

fn is_exempt_heading(heading: &str) -> bool {
    let heading = heading.to_ascii_lowercase();
    heading.contains("changelog") || heading.contains("deleted")
}

fn markdown_contains_unexempted_symbol(source: &str, symbol: &str) -> bool {
    let mut exempt_level = None;
    source.lines().any(|line| {
        if let Some((level, heading)) = markdown_heading(line) {
            match exempt_level {
                Some(active_level) if level > active_level => {}
                _ => exempt_level = is_exempt_heading(heading).then_some(level),
            }
        }
        exempt_level.is_none() && contains_symbol(line, symbol)
    })
}

fn is_identifier_byte(byte: u8) -> bool {
    byte == b'_' || byte.is_ascii_alphanumeric()
}

fn contains_symbol(line: &str, symbol: &str) -> bool {
    line.match_indices(symbol).any(|(start, matched)| {
        let bytes = line.as_bytes();
        let end = start + matched.len();
        let starts_at_boundary = start == 0 || !is_identifier_byte(bytes[start - 1]);
        let ends_at_boundary = end == bytes.len() || !is_identifier_byte(bytes[end]);
        starts_at_boundary && ends_at_boundary
    })
}

#[test]
fn integrated_tree_contains_no_deleted_v2_symbols() {
    let crate_root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let repository_root = crate_root
        .parent()
        .expect("engram-core has a repository parent");
    let tracked = Command::new("git")
        .args(["ls-files", "-z"])
        .current_dir(repository_root)
        .output()
        .expect("git must enumerate the integrated source tree");
    assert!(
        tracked.status.success(),
        "git ls-files failed: {}",
        String::from_utf8_lossy(&tracked.stderr)
    );

    let symbols = deleted_symbols();
    let mut violations = BTreeSet::new();
    let mut scanned = 0usize;

    for relative in tracked
        .stdout
        .split(|byte| *byte == 0)
        .filter(|path| !path.is_empty())
    {
        let relative = Path::new(std::str::from_utf8(relative).expect("tracked paths are UTF-8"));
        if relative.starts_with(".cortexkit") || is_changelog_file(relative) {
            continue;
        }

        let bytes = std::fs::read(repository_root.join(relative))
            .unwrap_or_else(|error| panic!("read {}: {error}", relative.display()));
        let Ok(source) = std::str::from_utf8(&bytes) else {
            continue;
        };
        scanned += 1;
        let markdown = relative
            .extension()
            .and_then(|extension| extension.to_str())
            == Some("md");
        for symbol in &symbols {
            let found = if markdown {
                markdown_contains_unexempted_symbol(source, symbol)
            } else {
                source.lines().any(|line| contains_symbol(line, symbol))
            };
            if found {
                violations.insert(format!("{}:{symbol}", relative.display()));
            }
        }
    }

    // A scan that read nothing (a moved root, an empty `git ls-files`) would
    // also find no violations; require the tree to be there.
    assert!(
        scanned >= 100,
        "scanned only {scanned} tracked text files; the scan cannot see the tree"
    );
    assert!(
        violations.is_empty(),
        "deleted Cloud Plane v2 symbols remain outside deletion inventories or changelog prose:\n{}",
        violations.into_iter().collect::<Vec<_>>().join("\n")
    );
}

#[test]
fn deleted_inventory_heading_exempts_its_section() {
    let symbol = joined(&["Gateway", "State"]);
    let source = format!(
        "# Design\n## What is deleted\n`{symbol}` is removed.\n### Rationale\nNo replacement.\n## Current model\nRows only.\n"
    );

    assert!(!markdown_contains_unexempted_symbol(&source, &symbol));
}

#[test]
fn ordinary_heading_does_not_exempt_a_deleted_symbol() {
    let symbol = joined(&["Gateway", "State"]);
    let source = format!("# Design\n## Current model\n`{symbol}` remains.\n");

    assert!(markdown_contains_unexempted_symbol(&source, &symbol));
}

/// The tree scan reports nothing when the tree is clean, which is also what a
/// matcher that never matches would report. Every deleted symbol must be
/// found when planted in a source line, and must not be found inside a longer
/// identifier that merely contains it.
#[test]
fn the_matcher_finds_every_planted_deleted_symbol() {
    let symbols = deleted_symbols();
    assert!(!symbols.is_empty(), "the deleted-symbol inventory is empty");
    for symbol in &symbols {
        let planted = format!("    let value = {symbol}::default();");
        assert!(
            contains_symbol(&planted, symbol),
            "a planted use of {symbol} was not found"
        );
        let longer = format!("    let value = {symbol}Replacement::default();");
        assert!(
            !contains_symbol(&longer, symbol),
            "{symbol} was found inside the longer identifier {symbol}Replacement"
        );
    }
}
