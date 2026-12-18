//! The public documentation page gives every setting its own `###` heading
//! under "Settings". The documentation site links to a setting by an anchor
//! derived from its JSON pointer, so a setting without a heading has nowhere
//! to link, and a heading for a removed or renamed setting links to nothing.

use std::collections::BTreeSet;

use serde_json::Value;

/// Tracked at the repository root. Reading it at compile time makes cargo
/// rebuild this test whenever the page changes.
const PAGE: &str = include_str!("../../../docs/module/engram.md");

/// The site's anchor rule: the setting's JSON pointer with every array index
/// and map key dropped. Array items and map values therefore share their
/// parent's anchor, and only named object properties add a segment.
fn anchors(schema: &Value, pointer: &str, found: &mut BTreeSet<String>) {
    if let Some(properties) = schema.get("properties").and_then(Value::as_object) {
        for (name, child) in properties {
            let child_pointer = format!("{pointer}/{name}");
            found.insert(child_pointer.clone());
            anchors(child, &child_pointer, found);
        }
    }
    if let Some(items) = schema.get("items") {
        anchors(items, pointer, found);
    }
    for map_values in ["additionalProperties", "unevaluatedProperties"] {
        if let Some(values) = schema.get(map_values).filter(|value| value.is_object()) {
            anchors(values, pointer, found);
        }
    }
    if let Some(patterns) = schema.get("patternProperties").and_then(Value::as_object) {
        for values in patterns.values() {
            anchors(values, pointer, found);
        }
    }
}

/// The text of every `###` heading in the page's "Settings" section.
fn settings_headings(page: &str) -> Vec<&str> {
    let mut in_settings = false;
    let mut headings = Vec::new();
    for line in page.lines() {
        if let Some(title) = line.strip_prefix("## ") {
            in_settings = title.trim() == "Settings";
        } else if in_settings {
            if let Some(title) = line.strip_prefix("### ") {
                headings.push(title.trim());
            }
        }
    }
    headings
}

/// The setting a heading names: its text must be exactly one code span.
fn named_setting(heading: &str) -> Option<&str> {
    heading
        .strip_prefix('`')?
        .strip_suffix('`')
        .filter(|key| !key.contains('`'))
}

#[test]
fn documentation_page_has_one_heading_per_setting() {
    let mut expected = BTreeSet::new();
    anchors(&super::schema_json(), "", &mut expected);
    assert!(
        expected.contains("/backupHour"),
        "the anchor walk must find the top-level settings"
    );

    let headings = settings_headings(PAGE);
    assert!(
        !headings.is_empty(),
        "docs/module/engram.md must have a \"## Settings\" section with ### headings"
    );
    let mut documented = BTreeSet::new();
    for heading in &headings {
        let key = named_setting(heading).unwrap_or_else(|| {
            panic!("settings heading {heading:?} must be one code span naming a setting")
        });
        assert!(
            expected.contains(key),
            "settings heading {heading:?} names no setting in schema.json; settings are {expected:?}"
        );
        documented.insert(key.to_owned());
    }
    let missing: Vec<_> = expected.difference(&documented).collect();
    assert!(
        missing.is_empty(),
        "docs/module/engram.md has no ### heading for these settings: {missing:?}"
    );
}

#[test]
fn anchor_rule_drops_array_indexes_and_map_keys() {
    let schema = serde_json::json!({
        "properties": {
            "list": {"type": "array", "items": {"properties": {"name": {}}}},
            "map": {"type": "object", "additionalProperties": {"properties": {"value": {}}}}
        }
    });
    let mut found = BTreeSet::new();
    anchors(&schema, "", &mut found);
    assert_eq!(
        found.into_iter().collect::<Vec<_>>(),
        ["/list", "/list/name", "/map", "/map/value"],
        "array items and map values must share their parent's anchor"
    );
}

#[test]
fn only_settings_section_headings_are_checked() {
    let page =
        "## Features\n### `/elsewhere`\n## Settings\n### `/a`\n### Plain\n## Commands\n### `/b`\n";
    assert_eq!(settings_headings(page), ["`/a`", "Plain"]);
    assert_eq!(named_setting("`/a`"), Some("/a"));
    assert_eq!(named_setting("Plain"), None);
    assert_eq!(named_setting("`/a` and `/b`"), None);
}
