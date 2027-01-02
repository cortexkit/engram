use cortexkit_causes::{Cause, CauseList, Started, Value};
use engram_module::causes::{entry, registry_bytes, Observations, OuterCode};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

const RETIRED: [&str; 7] = [
    "archive_ticket_unknown",
    "backup_retired_list_unavailable",
    "capture_halted",
    "job_cancelled",
    "restore_database_check_problem",
    "restore_origin_unknown",
    "restore_prepared_expectation_missing",
];
const TLS_ALIASES: &[&str] = &[
    "cloud_proxy_unreachable",
    "cloud_proxy_refused",
    "cloud_proxy_sign_in",
    "cloud_certificate_date",
    "cloud_certificate_unverified",
];

#[test]
fn registry_has_the_pinned_bytes_and_a_sorted_unique_shared_schema() {
    let bytes = registry_bytes().unwrap();
    assert_eq!(
        format!("{:x}", Sha256::digest(bytes)),
        "9250efab64b6814e8c21d8b333f6e44e8ab594a3af40a1d19f110fbde2306f3d"
    );
    let list = CauseList::parse(bytes).unwrap();
    assert_eq!(list.schema, "cortexkit.causes/v1");
    assert_eq!(list.owner, "engram");
    assert!(list.phrases.is_empty());
    assert_eq!(list.causes.len(), 102);
    assert_eq!(list.causes.iter().filter(|def| !def.retired).count(), 95);
    assert!(list
        .causes
        .windows(2)
        .all(|pair| pair[0].code < pair[1].code));
    assert_eq!(
        list.causes
            .iter()
            .filter(|def| def.retired)
            .map(|def| def.code.as_str())
            .collect::<Vec<_>>(),
        RETIRED
    );
    assert!(list
        .causes
        .iter()
        .all(|def| !TLS_ALIASES.contains(&def.code.as_str())));
}

#[test]
fn registry_only_constructs_active_engram_codes() {
    for code in RETIRED
        .into_iter()
        .chain(["unlisted_code"])
        .chain(TLS_ALIASES.iter().copied())
    {
        assert!(entry(Some(code), None, Observations::default(), None).is_none());
        assert!(entry(
            None,
            Some(OuterCode::Classified(code)),
            Observations::default(),
            None
        )
        .is_none());
    }
    assert!(entry(None, None, Observations::default(), None).is_none());
    let list = CauseList::parse(registry_bytes().unwrap()).unwrap();
    for def in list.causes.iter().filter(|def| !def.retired) {
        let code = def.code.as_str();
        let (specific, outer) = if code == "restored_database_damaged" {
            (Some("restored_database_damaged"), None)
        } else {
            (None, Some(OuterCode::Classified(code)))
        };
        let cause = entry(specific, outer, Observations::default(), None)
            .unwrap_or_else(|| panic!("no entry for active definition {code}"));
        cause.check().unwrap();
        list.allows(&cause).unwrap();
        assert!(cause.module.is_none());
        assert_eq!(cause.code, code);
        assert_eq!(cause.group, def.group);
    }
}

#[test]
fn reachability_account_has_exactly_the_active_codes() {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Reachability {
        condition: String,
        sent_at: String,
        evidence: String,
    }

    let account: BTreeMap<String, Reachability> =
        serde_json::from_str(include_str!("../causes-reachability.json")).unwrap();
    let registry = CauseList::parse(registry_bytes().unwrap()).unwrap();
    let active: BTreeSet<_> = registry
        .causes
        .iter()
        .filter(|definition| !definition.retired)
        .map(|definition| definition.code.as_str())
        .collect();
    assert_eq!(
        account.keys().map(String::as_str).collect::<BTreeSet<_>>(),
        active
    );
    for (code, row) in account {
        for field in [row.condition, row.sent_at, row.evidence] {
            assert!(
                !field.trim().is_empty(),
                "incomplete reachability row: {code}"
            );
        }
    }
}

#[test]
fn registry_does_not_promote_inbound_outer_codes() {
    // The local clock classification is distinct from a TLS certificate fault
    // and from an inbound claim that this computer's clock is wrong.
    for code in ["invalid_request", "clock_wrong"] {
        let inbound = json!({"code": code});
        let same_text = inbound["code"].as_str().unwrap();
        assert_eq!(
            entry(
                None,
                Some(OuterCode::Classified(code)),
                Observations::default(),
                None
            )
            .unwrap()
            .code,
            same_text
        );
        assert!(entry(
            None,
            Some(OuterCode::UnvalidatedInbound(same_text)),
            Observations::default(),
            None
        )
        .is_none());
    }
}

#[test]
fn registry_prefers_the_specific_condition_over_the_outer_code() {
    let stepped_aside = Some(OuterCode::Classified("upload_stepped_aside"));
    assert_eq!(
        entry(
            Some("upload_yielded"),
            stepped_aside,
            Observations::default(),
            Some(Started::UNKNOWN.into())
        )
        .unwrap()
        .to_json_value(),
        json!({"code": "upload_yielded", "group": "wait", "started": "unknown"})
    );
    assert_eq!(
        entry(
            Some("unlisted_code"),
            stepped_aside,
            Observations::default(),
            None
        )
        .unwrap()
        .code,
        "upload_stepped_aside"
    );

    let damaged = Some(OuterCode::Classified("restored_database_damaged"));
    assert!(entry(None, damaged, Observations::default(), None).is_none());
    assert_eq!(
        entry(
            Some("restored_database_damaged"),
            damaged,
            Observations::default(),
            None
        )
        .unwrap()
        .code,
        "restored_database_damaged"
    );
}

#[test]
fn registry_only_sends_the_typed_values_declared_for_each_code() {
    let observations = Observations {
        waiting: Some(5),
        capture_failure_count: Some(3),
        streak_started_at: Some(1_730_000_001),
        last_publish_unix: Some(1_730_000_002),
        free: Some(4_096),
        needed: Some(65_536),
        maximum: Some(100_000_000_000),
        module: Some("owner-1"),
        computer_name: Some("The home computer"),
    };
    let list = CauseList::parse(registry_bytes().unwrap()).unwrap();
    for (code, values) in [
        ("capture_waiting_for_uploads", json!({"waiting": 5})),
        (
            "capture_repeated_failures",
            json!({"failures": 3, "first_failure": 1_730_000_001_000u64}),
        ),
        (
            "publish_stale",
            json!({"last_upload": 1_730_000_002_000u64}),
        ),
        (
            "not_enough_disk_space",
            json!({"free": 4_096, "needed": 65_536}),
        ),
        (
            "quota_above_account_limit",
            json!({"maximum": 100_000_000_000u64}),
        ),
        (
            "key_change_needs_person",
            json!({"computer_name": "The home computer"}),
        ),
        (
            "restored_database_damaged",
            json!({"module": {"id": "owner-1"}}),
        ),
        (
            "restore_database_damaged_as_is",
            json!({"module": {"id": "owner-1"}}),
        ),
        (
            "restore_database_unchecked",
            json!({"module": {"id": "owner-1"}}),
        ),
        (
            "restore_database_unchecked_as_is",
            json!({"module": {"id": "owner-1"}}),
        ),
    ] {
        let cause = entry(Some(code), None, observations, None).unwrap();
        cause.check().unwrap();
        list.allows(&cause).unwrap();
        let wire = cause.to_json_value();
        assert_eq!(wire["values"], values, "{code}");
        assert!(wire.get("module").is_none());
        assert!(wire.get("started").is_none());
    }
    let cause = entry(Some("busy"), None, observations, None).unwrap();
    assert!(cause.to_json_value().get("values").is_none());
}

#[test]
fn registry_keeps_the_cause_when_optional_values_are_missing_or_out_of_bounds() {
    fn failures(observations: Observations<'_>) -> serde_json::Value {
        entry(Some("capture_repeated_failures"), None, observations, None)
            .unwrap()
            .to_json_value()
    }
    for streak_started_at in [None, Some(u64::MAX), Some(9_007_199_254_741)] {
        let cause = failures(Observations {
            capture_failure_count: Some(7),
            streak_started_at,
            ..Observations::default()
        });
        assert_eq!(cause["values"], json!({"failures": 7}));
    }
    let cause = failures(Observations {
        capture_failure_count: Some(9_007_199_254_740_992),
        streak_started_at: Some(42),
        ..Observations::default()
    });
    assert_eq!(cause["values"], json!({"first_failure": 42_000}));
    assert!(failures(Observations::default()).get("values").is_none());
}

#[test]
fn registry_omits_unsafe_names_and_module_ids() {
    let list = CauseList::parse(registry_bytes().unwrap()).unwrap();
    let code = "key_change_needs_person";
    let base = entry(Some(code), None, Observations::default(), None).unwrap();
    for name in ["home/desktop", r"home\desktop"] {
        let shared =
            Cause::new(code, base.group.clone()).with_value("computer_name", Value::name(name));
        shared.check().unwrap();
        list.allows(&shared).unwrap();
        let observations = Observations {
            computer_name: Some(name),
            ..Observations::default()
        };
        assert_eq!(
            entry(Some(code), None, observations, None),
            Some(base.clone())
        );
    }
    let observations = Observations {
        computer_name: Some("name\nwith control"),
        ..Observations::default()
    };
    assert_eq!(entry(Some(code), None, observations, None), Some(base));

    let code = "restore_database_damaged_as_is";
    let too_long = "a".repeat(65);
    for module in ["", "UPPER", "nested/module", "two_words", &too_long] {
        let observations = Observations {
            module: Some(module),
            ..Observations::default()
        };
        let cause = entry(Some(code), None, observations, None).unwrap();
        assert_eq!(cause.code, code);
        assert!(cause.to_json_value().get("values").is_none());
    }
}
