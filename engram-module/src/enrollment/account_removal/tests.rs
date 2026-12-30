use super::*;
use serde_json::json;

const HERE: Device = [1; 16];
const DESK: Device = [2; 16];
const TRAVEL: Device = [3; 16];
const FINGERPRINT: &str = "648aa5c579fb30f38af744d97d6ec840";
const REGISTRATION: &str = "01KPN6DWE00000000000000001";
const NEW: &str = "01KPN6DWE00000000000000002";
const MACHINE: &str = "33333333333333333333333333333333";

fn metadata(fingerprint: &str, enrollment_id: &str) -> ComputerMetadata {
    ComputerMetadata {
        name: "Travel computer".into(),
        machine: Some(MACHINE.into()),
        registration: Registration::from_parts(fingerprint, enrollment_id),
    }
}

fn account(removed: Value, computers: Value) -> ComputerList {
    serde_json::from_value(json!({
        "self":{"machine_id":MACHINE,"fingerprint":"here-fingerprint"},
        "computers":computers, "removed":removed,
    }))
    .unwrap()
}

fn removal(fingerprint: &str, enrollment_id: &str) -> Value {
    json!({"fingerprint":fingerprint,"enrollment_id":enrollment_id,"machine_id":MACHINE})
}

fn select(
    metadata: &BTreeMap<Device, ComputerMetadata>,
    first: &BTreeMap<Device, [u8; 32]>,
    account: &ComputerList,
) -> Match {
    let own_registration = account.self_registration();
    let Some((digest, registration)) = reported_removals(account, own_registration.as_ref())
        .and_then(|registrations| registrations.into_iter().next())
    else {
        return Match::None;
    };
    BackupMembers {
        own: HERE,
        own_old: None,
        own_registration,
        devices: &[HERE, DESK, TRAVEL],
        metadata,
        first,
    }
    .decide(digest, &registration)
}

#[test]
fn both_registration_members_must_match_without_a_machine_id_fallback() {
    let matched = || removal(FINGERPRINT, REGISTRATION);
    let first = BTreeMap::new();
    let records = BTreeMap::from([(TRAVEL, metadata(FINGERPRINT, REGISTRATION))]);
    for row in [
        removal(FINGERPRINT, NEW),
        removal("other-fingerprint", REGISTRATION),
        json!({"fingerprint": FINGERPRINT, "machine_id": MACHINE}),
        json!({"enrollment_id": REGISTRATION, "machine_id": MACHINE}),
    ] {
        assert_eq!(
            select(&records, &first, &account(json!([row]), json!([]))),
            Match::None
        );
    }
    let absent = BTreeMap::from([(TRAVEL, metadata(FINGERPRINT, ""))]);
    let removed = account(json!([matched()]), json!([]));
    assert_eq!(select(&absent, &first, &removed), Match::None);
    assert_eq!(select(&records, &first, &removed), Match::Other(TRAVEL));
}

#[test]
fn a_same_account_registration_with_a_new_id_stops_an_older_removal() {
    let records = BTreeMap::from([(TRAVEL, metadata(FINGERPRINT, REGISTRATION))]);
    let removed = json!([removal(FINGERPRINT, REGISTRATION)]);
    let computers = json!([{"fingerprint":FINGERPRINT,"machine_id":MACHINE,"same_account":true,"enrollment_id":NEW}]);
    assert_eq!(
        select(&records, &BTreeMap::new(), &account(removed, computers)),
        Match::None
    );
}

#[test]
fn a_computer_never_selects_itself_even_without_the_self_flag() {
    let records = BTreeMap::from([(HERE, metadata(FINGERPRINT, REGISTRATION))]);
    let row = removal(FINGERPRINT, REGISTRATION);
    assert_eq!(
        select(
            &records,
            &BTreeMap::new(),
            &account(json!([row]), json!([]))
        ),
        Match::None
    );
    let records = BTreeMap::from([(TRAVEL, metadata(FINGERPRINT, REGISTRATION))]);
    let mut row = removal(FINGERPRINT, REGISTRATION);
    row["self"] = json!(true);
    assert_eq!(
        select(
            &records,
            &BTreeMap::new(),
            &account(json!([row]), json!([]))
        ),
        Match::None
    );
}

#[test]
fn signing_out_or_disappearing_is_not_a_removal() {
    let records = BTreeMap::from([(TRAVEL, metadata(FINGERPRINT, REGISTRATION))]);
    for computers in [
        json!([]),
        json!([{"machine_id":MACHINE,"fingerprint":FINGERPRINT,"connected":false}]),
    ] {
        assert_eq!(
            select(&records, &BTreeMap::new(), &account(json!([]), computers)),
            Match::None
        );
    }
    let legacy = account(Value::Null, json!([]));
    assert_eq!(select(&records, &BTreeMap::new(), &legacy), Match::None);
}

#[test]
fn two_records_for_a_registration_are_ambiguous_even_if_one_is_kept() {
    let records = BTreeMap::from([(DESK, metadata(FINGERPRINT, REGISTRATION))]);
    let first = BTreeMap::from([(
        TRAVEL,
        fingerprint_of_registration(&Registration::from_parts(FINGERPRINT, REGISTRATION).unwrap()),
    )]);
    let removed = account(json!([removal(FINGERPRINT, REGISTRATION)]), json!([]));
    assert_eq!(select(&records, &first, &removed), Match::Ambiguous);
    let both = BTreeMap::from([
        (DESK, metadata(FINGERPRINT, REGISTRATION)),
        (TRAVEL, metadata(FINGERPRINT, REGISTRATION)),
    ]);
    assert_eq!(select(&both, &BTreeMap::new(), &removed), Match::Ambiguous);
}
