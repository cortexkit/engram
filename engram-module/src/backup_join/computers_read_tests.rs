use super::*;

#[test]
fn reads_published_engram_computers_read_v19_vectors() {
    let vectors: Value = serde_json::from_str(include_str!(
        "../../tests/vectors/callosum-computers-read-v1.9/cases.json"
    ))
    .unwrap();
    let mut read = 0;
    for case in vectors["cases"].as_array().unwrap() {
        if case["caller"] != "reserved:engram" {
            continue;
        }
        assert_eq!(case["request"]["method"], "callosum.computers_read");
        let name = case["name"].as_str().unwrap();
        let list = read_computers(case["reply"].clone()).unwrap();
        assert!(list.removed.is_some(), "{name}");
        let own = list.self_registration();
        let own_id = own.as_ref().map(|row| row.enrollment_id.as_str());
        assert_eq!(
            own_id,
            match name {
                "engram_own_enrollment" => Some("01KPN6DWE00000000000000001"),
                "engram_own_rejoined_same_key" => Some("01KPN6DWE00000000000000002"),
                _ => None,
            },
            "{name}"
        );
        match name {
            "engram_account" => {
                assert!(list.computers[0].eligible());
                assert!(!list.computers[1].eligible());
            }
            "engram_pair_again" => {
                assert!(!list.computers.iter().any(ListedComputer::eligible));
                assert!(!list.computers.iter().any(ListedComputer::pairing_unknown));
            }
            "engram_pair_again_only_after_the_return" => {
                assert!(!list.computers[0].eligible());
                assert!(list.computers[1].eligible());
            }
            "engram_connected_after_the_return" => {
                assert!(list.computers.iter().all(ListedComputer::eligible));
            }
            "engram_removed" | "engram_removed_and_unpaired" => {
                let removed = &list.removed.unwrap()[0];
                let removed = removed.registration().unwrap();
                assert_eq!(removed.enrollment_id, "synthetic-enrollment");
                assert_eq!(removed.fingerprint, "648aa5c579fb30f38af744d97d6ec840");
            }
            "engram_legacy_removal_without_enrollment" | "live-self-opted-in" => {
                assert!(list.removed.unwrap()[0].registration().is_none());
            }
            "engram_removal_after_same_key_rejoins" | "engram_own_signed_out" => {
                assert!(list.removed.unwrap().is_empty());
            }
            _ => {}
        }
        read += 1;
    }
    assert!(read >= 23);
}

#[tokio::test(start_paused = true)]
async fn older_connected_devices_refusal_and_timeout_offer_no_removal_evidence() {
    let older = read_computers(json!({
        "self":{"machine_id":"11111111111111111111111111111111","fingerprint":"old-key"},
        "computers":[],
    }))
    .unwrap();
    assert!(older.removed.is_none());
    assert!(older.self_registration().is_none());
    assert!(
        account_computers_with(async { Err(("fed_not_authorized".into(), "refused".into())) })
            .await
            .is_none()
    );
    assert!(account_computers_with(std::future::pending())
        .await
        .is_none());
}
