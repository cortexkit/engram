//! A computer that nobody compared codes with here, because another of the
//! person's computers introduced it.

use super::*;

const LAPTOP: &str = "33333333333333333333333333333333";

fn inventory(case: &str) -> Value {
    let upstream: Value = serde_json::from_str(include_str!(
        "../../../../tests/fixtures/backup-join-upstream/callosum-computers-read-v1.4-engram.json"
    ))
    .unwrap();
    upstream["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|recorded| recorded["name"] == case)
        .unwrap()["reply"]
        .clone()
}

fn fixture(case: &str) -> Fixture {
    let f = Fixture::new();
    *f.double.roster.lock().unwrap() = inventory(case);
    f
}

/// Change the row of the computer that asks.
fn change(f: &Fixture, change: impl FnOnce(&mut Value)) {
    let mut roster = f.double.roster.lock().unwrap();
    let row = roster["computers"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|row| row["machine_id"] == LAPTOP)
        .unwrap();
    change(row);
}

async fn send(f: &Fixture, method: &str, params: Value) -> Answer {
    let computer = Computer {
        id: LAPTOP.into(),
        fingerprint: "648aa5c579fb30f38af744d97d6ec840".into(),
    };
    f.incoming().dispatch(computer, method, params).await
}

async fn ask(f: &Fixture) -> Answer {
    let params = json!({"request": "r", "requestBlob": request(ACCOUNT)});
    send(f, REQUEST, params).await
}

fn filed(f: &Fixture) -> Vec<Value> {
    f.double.cards.lock().unwrap().filed.clone()
}

fn say_yes(f: &Fixture) {
    f.double
        .cards
        .lock()
        .unwrap()
        .answer("allow", Some("verified"), None);
}

/// From the person's yes to the sealed answer.
async fn join_after_yes(f: &Fixture) -> Value {
    f.tick().await;
    let status = json!({"request": "r"});
    let approved = send(f, STATUS, status.clone()).await.unwrap();
    assert_eq!(approved, json!({"state": "approved"}));
    f.tick().await;
    send(f, STATUS, status).await.unwrap()
}

#[tokio::test]
async fn introduced_computer_joins_after_a_yes_on_a_card_that_names_the_introducer() {
    for (case, introducer) in [
        ("engram_introduced", "computer 02"),
        ("engram_introducer_gone", "computer 02"),
        (
            "engram_introducer_without_name",
            "Another of your computers",
        ),
    ] {
        let f = fixture(case);
        let status = send(&f, STATUS, json!({})).await.unwrap();
        assert_eq!(status, json!({"inBackup": true}), "{case}");
        assert_eq!(ask(&f).await.unwrap()["state"], "waiting_for_person");
        let mut card = filed(&f).remove(0);
        assert_eq!(
            card["facts"].as_array_mut().unwrap().remove(1),
            json!({"label": "Paired through", "value": introducer}),
            "{case}"
        );
        // The rest is the card of a computer that was paired here.
        let ordinary = fixture("engram_paired_by_code_afterwards");
        ask(&ordinary).await.unwrap();
        assert_eq!(filed(&ordinary), [card], "{case}");

        f.tick().await;
        assert_eq!(f.double.challenges.load(SeqCst), 0, "nothing before a yes");
        say_yes(&f);
        assert_eq!(join_after_yes(&f).await["approveBlob"], "sealed", "{case}");
    }
}

#[tokio::test]
async fn introduced_computer_joins_even_if_its_pairing_changed_after_the_card() {
    for later in ["engram_introducer_gone", "engram_paired_by_code_afterwards"] {
        let f = fixture("engram_introduced");
        ask(&f).await.unwrap();
        *f.double.roster.lock().unwrap() = inventory(later);
        say_yes(&f);
        assert_eq!(join_after_yes(&f).await["approveBlob"], "sealed", "{later}");
    }
    // Unpaired meanwhile: the yes doesn't count any more.
    let f = fixture("engram_introduced");
    ask(&f).await.unwrap();
    say_yes(&f);
    f.tick().await;
    send(&f, STATUS, json!({"request": "r"})).await.unwrap();
    change(&f, |row| row["removed"] = json!(true));
    f.tick().await;
    let offer = f.store.backup_join_offer("r").unwrap().unwrap();
    assert_eq!(
        state_reply(&offer),
        json!({"state": "failed", "code": "not_paired"})
    );
    assert_eq!(f.double.challenges.load(SeqCst), 0);
}

#[tokio::test]
async fn unverified_computer_is_refused_without_an_introducer_on_this_account() {
    // A field of the row, and its value. `None` means that the field is missing.
    for (field, value, code) in [
        ("introduced_by", None, "not_paired"),
        ("introduced_by", Some(Value::Null), "not_paired"),
        ("same_account", Some(json!(false)), "not_paired"),
        ("removed", Some(json!(true)), "not_paired"),
        ("same_account", None, "unavailable"),
    ] {
        let what = format!("{field}: {value:?}");
        let f = fixture("engram_introduced");
        change(&f, |row| {
            let row = row.as_object_mut().unwrap();
            match value {
                Some(value) => row.insert(field.into(), value),
                None => row.remove(field),
            };
        });
        for (method, params) in [
            (STATUS, json!({})),
            (
                REQUEST,
                json!({"request": "r", "requestBlob": request(ACCOUNT)}),
            ),
            (
                REQUEST,
                json!({"request": "k", "refreshBlob": key_request(ACCOUNT)}),
            ),
        ] {
            let refused = send(&f, method, params.clone()).await.unwrap_err();
            assert_eq!(refused.code, code, "{what}: {method} {params}");
        }
        assert!(filed(&f).is_empty(), "{what}");
        assert_eq!(f.double.keys_given.load(SeqCst), 0, "{what}");
    }
}

#[tokio::test]
async fn introduced_computer_gets_the_same_card_when_it_is_filed_again() {
    let renamed = || {
        let mut roster = inventory("engram_introduced");
        roster["computers"][1]["introduced_by"]["name"] = json!("Renamed");
        roster
    };
    for later in [
        renamed(),
        inventory("engram_introducer_without_name"),
        inventory("engram_paired_by_code_afterwards"),
    ] {
        let f = fixture("engram_introduced");
        f.double.cards.lock().unwrap().lose_filing_reply = true;
        assert_eq!(ask(&f).await.unwrap_err().code, "unavailable");
        *f.double.roster.lock().unwrap() = later;
        assert_eq!(ask(&f).await.unwrap()["state"], "waiting_for_person");
        let cards = filed(&f);
        assert_eq!(cards.len(), 2);
        assert_eq!(cards[0], cards[1]);
        assert_eq!(cards[1]["facts"][1]["value"], "computer 02");
    }
}

#[tokio::test]
async fn introducers_name_is_cleaned_like_the_name_of_the_computer() {
    for (name, shown) in [
        (
            format!("\n\u{202e}\u{200b}  {}extra", "B".repeat(62)),
            "B".repeat(62),
        ),
        (
            " \u{2066}\t ".to_owned(),
            "Another of your computers".to_owned(),
        ),
    ] {
        let f = fixture("engram_introduced");
        change(&f, |row| row["introduced_by"]["name"] = json!(name));
        ask(&f).await.unwrap();
        assert_eq!(filed(&f)[0]["facts"][1]["value"], shown);
    }
}

#[tokio::test]
async fn card_of_a_computer_that_a_person_verified_names_no_introducer() {
    let f = fixture("engram_introduced");
    change(&f, |row| row["verified_by_person"] = json!(true));
    ask(&f).await.unwrap();
    let ordinary = fixture("engram_paired_by_code_afterwards");
    ask(&ordinary).await.unwrap();
    assert_eq!(filed(&f), filed(&ordinary));
}

#[tokio::test]
async fn join_card_disambiguates_only_the_introducer_when_only_its_name_is_shared() {
    let f = fixture("engram_introduced");
    {
        let mut roster = f.double.roster.lock().unwrap();
        roster["self"]["name"] = json!("Studio");
        let computers = roster["computers"].as_array_mut().unwrap();
        computers[0]["name"] = json!("Desk");
        computers[1]["name"] = json!("Laptop");
        computers[1]["introduced_by"]["name"] = json!("Desk");
        computers.push(json!({
            "machine_id":"44444444444444444444444444444444",
            "fingerprint":"28dd3344abcdef000000000000000000",
            "name":"  dEsK ","same_account":true,"verified_by_person":true
        }));
        computers.push(json!({
            "machine_id":"55555555555555555555555555555555",
            "fingerprint":"ffdd3344abcdef000000000000000000",
            "name":"Laptop","same_account":false,"verified_by_person":true
        }));
    }
    ask(&f).await.unwrap();
    let card = filed(&f).remove(0);
    assert_eq!(card["target"]["label"], "Laptop");
    assert_eq!(card["facts"][1]["value"], "Desk · 75877bb4");
    assert_eq!(
        card["facts"][3]["value"],
        "Studio keeps backing up as before"
    );
}

#[tokio::test]
async fn filed_join_card_survives_a_later_name_collision_and_accepts_its_answer() {
    for lost_reply in [false, true] {
        let f = fixture("engram_introduced");
        f.double.roster.lock().unwrap()["self"]["name"] = json!("Studio");
        f.double.cards.lock().unwrap().lose_filing_reply = lost_reply;
        assert_eq!(ask(&f).await.is_err(), lost_reply);
        let first = filed(&f).remove(0);
        let id = f.double.cards.lock().unwrap().live.as_ref().unwrap()["elicitation_id"].clone();
        f.double.roster.lock().unwrap()["computers"][0]["name"] = json!("Studio");

        assert_eq!(ask(&f).await.unwrap()["state"], "waiting_for_person");
        let attempts = filed(&f);
        assert_eq!(attempts, vec![first; if lost_reply { 2 } else { 1 }]);
        assert_eq!(
            f.double.cards.lock().unwrap().live.as_ref().unwrap()["elicitation_id"],
            id
        );
        say_yes(&f);
        assert_eq!(join_after_yes(&f).await["approveBlob"], "sealed");
    }
}

#[tokio::test]
async fn introduced_card_samples_match_management_frames() {
    let mut filings = std::collections::BTreeMap::new();
    for (sample, case, asking_name) in [
        ("introduced", "engram_introduced", "Laptop"),
        (
            "introducer_without_name",
            "engram_introducer_without_name",
            "Laptop",
        ),
        ("same_name", "engram_introduced", "Studio"),
    ] {
        let f = fixture(case);
        f.double.roster.lock().unwrap()["self"]["name"] = json!("Studio");
        change(&f, |row| {
            row["name"] = json!(asking_name);
            if let Some(name) = row["introduced_by"].get_mut("name") {
                *name = json!("Desk");
            }
        });
        ask(&f).await.unwrap();
        let params = filed(&f).remove(0);
        if sample == "same_name" {
            assert_eq!(params["prompt"], "Let Studio · 648aa5c5 use your backups?");
            assert_eq!(params["target"]["label"], "Studio · 648aa5c5");
            assert_eq!(params["facts"][0]["value"], "Studio · 648aa5c5");
            assert_eq!(params["facts"][1]["value"], "Desk");
            assert_eq!(
                params["facts"][3]["value"],
                "Studio · a0289810 keeps backing up as before"
            );
            assert_eq!(params["options"][0]["detail"], "Studio · 648aa5c5 starts backing up too, and your storage limit then counts for both");
            assert_eq!(
                params["no_answer"],
                "Studio · 648aa5c5 can't use your backups. You can ask again."
            );
        }
        filings.insert(
            sample,
            json!({"method": "consent.request", "params": params}),
        );
    }
    crate::backup_join::record_samples("introduced-card.json", filings);
}
