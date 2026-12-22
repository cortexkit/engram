use super::super::ceremony::SealedAnswer;
use super::*;
use engram_core::{enrollment::EnrollmentRequest, jwt::b64url_encode};
use std::{cell::Cell, sync::Mutex};
use zeroize::Zeroizing;

const PEER: &str = "22222222222222222222222222222222";
const FINGERPRINT: &str = "75877bb41d393b5fb8455ce60ecd8dda";
const ACCOUNT: [u8; 16] = [9; 16];
const NOW: u64 = 10 * DAY_MS;

thread_local! { static CLOCK: Cell<u64> = const { Cell::new(NOW) }; }

fn now() -> u64 {
    CLOCK.get()
}

#[derive(Default)]
struct Cards {
    filed: Vec<Value>,
    live: Option<Value>,
    settled: Vec<Value>,
    acked: usize,
    withdrawals: Vec<String>,
    lose_filing_reply: bool,
    answer_on_refile: bool,
    unavailable: bool,
}

impl Cards {
    fn answer(&mut self, choice: &str, presence: Option<&str>, binding: Option<Value>) {
        let live = self.live.take().unwrap();
        let mut answer = serde_json::from_str::<Value>(include_str!(
            "../../../tests/fixtures/backup-join-upstream/astrocyte-alfonso-limit-requester-answers-reply.json"
        )).unwrap()["result"]["records"][0].take();
        answer["elicitation_id"] = live["elicitation_id"].clone();
        answer["binding"] = binding.unwrap_or_else(|| live["binding"].clone());
        answer["expires_at_ms"] = live["expires_at_ms"].clone();
        answer["answered_choice_id"] = json!(choice);
        answer["answered_at_ms"] = json!(now());
        if let Some(presence) = presence {
            answer["presence"] = json!(presence);
        } else {
            answer.as_object_mut().unwrap().remove("presence");
        }
        self.settled.push(answer);
    }
}

struct Fake {
    roster: Mutex<Value>,
    files: bool,
    cards: Mutex<Cards>,
    challenges: AtomicUsize,
    approvals: AtomicUsize,
    displacements: AtomicUsize,
    challenge_error: Mutex<Option<&'static str>>,
    approval_retry: AtomicUsize,
}

use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

impl Fake {
    fn new() -> Self {
        Self {
            roster: Mutex::new(recorded_roster("engram_account")),
            files: true,
            cards: Default::default(),
            challenges: Default::default(),
            approvals: Default::default(),
            displacements: Default::default(),
            challenge_error: Default::default(),
            approval_retry: Default::default(),
        }
    }
}

fn recorded_roster(name: &str) -> Value {
    let upstream: Value = serde_json::from_str(include_str!(
        "../../../tests/fixtures/backup-join-upstream/callosum-computers-read-v1.3.json"
    ))
    .unwrap();
    upstream["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["caller"] == "reserved:engram" && case["name"] == name)
        .unwrap()["reply"]
        .clone()
}

#[tokio::test]
async fn backup_join_decodes_the_recorded_engram_computer_inventory() {
    let f = Fixture::new();
    *f.double.roster.lock().unwrap() = recorded_roster("engram_no_signed_list");
    assert_eq!(f.file("r").await.unwrap_err().code, "unavailable");
    *f.double.roster.lock().unwrap() = recorded_roster("engram_org_grant");
    let listed = f.double.computers().await.unwrap();
    let row = &listed.computers[0];
    assert!(!row.eligible());
    let other = Computer {
        id: row.machine_id.clone(),
        fingerprint: "648aa5c579fb30f38af744d97d6ec840".into(),
    };
    assert_eq!(
        f.incoming()
            .dispatch(other, STATUS, json!({}))
            .await
            .unwrap_err()
            .code,
        "not_paired"
    );
    *f.double.roster.lock().unwrap() = recorded_roster("engram_account");
    assert_eq!(
        f.send(STATUS, json!({})).await.unwrap(),
        json!({"inBackup":true})
    );
    assert_eq!(
        f.double
            .computers()
            .await
            .unwrap()
            .computers
            .iter()
            .filter(|row| row.eligible())
            .count(),
        1
    );
}

#[async_trait::async_trait]
impl Modules for Fake {
    async fn computers(&self) -> Result<super::super::ports::ComputerList, Refusal> {
        Ok(serde_json::from_value(self.roster.lock().unwrap().clone()).unwrap())
    }

    async fn can_file(&self) -> Result<bool, Refusal> {
        Ok(self.files)
    }

    async fn consent(&self, method: &str, params: Value) -> Result<Value, Refusal> {
        let mut cards = self.cards.lock().unwrap();
        if cards.unavailable {
            return Err(unavailable());
        }
        match method {
            "consent.request" => {
                assert!(self.files);
                let filing: Value = serde_json::from_str(include_str!(
                    "../../../tests/fixtures/backup-join-upstream/astrocyte-filing-overall-limit.json"
                )).unwrap();
                assert_eq!(filing["method"], method);
                assert_eq!(filing["params"]["kind"], params["kind"]);
                if cards.live.is_some() && !cards.answer_on_refile {
                    let mut original = cards.filed.last().unwrap().clone();
                    original["expires_in_ms"] = params["expires_in_ms"].clone();
                    assert_eq!(
                        original, params,
                        "a pending dedup refresh must preserve card content"
                    );
                }
                if cards.answer_on_refile && cards.live.is_some() {
                    cards.answer_on_refile = false;
                    cards.answer("allow", Some("verified"), None);
                }
                cards.filed.push(params.clone());
                let mut reply: Value = serde_json::from_str(include_str!(
                    "../../../tests/fixtures/backup-join-upstream/astrocyte-overall-limit-filing-reply.json"
                )).unwrap();
                let id = cards
                    .live
                    .as_ref()
                    .map(|live| live["elicitation_id"].clone())
                    .unwrap_or_else(|| json!(format!("el_{}", cards.filed.len())));
                reply["result"]["elicitation_id"] = id.clone();
                cards.live = Some(json!({"elicitation_id": id, "state": "pending",
                    "expires_at_ms": now() + params["expires_in_ms"].as_u64().unwrap(), "binding": params["binding"]}));
                if std::mem::take(&mut cards.lose_filing_reply) {
                    return Err(unavailable());
                }
                Ok(reply["result"].take())
            }
            "consent.answers" => {
                let since = params["since"].as_u64().unwrap() as usize;
                Ok(
                    json!({"cursor": cards.settled.len(), "records": cards.settled[since.max(cards.acked)..]}),
                )
            }
            "consent.ack" => {
                cards.acked = params["cursor"].as_u64().unwrap() as usize;
                Ok(json!({"ok": true}))
            }
            "consent.get" | "consent.withdraw" => {
                let id = params["elicitation_id"].as_str().unwrap();
                if method == "consent.withdraw" {
                    cards.withdrawals.push(id.into());
                }
                if let Some(answer) = cards
                    .settled
                    .iter()
                    .find(|answer| answer["elicitation_id"] == id)
                {
                    return Ok(answer.clone());
                }
                if let Some(card) = cards
                    .live
                    .as_mut()
                    .filter(|card| card["elicitation_id"] == id)
                {
                    if method == "consent.get" {
                        return Ok(card.clone());
                    }
                    let mut card = cards.live.take().unwrap();
                    card["state"] = json!("withdrawn");
                    return Ok(card);
                }
                Err(refusal("elicitation_not_owner", "Unknown card"))
            }
            _ => panic!("unexpected call {method}"),
        }
    }
}

#[async_trait::async_trait]
impl Ceremony for Fake {
    async fn account(&self) -> Result<Option<[u8; 16]>, Refusal> {
        Ok(Some(ACCOUNT))
    }

    async fn challenge(&self, _: &str) -> Result<String, Refusal> {
        if let Some(code) = *self.challenge_error.lock().unwrap() {
            return Err(refusal(code, "Challenge stopped"));
        }
        Ok(format!(
            "challenge-{}",
            self.challenges.fetch_add(1, SeqCst) + 1
        ))
    }

    async fn approve(&self, id: &str) -> Result<SealedAnswer, ApprovalError> {
        if self.approval_retry.load(SeqCst) != 0 {
            return Err(ApprovalError::Retry);
        }
        if self.approvals.fetch_add(1, SeqCst) < self.displacements.load(SeqCst) {
            return Err(ApprovalError::FreshChallenge);
        }
        Ok(SealedAnswer {
            challenge: Zeroizing::new(id.into()),
            approval: Zeroizing::new("sealed".into()),
        })
    }
}

struct Fixture {
    store: EngramStore,
    double: Fake,
    _directory: tempfile::TempDir,
}

impl Fixture {
    fn new() -> Self {
        CLOCK.set(NOW);
        let directory = tempfile::tempdir().unwrap();
        let (_, state) = crate::test_support::ceremony_test_state_at(directory.path().to_owned());
        let store = state.store.unwrap();
        Self {
            store,
            double: Fake::new(),
            _directory: directory,
        }
    }

    fn incoming(&self) -> Incoming<'_> {
        Incoming {
            store: &self.store,
            modules: &self.double,
            ceremony: &self.double,
            now,
        }
    }

    async fn send(&self, method: &str, params: Value) -> Answer {
        self.incoming()
            .dispatch(
                Computer {
                    id: PEER.into(),
                    fingerprint: FINGERPRINT.into(),
                },
                method,
                params,
            )
            .await
    }

    async fn file(&self, id: &str) -> Answer {
        self.send(
            REQUEST,
            json!({"request": id, "requestBlob": request(ACCOUNT)}),
        )
        .await
    }

    async fn status(&self, id: &str) -> Value {
        self.send(STATUS, json!({"request": id})).await.unwrap()
    }
}

fn request(account: [u8; 16]) -> String {
    b64url_encode(&EnrollmentRequest::new(account, [2; 32], [3; 32]).encode())
}

#[tokio::test]
async fn backup_join_checks_roster_blob_account_and_live_approval_capability_before_filing() {
    let mut f = Fixture::new();
    assert_eq!(
        f.send(STATUS, json!({})).await.unwrap(),
        json!({"inBackup": true})
    );
    for (field, missing) in [
        ("verified_by_person", false),
        ("verified_by_person", true),
        ("same_account", false),
        ("same_account", true),
        ("removed", false),
    ] {
        let original = f.double.roster.lock().unwrap().clone();
        if missing {
            f.double.roster.lock().unwrap()["computers"][0]
                .as_object_mut()
                .unwrap()
                .remove(field);
        } else {
            f.double.roster.lock().unwrap()["computers"][0][field] = json!(field == "removed");
        }
        let expected = if field == "same_account" && missing {
            "unavailable"
        } else {
            "not_paired"
        };
        assert_eq!(
            f.file("r").await.unwrap_err().code,
            expected,
            "{field}, missing={missing}"
        );
        assert_eq!(f.send(STATUS, json!({})).await.unwrap_err().code, expected);
        *f.double.roster.lock().unwrap() = original;
    }
    for (blob, code) in [
        ("malformed".to_owned(), "invalid_request"),
        (request([1; 16]), "account_mismatch"),
    ] {
        assert_eq!(
            f.send(REQUEST, json!({"request": "r", "requestBlob": blob}))
                .await
                .unwrap_err()
                .code,
            code
        );
    }
    f.double.files = false;
    assert_eq!(f.file("r").await.unwrap_err().code, "update_required");
    assert!(f.double.cards.lock().unwrap().filed.is_empty());
    assert!(f.store.backup_join_offer("r").unwrap().is_none());
}

#[tokio::test]
async fn backup_join_files_the_exact_card_and_only_status_can_return_a_verified_approval() {
    let f = Fixture::new();
    f.double.roster.lock().unwrap()["computers"][0]["name"] = json!(format!(
        "\n\u{200b}\u{200e}\u{202e}\u{2066}\u{feff}{}\u{2028}extra",
        "B".repeat(64)
    ));
    let pending = json!({"state": "waiting_for_person", "expiresAtMs": NOW + DAY_MS});
    assert_eq!(f.file("r").await.unwrap(), pending);
    assert_eq!(f.file("r").await.unwrap(), pending);
    assert_eq!(f.status("r").await, pending);
    let peer = "B".repeat(64);
    let filed = &f.double.cards.lock().unwrap().filed.clone();
    assert_eq!(
        filed,
        &[
            json!({"kind":"consent", "title":"Use your backups on another computer",
        "prompt":format!("Let {peer} use your backups?"), "target":{"kind":"computer","label":peer},
        "scope":{"operation":"backup.join"}, "facts":[{"label":"Computer","value":peer},
            {"label":"What it can read","value":"Everything in all your backups, from all your computers"},
            {"label":"This computer","value":"Home Desk keeps backing up as before"}],
        "options":[{"id":"allow","effect":"grant","label":"Let it use my backups",
            "detail":format!("{peer} starts backing up too, and your storage limit then counts for both")},
            {"id":"deny","effect":"decline","label":"Don't allow"}],
        "default":"deny", "no_answer":format!("{peer} can't use your backups. You can ask again."),
        "require_presence":true,"material_damage":true,"on_expiry":"deny","late_execution":"execute",
        "urgency":"normal","expires_in_ms":86400000,"dedup_key":"r","binding":{"request":"r","computer":PEER}})
        ]
    );
    assert_eq!(f.double.challenges.load(SeqCst), 0);
    f.double
        .cards
        .lock()
        .unwrap()
        .answer("allow", Some("verified"), None);
    f.incoming().tick().await.unwrap();
    assert_eq!(f.file("r").await.unwrap(), json!({"state": "approved"}));
    assert_eq!(
        f.send(REQUEST, json!({"request":"r", "withdraw":true}))
            .await
            .unwrap(),
        json!({"state":"approved"})
    );
    let approved =
        json!({"state":"approved", "challengeBlob":"challenge-1", "approveBlob":"sealed"});
    assert_eq!(f.status("r").await, approved);
    CLOCK.set(NOW + RETENTION_MS - 1);
    assert_eq!(f.status("r").await, approved);
    CLOCK.set(NOW + RETENTION_MS);
    assert_eq!(f.status("r").await, json!({"state":"not_found"}));
}

#[tokio::test]
async fn backup_join_validates_binding_presence_and_pairing_after_the_answer() {
    for (choice, presence, binding, revoke, expected) in [
        ("deny", None, None, false, "declined"),
        ("allow", None, None, false, "declined"),
        (
            "allow",
            Some("verified"),
            Some(json!({"request":"different", "computer":PEER})),
            false,
            "declined",
        ),
        (
            "allow",
            Some("verified"),
            Some(json!({"request":"r", "computer":"different"})),
            false,
            "declined",
        ),
        ("allow", Some("verified"), None, true, "failed"),
    ] {
        let f = Fixture::new();
        f.file("r").await.unwrap();
        f.double
            .cards
            .lock()
            .unwrap()
            .answer(choice, presence, binding);
        if revoke {
            f.double.roster.lock().unwrap()["computers"][0]["verified_by_person"] = json!(false);
        }
        f.incoming().tick().await.unwrap();
        assert_eq!(
            state_reply(&f.store.backup_join_offer("r").unwrap().unwrap())["state"],
            expected
        );
        assert_eq!(f.double.challenges.load(SeqCst), 0);
        assert_eq!(f.double.approvals.load(SeqCst), 0);
    }
}

#[tokio::test]
async fn backup_join_rate_limits_new_cards_without_withdrawing_the_current_card() {
    let f = Fixture::new();
    for id in ["one", "two", "three"] {
        assert_eq!(f.file(id).await.unwrap()["state"], "waiting_for_person");
    }
    assert_eq!(f.status("one").await["state"], "withdrawn");
    assert_eq!(f.status("two").await["state"], "withdrawn");
    let refusal = f.file("four").await.unwrap_err();
    assert_eq!(refusal.code, "too_many_requests");
    assert_eq!(refusal.detail["retryAfterMs"], HOUR_MS);
    assert_eq!(f.double.cards.lock().unwrap().withdrawals, ["el_1", "el_2"]);
    assert_eq!(f.status("three").await["state"], "waiting_for_person");
    CLOCK.set(NOW + HOUR_MS);
    assert_eq!(f.file("four").await.unwrap()["state"], "waiting_for_person");
}

#[tokio::test]
async fn backup_join_recovers_lost_filing_replies_without_replacing_the_first_decision() {
    for timing in ["before", "pending", "between"] {
        let f = Fixture::new();
        f.double.cards.lock().unwrap().lose_filing_reply = true;
        assert_eq!(f.file("r").await.unwrap_err().code, "unavailable");
        assert!(f
            .store
            .backup_join_offer("r")
            .unwrap()
            .unwrap()
            .card_id
            .is_none());
        CLOCK.set(NOW + 900_000);
        f.double.roster.lock().unwrap()["computers"][0]["name"] =
            json!("Renamed while filing reply was missing");
        if timing == "before" {
            f.double
                .cards
                .lock()
                .unwrap()
                .answer("allow", Some("verified"), None);
        }
        if timing == "between" {
            f.double.cards.lock().unwrap().answer_on_refile = true;
        }
        let reply = f.file("r").await.unwrap();
        if timing == "pending" {
            assert_eq!(
                reply,
                json!({"state":"waiting_for_person","expiresAtMs":NOW + DAY_MS})
            );
            let cards = f.double.cards.lock().unwrap();
            assert_eq!(cards.live.as_ref().unwrap()["elicitation_id"], "el_1");
            assert_eq!(cards.filed[1]["expires_in_ms"], DAY_MS - 900_000);
        } else {
            assert_eq!(reply, json!({"state":"approved"}));
            assert_eq!(f.double.cards.lock().unwrap().acked, 1);
            assert_eq!(f.store.backup_join_consent_cursor().unwrap(), 1);
            assert!(f.store.backup_join_offer("r").unwrap().unwrap().phase == Phase::Authorized);
            if timing == "before" {
                assert_eq!(f.double.cards.lock().unwrap().filed.len(), 1);
            } else {
                assert_eq!(f.double.cards.lock().unwrap().withdrawals, ["el_2"]);
            }
        }
    }
}

#[tokio::test]
async fn backup_join_does_not_confirm_cancellation_until_the_card_is_withdrawn() {
    let f = Fixture::new();
    f.double.cards.lock().unwrap().lose_filing_reply = true;
    assert!(f.file("r").await.is_err());
    f.double.cards.lock().unwrap().unavailable = true;
    let withdraw = json!({"request":"r", "withdraw":true});
    assert_eq!(
        f.send(REQUEST, withdraw.clone()).await.unwrap_err().code,
        "unavailable"
    );
    f.double.cards.lock().unwrap().unavailable = false;
    assert_eq!(
        f.send(REQUEST, withdraw).await.unwrap(),
        json!({"state":"withdrawn"})
    );
    assert_eq!(f.double.cards.lock().unwrap().withdrawals, ["el_1"]);
}

#[tokio::test]
async fn backup_join_withdrawal_cannot_reverse_a_yes_even_before_the_background_poll() {
    let f = Fixture::new();
    f.file("r").await.unwrap();
    f.double
        .cards
        .lock()
        .unwrap()
        .answer("allow", Some("verified"), None);
    let withdrawal = f
        .send(REQUEST, json!({"request":"r", "withdraw":true}))
        .await
        .unwrap();
    assert_eq!(withdrawal, json!({"state":"approved"}));
    assert_eq!(f.double.challenges.load(SeqCst), 0);
    f.incoming().tick().await.unwrap();
    assert_eq!(f.status("r").await["state"], "approved");
}

#[tokio::test]
async fn backup_join_refuses_other_computers_and_expires_unknown_retained_answers() {
    let f = Fixture::new();
    f.double.cards.lock().unwrap().lose_filing_reply = true;
    assert!(f.file("r").await.is_err());
    let other = Computer {
        id: "33333333333333333333333333333333".into(),
        fingerprint: "648aa5c579fb30f38af744d97d6ec840".into(),
    };
    f.double.roster.lock().unwrap()["computers"][1]["verified_by_person"] = json!(true);
    f.double.roster.lock().unwrap()["computers"][1]["same_account"] = json!(true);
    assert_eq!(
        f.incoming()
            .dispatch(other.clone(), STATUS, json!({"request":"r"}))
            .await
            .unwrap(),
        json!({"state":"not_found"})
    );
    assert_eq!(
        f.incoming()
            .dispatch(other, REQUEST, json!({"request":"r", "withdraw":true}))
            .await
            .unwrap(),
        json!({"state":"not_found"})
    );
    f.double
        .cards
        .lock()
        .unwrap()
        .settled
        .push(json!({"elicitation_id":"el_1", "state":"expired", "settled_at":NOW}));
    CLOCK.set(NOW + 2 * DAY_MS);
    f.incoming().tick().await.unwrap();
    assert_eq!(f.status("r").await, json!({"state":"timed_out"}));
    assert_eq!(f.double.challenges.load(SeqCst), 0);
}

#[tokio::test]
async fn backup_join_reuses_the_yes_but_caps_fresh_challenges() {
    for (displacements, outcome, attempts) in [(1, "approved", 2), (6, "failed", 6)] {
        let f = Fixture::new();
        f.double.displacements.store(displacements, SeqCst);
        f.file("r").await.unwrap();
        CLOCK.set(NOW + 12 * 60 * 60 * 1_000);
        f.double
            .cards
            .lock()
            .unwrap()
            .answer("allow", Some("verified"), None);
        for _ in 0..7 {
            f.incoming().tick().await.unwrap();
        }
        assert_eq!(f.status("r").await["state"], outcome);
        assert_eq!(f.double.challenges.load(SeqCst), attempts);
        assert_eq!(f.double.cards.lock().unwrap().filed.len(), 1);
    }
}

#[tokio::test]
async fn backup_join_preserves_a_yes_when_account_facts_or_custody_are_temporarily_unavailable() {
    let f = Fixture::new();
    f.file("r").await.unwrap();
    f.double
        .cards
        .lock()
        .unwrap()
        .answer("allow", Some("verified"), None);
    f.double.roster.lock().unwrap()["computers"][0]
        .as_object_mut()
        .unwrap()
        .remove("same_account");
    f.incoming().tick().await.unwrap();
    assert_eq!(f.double.challenges.load(SeqCst), 0);
    f.double.roster.lock().unwrap()["computers"][0]["same_account"] = json!(true);
    assert_eq!(f.status("r").await, json!({"state":"approved"}));
    for code in ["busy", "store_error", "key_vault_locked", "gateway_refused"] {
        *f.double.challenge_error.lock().unwrap() = Some(code);
        f.incoming().tick().await.unwrap();
        assert_eq!(f.status("r").await, json!({"state":"approved"}));
    }
    *f.double.challenge_error.lock().unwrap() = None;
    f.incoming().tick().await.unwrap();
    assert_eq!(f.status("r").await["approveBlob"], "sealed");
}

#[tokio::test]
async fn backup_join_stops_retrying_a_yes_after_one_day() {
    let f = Fixture::new();
    f.file("r").await.unwrap();
    f.double
        .cards
        .lock()
        .unwrap()
        .answer("allow", Some("verified"), None);
    f.double.approval_retry.store(1, SeqCst);
    f.incoming().tick().await.unwrap();
    assert_eq!(f.status("r").await, json!({"state":"approved"}));
    CLOCK.set(NOW + DAY_MS);
    f.double.approval_retry.store(0, SeqCst);
    f.incoming().tick().await.unwrap();
    assert_eq!(f.double.approvals.load(SeqCst), 0);
    assert_eq!(
        f.status("r").await,
        json!({"state":"failed", "code":"unavailable"})
    );
}

#[tokio::test]
async fn backup_join_does_not_block_the_feed_on_an_unrecognized_settlement() {
    let f = Fixture::new();
    f.file("r").await.unwrap();
    f.double
        .cards
        .lock()
        .unwrap()
        .answer("allow", Some("verified"), None);
    f.double.cards.lock().unwrap().settled[0]["state"] = json!("unrecognized");
    f.incoming().tick().await.unwrap();
    assert_eq!(f.store.backup_join_consent_cursor().unwrap(), 1);
    assert_eq!(f.status("r").await, json!({"state":"declined"}));
    assert_eq!(f.double.challenges.load(SeqCst), 0);
}

#[test]
fn backup_join_waiting_deadline_comes_from_the_offer() {
    let offer = Offer {
        request: "request".into(),
        computer: "computer".into(),
        fingerprint: "fingerprint".into(),
        request_blob: "blob".into(),
        approver_name: "Approver".into(),
        requester_name: "Requester".into(),
        created_at_ms: 42,
        expires_at_ms: 100,
        card_id: Some("el_1".into()),
        answer_id: None,
        phase: Phase::Pending,
        challenge_id: None,
        attempts: 0,
        code: None,
        finished_at_ms: None,
    };
    assert_eq!(
        state_reply(&offer),
        json!({"state": "waiting_for_person", "expiresAtMs": 100})
    );
}
