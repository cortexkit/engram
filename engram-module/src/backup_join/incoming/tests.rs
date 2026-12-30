use super::super::ceremony::SealedAnswer;
use super::*;
use engram_core::{enrollment::EnrollmentRequest, jwt::b64url_encode};
use std::{cell::Cell, sync::Mutex};
use zeroize::Zeroizing;

mod introduced;

const PEER: &str = "22222222222222222222222222222222";
const FINGERPRINT: &str = "75877bb41d393b5fb8455ce60ecd8dda";
const ACCOUNT: [u8; 16] = [9; 16];
const NOW: u64 = 10 * DAY_MS;

macro_rules! served {
    ($name:literal) => {
        serde_json::from_str::<Value>(include_str!(concat!(
            "../../../tests/fixtures/backup-join-upstream/consent-requester-engram-v1/",
            $name,
            ".json"
        )))
        .unwrap()
    };
}

fn apply_card_identity(mut record: Value, live: &Value) -> Value {
    for field in ["elicitation_id", "binding", "expires_at_ms"] {
        record[field] = live[field].clone();
    }
    record
}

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
        let template = if choice == "deny" {
            served!("decline-requester-get-reply")["result"].take()
        } else {
            served!("phone-approval-requester-answers-reply")["result"]["records"][0].take()
        };
        let mut answer = apply_card_identity(template, &live);
        answer["binding"] = binding.unwrap_or_else(|| live["binding"].clone());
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
    account: Option<[u8; 16]>,
    account_error: Mutex<Option<&'static str>>,
    cards: Mutex<Cards>,
    challenges: AtomicUsize,
    approvals: AtomicUsize,
    displacements: AtomicUsize,
    challenge_error: Mutex<Option<&'static str>>,
    approval_retry: AtomicUsize,
    /// The approvals that were asked to be undone.
    undone: Mutex<Vec<String>>,
    undo_fails: AtomicUsize,
    /// How often this computer looked whether another one is off the list by now.
    off_list: AtomicUsize,
    keys_given: AtomicUsize,
    keys_refused: Mutex<Option<Refusal>>,
}

use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

impl Fake {
    fn new() -> Self {
        Self {
            roster: Mutex::new(recorded_roster("engram_account")),
            files: true,
            account: Some(ACCOUNT),
            account_error: Default::default(),
            cards: Default::default(),
            challenges: Default::default(),
            approvals: Default::default(),
            displacements: Default::default(),
            challenge_error: Default::default(),
            approval_retry: Default::default(),
            undone: Default::default(),
            undo_fails: Default::default(),
            off_list: Default::default(),
            keys_given: Default::default(),
            keys_refused: Default::default(),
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
                let mut reply = if cards.live.is_some() {
                    served!("phone-approval-repeat-filing-reply")
                } else {
                    served!("phone-approval-filing-reply")
                };
                let id = cards
                    .live
                    .as_ref()
                    .map(|live| live["elicitation_id"].clone())
                    .unwrap_or_else(|| json!(format!("el_{}", cards.filed.len())));
                reply["result"]["elicitation_id"] = id.clone();
                cards.live = Some(apply_card_identity(
                    served!("phone-approval-open-requester-get-reply")["result"].take(),
                    &json!({"elicitation_id": id, "expires_at_ms": now() + params["expires_in_ms"].as_u64().unwrap(), "binding": params["binding"]}),
                ));
                if std::mem::take(&mut cards.lose_filing_reply) {
                    return Err(unavailable());
                }
                Ok(reply["result"].take())
            }
            "consent.answers" => {
                let since = params["since"].as_u64().unwrap() as usize;
                let records = cards.settled.get(since.max(cards.acked)..);
                Ok(json!({"cursor": cards.settled.len(), "records": records.unwrap_or_default()}))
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
                    return Ok(
                        if method == "consent.withdraw" && answer["answered_choice_id"] == "allow" {
                            let mut record = apply_card_identity(
                                served!("withdraw-answered-withdraw-reply")["result"].take(),
                                answer,
                            );
                            record["answered_at_ms"] = answer["answered_at_ms"].clone();
                            record["presence"] = answer["presence"].clone();
                            record
                        } else {
                            answer.clone()
                        },
                    );
                }
                if let Some(card) = cards
                    .live
                    .as_mut()
                    .filter(|card| card["elicitation_id"] == id)
                {
                    if method == "consent.get" {
                        return Ok(card.clone());
                    }
                    let mut record = apply_card_identity(
                        served!("withdraw-open-withdraw-reply")["result"].take(),
                        &cards.live.take().unwrap(),
                    );
                    record["answered_at_ms"] = json!(now());
                    return Ok(record);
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
        if let Some(code) = *self.account_error.lock().unwrap() {
            return Err(refusal(code, "Enrollment unavailable"));
        }
        Ok(self.account)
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

    async fn undo(&self, blob: &str, id: &str) -> Result<(), Refusal> {
        check_request(blob, ACCOUNT).unwrap();
        self.undone.lock().unwrap().push(id.into());
        if self.undo_fails.load(SeqCst) != 0 {
            return Err(unavailable());
        }
        Ok(())
    }

    async fn listed(&self, blob: &str) -> Result<bool, Refusal> {
        check_request(blob, ACCOUNT).unwrap();
        Ok(self.off_list.load(SeqCst) == 0)
    }

    async fn hand_over_keys(&self, blob: &str) -> Result<Zeroizing<String>, Refusal> {
        assert_eq!(blob, key_request(ACCOUNT));
        if let Some(refusal) = self.keys_refused.lock().unwrap().clone() {
            return Err(refusal);
        }
        self.keys_given.fetch_add(1, SeqCst);
        Ok(Zeroizing::new("sealed-keys".into()))
    }
}

struct Fixture {
    store: EngramStore,
    double: Fake,
    undo_pause: Mutex<Pause>,
    key_requests: KeyRequests,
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
            undo_pause: Default::default(),
            key_requests: Default::default(),
            _directory: directory,
        }
    }

    fn incoming(&self) -> Incoming<'_> {
        Incoming {
            store: &self.store,
            modules: &self.double,
            ceremony: &self.double,
            now,
            undo_pause: &self.undo_pause,
            key_requests: &self.key_requests,
        }
    }

    /// A join that the person approved, up to the sealed answer.
    async fn seal(&self, id: &str) {
        self.file(id).await.unwrap();
        self.double
            .cards
            .lock()
            .unwrap()
            .answer("allow", Some("verified"), None);
        self.tick().await;
        assert_eq!(self.status(id).await, json!({"state":"approved"}));
        self.tick().await;
    }

    async fn tick(&self) {
        self.incoming().tick().await.unwrap();
    }

    fn undone(&self) -> usize {
        self.double.undone.lock().unwrap().len()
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

fn key_request(account: [u8; 16]) -> String {
    let key = ed25519_dalek::SigningKey::from_bytes(&[2; 32]);
    b64url_encode(&engram_core::enrollment::refresh::sign_request(
        account, &key, [4; 32], [3; 32],
    ))
}

async fn sample(method: &str, answer: Answer) -> Value {
    let (writer, mut reader) = tokio::sync::mpsc::channel(1);
    let ver = subc_protocol::PROTOCOL_VERSION;
    match answer {
        Ok(result) => crate::send_route_result(&writer, ver, 9, 3, 1, Ok(result))
            .await
            .unwrap(),
        Err(error) => {
            let frame = subc_protocol::Frame::build(
                subc_protocol::FrameType::Request,
                crate::control_flags(),
                9,
                3,
                1,
                Vec::new(),
            )
            .unwrap();
            crate::backup_app::jobs::refuse(&writer, &frame.header, error, None)
                .await
                .unwrap();
        }
    }
    let reply = reader.recv().await.unwrap();
    let kind = if reply.header.ty == subc_protocol::FrameType::Response {
        "response"
    } else {
        "error"
    };
    json!({"method":method, "frame":kind, "reply":serde_json::from_slice::<Value>(&reply.body).unwrap()})
}

#[tokio::test]
async fn backup_join_filing_matches_the_served_engram_card_and_refused_presence_leaves_it_pending()
{
    let f = Fixture::new();
    let filing = served!("filing");
    let id = filing["params"]["binding"]["computer"].as_str().unwrap();
    let request_id = filing["params"]["binding"]["request"].as_str().unwrap();
    f.double.roster.lock().unwrap()["computers"][0]["machine_id"] = json!(id);
    f.double.roster.lock().unwrap()["computers"][0]["name"] = json!("Laptop");
    f.double.roster.lock().unwrap()["self"]["name"] = json!("Studio");
    let computer = Computer {
        id: id.into(),
        fingerprint: FINGERPRINT.into(),
    };
    let waiting = f
        .incoming()
        .dispatch(
            computer.clone(),
            REQUEST,
            json!({"request":request_id,"requestBlob":request(ACCOUNT)}),
        )
        .await
        .unwrap();
    assert_eq!(
        f.double.cards.lock().unwrap().filed,
        vec![filing["params"].clone()]
    );
    let refused = served!("phone-approval-phone-answer-without-check-reply");
    assert_eq!(refused["result"]["code"], "elicitation_presence_required");
    assert_eq!(refused["result"]["elicitation"]["state"], "pending");
    f.incoming().tick().await.unwrap();
    assert_eq!(
        f.incoming()
            .dispatch(computer, STATUS, json!({"request":request_id}))
            .await
            .unwrap(),
        waiting
    );
    assert_eq!(f.double.challenges.load(SeqCst), 0);
}

#[tokio::test]
async fn backup_join_peer_samples_match_management_frames() {
    let mut replies = std::collections::BTreeMap::new();
    let mut off = Fixture::new();
    off.double.account = None;
    replies.insert(
        "not_in_backup",
        sample(STATUS, off.send(STATUS, json!({})).await).await,
    );
    replies.insert(
        "request_not_enrolled",
        sample(REQUEST, off.file("join").await).await,
    );
    let f = Fixture::new();
    replies.insert(
        "in_backup",
        sample(STATUS, f.send(STATUS, json!({})).await).await,
    );
    replies.insert(
        "not_found",
        sample(STATUS, f.send(STATUS, json!({"request":"unknown"})).await).await,
    );
    replies.insert(
        "request_invalid_blob",
        sample(
            REQUEST,
            f.send(REQUEST, json!({"request":"join", "requestBlob":"invalid"}))
                .await,
        )
        .await,
    );
    replies.insert(
        "request_account_mismatch",
        sample(
            REQUEST,
            f.send(
                REQUEST,
                json!({"request":"join", "requestBlob":request([1;16])}),
            )
            .await,
        )
        .await,
    );
    replies.insert(
        "request_waiting",
        sample(REQUEST, f.file("join").await).await,
    );
    replies.insert(
        "status_waiting",
        sample(STATUS, f.send(STATUS, json!({"request":"join"})).await).await,
    );
    f.double
        .cards
        .lock()
        .unwrap()
        .answer("allow", Some("verified"), None);
    consent::answers(&f.double, &f.store, now()).await.unwrap();
    replies.insert(
        "status_approved_without_answer",
        sample(STATUS, f.send(STATUS, json!({"request":"join"})).await).await,
    );
    replies.insert(
        "request_approved",
        sample(REQUEST, f.file("join").await).await,
    );
    replies.insert(
        "withdraw_approved",
        sample(
            REQUEST,
            f.send(REQUEST, json!({"request":"join","withdraw":true}))
                .await,
        )
        .await,
    );
    f.incoming().tick().await.unwrap();
    replies.insert(
        "status_approved_with_answer",
        sample(STATUS, f.send(STATUS, json!({"request":"join"})).await).await,
    );
    f.file("decline").await.unwrap();
    f.double.cards.lock().unwrap().answer("deny", None, None);
    f.incoming().tick().await.unwrap();
    replies.insert(
        "status_declined",
        sample(STATUS, f.send(STATUS, json!({"request":"decline"})).await).await,
    );
    f.file("withdraw").await.unwrap();
    replies.insert(
        "withdraw_confirmed",
        sample(
            REQUEST,
            f.send(REQUEST, json!({"request":"withdraw","withdraw":true}))
                .await,
        )
        .await,
    );
    replies.insert(
        "status_withdrawn",
        sample(STATUS, f.send(STATUS, json!({"request":"withdraw"})).await).await,
    );
    // The first one was allowed, so it takes one more that wasn't.
    f.file("third").await.unwrap();
    replies.insert(
        "request_rate_limited",
        sample(REQUEST, f.file("fourth").await).await,
    );
    let f = Fixture::new();
    f.file("expires").await.unwrap();
    CLOCK.set(NOW + DAY_MS);
    {
        let mut cards = f.double.cards.lock().unwrap();
        let live = cards.live.take().unwrap();
        let mut record = apply_card_identity(
            served!("deadline-requester-get-reply")["result"].take(),
            &live,
        );
        record["answered_at_ms"] = json!(now());
        cards.settled.push(record);
    }
    f.incoming().tick().await.unwrap();
    replies.insert(
        "status_timed_out",
        sample(STATUS, f.send(STATUS, json!({"request":"expires"})).await).await,
    );
    let f = Fixture::new();
    f.file("fails").await.unwrap();
    f.double
        .cards
        .lock()
        .unwrap()
        .answer("allow", Some("verified"), None);
    *f.double.challenge_error.lock().unwrap() = Some("challenge_rejected");
    f.incoming().tick().await.unwrap();
    f.status("fails").await;
    f.incoming().tick().await.unwrap();
    replies.insert(
        "status_failed",
        sample(STATUS, f.send(STATUS, json!({"request":"fails"})).await).await,
    );
    let mut f = Fixture::new();
    f.double.cards.lock().unwrap().lose_filing_reply = true;
    assert_eq!(f.file("lost").await.unwrap_err().code, "unavailable");
    f.double.cards.lock().unwrap().unavailable = true;
    replies.insert(
        "withdraw_unavailable",
        sample(
            REQUEST,
            f.send(REQUEST, json!({"request":"lost","withdraw":true}))
                .await,
        )
        .await,
    );
    f.double.cards.lock().unwrap().unavailable = false;
    f.double.files = false;
    replies.insert(
        "request_update_required",
        sample(REQUEST, f.file("join").await).await,
    );
    *f.double.roster.lock().unwrap() = recorded_roster("engram_no_signed_list");
    replies.insert(
        "request_unknown_account",
        sample(REQUEST, f.file("join").await).await,
    );
    f.double.roster.lock().unwrap()["computers"][0]["same_account"] = json!(false);
    replies.insert(
        "request_unpaired",
        sample(REQUEST, f.file("join").await).await,
    );
    super::super::record_samples("peers.json", replies);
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
    assert_eq!(f.double.challenges.load(SeqCst), 0);
    assert_eq!(f.status("r").await, json!({"state":"approved"}));
    assert_eq!(f.double.challenges.load(SeqCst), 0);
    assert_eq!(
        f.send(REQUEST, json!({"request":"r", "withdraw":true}))
            .await
            .unwrap(),
        json!({"state":"approved"})
    );
    f.incoming().tick().await.unwrap();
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
            f.incoming().tick().await.unwrap();
            f.status("r").await;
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

/// A person who said yes wasn't flooded with cards, whatever came of it. Three
/// that nobody allowed are the limit.
#[tokio::test]
async fn backup_join_requests_that_a_person_allowed_do_not_count_for_the_limit() {
    let f = Fixture::new();
    f.seal("allowed").await;
    for id in ["one", "two", "three"] {
        assert_eq!(f.file(id).await.unwrap()["state"], "waiting_for_person");
        f.double.cards.lock().unwrap().answer("deny", None, None);
        f.tick().await;
        assert_eq!(f.status(id).await["state"], "declined");
    }
    let refusal = f.file("four").await.unwrap_err();
    assert_eq!(refusal.code, "too_many_requests");
    let mut two = f.store.backup_join_offer("two").unwrap().unwrap();
    for phase in [
        Phase::Authorized,
        Phase::Approving,
        Phase::Approved,
        Phase::Failed,
    ] {
        two.phase = phase;
        save(&f.store, &two).unwrap();
        let limit = f
            .store
            .backup_join_rate_start(PEER, NOW - HOUR_MS, NOW)
            .unwrap();
        assert_eq!(limit, None);
    }
    for phase in [Phase::Pending, Phase::TimedOut, Phase::Withdrawn] {
        two.phase = phase;
        save(&f.store, &two).unwrap();
        let limit = f
            .store
            .backup_join_rate_start(PEER, NOW - HOUR_MS, NOW)
            .unwrap();
        assert_eq!(limit, Some(NOW));
    }
}

#[tokio::test]
async fn backup_join_requests_from_a_clock_that_was_ahead_do_not_count() {
    let f = Fixture::new();
    f.seal("allowed").await;
    CLOCK.set(NOW + 1000);
    for id in ["one", "two", "three"] {
        assert_eq!(f.file(id).await.unwrap()["state"], "waiting_for_person");
        f.double.cards.lock().unwrap().answer("deny", None, None);
        f.tick().await;
        assert_eq!(f.status(id).await["state"], "declined");
    }
    CLOCK.set(NOW);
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

/// A restore can put back an older state of Approvals. Its answers then have
/// lower numbers than the last one that was read here.
#[tokio::test]
async fn backup_join_goes_on_after_approvals_was_restored() {
    let f = Fixture::new();
    f.seal("earlier").await;
    // The other computer collects its keys, which ends that join.
    f.status("earlier").await;
    f.store.save_backup_join_consent_cursor(9).unwrap();
    {
        let mut cards = f.double.cards.lock().unwrap();
        assert_eq!(cards.settled.len(), 1);
        // What Approvals knew about confirmed answers is gone, too.
        cards.acked = 0;
    }

    assert_eq!(f.file("r").await.unwrap()["state"], "waiting_for_person");
    assert_eq!(f.double.cards.lock().unwrap().filed.len(), 2, "a new card");
    assert_eq!(f.store.backup_join_consent_cursor().unwrap(), 1);
    // The answer that was read a second time changed nothing.
    let earlier = f.store.backup_join_offer("earlier").unwrap().unwrap();
    assert!(earlier.phase == Phase::Approved);

    f.double
        .cards
        .lock()
        .unwrap()
        .answer("allow", Some("verified"), None);
    f.tick().await;
    assert_eq!(f.status("r").await, json!({"state":"approved"}));
    assert_eq!(f.store.backup_join_consent_cursor().unwrap(), 2);
}

/// An older state of Approvals that was put back doesn't know the open card.
#[tokio::test]
async fn backup_join_asks_again_when_approvals_no_longer_knows_the_card() {
    let f = Fixture::new();
    f.file("r").await.unwrap();
    f.tick().await;
    assert_eq!(f.double.cards.lock().unwrap().filed.len(), 1);

    f.double.cards.lock().unwrap().live = None;
    f.tick().await;
    {
        let mut cards = f.double.cards.lock().unwrap();
        assert_eq!(cards.filed.len(), 2);
        cards.answer("allow", Some("verified"), None);
    }
    f.tick().await;
    assert_eq!(f.status("r").await, json!({"state":"approved"}));
}

#[tokio::test]
async fn backup_join_can_be_cancelled_when_approvals_no_longer_knows_the_card() {
    let f = Fixture::new();
    f.file("r").await.unwrap();
    f.double.cards.lock().unwrap().live = None;
    assert_eq!(
        f.send(REQUEST, json!({"request":"r", "withdraw":true}))
            .await
            .unwrap(),
        json!({"state":"withdrawn"})
    );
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
async fn backup_join_withdraws_an_authorized_card_until_the_requester_reads_it() {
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
    assert_eq!(withdrawal, json!({"state":"withdrawn"}));
    assert_eq!(f.double.challenges.load(SeqCst), 0);
    f.incoming().tick().await.unwrap();
    assert_eq!(f.status("r").await["state"], "withdrawn");
    assert_eq!(f.double.challenges.load(SeqCst), 0);
}

#[tokio::test]
async fn backup_join_does_not_add_a_computer_that_never_collects_an_approval() {
    let f = Fixture::new();
    f.file("r").await.unwrap();
    f.double
        .cards
        .lock()
        .unwrap()
        .answer("allow", Some("verified"), None);
    f.incoming().tick().await.unwrap();
    CLOCK.set(NOW + DAY_MS);
    f.incoming().tick().await.unwrap();
    assert_eq!(f.status("r").await, json!({"state":"timed_out"}));
    assert_eq!(f.double.approvals.load(SeqCst), 0);
}

#[tokio::test]
async fn backup_join_refuses_outdated_keys_before_filing_and_stops_once_they_are_known_outdated() {
    let f = Fixture::new();
    *f.double.account_error.lock().unwrap() = Some("keys_out_of_date");
    assert_eq!(
        f.send(STATUS, json!({})).await.unwrap(),
        json!({"inBackup":false})
    );
    assert_eq!(f.file("r").await.unwrap_err().code, "not_enrolled");
    assert!(f.double.cards.lock().unwrap().filed.is_empty());
    *f.double.account_error.lock().unwrap() = None;
    f.file("r").await.unwrap();
    f.double
        .cards
        .lock()
        .unwrap()
        .answer("allow", Some("verified"), None);
    f.incoming().tick().await.unwrap();
    f.status("r").await;
    *f.double.account_error.lock().unwrap() = Some("keys_out_of_date");
    f.incoming().tick().await.unwrap();
    assert_eq!(
        f.status("r").await,
        json!({"state":"failed", "code":"keys_out_of_date"})
    );
    assert_eq!(f.double.challenges.load(SeqCst), 0);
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
        f.incoming().tick().await.unwrap();
        f.status("r").await;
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
async fn backup_join_tells_the_other_computer_about_the_answer_when_it_asks() {
    for (choice, presence, state) in [
        ("deny", None, "declined"),
        ("allow", Some("verified"), "approved"),
    ] {
        let f = Fixture::new();
        f.file("r").await.unwrap();
        assert_eq!(f.status("r").await["state"], "waiting_for_person");
        f.double
            .cards
            .lock()
            .unwrap()
            .answer(choice, presence, None);
        // This computer's own look at Approvals hasn't come round yet.
        assert_eq!(f.status("r").await["state"], state);
    }
    // An Approvals that doesn't answer keeps the card open, and says no more.
    let f = Fixture::new();
    f.file("r").await.unwrap();
    f.double.cards.lock().unwrap().unavailable = true;
    assert_eq!(f.status("r").await["state"], "waiting_for_person");
}

#[tokio::test]
async fn changed_keys_samples_match_management_frames() {
    let mut replies = std::collections::BTreeMap::new();
    let ask = |f: Fixture, account| async move {
        let params = json!({"request": "k", "refreshBlob": key_request(account)});
        let answer = f.send(REQUEST, params).await;
        (f, sample(REQUEST, answer).await)
    };
    let (f, given) = ask(Fixture::new(), ACCOUNT).await;
    replies.insert("keys", given);
    replies.insert("too_many_requests", ask(f, ACCOUNT).await.1);
    replies.insert("account_mismatch", ask(Fixture::new(), [8; 16]).await.1);
    let f = Fixture::new();
    *f.double.account_error.lock().unwrap() = Some("keys_out_of_date");
    replies.insert("not_enrolled", ask(f, ACCOUNT).await.1);
    for (code, message) in [
        (
            "not_in_backup",
            "The asking computer is not in this backup.",
        ),
        (
            "history_mismatch",
            "The two computers know different histories of this backup account.",
        ),
        ("unavailable", "The backup keys can't be handed over now."),
    ] {
        let f = Fixture::new();
        *f.double.keys_refused.lock().unwrap() = Some(refusal(code, message));
        replies.insert(code, ask(f, ACCOUNT).await.1);
    }
    super::super::record_samples("changed-keys.json", replies);
}

#[tokio::test]
async fn changed_keys_go_to_a_paired_computer_without_a_card() {
    let f = Fixture::new();
    let ask = |account| {
        f.send(
            REQUEST,
            json!({"request": "k", "refreshBlob": key_request(account)}),
        )
    };
    assert_eq!(
        ask([8; 16]).await.unwrap_err().code,
        "account_mismatch",
        "another account"
    );
    *f.double.account_error.lock().unwrap() = Some("keys_out_of_date");
    assert_eq!(ask(ACCOUNT).await.unwrap_err().code, "not_enrolled");
    *f.double.account_error.lock().unwrap() = None;
    for broken in [
        json!({"request": "k", "refreshBlob": "AAAA"}),
        json!({"request": "k", "refreshBlob": key_request(ACCOUNT), "withdraw": true}),
        json!({"refreshBlob": key_request(ACCOUNT)}),
    ] {
        let refused = f.send(REQUEST, broken).await.unwrap_err();
        assert_eq!(refused.code, "invalid_request");
    }
    assert_eq!(f.double.keys_given.load(SeqCst), 0);

    assert_eq!(
        ask(ACCOUNT).await.unwrap(),
        json!({"state": "keys", "refreshBlob": "sealed-keys"})
    );
    CLOCK.set(NOW + 20_000);
    let refused = ask(ACCOUNT).await.unwrap_err();
    assert_eq!(refused.code, "too_many_requests");
    assert_eq!(refused.detail["retryAfterMs"], 40_000);
    CLOCK.set(NOW + 60_000);
    ask(ACCOUNT).await.unwrap();
    assert_eq!(f.double.keys_given.load(SeqCst), 2);
    assert!(f.double.cards.lock().unwrap().filed.is_empty(), "no card");
    assert!(f.store.backup_join_offer("k").unwrap().is_none());

    for (field, value) in [("same_account", json!(false)), ("removed", json!(true))] {
        let f = Fixture::new();
        f.double.roster.lock().unwrap()["computers"][0][field] = value;
        let refused = f
            .send(
                REQUEST,
                json!({"request": "k", "refreshBlob": key_request(ACCOUNT)}),
            )
            .await
            .unwrap_err();
        assert_eq!(refused.code, "not_paired", "{field}");
        assert_eq!(f.double.keys_given.load(SeqCst), 0);
    }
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
        paired_through: None,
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

#[tokio::test]
async fn backup_join_that_ends_unanswered_takes_the_computer_off_the_list_again() {
    let f = Fixture::new();
    f.double.approval_retry.store(1, SeqCst);
    f.seal("r").await;
    assert_eq!(f.double.challenges.load(SeqCst), 1);
    CLOCK.set(NOW + DAY_MS);
    f.double.undo_fails.store(1, SeqCst);
    f.tick().await;
    let failed = json!({"state":"failed", "code":"unavailable"});
    assert_eq!(f.status("r").await, failed);
    assert_eq!(f.undone(), 0);

    // It pauses between tries, and a restart tries at once.
    f.tick().await;
    f.tick().await;
    assert_eq!(f.undone(), 1);
    CLOCK.set(now() + MINUTE_MS);
    f.tick().await;
    assert_eq!(f.undone(), 2);
    *f.undo_pause.lock().unwrap() = Pause::default();
    f.double.undo_fails.store(0, SeqCst);
    f.tick().await;
    assert_eq!(
        *f.double.undone.lock().unwrap(),
        ["challenge-1", "challenge-1", "challenge-1"]
    );
    f.tick().await;
    assert_eq!(f.undone(), 3);
    assert_eq!(f.status("r").await, failed);
}

#[tokio::test]
async fn backup_join_gives_up_on_an_entry_after_a_week_without_holding_up_other_joins() {
    let f = Fixture::new();
    f.double.approval_retry.store(1, SeqCst);
    f.double.undo_fails.store(1, SeqCst);
    f.seal("stuck").await;
    CLOCK.set(NOW + DAY_MS);
    f.tick().await;
    f.tick().await;
    f.double.approval_retry.store(0, SeqCst);
    f.seal("next").await;
    assert_eq!(f.status("next").await["approveBlob"], "sealed");
    CLOCK.set(NOW + DAY_MS + RETENTION_MS);
    f.tick().await;
    let tries = f.undone();
    CLOCK.set(now() + DAY_MS);
    f.tick().await;
    assert_eq!(f.undone(), tries);
    assert_eq!(f.status("stuck").await["state"], "failed");
}

/// The join of the computer that signs `key_request`, up to the sealed answer.
async fn join_of_the_asking_computer(f: &Fixture) -> [u8; 32] {
    let key = ed25519_dalek::SigningKey::from_bytes(&[2; 32])
        .verifying_key()
        .to_bytes();
    let blob = b64url_encode(&EnrollmentRequest::new(ACCOUNT, key, [3; 32]).encode());
    f.send(REQUEST, json!({"request": "r", "requestBlob": blob}))
        .await
        .unwrap();
    f.double
        .cards
        .lock()
        .unwrap()
        .answer("allow", Some("verified"), None);
    f.tick().await;
    f.status("r").await;
    f.tick().await;
    key
}

#[tokio::test]
async fn a_computer_whose_join_was_called_off_gets_no_keys() {
    let f = Fixture::new();
    let ask = || {
        f.send(
            REQUEST,
            json!({"request": "k", "refreshBlob": key_request(ACCOUNT)}),
        )
    };
    f.double.approval_retry.store(1, SeqCst);
    f.double.undo_fails.store(1, SeqCst);
    let key = join_of_the_asking_computer(&f).await;
    let offer = || f.store.backup_join_offer("r").unwrap();
    assert!(offer().unwrap().challenge_id.is_some());
    let list = [([7; 32], [7; 16]), (key, [0xab; 16])];

    // It ends, and the other computer is still on the list for a week and more.
    for at in [DAY_MS, 2 * DAY_MS, DAY_MS + RETENTION_MS, 9 * RETENTION_MS] {
        CLOCK.set(NOW + at);
        f.tick().await;
        f.tick().await;
        let refused = ask().await.unwrap_err();
        assert_eq!(refused.code, "not_in_backup", "{at}");
        let given_up = at >= DAY_MS + RETENTION_MS;
        let told = left_on_list(&f.store, &list);
        assert_eq!(told.is_some(), given_up, "{at}: {told:?}");
        assert_eq!(left_on_list(&f.store, &list[..1]), None);
    }
    assert_eq!(f.double.keys_given.load(SeqCst), 0);
    let name = offer().unwrap().requester_name;
    assert_eq!(
        left_on_list(&f.store, &list).unwrap(),
        format!(
            "Computer \"{name}\" (abababab) never finished joining your backup but is still on \
             its list, so remove it there"
        )
    );

    // Somebody removed it.
    f.double.off_list.store(1, SeqCst);
    f.tick().await;
    assert!(offer().is_none());
    assert_eq!(left_on_list(&f.store, &list), None);
}

#[tokio::test]
async fn a_computer_that_finished_its_join_or_was_let_in_elsewhere_gets_the_keys() {
    let ask = || json!({"request": "k", "refreshBlob": key_request(ACCOUNT)});
    // It read its answer.
    let f = Fixture::new();
    join_of_the_asking_computer(&f).await;
    assert_eq!(f.status("r").await["approveBlob"], "sealed");
    f.send(REQUEST, ask()).await.unwrap();
    // The join ended here, and nothing of it is left on the list. If the
    // account lists the computer now, another one let it in.
    let f = Fixture::new();
    f.double.approval_retry.store(1, SeqCst);
    join_of_the_asking_computer(&f).await;
    CLOCK.set(NOW + DAY_MS);
    f.tick().await;
    f.send(REQUEST, ask()).await.unwrap_err();
    f.tick().await;
    assert_eq!(f.undone(), 1);
    f.send(REQUEST, ask()).await.unwrap();
}

#[tokio::test]
async fn backup_join_never_takes_back_a_computer_that_was_handed_the_answer() {
    let f = Fixture::new();
    f.seal("r").await;
    assert_eq!(f.status("r").await["approveBlob"], "sealed");
    CLOCK.set(NOW + RETENTION_MS - 1);
    f.file("later").await.unwrap();
    f.tick().await;
    assert_eq!(f.status("r").await["approveBlob"], "sealed");
    CLOCK.set(NOW + 2 * RETENTION_MS);
    f.tick().await;
    assert_eq!(f.undone(), 0);
}

#[tokio::test]
async fn backup_join_takes_back_a_computer_that_never_read_the_answer() {
    // It asks again, so it has given up the first try, or it never comes back.
    for asks_again in [true, false] {
        let f = Fixture::new();
        f.seal("r").await;
        if asks_again {
            f.file("again").await.unwrap();
        } else {
            CLOCK.set(NOW + RETENTION_MS);
            f.tick().await;
        }
        f.tick().await;
        assert_eq!(f.undone(), 1);
        assert_eq!(
            f.status("r").await,
            json!({"state":"failed", "code":"unavailable"})
        );
    }
}

/// Alfonso on this computer answers without a phone, so these records name no
/// device. Only the yes says that the person was verified.
#[tokio::test]
async fn backup_join_reads_an_answer_given_on_the_same_computer() {
    for (recorded, state) in [
        (
            include_str!("../../../tests/fixtures/backup-join-upstream/desktop-answers-requester-v1/backup-join-allow.json"),
            "approved",
        ),
        (
            include_str!("../../../tests/fixtures/backup-join-upstream/desktop-answers-requester-v1/backup-join-decline.json"),
            "declined",
        ),
    ] {
        let mut recorded: Value = serde_json::from_str(recorded).unwrap();
        let f = Fixture::new();
        f.file("r").await.unwrap();
        {
            let mut cards = f.double.cards.lock().unwrap();
            let live = cards.live.take().unwrap();
            let records = &mut recorded["requester_answers"]["reply"]["result"]["records"];
            assert_eq!(records.as_array().unwrap().len(), 1);
            assert_eq!(records[0]["answered_surface"], "operator_app");
            let mut answer = apply_card_identity(records[0].take(), &live);
            // A yes counts for a day.
            answer["answered_at_ms"] = json!(now());
            cards.settled.push(answer);
        }
        f.tick().await;
        assert_eq!(f.status("r").await["state"], state);
    }
}
