//! A computer was removed, and something broke off before the backup keys
//! changed. The change comes anyway, once, and from a computer that may make it.

use super::household::{addition, pseudonym, removal, with_recovery_key, Home, Household, ACCOUNT};
use super::replace::{ask, let_in, recovery};
use crate::approval::prepare_call;
use crate::backup_app::{now_ms, with_test_clock};
use crate::enrollment::key_change;
use crate::enrollment::recovery_renewal::check_enrollment;
use crate::enrollment::recovery_seal::with_test_reply;
use crate::enrollment::revoke::{read_revoke_chain, take_off_list, KEYS_STAY};
use crate::keystore::{crash_at, CrashPoint, RecoveryRenewalState};
use crate::test_support::kdf;
use crate::*;
use ed25519_dalek::SigningKey;
use engram_core::control::{self, RecordBody};
use engram_core::enrollment::refresh;
use engram_core::jwt::b64url_encode;

const MINUTE: u64 = 60_000;
const LOOK: u64 = 5 * MINUTE;
const DAY: u64 = 24 * 60 * MINUTE;
const ITSELF: &str = "A computer was removed from the backup, but the backup keys haven't changed yet. This finishes by itself.";
const ONCE_MORE: &str = "A computer was removed from the backup, but the backup keys haven't changed yet. Remove that computer once more to finish it.";

type Reply = Result<serde_json::Value, (String, String)>;

/// Run with a vault that has another recovery key than the account.
fn with_another_key<T>(run: impl FnOnce() -> T) -> T {
    let reply = json!({"result": {
        "key_b64url": b64url_encode(&[2; 32]), "recovery_key_id": hex16(&[2; 16]),
    }});
    with_test_reply(
        Box::leak(reply.to_string().into_bytes().into_boxed_slice()),
        run,
    )
}

fn revoke_params(key: &SigningKey) -> serde_json::Value {
    json!({"confirm": true, "devicePseudonym": hex16(&pseudonym(key))})
}

/// Show the question at `home`, then answer it with yes.
fn remove(home: &Home, params: &serde_json::Value) -> Reply {
    let approval = prepare_call(&home.state, REVOKE_OP, params)?;
    home.state.revoke_prepared(params, approval.revoke.as_ref())
}

/// A look of the schedule at `home`.
fn look(home: &Home, now: u64) {
    with_recovery_key(|| home.state.finish_owed_key_change_at(now));
}

/// A removes C, and the key change after it doesn't get through.
fn interrupted() -> Household {
    let home = Household::new();
    interrupt(&home, &home.c);
    home
}

fn interrupt(home: &Household, key: &SigningKey) {
    let refuse = |refuse| home.cloud.state.lock().unwrap().refuse_rotation = refuse;
    refuse(true);
    let refused = with_recovery_key(|| remove(&home.a, &revoke_params(key))).unwrap_err();
    assert_eq!(refused.0, "rotation_not_committed");
    refuse(false);
    assert_eq!(key_changes(home), 0);
}

fn key_changes(home: &Household) -> usize {
    let rotates = |body: &RecordBody| matches!(body, RecordBody::KeyRotate { .. });
    home.chain().iter().filter(|r| rotates(&r.body)).count()
}

fn requests(home: &Household) -> usize {
    home.cloud.state.lock().unwrap().requests.len()
}

fn journal(home: &Home) -> Option<engram_store::RevokeJournal> {
    home.state.store.as_ref().unwrap().revoke_journal().unwrap()
}

/// When `home` first saw that the change is owed.
fn since(home: &Home) -> u64 {
    home.load().persisted().owed_removals()[0].since_ms
}

fn is_noted(home: &Home) -> bool {
    !home.load().persisted().owed_removals().is_empty()
}

/// The code and sentence of the overview.
fn page(home: &Home, now: u64) -> (serde_json::Value, serde_json::Value) {
    home.state.refresh_health_cache();
    let page = with_test_clock(now, || home.state.backup_overview(&json!({}))).unwrap();
    (page["code"].clone(), page["sentence"].clone())
}

fn health(home: &Home, now: u64) -> String {
    home.state.refresh_health_cache();
    with_test_clock(now, || home.state.health_report().1)
}

/// The rows of the list of computers that have something to do with this.
fn marked_rows(home: &Home, now: u64) -> Vec<serde_json::Value> {
    let reply = with_test_clock(now, || home.state.backup_computers(&json!({}))).unwrap();
    let rows = reply["items"].as_array().unwrap().iter();
    rows.filter(|row| row.get("keyChangeOwed").is_some() || row.get("removed").is_some())
        .cloned()
        .collect()
}

/// `to` gets the changed keys from `from`, as every other computer does.
fn hand_over_keys(from: &Home, to: &Home) {
    to.state.check_membership();
    let request = to.state.request_backup_keys().unwrap();
    let blob = request.params()["refreshBlob"].as_str().unwrap().to_owned();
    let answer = from.state.answer_key_request(&blob).unwrap();
    to.state.add_answered_keys(&request, &answer).unwrap();
}

/// The keys have changed once, nothing is left to do, and both can back up.
fn assert_settled(home: &Household, what: &str) {
    assert_eq!(key_changes(home), 1, "{what}");
    for (from, to) in [(&home.a, &home.b), (&home.b, &home.a)] {
        to.state.check_membership();
        if to.state.lacks_backup_keys() {
            hand_over_keys(from, to);
        }
    }
    let count = home.chain().len();
    for computer in [&home.a, &home.b] {
        look(computer, now_ms() + 30 * DAY);
        assert!(!is_noted(computer), "{what}");
        assert!(journal(computer).is_none(), "{what}");
        let store = computer.state.store.as_ref().unwrap();
        assert!(store.rotation_wal().unwrap().is_none(), "{what}");
        let ks = computer.load();
        assert_eq!(ks.verified_key_epoch, Some(1), "{what}");
        ks.require_current_bmks().unwrap();
        let (code, _) = page(computer, now_ms() + LOOK);
        assert_ne!(code, "key_change_owed", "{what}");
    }
    assert_eq!(home.a.load().bmks, home.b.load().bmks, "{what}");
    assert_eq!(home.chain().len(), count, "{what}");
}

#[test]
fn the_computer_that_began_finishes_by_itself_after_a_restart() {
    let _slot = kdf();
    let mut home = interrupted();
    let seen = since(&home.a);
    for (now, told) in [(seen + 10 * MINUTE - 1, false), (seen + 10 * MINUTE, true)] {
        let (code, sentence) = page(&home.a, now);
        assert_eq!(code == "key_change_owed", told, "{code}");
        assert_eq!(sentence == ITSELF, told, "{sentence}");
        assert_eq!(health(&home.a, now).contains(ITSELF), told);
    }
    assert!(marked_rows(&home.a, seen + LOOK * 3).is_empty());

    home.restart_a();
    look(&home.a, now_ms());

    assert_eq!(key_changes(&home), 1);
    assert_eq!(home.a.load().bmks.len(), 2);
    assert!(!health(&home.a, seen + 10 * MINUTE).contains("removed"));
    assert_settled(&home, "after a restart");
}

/// Another computer saw the history between the two records. It must not say for
/// a day that the change is owed.
#[test]
fn a_computer_that_saw_only_the_removal_hears_of_the_key_change_before_it_is_news() {
    let _slot = kdf();
    let home = interrupted();
    home.b.state.check_membership();
    look(&home.a, now_ms());
    assert_eq!(key_changes(&home), 1);
    let seen = since(&home.b);
    look(&home.b, seen + LOOK);
    assert!(!is_noted(&home.b));
    let (code, _) = page(&home.b, seen + 10 * MINUTE);
    assert_ne!(code, "key_change_owed");
}

/// The answer to the removal itself was lost. Only the history knows that it is
/// in there.
#[test]
fn a_removal_whose_answer_was_lost_goes_on_too() {
    let _slot = kdf();
    let mut home = Household::new();
    home.cloud.state.lock().unwrap().drop_append_and_readback = true;
    let lost = with_recovery_key(|| remove(&home.a, &revoke_params(&home.c))).unwrap_err();
    assert_eq!(lost.0, "revoke_reconcile_failed");
    home.cloud.state.lock().unwrap().unreadable = false;
    assert!(!is_noted(&home.a));
    home.restart_a();
    look(&home.a, now_ms());
    assert_settled(&home, "the answer was lost");
}

/// The person saw an error, so nobody is taken off the list later without a new
/// answer.
#[test]
fn a_removal_that_never_got_through_waits_for_the_person() {
    let _slot = kdf();
    let mut home = Household::new();
    home.cloud.state.lock().unwrap().refuse_append = true;
    let refused = with_recovery_key(|| remove(&home.a, &revoke_params(&home.c))).unwrap_err();
    assert_eq!(refused.0, "revoke_not_committed");
    home.cloud.state.lock().unwrap().refuse_append = false;
    let chain = home.chain();
    let sent = home.cloud.state.lock().unwrap().sent.len();
    home.restart_a();
    let start = now_ms();
    for hours in 0..48 {
        look(&home.a, start + hours * 60 * MINUTE);
    }
    assert_eq!(home.chain(), chain);
    assert_eq!(home.cloud.state.lock().unwrap().sent.len(), sent);
    assert!(journal(&home.a).is_some());
    let (code, _) = page(&home.a, start + 48 * 60 * MINUTE);
    assert_ne!(code, "key_change_owed");

    let reply = with_recovery_key(|| remove(&home.a, &revoke_params(&home.c))).unwrap();
    assert_eq!(reply["complete"], true, "{reply}");
    assert_settled(&home, "the person tried again");
}

#[test]
fn another_recovery_key_needs_the_person_and_the_page_says_so() {
    let _slot = kdf();
    let mut home = Household::new();
    // Names are remembered for the whole process, so this test gets a computer and a
    // name that no other test has.
    let d = SigningKey::from_bytes(&[0x7D; 32]);
    home.append(&home.a.signer(), addition(&d));
    home.a.state.check_membership();
    let ks = home.a.load();
    let name = engram_core::device_name::seal(
        ks.bmk_ref_for_epoch(0).unwrap(),
        &ks.keyset_id,
        &ks.account_id,
        pseudonym(&d),
        0,
        "Loft laptop",
    );
    interrupt(&home, &d);
    home.restart_a();
    let (seen, chain) = (since(&home.a), home.chain());
    let later = seen + 10 * MINUTE;
    let another = |at| with_another_key(|| home.a.state.finish_owed_key_change_at(at));
    // The key change was signed already, so only the history tells whether it
    // got there. It didn't.
    another(now_ms());
    for looks in 1..=24 {
        another(now_ms() + looks * LOOK);
    }
    assert_eq!(home.chain(), chain);
    assert_eq!(
        page(&home.a, later),
        (json!("key_change_owed"), json!(ONCE_MORE))
    );
    assert!(marked_rows(&home.a, later - 1).is_empty());
    let device = hex16(&pseudonym(&d));
    let mut row = json!({
        "computer": device, "thisComputer": false, "machine": null,
        "removed": true, "keyChangeOwed": true,
    });
    assert_eq!(marked_rows(&home.a, later), std::slice::from_ref(&row));
    let health_cause = || {
        let report = with_test_clock(later, || home.a.state.current_health_report());
        assert_eq!(report.metrics["backupProblem"]["code"], "key_change_owed");
        compare_overview_causes(report)
    };
    assert_eq!(
        health_cause(),
        json!([{"code":"key_change_needs_person", "group":"permission"}])
    );

    // Its name is known if this process read it before.
    crate::device_name::roster_names(&ks, &json!({"names": [name.unwrap()]}));
    row["name"] = json!("Loft laptop");
    assert_eq!(marked_rows(&home.a, later), [row]);
    let (_, sentence) = page(&home.a, later);
    let sentence = sentence.as_str().unwrap();
    assert!(
        sentence.ends_with("yet. Remove \"Loft laptop\" once more to finish it."),
        "{sentence}"
    );
    home.a.state.refresh_health_cache();
    let summary = with_test_clock(later, || home.a.state.health_report_with_summary()).3;
    assert!(summary.unwrap().starts_with(sentence.trim_end_matches('.')));
    assert_eq!(
        health_cause(),
        json!([{
            "code":"key_change_needs_person", "group":"permission", "values":{"computer_name":"\"Loft laptop\""}
        }])
    );

    with_another_key(|| {
        let approval = prepare_call(&home.a.state, REVOKE_OP, &revoke_params(&d)).unwrap();
        let question = approval.summary.unwrap();
        assert!(question.contains("recovery key has changed"), "{question}");
        home.a
            .state
            .revoke_prepared(&revoke_params(&d), approval.revoke.as_ref())
            .unwrap();
    });
    assert!(marked_rows(&home.a, later).is_empty());
    assert_settled(&home, "the person repeated it");
}

fn compare_overview_causes(report: crate::health::HealthReport) -> serde_json::Value {
    let expected = json!(report.causes);
    let overview = crate::backup_app::overview_tests::render_health_problem(
        Some(report.metrics["backupProblem"].clone()),
        report.causes,
    );
    assert_eq!(overview["causes"], expected);
    expected
}

#[test]
fn another_computer_changes_the_keys_after_a_day_and_not_earlier() {
    let _slot = kdf();
    let home = interrupted();
    let known_to_c = home.a.load();
    home.b.state.check_membership();
    let due = since(&home.b) + DAY;
    let asked = requests(&home);
    for looks in 0..24 * 12 {
        look(&home.b, since(&home.b) + looks * LOOK);
    }
    look(&home.b, due - 1);
    assert_eq!(key_changes(&home), 0);
    let cost = requests(&home) - asked;
    assert!((23..=25).contains(&cost), "a sign-in every hour: {cost}");
    assert_eq!(page(&home.b, due - 1).1, ITSELF);
    let report = with_test_clock(due - 1, || home.b.state.current_health_report());
    assert_eq!(report.metrics["backupProblem"]["code"], "key_change_owed");
    assert_eq!(
        compare_overview_causes(report),
        json!([{"code":"key_change_owed", "group":"wait"}])
    );

    look(&home.b, due);

    assert_eq!(key_changes(&home), 1);
    let last = home.chain().pop().unwrap();
    assert_eq!(
        last.signer_pubkey,
        home.b.signer().verifying_key().to_bytes()
    );
    // What C has opens nothing from now on, and nobody gives it the new key.
    let now = home.b.load();
    assert_eq!(now.verified_key_epoch, Some(1));
    let new_key = now.bmk_for_epoch(1).unwrap();
    assert!(known_to_c.bmks.iter().all(|(_, old)| *old != new_key));
    let request = refresh::sign_request(ACCOUNT, &home.c, now.control_head, [5; 32]);
    let refused = home.b.state.answer_key_request(&b64url_encode(&request));
    assert_eq!(refused.unwrap_err().0, "not_in_backup");

    // The first computer comes back with a key change that is signed already.
    // That it was too late is no failure.
    assert!(journal(&home.a).is_some());
    look(&home.a, now_ms());
    assert!(journal(&home.a).is_none());
    assert_settled(&home, "another computer finished");
}

/// The computer that removed the other one lost its keys, and its journal went
/// with the old setup.
#[test]
fn a_computer_that_got_back_in_still_changes_the_keys() {
    let _slot = kdf();
    for with_the_recovery_key in [false, true] {
        let what = format!("with the recovery key: {with_the_recovery_key}");
        let home = interrupted();
        home.a.file().lose_keys_for_test();
        if with_the_recovery_key {
            home.a.state.recover(&recovery(&home)).unwrap();
        } else {
            let blobs = let_in(&home.b, &ask(&home.a).unwrap());
            home.a.state.enroll_join_complete(&blobs).unwrap();
        }
        assert!(journal(&home.a).is_none(), "{what}");
        // The check after every start and every new setup.
        with_recovery_key(|| check_enrollment(&home.a.state)).unwrap();
        let due = since(&home.a) + DAY;
        look(&home.a, due - 1);
        assert_eq!(key_changes(&home), 0, "{what}");

        look(&home.a, due);

        assert_eq!(key_changes(&home), 1, "{what}");
        assert_settled(&home, &what);
    }
}

#[test]
fn two_computers_that_finish_at_the_same_moment_change_the_keys_once() {
    let _slot = kdf();
    for round in 0..4 {
        let home = interrupted();
        home.b.state.check_membership();
        let due = since(&home.b) + DAY;
        std::thread::scope(|scope| {
            for computer in [&home.a, &home.b] {
                scope.spawn(move || look(computer, due));
            }
        });
        assert_settled(&home, &format!("round {round}"));
    }

    // The other one was faster by so little that this one has signed its own
    // key change already.
    let home = interrupted();
    home.b.state.check_membership();
    let due = since(&home.b) + DAY;
    home.cloud.state.lock().unwrap().refuse_rotation = true;
    look(&home.b, due);
    assert!(journal(&home.b).is_some());
    home.cloud.state.lock().unwrap().refuse_rotation = false;
    look(&home.a, due);
    assert_eq!(key_changes(&home), 1);
    look(&home.b, due + LOOK);
    assert_settled(&home, "both had signed");
}

#[test]
fn a_declined_key_change_stays_declined_on_every_computer() {
    let _slot = kdf();
    let home = Household::new();
    let mut params = revoke_params(&home.c);
    params["declineRotation"] = json!(true);
    let reply = with_recovery_key(|| remove(&home.a, &params)).unwrap();
    assert_eq!(reply["rotationDeclined"], true, "{reply}");
    let old_entry = SigningKey::from_bytes(&[0x7E; 32]);
    home.append(&home.a.signer(), addition(&old_entry));
    let target = home.a.state.cloud_target(&json!({})).unwrap();
    home.a.state.check_membership();
    let ks = home.a.load();
    target.ensure_worker_token(&ks).unwrap();
    let (chain, roster) = read_revoke_chain(&target, &ks).unwrap();
    let key = old_entry.verifying_key().to_bytes();
    take_off_list(&target, &ks, &chain, &roster, key).unwrap();
    let chain = home.chain();

    for computer in [&home.a, &home.b] {
        computer.state.check_membership();
        assert!(!is_noted(computer));
        let asked = requests(&home);
        look(computer, now_ms() + 30 * DAY);
        assert_eq!(requests(&home), asked);
        let (code, _) = page(computer, now_ms() + DAY);
        assert_ne!(code, "key_change_owed");
        let refused = with_recovery_key(|| remove(computer, &revoke_params(&home.c)));
        assert_eq!(refused.unwrap_err().0, "device_not_found");
    }
    assert_eq!(home.chain(), chain);
}

/// An earlier version didn't write into the record that the person declined.
/// Only the computer that wrote it knows.
#[test]
fn an_older_declined_key_change_stays_declined_where_it_was_declined() {
    let _slot = kdf();
    let home = Household::new();
    let store = home.a.state.store.as_ref().unwrap();
    let declined = |attempt: &control::ControlRecord| engram_store::RevokeJournal {
        id: *blake3::hash(&control::record_to_bytes(attempt)).as_bytes(),
        account_id: ACCOUNT,
        target: pseudonym(&home.c),
        attempts: vec![control::record_to_bytes(attempt)],
        derivation_seed: None,
        seal_format: None,
        recovery_key_id: None,
        decline_rotation: true,
        capacity_blocked: false,
    };
    // Signed by the earlier version and never sent. What lands says it.
    let head = home.chain().pop().unwrap();
    let signed = control::sign_record(
        control::record_hash(&head),
        head.seq + 1,
        &home.a.signer(),
        removal(&home.c),
    );
    store.put_revoke_journal(&declined(&signed)).unwrap();
    home.a.state.revoke(&revoke_params(&home.c)).unwrap();
    let landed = home.chain().pop().unwrap();
    assert!(
        matches!(landed.body, RecordBody::RosterRevoke { reason_class, .. } if reason_class == KEYS_STAY)
    );

    // One that has landed as it was.
    let d = SigningKey::from_bytes(&[0x7F; 32]);
    home.append(&home.a.signer(), addition(&d));
    home.append(&home.a.signer(), removal(&d));
    let old = home.chain().pop().unwrap();
    let row = declined(&old);
    store.put_revoke_journal(&row).unwrap();
    store.complete_declined_revoke(row.id, row.id).unwrap();
    home.a.state.check_membership();
    assert!(is_noted(&home.a));
    look(&home.a, now_ms() + 30 * DAY);
    assert_eq!(key_changes(&home), 0);
    let (code, _) = page(&home.a, now_ms() + DAY);
    assert_ne!(code, "key_change_owed");
}

#[derive(Clone, Copy, Debug)]
enum Stop {
    /// Right after the journal was written.
    Journal,
    /// The key change was signed, but the cloud didn't take it.
    Signed,
    /// It is in the history, and the answer got lost.
    Landed,
    /// The new key is in the vault, and the setup doesn't name it yet.
    KeyStored,
    /// The setup names it, and the journals are still there.
    Named,
}

#[test]
fn a_crash_after_any_step_leaves_the_change_owed_or_done() {
    let _slot = kdf();
    use Stop::*;
    for began_here in [true, false] {
        for stop in [Journal, Signed, Landed, KeyStored, Named] {
            let what = format!("began here: {began_here}, {stop:?}");
            let mut home = interrupted();
            home.b.state.check_membership();
            let at = if began_here {
                now_ms()
            } else {
                since(&home.b) + DAY
            };
            {
                let computer = if began_here { &home.a } else { &home.b };
                let mut cloud = home.cloud.state.lock().unwrap();
                match stop {
                    Journal => {}
                    Signed => cloud.refuse_rotation = true,
                    Landed => cloud.drop_append_and_readback = true,
                    KeyStored => crash_at(CrashPoint::CeremonyPut),
                    Named => crash_at(CrashPoint::CeremonyState),
                }
                drop(cloud);
                if !matches!(stop, Journal) {
                    look(computer, at);
                } else if !began_here {
                    let ks = computer.load();
                    let chain = home.chain();
                    let roster = control::verify_chain(&chain).unwrap();
                    key_change::begin(
                        &ks,
                        computer.state.store.as_ref().unwrap(),
                        (&chain, &roster),
                        chain.last().unwrap(),
                        enrollment::recovery_seal::SealPlan::Vault([1; 16]),
                    )
                    .unwrap();
                }
                assert!(journal(computer).is_some(), "{what}");
                let landed = matches!(stop, Landed | KeyStored | Named);
                assert_eq!(key_changes(&home), usize::from(landed), "{what}");
                let mut cloud = home.cloud.state.lock().unwrap();
                cloud.refuse_rotation = false;
                cloud.unreadable = false;
            }
            if began_here {
                home.restart_a();
                look(&home.a, at);
            } else {
                home.restart_b();
                look(&home.b, at);
            }
            assert_settled(&home, &what);
        }
    }
}

/// The key change got through, its answer didn't, and then the recovery key
/// changed. No question is left, and nobody else has the new key.
#[test]
fn a_key_change_in_the_history_needs_no_recovery_key_to_finish() {
    let _slot = kdf();
    let mut home = interrupted();
    home.cloud.state.lock().unwrap().drop_append_and_readback = true;
    look(&home.a, now_ms());
    home.cloud.state.lock().unwrap().unreadable = false;
    assert_eq!(key_changes(&home), 1);
    home.restart_a();
    with_another_key(|| home.a.state.finish_owed_key_change_at(now_ms()));
    assert_settled(&home, "another recovery key");
}

#[test]
fn a_computer_without_all_keys_or_with_another_recovery_key_changes_nothing() {
    let _slot = kdf();
    let home = Household::new();
    // B lacks the key from the removal of this one.
    let d = SigningKey::from_bytes(&[0x7C; 32]);
    home.append(&home.a.signer(), addition(&d));
    home.a.state.check_membership();
    home.a_removes(&d);
    home.append(&home.a.signer(), removal(&home.c));
    home.b.state.check_membership();
    let chain = home.chain();
    let due = since(&home.b) + DAY;
    look(&home.b, due);
    assert_eq!(home.chain(), chain);
    assert!(journal(&home.b).is_none());
    assert!(home.b.state.lacks_backup_keys());

    let home = Household::new();
    home.append(&home.a.signer(), removal(&home.c));
    home.b.state.check_membership();
    let chain = home.chain();
    let ks = home.b.load();
    let known = ks.recovery_renewal();
    let never_matched = RecoveryRenewalState {
        last_matched_id: Some([9; 16]),
        different_key: true,
        ..known
    };
    home.b
        .file()
        .update_recovery_renewal(&ks, ks.wrapper_locator, known, never_matched)
        .unwrap();
    let seen = since(&home.b);
    let due = seen + DAY;
    for now in [seen, due, due + DAY] {
        with_another_key(|| home.b.state.finish_owed_key_change_at(now));
    }
    assert_eq!(home.chain(), chain);
    assert_eq!(page(&home.b, seen + 10 * MINUTE).1, ONCE_MORE);
    assert_eq!(marked_rows(&home.b, seen + 10 * MINUTE).len(), 1);
    // The vault gets the right key, and then it goes on.
    look(&home.b, due);
    assert_eq!(key_changes(&home), 1);
}

#[test]
fn removing_a_computer_again_that_is_off_the_list_finishes_the_key_change() {
    let _slot = kdf();
    let home = Household::new();
    let params = revoke_params(&home.c);
    let before = with_recovery_key(|| prepare_call(&home.b.state, REVOKE_OP, &params)).unwrap();
    assert!(before.summary.unwrap().starts_with("remove computer"));
    interrupt(&home, &home.c);
    home.b.state.check_membership();

    // That answer was about something else.
    let refused = with_recovery_key(|| {
        home.b
            .state
            .revoke_prepared(&params, before.revoke.as_ref())
    });
    assert_eq!(refused.unwrap_err().0, "revoke_changed");
    assert_eq!(key_changes(&home), 0);

    let asked = with_recovery_key(|| prepare_call(&home.b.state, REVOKE_OP, &params)).unwrap();
    let question = asked.summary.unwrap();
    assert!(
        question.starts_with("finish removing computer"),
        "{question}"
    );
    assert!(question.contains("change the backup keys"), "{question}");
    let plan = asked.revoke.as_ref();
    let reply = with_recovery_key(|| home.b.state.revoke_prepared(&params, plan)).unwrap();
    assert_eq!(reply["complete"], true, "{reply}");
    assert_eq!(key_changes(&home), 1);
    // The same yes again, after somebody has done it.
    let reply = with_recovery_key(|| home.b.state.revoke_prepared(&params, plan)).unwrap();
    assert_eq!(reply["keyEpoch"], 1, "{reply}");
    let refused = with_recovery_key(|| remove(&home.b, &params)).unwrap_err();
    assert_eq!(refused.0, "device_not_found");
    assert_settled(&home, "by hand");
}

/// Fill the history up to `length` entries.
fn fill(home: &Household, length: usize) {
    let signer = home.a.signer();
    let mut cloud = home.cloud.state.lock().unwrap();
    while cloud.chain.len() < length {
        let head = cloud.chain.last().unwrap();
        let body = RecordBody::GcPlan {
            plan_digest: [7; 32],
            sweep_epoch: head.seq + 1,
            ts: head.seq + 1,
        };
        let next = control::sign_record(control::record_hash(head), head.seq + 1, &signer, body);
        cloud.chain.push(next);
    }
    cloud.enforce_capacity = true;
}

#[test]
fn nothing_starts_at_the_end_of_the_history_or_after_a_purge() {
    let _slot = kdf();
    let home = interrupted();
    fill(&home, 4_088);
    home.b.state.check_membership();
    let due = since(&home.b) + DAY;
    let (sent, asked) = {
        let cloud = home.cloud.state.lock().unwrap();
        (cloud.sent.len(), cloud.requests.len())
    };
    for looks in 0..12 {
        look(&home.b, due + looks * LOOK);
    }
    let hour = requests(&home) - asked;
    for looks in 12..=24 * 12 {
        look(&home.b, due + looks * LOOK);
    }
    let day = requests(&home) - asked;
    eprintln!("requests at the end of the history: {hour} in the first hour, {day} in a day");
    assert!(hour <= 60 && day <= 120, "{hour}, {day}");
    assert_eq!(home.cloud.state.lock().unwrap().sent.len(), sent);
    assert!(journal(&home.b).is_none());
    // The last places are kept for the computer that removed the other one.
    look(&home.a, now_ms());
    assert_eq!(key_changes(&home), 1);

    let home = interrupted();
    home.b.state.check_membership();
    let due = since(&home.b) + DAY;
    for computer in [&home.a, &home.b] {
        computer.file().mark_cloud_purged().unwrap();
        let asked = requests(&home);
        for looks in 0..12 {
            look(computer, due + looks * LOOK);
        }
        assert_eq!(requests(&home), asked, "purged");
        let (code, _) = page(computer, due);
        assert_ne!(code, "key_change_owed");
    }
    assert_eq!(key_changes(&home), 0);
}

/// Another computer deleted the account. This one finds out by its first try.
#[test]
fn a_gone_account_is_asked_once() {
    let _slot = kdf();
    let home = interrupted();
    home.cloud.state.lock().unwrap().answer_all = Some((403, r#"{"code":"account_deleted"}"#));
    let start = now_ms();
    look(&home.a, start);
    let asked = requests(&home);
    for looks in 1..=24 * 12 {
        look(&home.a, start + looks * LOOK);
    }
    assert_eq!(requests(&home), asked);
}

/// What an owed key change costs while the cloud takes everything but the
/// change itself, and while there is no connection to speak of.
#[test]
fn a_change_that_cannot_finish_asks_ever_more_rarely() {
    let _slot = kdf();
    let cost = |home: &Household, computer: &Home, from: u64| {
        let start = requests(home);
        for looks in 0..12 {
            look(computer, from + looks * LOOK);
        }
        let hour = requests(home) - start;
        for looks in 12..24 * 12 {
            look(computer, from + looks * LOOK);
        }
        (hour, requests(home) - start)
    };
    let home = interrupted();
    home.cloud.state.lock().unwrap().refuse_rotation = true;
    let began = cost(&home, &home.a, now_ms());
    home.b.state.check_membership();
    let other = cost(&home, &home.b, since(&home.b) + DAY);
    home.cloud.state.lock().unwrap().refuse_rotation = false;
    home.a.state.key_change.forget_waits();
    let start = requests(&home);
    look(&home.a, now_ms());
    let success = requests(&home) - start;
    eprintln!(
        "requests of an owed key change (hour, day): began here {began:?}, another computer \
         {other:?}, one that succeeds {success}"
    );
    assert_eq!(key_changes(&home), 1);
    for (hour, day) in [began, other] {
        assert!(hour <= 120 && day <= 240, "{hour}, {day}");
    }
    assert!(success <= 25, "{success}");
}

/// The schedule makes no backup during a pause, but it still looks here.
#[test]
fn a_pause_does_not_stop_the_key_change() {
    let _slot = kdf();
    let Household {
        cloud: _cloud, a, ..
    } = interrupted();
    let store = a.state.store.as_ref().unwrap();
    store
        .with_backup_app_write(ACCOUNT, |write| {
            write.put_pause(engram_store::BackupPause {
                started_at_ms: now_ms(),
                until_at_ms: None,
            })
        })
        .unwrap();
    let state = std::sync::Arc::new(a.state);
    // The vault that answers on another thread has no recovery key. So the look
    // ends with the note that a person has to go on.
    let needs_person = || {
        let ks = state.enrollment().unwrap();
        let owed = state.owed_key_change(&ks.persisted()).unwrap();
        owed.needs_person
    };
    assert!(!needs_person());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .start_paused(true)
        .build()
        .unwrap();
    runtime.block_on(async {
        let schedule = tokio::spawn(capture::scheduler::scheduler_loop(state.clone()));
        for _ in 0..200 {
            tokio::time::sleep(std::time::Duration::from_secs(10)).await;
            if needs_person() {
                break;
            }
        }
        schedule.abort();
        let _ = schedule.await;
    });
    assert!(needs_person());
}
