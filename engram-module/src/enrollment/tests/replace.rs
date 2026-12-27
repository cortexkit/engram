//! A computer that fell out of the backup gets a new place in it, and only then.

use super::household::{addition, pseudonym, Home, Household, ACCOUNT};
use crate::cloud::CloudError;
use crate::enrollment::ceremony::APPROVAL_CLOCK;
use crate::enrollment::key_refresh::HISTORY_MISMATCH;
use crate::enrollment::old_entry::{DAY_MS, QUIET_DAYS};
use crate::enrollment::replace::{self, FellOut, Replaced};
use crate::enrollment::revoke::{take_off_list, KEYS_STAY, ORDINARY_CONTROL_LIMIT};
use crate::keystore::replacement::QuietEntry;
use crate::keystore::{crash_at, vault::VaultError, CrashPoint, KeystoreError};
use crate::test_support::{door_admit, kdf};
use crate::*;
use engram_core::control::{self, RecordBody};
use engram_core::jwt::b64url_encode;

pub(super) const CONVERSATION: [u8; 16] = [0x77; 16];

const STEPS: [CrashPoint; 5] = [
    CrashPoint::ReplacementKeys,
    CrashPoint::ReplacementNote,
    CrashPoint::ReplacementVault,
    CrashPoint::ReplacementAside,
    CrashPoint::ReplacementInstalled,
];

fn refusal_of_a_removed_computer() -> CloudError {
    CloudError::Rejected(403, r#"{"code":"device_not_enrolled"}"#.into())
}

pub(super) fn locked() -> VaultError {
    VaultError::Unavailable("injected: vault_locked".into())
}

/// The request of a computer that wants in, as it goes to another one.
pub(super) fn ask(home: &Home) -> Result<String, (String, String)> {
    let request = json!({"accountId": hex16(&ACCOUNT)});
    let reply = home.state.enroll_join_request(&request)?;
    Ok(reply["requestBlob"].as_str().unwrap().to_owned())
}

/// The answer of a computer whose person said yes.
pub(super) fn let_in(approver: &Home, request: &str) -> serde_json::Value {
    let challenge = approver
        .state
        .enroll_challenge(&json!({"requestBlob": request}))
        .unwrap();
    let approved = approver
        .state
        .enroll_approve(&json!({"challengeId": challenge["challengeId"], "confirm": true}))
        .unwrap();
    json!({"challengeBlob": challenge["challengeBlob"], "approveBlob": approved["approveBlob"]})
}

pub(super) fn recovery(home: &Household) -> serde_json::Value {
    json!({
        "accountId": hex16(&ACCOUNT),
        "accountJwt": "fixture-account-jwt",
        "workerUrl": home.cloud.url,
        "derivedKey": b64url_encode(&[1; 32]),
    })
}

/// A takes B off the list, and B hears about it.
fn b_was_removed() -> Household {
    let home = Household::new();
    remember_something(&home.b);
    home.a_removes(&home.b.signer());
    home.b.state.check_membership();
    assert_eq!(home.b.state.fell_out(), Some(FellOut::Removed));
    home
}

fn b_lost_its_keys() -> Household {
    let home = Household::new();
    remember_something(&home.b);
    home.b.file().lose_keys_for_test();
    assert_eq!(
        home.b.state.fell_out(),
        Some(FellOut::KeysLost { alone: false })
    );
    home
}

/// A record that belongs to the enrollment.
fn remember_something(home: &Home) {
    let store = home.state.store.as_ref().unwrap();
    store.save_backup_join_consent_cursor(3).unwrap();
    std::fs::write(newest_backup_note(home), b"{}").unwrap();
}

fn newest_backup_note(home: &Home) -> PathBuf {
    home.directory
        .path()
        .join(crate::publication::newest_backup::FILE)
}

fn remembers(home: &Home) -> bool {
    let store = home.state.store.as_ref().unwrap();
    store.backup_join_consent_cursor().unwrap() == 3
}

/// Everything that a refused attempt must leave as it was.
struct Before {
    state_file: Vec<u8>,
    keys: Option<(u64, Vec<u8>)>,
    /// The attempt itself adds an entry to the history that this computer
    /// follows, so its state file may name a newer head.
    history_grows: bool,
}

impl Before {
    fn of(home: &Home) -> Self {
        Self {
            state_file: home.state_file(),
            keys: home.file().test_vault().item("keys"),
            history_grows: false,
        }
    }

    fn assert_same_state(&self, state_file: &[u8], what: &str) {
        if !self.history_grows {
            return assert_eq!(state_file, self.state_file, "{what}");
        }
        let without_history = |bytes: &[u8]| {
            let mut state: serde_json::Value = serde_json::from_slice(bytes).unwrap();
            for field in ["control_head", "control_seq", "roster_devices"] {
                state.as_object_mut().unwrap().remove(field).unwrap();
            }
            state
        };
        assert_eq!(
            without_history(state_file),
            without_history(&self.state_file),
            "{what}"
        );
    }

    fn assert_unchanged(&self, home: &Home, what: &str) {
        self.assert_same_state(&home.state_file(), what);
        assert_eq!(home.file().test_vault().item("keys"), self.keys, "{what}");
        assert!(!home.file().replacement_pending().unwrap(), "{what}");
        assert!(remembers(home), "{what}");
    }
}

fn assert_new_place(home: &Household, old: &keystore::Keystore, before: &Before, what: &str) {
    let b = &home.b;
    b.file().forget_cached_keys();
    let now = b.load();
    assert_ne!(now.device_seed, old.device_seed, "{what}");
    assert_ne!(now.device_pseudonym, old.device_pseudonym, "{what}");
    assert_eq!(now.bmks, home.a.load().bmks, "{what}");
    assert!(!b.file().replacement_pending().unwrap(), "{what}");
    assert!(!remembers(b), "the old identity's records are gone: {what}");
    assert!(!newest_backup_note(b).exists(), "{what}");
    let aside = b.directory.path().join("keystore.replaced.json");
    before.assert_same_state(&std::fs::read(aside).unwrap(), what);
    assert_eq!(b.state.fell_out(), None, "{what}");
    b.state.reconcile_ceremony_vault().unwrap();
    assert!(
        b.file().test_vault().item("engram.ceremony").is_none(),
        "{what}"
    );
    for (name, secret) in [
        ("new device seed", &now.device_seed),
        ("old device seed", &old.device_seed),
        ("backup key", &now.bmks[0].1),
    ] {
        b.assert_key_not_in_files(secret, &format!("{what}: {name}"));
    }
    let roster = control::verify_chain(&home.chain()).unwrap();
    assert_eq!(
        roster.devices.get(&b.signer().verifying_key().to_bytes()),
        Some(&now.device_pseudonym),
        "{what}"
    );
}

#[test]
fn a_removed_computer_gets_a_new_place_and_no_other_key_changes() {
    let _slot = kdf();
    let home = b_was_removed();
    home.b.state.refresh_health_cache();
    let health = || home.b.state.health_report().1;
    assert!(health().contains("This computer was removed from your backups."));
    let (old, before) = (home.b.load(), Before::of(&home.b));
    let staged = home.b.directory.path().join("staging").join("one");
    std::fs::create_dir_all(&staged).unwrap();
    let blobs = let_in(&home.a, &ask(&home.b).unwrap());
    before.assert_unchanged(&home.b, "asking");
    let epochs = home.a.load().bmks.len();

    let reply = home.b.state.enroll_join_complete(&blobs).unwrap();

    assert_eq!(reply["enrolled"], true, "{reply}");
    assert!(!health().contains("removed"), "{}", health());
    assert_new_place(&home, &old, &before, "removed");
    assert!(!staged.exists(), "a staged backup of the old identity");
    assert_eq!(home.b.load().old_entry(), None, "it was off the list");
    assert_eq!(home.a.load().bmks.len(), epochs);
    home.b.state.check_membership();
    assert_eq!(home.b.state.fell_out(), None);
}

#[test]
fn a_listed_computer_with_its_keys_cannot_be_made_to_start_over() {
    let _slot = kdf();
    let home = Household::new();
    remember_something(&home.b);
    assert_eq!(home.b.state.fell_out(), None);
    assert_eq!(ask(&home.b).unwrap_err().0, "already_enrolled");

    // The cloud claims a removal that no other computer signed.
    let before = Before::of(&home.b);
    let device = home.b.load().device_pseudonym;
    let claim = refusal_of_a_removed_computer();
    home.b.state.membership.observe(device, Some(&claim));
    let blobs = let_in(&home.a, &ask(&home.b).unwrap());
    let refused = home.b.state.enroll_join_complete(&blobs).unwrap_err();
    assert_eq!(refused.0, HISTORY_MISMATCH);
    before.assert_unchanged(&home.b, "still on the list");
}

#[test]
fn a_history_that_does_not_continue_its_own_leaves_a_removed_computer_as_it_was() {
    let _slot = kdf();
    let home = b_was_removed();
    let request = ask(&home.b).unwrap();
    let blobs = let_in(&home.a, &request);

    let mut forged = blobs.clone();
    let mut answer: Vec<char> = blobs["approveBlob"].as_str().unwrap().chars().collect();
    let middle = answer.len() / 2;
    answer[middle] = if answer[middle] == 'A' { 'B' } else { 'A' };
    forged["approveBlob"] = json!(answer.into_iter().collect::<String>());
    let before = Before::of(&home.b);
    home.b.state.enroll_join_complete(&forged).unwrap_err();
    before.assert_unchanged(&home.b, "a forged answer");

    // This computer knows an entry that the other one's history lacks.
    let path = home.b.directory.path().join("keystore.json");
    let mut state: serde_json::Value = serde_json::from_slice(&home.b.state_file()).unwrap();
    state["control_head"] = json!(vec![9; 32]);
    std::fs::write(&path, serde_json::to_vec_pretty(&state).unwrap()).unwrap();
    let before = Before::of(&home.b);
    let refused = home.b.state.enroll_join_complete(&blobs).unwrap_err();
    assert_eq!(refused.0, HISTORY_MISMATCH);
    before.assert_unchanged(&home.b, "another history");
}

/// The history in the other computer's answer shows the removal. The cloud's
/// history is longer by now, and in it the old key is back on the list.
#[test]
fn a_history_that_lists_the_old_key_again_leaves_a_removed_computer_as_it_was() {
    let _slot = kdf();
    let home = b_was_removed();
    let blobs = let_in(&home.a, &ask(&home.b).unwrap());
    let old_key_again = RecordBody::RosterAdd {
        new_pubkey: home.b.signer().verifying_key().to_bytes(),
        device_pseudonym: [0x44; 16],
        ts: 3,
    };
    home.append(&home.a.signer(), old_key_again);
    let before = Before::of(&home.b);
    let refused = home.b.state.enroll_join_complete(&blobs).unwrap_err();
    assert_eq!(refused.0, HISTORY_MISMATCH);
    before.assert_unchanged(&home.b, "the old key is back on the list");
}

/// The account's backup was deleted, and another computer started a new one in the
/// same account. To this computer that looks like a removal.
#[test]
fn a_computer_gets_into_a_backup_that_started_again_in_its_account() {
    let _slot = kdf();
    for lost in [false, true] {
        for step in std::iter::once(None).chain(STEPS.map(Some)) {
            let what = format!("started again, lost: {lost}, {step:?}");
            let mut home = Household::new();
            remember_something(&home.b);
            let old = home.b.load();
            home.a_starts_again();
            if lost {
                home.b.file().lose_keys_for_test();
            } else {
                home.b.state.check_membership();
                assert_eq!(home.b.state.fell_out(), Some(FellOut::Removed));
            }
            let before = Before::of(&home.b);
            let blobs = let_in(&home.a, &ask(&home.b).unwrap());
            before.assert_unchanged(&home.b, &what);

            if let Some(step) = step {
                crash_at(step);
                home.b.state.enroll_join_complete(&blobs).unwrap_err();
                crash_and_restart(&mut home, step, &before, &what);
            }
            if matches!(step, None | Some(CrashPoint::ReplacementKeys)) {
                home.b.state.enroll_join_complete(&blobs).unwrap();
            }

            assert_new_place(&home, &old, &before, &what);
            assert_ne!(home.b.load().keyset_id, old.keyset_id, "{what}");
            assert_eq!(home.b.load().old_entry(), None, "{what}");
            // Nobody else has the keys of the old backup any more.
            let earlier = home.b.file().earlier_keys().unwrap();
            assert_eq!(earlier.len(), usize::from(!lost), "{what}");
            if let Some(earlier) = earlier.first() {
                assert_eq!(earlier.account_id, ACCOUNT, "{what}");
                assert_eq!(earlier.bmk(0), Some(&old.bmks[0].1), "{what}");
            }
        }
    }
}

/// A removed computer goes on with the backup keys that it has, so it doesn't
/// matter whether it can still read those of an earlier setup. In a backup that
/// started again its own keys have to go beside them.
#[test]
fn unreadable_earlier_keys_stop_only_a_computer_that_has_to_keep_its_own_beside_them() {
    let _slot = kdf();
    let damaged = Some((3, b"not the keys".to_vec()));
    for by_recovery in [false, true] {
        for started_again in [false, true] {
            let what = format!("recovery: {by_recovery}, started again: {started_again}");
            let home = if started_again {
                let home = Household::new();
                remember_something(&home.b);
                home.a_starts_again();
                home.b.state.check_membership();
                home
            } else {
                b_was_removed()
            };
            let (old, before) = (home.b.load(), Before::of(&home.b));
            let vault = home.b.file().test_vault();
            vault.set_item("earlier-keys", 3, b"not the keys".to_vec());
            let history = home.chain();

            let result = if by_recovery {
                home.b.state.recover(&recovery(&home))
            } else {
                let request = ask(&home.b).unwrap_or_else(|error| panic!("{what}: {error:?}"));
                let blobs = let_in(&home.a, &request);
                home.b.state.enroll_join_complete(&blobs)
            };
            if started_again {
                assert_eq!(result.unwrap_err().0, "old_keys_unreadable", "{what}");
                before.assert_unchanged(&home.b, &what);
                assert!(!by_recovery || home.chain() == history, "{what}");
            } else {
                result.unwrap_or_else(|error| panic!("{what}: {error:?}"));
                assert_new_place(&home, &old, &before, &what);
            }
            assert_eq!(vault.item("earlier-keys"), damaged, "{what}");
        }
    }
}

/// A history with another keyset can come from a backup that started again, but
/// it doesn't prove that. A key refresh asks no person, so it never accepts one. A
/// join doesn't either, if the history lists the key that this computer has.
#[test]
fn a_history_with_another_keyset_is_not_enough_by_itself() {
    let _slot = kdf();
    let home = Household::new();
    remember_something(&home.b);
    let old = home.b.load();
    let request = home.b.state.request_backup_keys().unwrap();
    let blob = request.params()["refreshBlob"].as_str().unwrap().to_owned();
    home.a_starts_again();
    let before = Before::of(&home.b);
    home.a.state.answer_key_request(&blob).unwrap_err();

    // It lists the key that this computer still has, so it wasn't removed.
    let old_key = RecordBody::RosterAdd {
        new_pubkey: home.b.signer().verifying_key().to_bytes(),
        device_pseudonym: [0x44; 16],
        ts: 3,
    };
    home.append(&home.a.signer(), old_key);
    home.a.state.check_membership();
    home.a.state.answer_key_request(&blob).unwrap_err();
    let claim = refusal_of_a_removed_computer();
    let observe = |device| home.b.state.membership.observe(device, Some(&claim));
    observe(old.device_pseudonym);
    let blobs = let_in(&home.a, &ask(&home.b).unwrap());
    let refused = home.b.state.enroll_join_complete(&blobs).unwrap_err();
    assert_eq!(refused.0, HISTORY_MISMATCH);
    before.assert_unchanged(&home.b, "the old key is on the new list");
}

#[test]
fn a_vault_that_did_not_keep_the_new_keys_replaces_nothing() {
    let _slot = kdf();
    let home = b_was_removed();
    let (old, before) = (home.b.load(), Before::of(&home.b));
    let blobs = let_in(&home.a, &ask(&home.b).unwrap());
    let vault = home.b.file().test_vault();
    vault.state().loses_puts_of = Some("keys");
    home.b.state.enroll_join_complete(&blobs).unwrap_err();
    home.b.state.resume_replacement().unwrap_err();
    assert_eq!(home.b.state_file(), before.state_file);
    assert_eq!(vault.item("keys"), before.keys);
    assert!(home.b.file().replacement_pending().unwrap());

    vault.state().loses_puts_of = None;
    assert!(home.b.state.resume_replacement().unwrap());
    assert_new_place(&home, &old, &before, "the vault keeps them now");
}

#[test]
fn the_old_key_must_be_off_the_list_under_any_name() {
    let _slot = kdf();
    let home = b_was_removed();
    let old = home.b.load();
    let chain = home.chain();
    let mut roster = control::verify_chain(&chain).unwrap();
    let replaced = Replaced::if_removed(&old);
    replaced.check(&chain, &roster).unwrap();
    let key = home.b.signer().verifying_key().to_bytes();
    roster.devices.insert(key, [0x44; 16]);
    assert_eq!(
        replaced.check(&chain, &roster).unwrap_err().0,
        HISTORY_MISMATCH
    );
}

#[test]
fn a_locked_silent_or_starting_vault_has_lost_nothing() {
    let _slot = kdf();
    let home = Household::new();
    remember_something(&home.b);
    let before = Before::of(&home.b);
    let chain = home.chain();
    let (b, vault) = (&home.b, home.b.file().test_vault());
    let nothing_happens = |what: &str, code: &str| {
        b.file().forget_cached_keys();
        assert_eq!(b.state.fell_out(), None, "{what}");
        assert_eq!(ask(b).unwrap_err().0, code, "{what}");
        assert_eq!(b.state.fell_out(), None, "{what}");
        assert_eq!(home.chain(), chain, "{what}");
    };

    vault.state().refuse_all = Some(locked());
    nothing_happens("locked", "keys_unavailable");
    b.state.recover(&recovery(&home)).unwrap_err();
    vault.state().refuse_all = None;
    b.file().simulate_vault_outage();
    nothing_happens("silent", "keys_unavailable");
    b.file().end_vault_outage();
    before.assert_unchanged(b, "after an outage");

    // A vault that is just starting may list nothing for a moment.
    let items = std::mem::take(&mut vault.state().items);
    nothing_happens("the first empty answer", "keys_missing");
    assert_eq!(b.state.recover(&recovery(&home)).unwrap_err().0, "busy");
    assert_eq!(home.chain(), chain);
    vault.state().items = items;
    before.assert_unchanged(b, "after the start");
    assert_eq!(b.load().device_pseudonym, pseudonym(&b.signer()));
}

#[test]
fn a_computer_that_lost_its_keys_takes_its_old_entry_off_and_no_key_changes() {
    let _slot = kdf();
    let home = Household::new();
    let (old, before) = (home.b.load(), Before::of(&home.b));
    let old_key = home.b.signer().verifying_key().to_bytes();
    home.b.file().lose_keys_for_test();
    let blobs = let_in(&home.a, &ask(&home.b).unwrap());

    // Its last backup before that says nothing about anybody else.
    backed_up(&home, old.device_pseudonym, 4);
    home.b.state.enroll_join_complete(&blobs).unwrap();
    assert_new_place(&home, &old, &before, "lost");
    let joined = home.chain().len();
    let noted = home.b.load().old_entry_quiet().unwrap();
    for day in 1..QUIET_DAYS {
        look_on(&home, &home.b, &noted, day).unwrap();
        assert_eq!(home.b.load().old_entry(), Some(old_key));
        let days = home.b.load().old_entry_quiet().unwrap().days.unwrap();
        assert_eq!(days.0, day);
        assert_eq!(home.chain().len(), joined, "too early");
    }

    // The cloud can't take the removal now, so it stays noted.
    home.cloud.state.lock().unwrap().refuse_append = true;
    look_on(&home, &home.b, &noted, QUIET_DAYS).unwrap_err();
    assert_eq!(home.b.load().old_entry(), Some(old_key));

    home.cloud.state.lock().unwrap().refuse_append = false;
    look_on(&home, &home.b, &noted, QUIET_DAYS).unwrap();
    assert_eq!(home.b.load().old_entry(), None);
    assert_eq!(home.b.load().old_entry_quiet(), None);
    let chain = home.chain();
    assert!(
        matches!(chain.last().unwrap().body, RecordBody::RosterRevoke { revoked_pubkey, reason_class, .. }
            if revoked_pubkey == old_key && reason_class == KEYS_STAY)
    );
    let roster = control::verify_chain(&chain).unwrap();
    assert_eq!(roster.key_epoch, 0, "the keys stay");
    assert_eq!(roster.devices.len(), 3);

    // Nobody else has anything to finish.
    assert!(enrollment::rotation::degraded_rotation_blocker(&chain, &[]).is_none());
    home.a.state.check_membership();
    assert!(!home.a.state.lacks_backup_keys());
    let count = home.chain().len();
    look_on(&home, &home.b, &noted, QUIET_DAYS).unwrap();
    assert_eq!(home.chain().len(), count, "once is enough");
}

/// Until the earlier entry goes, the list has this computer twice.
#[test]
fn the_list_of_computers_marks_the_own_old_entry() {
    let _slot = kdf();
    let home = Household::new();
    let old = hex16(&home.b.load().device_pseudonym);
    let marks = |home: &Home| {
        let reply = home.state.backup_computers(&json!({})).unwrap();
        let rows = reply["items"].as_array().unwrap().iter();
        rows.filter(|row| row.get("replacedBy").is_some())
            .map(|row| (row["computer"].clone(), row["replacedBy"].clone()))
            .collect::<Vec<_>>()
    };
    let copy = new_computer_from_the_files_of_b(&home);
    let new = hex16(&copy.load().device_pseudonym);
    assert_eq!(marks(&copy), [(json!(old), json!(new))]);
    // Nothing in the account's history says that the two are one computer.
    home.a.state.check_membership();
    assert_eq!(marks(&home.a), []);

    // Somebody else uses it, so it doesn't go away.
    let first = copy.load().old_entry_quiet().unwrap();
    backed_up(&home, home.b.load().device_pseudonym, 5);
    look_on(&home, &copy, &first, 1).unwrap();
    assert_eq!(marks(&copy), []);
}

/// `home` looks at its earlier entry `day` days after the first look, by the cloud's
/// clock.
fn look_on(
    all: &Household,
    home: &Home,
    first: &QuietEntry,
    day: u32,
) -> Result<(), (String, String)> {
    all.cloud.state.lock().unwrap().now_ms = Some(first.since_ms + u64::from(day) * DAY_MS);
    home.state.take_old_entry_off()
}

/// The next `days` days of looks that find nobody.
fn quiet_days(
    all: &Household,
    home: &Home,
    first: &QuietEntry,
    days: std::ops::RangeInclusive<u32>,
) {
    for day in days {
        look_on(all, home, first, day).unwrap();
    }
}

#[test]
fn only_days_on_which_the_old_entry_was_found_quiet_count() {
    let _slot = kdf();
    let home = Household::new();
    let key = home.b.signer().verifying_key().to_bytes();
    let copy = new_computer_from_the_files_of_b(&home);
    let first = copy.load().old_entry_quiet().unwrap();
    // Off for weeks, or a clock that jumped: it is one more day on which this
    // computer looked, and not a month in which nobody was there.
    for (day, counted) in [(1, 1), (1, 1), (45, 2), (400, 3)] {
        look_on(&home, &copy, &first, day).unwrap();
        assert_eq!(copy.load().old_entry(), Some(key), "day {day}");
        assert_eq!(
            copy.load().old_entry_quiet().unwrap().days.unwrap().0,
            counted
        );
    }
    let left = QUIET_DAYS - 3;
    quiet_days(&home, &copy, &first, 401..=400 + left - 1);
    assert_eq!(copy.load().old_entry(), Some(key));
    look_on(&home, &copy, &first, 400 + left).unwrap();
    assert_eq!(copy.load().old_entry(), None);
    let roster = control::verify_chain(&home.chain()).unwrap();
    assert!(!roster.devices.contains_key(&key));
}

/// The conversation is one that this computer knows nothing about.
#[test]
fn a_computer_that_opens_conversations_under_the_old_entry_keeps_it() {
    let _slot = kdf();
    // It is still on at the next look, or it was shut down in order long before.
    for looks_after in [1, 20] {
        let home = Household::new();
        let device = home.b.load().device_pseudonym;
        let copy = new_computer_from_the_files_of_b(&home);
        let store = copy.state.store.as_ref().unwrap();
        assert!(!store.session_has_local_state(CONVERSATION).unwrap());
        let first = copy.load().old_entry_quiet().unwrap();
        let was_there = |at: u64| {
            home.cloud.state.lock().unwrap().contacts.insert(device, at);
        };
        // From before the copy looked for the first time.
        was_there(first.since_ms);
        quiet_days(&home, &copy, &first, 1..=2);
        assert!(copy.load().old_entry().is_some());

        was_there(first.since_ms + 2 * DAY_MS + 1);
        let chain = home.chain();
        quiet_days(&home, &copy, &first, 2 + looks_after..=2 * QUIET_DAYS);
        assert_eq!(copy.load().old_entry(), None, "it isn't ours");
        assert_eq!(home.chain(), chain, "nobody takes it off later");
    }
}

/// Only an explicit null says that the entry has no lease.
#[test]
fn a_day_on_which_the_cloud_does_not_tell_the_last_contact_does_not_count() {
    let _slot = kdf();
    let home = Household::new();
    let key = home.b.signer().verifying_key().to_bytes();
    let copy = new_computer_from_the_files_of_b(&home);
    let first = copy.load().old_entry_quiet().unwrap();
    quiet_days(&home, &copy, &first, 1..=QUIET_DAYS - 1);
    let chain = home.chain();
    let noted = copy.load().old_entry_quiet();
    let answers = |change| home.cloud.state.lock().unwrap().contact_reply = change;
    let no_answer: [fn(&mut serde_json::Value); 6] = [
        // An older Worker takes no notice of the question.
        |reply| drop(reply.as_object_mut().unwrap().remove("contact")),
        |reply| reply["contact"] = json!(null),
        |reply| {
            let contact = reply["contact"].as_object_mut().unwrap();
            drop(contact.remove("renewed_at_ms"));
        },
        |reply| drop(reply["contact"].as_object_mut().unwrap().remove("now_ms")),
        |reply| drop(reply["contact"].as_object_mut().unwrap().remove("device")),
        |reply| reply["contact"]["device"] = json!("77".repeat(16)),
    ];
    for (which, change) in no_answer.into_iter().enumerate() {
        answers(Some(change));
        for day in [QUIET_DAYS, 2 * QUIET_DAYS] {
            look_on(&home, &copy, &first, day).unwrap_err();
            assert_eq!(copy.load().old_entry(), Some(key), "answer {which}");
            assert_eq!(copy.load().old_entry_quiet(), noted, "answer {which}");
        }
    }
    assert_eq!(home.chain(), chain);
    answers(Some(|reply| {
        assert!(reply["contact"]["renewed_at_ms"].is_null());
    }));
    look_on(&home, &copy, &first, QUIET_DAYS).unwrap();
    assert_eq!(copy.load().old_entry(), None);
    assert_eq!(home.chain().len(), chain.len() + 1);
}

/// The cloud lists a backup of `device`.
fn backed_up(home: &Household, device: [u8; 16], rank: u8) {
    let row = json!({
        "device": hex16(&device), "rank": rank, "manifest_id": hex16(&[rank; 16]),
    });
    let mut cloud = home.cloud.state.lock().unwrap();
    cloud.generations.as_mut().unwrap().push(row);
}

/// A new computer that got the files of B, but not what is in its keychain. It
/// says that it lost its keys, and the person lets it in.
fn new_computer_from_the_files_of_b(home: &Household) -> Home {
    let copy = home.copy_of_b();
    copy.file().lose_keys_for_test();
    let blobs = let_in(&home.a, &ask(&copy).unwrap());
    copy.state.enroll_join_complete(&blobs).unwrap();
    copy
}

#[test]
fn a_computer_that_still_backs_up_under_the_old_entry_keeps_it() {
    let _slot = kdf();
    // The last backup before the copy was made, and one made after that. There
    // is no earlier one if the original had just been set up.
    for before in [None, Some(4)] {
        let home = Household::new();
        let key = home.b.signer().verifying_key().to_bytes();
        let device = home.b.load().device_pseudonym;
        if let Some(rank) = before {
            backed_up(&home, device, rank);
        }
        let copy = new_computer_from_the_files_of_b(&home);
        let first = copy.load().old_entry_quiet().unwrap();
        assert_eq!(copy.load().old_entry(), Some(key));

        // Only its own backups count, not those of the new entry or of Desk.
        backed_up(&home, copy.load().device_pseudonym, 1);
        backed_up(&home, home.a.load().device_pseudonym, 9);
        look_on(&home, &copy, &first, 0).unwrap();
        assert_eq!(copy.load().old_entry(), Some(key));

        // The original backs up once, and the copy finds out late.
        backed_up(&home, device, 5);
        let chain = home.chain();
        for day in [1, QUIET_DAYS, 9 * QUIET_DAYS] {
            look_on(&home, &copy, &first, day).unwrap();
            assert_eq!(copy.load().old_entry(), None, "it isn't ours");
            assert_eq!(copy.load().old_entry_quiet(), None);
            assert_eq!(home.chain(), chain, "nobody takes it off later");
        }
        home.b.state.check_membership();
        assert_eq!(home.b.state.fell_out(), None);
        assert_eq!(home.b.load().device_pseudonym, device);
    }
}

/// The backups of the earlier entry stay in the list like all others, and a
/// person can delete them.
#[test]
fn deleting_old_backups_is_no_sign_of_another_computer() {
    let _slot = kdf();
    for left in [Some(3), None] {
        let home = Household::new();
        let key = home.b.signer().verifying_key().to_bytes();
        let device = home.b.load().device_pseudonym;
        for rank in [3, 4] {
            backed_up(&home, device, rank);
        }
        let copy = new_computer_from_the_files_of_b(&home);
        let first = copy.load().old_entry_quiet().unwrap();
        home.cloud.state.lock().unwrap().generations = Some(Vec::new());
        if let Some(rank) = left {
            backed_up(&home, device, rank);
        }
        look_on(&home, &copy, &first, 0).unwrap();
        assert_eq!(copy.load().old_entry(), Some(key), "it is still quiet");
        quiet_days(&home, &copy, &first, 1..=QUIET_DAYS);
        assert_eq!(copy.load().old_entry(), None);
        let roster = control::verify_chain(&home.chain()).unwrap();
        assert!(!roster.devices.contains_key(&key));
    }
}

#[test]
fn without_an_answer_about_its_backups_the_old_entry_stays() {
    let _slot = kdf();
    let home = Household::new();
    let key = home.b.signer().verifying_key().to_bytes();
    let device = home.b.load().device_pseudonym;
    home.cloud.state.lock().unwrap().generations = None;
    let b = new_computer_from_the_files_of_b(&home);
    let chain = home.chain();
    // The days without an answer don't count, and neither does the note of an
    // older version, which counted by the clock of this computer.
    assert_eq!(b.load().old_entry_quiet(), None);
    let older = QuietEntry {
        since_ms: 1_000,
        newest: None,
        days: None,
    };
    b.file().note_quiet_entry(key, &older).unwrap();
    b.state.take_old_entry_off().unwrap_err();
    let rows = |rows| home.cloud.state.lock().unwrap().generations = rows;
    rows(Some(Vec::new()));
    b.state.take_old_entry_off().unwrap();
    let first = b.load().old_entry_quiet().unwrap();
    assert_eq!(first.days.unwrap().0, 0);
    quiet_days(&home, &b, &first, 1..=QUIET_DAYS - 1);
    for unanswered in [
        None,
        Some(vec![json!({"device": hex16(&device), "rank": 1})]),
    ] {
        rows(unanswered);
        look_on(&home, &b, &first, QUIET_DAYS).unwrap_err();
        assert_eq!(b.load().old_entry(), Some(key));
        assert_eq!(home.chain(), chain);
    }
    rows(Some(Vec::new()));
    look_on(&home, &b, &first, QUIET_DAYS).unwrap();
    assert_eq!(b.load().old_entry(), None);
    let roster = control::verify_chain(&home.chain()).unwrap();
    assert!(!roster.devices.contains_key(&key));
}

/// The earlier entry of a computer that lost its keys can't help it if that
/// happens again.
#[test]
fn the_own_old_entry_is_no_other_computer() {
    let _slot = kdf();
    let home = Household::new();
    let old_key = home.b.signer().verifying_key().to_bytes();
    let b = new_computer_from_the_files_of_b(&home);
    let ks = b.load();
    let own = (b.signer().verifying_key().to_bytes(), ks.device_pseudonym);
    let only_two = vec![own, (old_key, home.b.load().device_pseudonym)];
    b.file()
        .advance_synced_root([0xCC; 32], ks.control_seq + 1, 0, only_two)
        .unwrap();
    b.file().lose_keys_for_test();
    let lost = |alone| Some(FellOut::KeysLost { alone });
    assert_eq!(b.state.fell_out(), lost(true));
    b.file().forget_old_entry(old_key).unwrap();
    assert_eq!(b.state.fell_out(), lost(false), "somebody else uses it");
}

#[test]
fn taking_the_old_entry_off_leaves_the_reserved_places_of_the_history_alone() {
    let _slot = kdf();
    let home = Household::new();
    let ks = home.b.load();
    let target = home
        .b
        .state
        .cloud_worker_target(&json!({}), &ks, Some(home.b.file()))
        .unwrap();
    let chain = home.chain();
    let roster = control::verify_chain(&chain).unwrap();
    let full = vec![chain[0].clone(); ORDINARY_CONTROL_LIMIT];
    let key = home.c.verifying_key().to_bytes();
    let refused = take_off_list(&target, &ks, &full, &roster, key).err();
    assert_eq!(refused.unwrap().0, "control_chain_full");
    assert_eq!(home.chain(), chain);
}

/// Stop B at `step` and look at what is there. Then start it again, first with
/// a locked vault.
fn crash_and_restart(home: &mut Household, step: CrashPoint, before: &Before, what: &str) {
    let b = &home.b;
    b.file().forget_cached_keys();
    let noted = b.file().replacement_pending().unwrap();
    match step {
        CrashPoint::ReplacementKeys => before.assert_unchanged(b, what),
        CrashPoint::ReplacementInstalled => assert!(!noted, "{what}"),
        _ => {
            assert!(noted, "{what}");
            assert!(
                b.file().load().unwrap().is_none(),
                "neither the old enrollment nor the new one: {what}"
            );
        }
    }
    let locked_file = b.file().test_vault();
    home.restart_b();
    assert!(
        !noted || !remembers(&home.b),
        "records without an enrollment: {what}"
    );
    if noted {
        locked_file.state().refuse_all = Some(locked());
        home.b.state.resume_replacement().unwrap_err();
        assert!(home.b.file().load().unwrap().is_none(), "{what}");
        // Conversations don't wait for the vault.
        door_admit(&home.b.state, CONVERSATION, 0, b"hello").unwrap();
        locked_file.state().refuse_all = None;
    }
    assert_eq!(home.b.state.resume_replacement().unwrap(), noted, "{what}");
    assert!(!home.b.state.resume_replacement().unwrap(), "{what}");
    let written = home
        .b
        .state
        .store
        .as_ref()
        .unwrap()
        .session_stream_offsets(CONVERSATION)
        .unwrap();
    assert_eq!(
        written.values().copied().collect::<Vec<_>>(),
        if noted { vec![5] } else { vec![] },
        "what was written meanwhile stays: {what}"
    );
}

/// Nobody uses B's old entry, so in the end it goes.
fn old_entry_goes_in_the_end(home: &Household) {
    home.b.state.take_old_entry_off().unwrap();
    if let Some(first) = home.b.load().old_entry_quiet() {
        quiet_days(home, &home.b, &first, 1..=QUIET_DAYS);
    }
    assert_eq!(home.b.load().old_entry(), None);
}

#[test]
fn a_crash_after_any_step_of_a_join_ends_in_the_old_setup_or_in_the_new_one() {
    let _slot = kdf();
    for lost in [false, true] {
        for step in STEPS {
            let what = format!("lost: {lost}, {step:?}");
            let mut home = Household::new();
            remember_something(&home.b);
            let old = home.b.load();
            let old_key = home.b.signer().verifying_key().to_bytes();
            if lost {
                home.b.file().lose_keys_for_test();
            } else {
                home.a_removes(&home.b.signer());
                home.b.state.check_membership();
            }
            let before = Before::of(&home.b);
            let blobs = let_in(&home.a, &ask(&home.b).unwrap());

            crash_at(step);
            home.b.state.enroll_join_complete(&blobs).unwrap_err();
            crash_and_restart(&mut home, step, &before, &what);
            if step == CrashPoint::ReplacementKeys {
                home.b.state.enroll_join_complete(&blobs).unwrap();
            }

            assert_new_place(&home, &old, &before, &what);
            assert_eq!(home.b.load().old_entry().is_some(), lost, "{what}");
            old_entry_goes_in_the_end(&home);
            let roster = control::verify_chain(&home.chain()).unwrap();
            assert!(!roster.devices.contains_key(&old_key), "{what}");
        }
    }
}

#[test]
fn the_recovery_key_replaces_lost_keys_and_survives_a_crash_after_any_step() {
    let _slot = kdf();
    let healthy = Household::new();
    remember_something(&healthy.b);
    let before = Before::of(&healthy.b);
    assert_eq!(
        healthy.b.state.recover(&recovery(&healthy)).unwrap_err().0,
        "already_enrolled"
    );
    before.assert_unchanged(&healthy.b, "a computer that has its keys");

    for step in std::iter::once(None).chain(STEPS.map(Some)) {
        let what = format!("recovery, {step:?}");
        let mut home = b_lost_its_keys();
        let before = Before::of(&home.b);
        let old_device: serde_json::Value = serde_json::from_slice(&before.state_file).unwrap();
        if let Some(step) = step {
            crash_at(step);
            home.b.state.recover(&recovery(&home)).unwrap_err();
            crash_and_restart(&mut home, step, &before, &what);
        }
        let reply = home.b.state.recover(&recovery(&home)).unwrap();
        assert_eq!(reply["complete"], true, "{what}: {reply}");

        home.b.file().forget_cached_keys();
        let now = home.b.load();
        assert_ne!(
            json!(now.device_pseudonym),
            old_device["device_pseudonym"],
            "{what}"
        );
        assert_eq!(now.bmks, home.a.load().bmks, "{what}");
        assert!(now.old_entry().is_some(), "{what}");
        old_entry_goes_in_the_end(&home);
        assert!(!remembers(&home.b), "{what}");
        home.b.assert_key_not_in_files(&now.device_seed, &what);
        let roster = control::verify_chain(&home.chain()).unwrap();
        assert!(
            !roster
                .devices
                .values()
                .any(|device| json!(device) == old_device["device_pseudonym"]),
            "{what}"
        );
        for other in [&home.a.signer(), &home.c] {
            let key = other.verifying_key().to_bytes();
            assert!(roster.devices.contains_key(&key), "{what}");
        }
    }
}

/// Nobody is left who could let this computer in, but the person has the recovery
/// key: after a removal, and after another computer started the backup again.
#[test]
fn the_recovery_key_gives_a_computer_without_a_place_a_new_one_after_a_crash_at_any_step() {
    let _slot = kdf();
    for started_again in [false, true] {
        for lost in [false, true] {
            for step in std::iter::once(None).chain(STEPS.map(Some)) {
                let what = format!("started again: {started_again}, lost: {lost}, {step:?}");
                let mut home = Household::new();
                remember_something(&home.b);
                let old = home.b.load();
                if started_again {
                    home.a_starts_again();
                } else {
                    home.a_removes(&home.b.signer());
                }
                if lost {
                    home.b.file().lose_keys_for_test();
                }
                let before = Before::of(&home.b);

                if let Some(step) = step {
                    crash_at(step);
                    home.b.state.recover(&recovery(&home)).unwrap_err();
                    crash_and_restart(&mut home, step, &before, &what);
                }
                let reply = home.b.state.recover(&recovery(&home)).unwrap();
                assert_eq!(reply["complete"], true, "{what}: {reply}");

                assert_new_place(&home, &old, &before, &what);
                assert_eq!(home.b.load().old_entry(), None, "{what}");
                let roster = control::verify_chain(&home.chain()).unwrap();
                assert!(
                    !roster
                        .devices
                        .values()
                        .any(|id| *id == old.device_pseudonym),
                    "{what}"
                );
                let other = home.a.signer().verifying_key().to_bytes();
                assert!(roster.devices.contains_key(&other), "{what}");
                // Nobody else has the keys of a backup that was deleted.
                let earlier = home.b.file().earlier_keys().unwrap();
                assert_eq!(earlier.len(), usize::from(started_again && !lost), "{what}");
                if let Some(earlier) = earlier.first() {
                    assert_eq!(earlier.bmk(0), Some(&old.bmks[0].1), "{what}");
                }
                let again = home.b.state.recover(&recovery(&home)).unwrap();
                assert_eq!(again["devicePseudonym"], reply["devicePseudonym"], "{what}");
            }
        }
    }
}

/// The recovery key alone replaces nothing. The cloud has to say now that this
/// computer has no place, and the signed history has to fit.
#[test]
fn a_recovery_replaces_nothing_without_the_right_key_and_the_clouds_word() {
    use super::test_cloud::SyncFault;
    let _slot = kdf();
    for started_again in [false, true] {
        let home = Household::new();
        remember_something(&home.b);
        if started_again {
            home.a_starts_again();
        } else {
            home.a_removes(&home.b.signer());
        }
        home.b.state.check_membership();
        assert_eq!(home.b.state.fell_out(), Some(FellOut::Removed));
        let before = Before::of(&home.b);
        let nothing_happens = |params: &serde_json::Value, code: Option<&str>, what: &str| {
            let chain = home.chain();
            let refused = home.b.state.recover(params).unwrap_err();
            assert!(
                code.is_none_or(|code| refused.0 == code),
                "{what}: {refused:?}"
            );
            before.assert_unchanged(&home.b, what);
            assert_eq!(home.chain(), chain, "{what}");
            let store = home.b.state.store.as_ref().unwrap();
            assert!(
                store.pending_recovery_confirm().unwrap().is_none(),
                "{what}"
            );
        };
        let mut wrong_key = recovery(&home);
        wrong_key["derivedKey"] = json!(b64url_encode(&[2; 32]));
        nothing_happens(&wrong_key, Some("recovery_key_wrong"), "another key");

        // Its history can still be read, and this computer remembers that it was
        // removed. Neither is the cloud's word for now.
        let says = |fault| {
            let mut cloud = home.cloud.state.lock().unwrap();
            cloud.judge_by_key = false;
            cloud.sync_fault = Some(fault);
        };
        for (fault, what) in [
            (SyncFault::Transport, "silent"),
            (SyncFault::Auth, "another refusal"),
            (SyncFault::RouteMissing, "a server in between"),
            (SyncFault::Malformed, "nonsense"),
        ] {
            says(fault);
            nothing_happens(&recovery(&home), None, what);
        }

        // The cloud says so, but the history lists the old key.
        let old_key_again = RecordBody::RosterAdd {
            new_pubkey: home.b.signer().verifying_key().to_bytes(),
            device_pseudonym: [0x44; 16],
            ts: 3,
        };
        home.append(&home.a.signer(), old_key_again);
        says(SyncFault::NotEnrolled);
        nothing_happens(&recovery(&home), Some(HISTORY_MISMATCH), "it is listed");
    }

    // The word alone, about a computer that was never removed.
    let home = Household::new();
    remember_something(&home.b);
    let before = Before::of(&home.b);
    {
        let mut cloud = home.cloud.state.lock().unwrap();
        cloud.judge_by_key = false;
        cloud.sync_fault = Some(SyncFault::NotEnrolled);
    }
    let refused = home.b.state.recover(&recovery(&home)).unwrap_err();
    assert_eq!(refused.0, HISTORY_MISMATCH);
    before.assert_unchanged(&home.b, "the cloud's word alone");
}

/// The same with the cloud that people use, and with the code of an account that
/// has no recovery key from the vault yet.
#[test]
fn a_removed_computer_recovers_with_the_code_real_worker() {
    let _slot = kdf();
    let account = [0xCA; 16];
    let Some((worker, _path, a, _)) = super::wrapper_signed::enrolled_worker(account) else {
        return;
    };
    let url = worker.base_url();
    let (_other_path, b) = crate::test_support::ceremony_test_state();
    b.settings.test_cloud_url(&url);
    let request = b
        .enroll_request(&json!({"accountId": hex16(&account)}))
        .unwrap();
    let challenge = a
        .enroll_challenge(&json!({"requestBlob": request["requestBlob"]}))
        .unwrap();
    let approval = a
        .enroll_approve(&json!({
            "confirm": true, "challengeId": challenge["challengeId"], "workerUrl": url,
        }))
        .unwrap();
    b.enroll_complete(&json!({
        "challengeBlob": challenge["challengeBlob"], "approveBlob": approval["approveBlob"],
        "workerUrl": url,
    }))
    .unwrap();
    let old = b.enrollment().unwrap();
    let client = worker.client_for_account(account).unwrap();
    let removed = a
        .revoke(&json!({
            "confirm": true, "devicePseudonym": approval["devicePseudonym"], "workerUrl": url,
        }))
        .unwrap();
    assert_eq!(removed["rotation"], "landed", "{removed}");
    let recovery = json!({
        "accountId": hex16(&account), "accountJwt": client.account_jwt(),
        "recoveryCode": removed["recoveryCode"], "workerUrl": url,
    });

    let reply = b.recover(&recovery).unwrap();
    assert_eq!(reply["complete"], true, "{reply}");
    let now = b.enrollment().unwrap();
    assert_ne!(now.device_pseudonym, old.device_pseudonym);
    let epochs = |ks: &keystore::Keystore| ks.bmks.iter().map(|key| key.0).collect::<Vec<_>>();
    assert_eq!((epochs(&old), epochs(&now)), (vec![0], vec![0, 1]));
    let target = b.cloud_worker_target(&json!({}), &now, b.keystore.as_ref());
    assert!(
        target.unwrap().sync_state(&now).is_ok(),
        "it is on the list"
    );
}

/// B stopped, because another computer uses its entry. B gets one of its own.
#[test]
fn a_copied_computer_gets_an_entry_beside_the_shared_one_in_steps_that_survive_a_crash() {
    let _slot = kdf();
    for step in std::iter::once(None).chain(STEPS.map(Some)) {
        let what = format!("copied, {step:?}");
        let mut home = Household::new();
        remember_something(&home.b);
        crate::test_support::stop_as_a_copy(&home.b.state);
        assert_eq!(home.b.state.fell_out(), Some(FellOut::Copied));
        let original = home.copy_of_b();
        let old = home.b.load();
        let shared = home.b.signer().verifying_key().to_bytes();
        let before = Before {
            history_grows: true,
            ..Before::of(&home.b)
        };
        let chain = home.chain();

        if let Some(step) = step {
            crash_at(step);
            home.b.state.make_own_entry(None).unwrap_err();
            crash_and_restart(&mut home, step, &before, &what);
        }
        if matches!(step, None | Some(CrashPoint::ReplacementKeys)) {
            home.b.state.make_own_entry(None).unwrap();
        }

        assert_new_place(&home, &old, &before, &what);
        assert_eq!(home.b.load().old_entry(), None, "the entry stays: {what}");
        home.b.state.take_old_entry_off().unwrap();
        // One entry more, which the shared key signed, and nothing else.
        let now = home.chain();
        assert_eq!(now[..chain.len()], chain[..], "{what}");
        assert_eq!(now.len(), chain.len() + 1, "{what}");
        assert_eq!(now.last().unwrap().signer_pubkey, shared, "{what}");
        let roster = control::verify_chain(&now).unwrap();
        assert_eq!(roster.key_epoch, 0, "{what}");
        assert_eq!(
            roster.devices.get(&shared),
            Some(&old.device_pseudonym),
            "{what}"
        );

        // The other computer goes on as before.
        original.state.check_membership();
        assert_eq!(original.state.fell_out(), None, "{what}");
        assert!(!original.state.lacks_backup_keys(), "{what}");
        let other = original.load();
        assert_eq!(other.device_seed, old.device_seed, "{what}");
        assert_eq!(other.bmks, old.bmks, "{what}");
        assert_eq!(other.control_seq, chain.len() as u64, "{what}");
    }
}

/// The new entry is signed, but it isn't in the history yet when the
/// connection breaks. Nobody is asked again.
#[test]
fn a_signed_entry_of_its_own_gets_into_the_history_later() {
    let _slot = kdf();
    for overtaken in [false, true] {
        let home = Household::new();
        crate::test_support::stop_as_a_copy(&home.b.state);
        let shared = home.b.load().device_pseudonym;
        home.cloud.state.lock().unwrap().refuse_append = true;
        home.b.state.make_own_entry(None).unwrap_err();
        home.cloud.state.lock().unwrap().refuse_append = false;
        let chain = home.chain();
        if overtaken {
            // Another change took its place in the history. A second computer
            // that shares the entry can do that, too, at the same moment.
            let another = ed25519_dalek::SigningKey::from_bytes(&[0x74; 32]);
            home.append(&home.b.signer(), addition(&another));
            let (code, _) = home.b.state.make_own_entry(None).unwrap_err();
            assert!(!crate::backup_join::is_permanent(&code), "{code}");
            assert_eq!(home.b.load().device_pseudonym, shared);
            home.b.state.make_own_entry(None).unwrap();
        } else {
            let tomorrow = (now_micros() / 1_000) as i64 + 24 * 60 * 60 * 1_000;
            APPROVAL_CLOCK.with_borrow_mut(|clock| *clock = Some(Box::new(move || tomorrow)));
            let made = home.b.state.make_own_entry(None);
            APPROVAL_CLOCK.with_borrow_mut(|clock| *clock = None);
            made.unwrap();
        }
        assert_ne!(home.b.load().device_pseudonym, shared);
        let grown = home.chain().len() - chain.len();
        assert_eq!(grown, 1 + usize::from(overtaken), "one entry of its own");
    }
}

#[test]
fn a_vault_that_was_emptied_again_gives_the_old_setup_back() {
    let _slot = kdf();
    let home = b_lost_its_keys();
    let before = Before::of(&home.b);
    let blobs = let_in(&home.a, &ask(&home.b).unwrap());
    crash_at(CrashPoint::ReplacementAside);
    home.b.state.enroll_join_complete(&blobs).unwrap_err();
    let file = home.b.file();
    let items = std::mem::take(&mut file.test_vault().state().items);

    // One empty answer may come from a vault that is just starting.
    home.b.state.resume_replacement().unwrap_err();
    file.test_vault().state().refuse_all = Some(locked());
    file.backdate_missing_for_test();
    home.b.state.resume_replacement().unwrap_err();
    file.test_vault().state().refuse_all = None;
    home.b.state.resume_replacement().unwrap_err();
    assert!(file.replacement_pending().unwrap());
    drop(items);

    file.backdate_missing_for_test();
    home.b.state.resume_replacement().unwrap();
    assert!(!file.replacement_pending().unwrap());
    assert_eq!(home.b.state_file(), before.state_file);
    assert!(matches!(file.load(), Err(KeystoreError::KeysMissing)));
    assert_eq!(
        home.b.state.fell_out(),
        Some(FellOut::KeysLost { alone: false })
    );
    ask(&home.b).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn an_interrupted_replacement_goes_on_without_a_restart() {
    let (cloud, b, old) = tokio::task::spawn_blocking(|| {
        let _slot = kdf();
        let home = b_was_removed();
        let old = home.b.load().device_pseudonym;
        let blobs = let_in(&home.a, &ask(&home.b).unwrap());
        (home, blobs, old)
    })
    .await
    .map(|(home, blobs, old)| {
        let Household { cloud, a, b, .. } = home;
        ((cloud, a, blobs), b, old)
    })
    .unwrap();
    let (_cloud, _a, blobs) = cloud;
    let Home {
        directory, state, ..
    } = b;
    let state = std::sync::Arc::new(state);
    let resume = tokio::spawn(replace::resume(std::sync::Arc::clone(&state)));
    let interrupted = std::sync::Arc::clone(&state);
    tokio::task::spawn_blocking(move || {
        crash_at(CrashPoint::ReplacementNote);
        interrupted.enroll_join_complete(&blobs).unwrap_err();
    })
    .await
    .unwrap();
    let new = tokio::time::timeout(std::time::Duration::from_secs(30), async {
        loop {
            if let Some(ks) = state.keystore.as_ref().unwrap().load().unwrap() {
                break ks.device_pseudonym;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("nobody finished the replacement");
    assert_ne!(new, old);
    resume.abort();
    let _ = resume.await;
    drop(directory);
}
