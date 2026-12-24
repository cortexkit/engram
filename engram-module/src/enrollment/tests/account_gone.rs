//! The backup account of this computer was deleted.

use super::household::{Home, Household, ACCOUNT};
use super::replace::{locked, CONVERSATION};
use crate::backup_app::{ACCOUNT_GONE_CODE, ACCOUNT_GONE_SENTENCE};
use crate::enrollment::account_gone::ACCOUNT_EXISTS;
use crate::keystore::{crash_at, CrashPoint};
use crate::test_support::{door_admit, kdf};
use crate::*;

const GONE: [(u16, &str); 2] = [
    (403, r#"{"code":"account_deleted"}"#),
    (404, "account not found"),
];

const NO_EVIDENCE: [(u16, &str); 6] = [
    (403, r#"{"code":"account_not_active"}"#),
    (403, "forbidden by a server in between"),
    (404, "not found"),
    (409, r#"{"code":"purge_followup_pending"}"#),
    (500, "account not found"),
    (503, "try later"),
];

/// Every step of setting an old setup aside.
const STEPS: [CrashPoint; 6] = [
    CrashPoint::EarlierKeys,
    CrashPoint::EraseBegin,
    CrashPoint::EraseMarker,
    CrashPoint::EraseCeremony,
    CrashPoint::EraseKeys,
    CrashPoint::RemoveFile,
];

fn cloud_says(home: &Household, answer: Option<(u16, &'static str)>) {
    home.cloud.state.lock().unwrap().answer_all = answer;
}

fn requests(home: &Household) -> Vec<(String, String)> {
    home.cloud.state.lock().unwrap().requests.clone()
}

fn overview(home: &Home) -> serde_json::Value {
    let _ = crate::backup_enable::overview_setup(&home.state);
    home.state.backup_overview(&json!({})).unwrap()
}

fn unenroll() -> serde_json::Value {
    json!({"confirmPhrase": "delete my local engram enrollment"})
}

fn assert_page_of_a_gone_account(home: &Home, what: &str) {
    let shown = overview(home);
    assert_eq!(
        shown,
        json!({
            "state": "failing", "code": ACCOUNT_GONE_CODE, "sentence": ACCOUNT_GONE_SENTENCE,
            "setup": {"state": "off"},
        }),
        "{what}"
    );
}

#[test]
fn the_page_says_that_the_account_is_gone_only_on_the_clouds_explicit_word() {
    let _slot = kdf();
    for answer in GONE {
        let home = Household::new();
        let b = &home.b;
        let (file, keys) = (b.state_file(), b.file().test_vault().item("keys"));
        for other in NO_EVIDENCE {
            cloud_says(&home, Some(other));
            b.state.check_membership();
            assert_ne!(overview(b)["code"], ACCOUNT_GONE_CODE, "{other:?}");
            let refused = b.state.set_old_setup_aside().unwrap_err().0;
            assert_ne!(refused, ACCOUNT_EXISTS, "it didn't say so: {other:?}");
            assert_eq!(b.state_file(), file, "{other:?}");
        }
        cloud_says(&home, None);
        assert_eq!(b.state.set_old_setup_aside().unwrap_err().0, ACCOUNT_EXISTS);

        cloud_says(&home, Some(answer));
        b.state.check_membership();
        assert_page_of_a_gone_account(b, answer.1);
        assert_eq!(b.state.fell_out(), None);
        assert!(!b.state.lacks_backup_keys());
        let (status, detail, _, summary) = b.state.health_report_with_summary();
        assert_eq!(status, subc_protocol::session::HealthStatus::Degraded);
        assert!(detail.starts_with(ACCOUNT_GONE_SENTENCE), "{detail}");
        let summary = summary.unwrap();
        let sentence = ACCOUNT_GONE_SENTENCE.trim_end_matches('.');
        assert!(summary.contains(sentence), "{summary}");

        // It is only remembered, and the cloud can take it back.
        assert_eq!(b.state_file(), file);
        assert_eq!(b.file().test_vault().item("keys"), keys);
        cloud_says(&home, None);
        b.state.check_membership();
        assert_ne!(overview(b)["code"], ACCOUNT_GONE_CODE);
        assert_eq!(b.state.set_old_setup_aside().unwrap_err().0, ACCOUNT_EXISTS);
        assert_eq!(b.state_file(), file);
    }
}

#[test]
fn a_purge_by_this_computer_is_evidence_without_asking() {
    let _slot = kdf();
    let home = Household::new();
    home.b.file().mark_cloud_purged().unwrap();
    assert_page_of_a_gone_account(&home.b, "purged here");
    let asked = requests(&home);
    home.b.state.set_old_setup_aside().unwrap();
    assert_eq!(requests(&home), asked);
    assert!(home.b.file().load().unwrap().is_none());
}

/// Nothing else is asked for while the account is gone, and what a person asks
/// for says why it can't work.
#[test]
fn a_gone_account_is_asked_about_only_by_a_look() {
    let _slot = kdf();
    let home = Household::new();
    cloud_says(&home, Some(GONE[1]));
    let b = &home.b;
    b.state.check_membership();
    let asked = requests(&home);

    let ks = b.load();
    let restore = json!({
        "generation": 1, "device": hex16(&home.a.load().device_pseudonym), "confirm": true,
        "targetRoot": b.directory.path().join("restored"),
    });
    for refused in [
        b.state.backup_list(&json!({})).unwrap_err(),
        b.state
            .backup_browse(&json!({"generation": 1}))
            .unwrap_err(),
        b.state.restore_run(&restore).unwrap_err(),
    ] {
        assert_eq!(refused, crate::backup_app::backups_deleted());
    }
    // A purge by this computer refuses a backup in the same words.
    let refused = b.state.backup_run_management(&json!({})).unwrap_err();
    assert_eq!(refused.0, crate::backup_app::PURGED_PUBLISH_CODE);
    let _ = b.state.cloud_worker_target(&json!({}), &ks, Some(b.file()));
    let _ = overview(b);
    let _ = b.state.take_old_entry_off();
    assert_eq!(requests(&home), asked);

    b.state.look_for_a_gone_account();
    assert_eq!(requests(&home), asked, "it has just looked");
    b.state.check_membership();
    assert_eq!(requests(&home).len(), asked.len() + 1);
}

#[test]
fn a_locked_vault_or_a_silent_cloud_leaves_the_old_setup_where_it_is() {
    let _slot = kdf();
    let home = Household::new();
    cloud_says(&home, Some(GONE[0]));
    let b = &home.b;
    b.state.check_membership();
    let file = b.state_file();
    let vault = b.file().test_vault();
    vault.state().refuse_all = Some(locked());
    assert_eq!(
        b.state.set_old_setup_aside().unwrap_err().0,
        "keys_unavailable"
    );
    vault.state().refuse_all = None;
    cloud_says(&home, Some(NO_EVIDENCE[5]));
    b.state.set_old_setup_aside().unwrap_err();
    assert_eq!(b.state_file(), file);
    assert!(vault.item("keys").is_some());
    assert_page_of_a_gone_account(b, "it is still the last thing known");
}

/// Stop at any step, start again with a locked vault, and go on. The computer
/// has its old setup or none, never something between, and its conversations
/// can be written all the time.
#[test]
fn setting_an_old_setup_aside_survives_a_crash_after_any_step() {
    let _slot = kdf();
    for step in std::iter::once(None).chain(STEPS.map(Some)) {
        let what = format!("{step:?}");
        let mut home = Household::new();
        let old = home.b.load();
        let old_file = home.b.state_file();
        // An unfinished setup of the new account must stay as it is.
        let vault = home.b.file().test_vault();
        vault.set_item("backup-setup", 7, b"the new draft".to_vec());
        cloud_says(&home, Some(GONE[0]));
        home.b.state.check_membership();
        let mut written = 0;
        let mut write = |state: &EngramState, when: &str| {
            door_admit(state, CONVERSATION, written, b"hello")
                .unwrap_or_else(|error| panic!("{what}, {when}: {error}"));
            written += 5;
        };
        write(&home.b.state, "before");

        if let Some(step) = step {
            crash_at(step);
            home.b.state.set_old_setup_aside().unwrap_err();
            home.restart_b();
            let begun = !matches!(step, CrashPoint::EarlierKeys | CrashPoint::EraseBegin);
            assert_eq!(home.b.file().load().unwrap().is_none(), begun, "{what}");
            if begun {
                // Nothing in between counts as a setup, and nobody has to ask.
                assert_eq!(
                    overview(&home.b)["setup"],
                    json!({"state": "off"}),
                    "{what}"
                );
                write(&home.b.state, "in between");
                vault.state().refuse_all = Some(locked());
                home.b.state.finish_setting_aside().unwrap_err();
                write(&home.b.state, "with a locked vault");
                vault.state().refuse_all = None;
                assert!(home.b.state.finish_setting_aside().unwrap(), "{what}");
            } else {
                assert_eq!(home.b.state_file(), old_file, "{what}");
                home.b.state.check_membership();
                assert_page_of_a_gone_account(&home.b, &what);
                assert!(!home.b.state.finish_setting_aside().unwrap(), "{what}");
                home.b.state.set_old_setup_aside().unwrap();
            }
        } else {
            home.b.state.set_old_setup_aside().unwrap();
        }

        let b = &home.b;
        write(&b.state, "after");
        assert!(b.file().load().unwrap().is_none(), "{what}");
        assert!(!b.file().erasure_pending().unwrap(), "{what}");
        assert!(!b.directory.path().join("keystore.json").exists(), "{what}");
        assert!(vault.item("keys").is_none(), "{what}");
        assert_eq!(
            vault.item("backup-setup"),
            Some((7, b"the new draft".to_vec())),
            "{what}"
        );
        let earlier = b.file().earlier_keys().unwrap();
        assert_eq!(earlier.len(), 1, "{what}");
        assert_eq!(earlier[0].account_id, ACCOUNT, "{what}");
        assert_eq!(earlier[0].bmk(0), Some(&old.bmks[0].1), "{what}");
        for secret in [&old.device_seed, &old.bmks[0].1] {
            assert!(!b.holds(secret), "a key is in a file: {what}");
        }
        let (_, seed) = vault.item("earlier-keys").unwrap();
        let seed = String::from_utf8(seed).unwrap();
        assert!(!seed.contains(&hex32(&old.device_seed)), "{what}");
        // Nothing is left to do.
        b.state.set_old_setup_aside().unwrap();
        assert_eq!(b.file().earlier_keys().unwrap().len(), 1, "{what}");
        assert_eq!(
            overview(b),
            json!({"state": "off", "sentence": "Backup is off on this computer.",
                "setup": {"state": "off"}}),
            "{what}"
        );
    }
}

#[test]
fn unenroll_takes_the_same_evidence_without_a_sign_in() {
    let _slot = kdf();
    for answer in GONE {
        let home = Household::new();
        let b = &home.b;
        let refused = b.state.unenroll(&unenroll()).unwrap_err();
        assert_eq!(refused.0, "account_still_live");
        for other in NO_EVIDENCE {
            cloud_says(&home, Some(other));
            let refused = b.state.unenroll(&unenroll()).unwrap_err();
            assert_eq!(refused.0, "account_still_live", "{other:?}");
        }
        cloud_says(&home, Some(answer));
        let prompt = crate::approval::prepare(&b.state, UNENROLL_OP, &unenroll())
            .unwrap()
            .unwrap();
        assert!(prompt.starts_with("erase this computer's"), "{prompt}");
        b.state.unenroll(&unenroll()).unwrap();
        assert!(b.file().load().unwrap().is_none());
    }
}

/// Unenrolling after a purge erases the keys of earlier setups, too, and setting
/// a setup aside never does.
#[test]
fn only_an_unenroll_after_a_purge_erases_earlier_keys() {
    let _slot = kdf();
    let home = Household::new();
    let b = &home.b;
    let ks = b.load();
    let kept = || b.file().earlier_keys().unwrap().len();
    b.file().mark_cloud_purged().unwrap();
    b.state.set_old_setup_aside().unwrap();
    assert_eq!(kept(), 1);

    // Another setup, in an account that lives on.
    let mut next = ks;
    next.keyset_id = [0x99; 16];
    b.file().install(&next).unwrap();
    assert_eq!(kept(), 1);
    b.file().mark_cloud_purged().unwrap();
    b.state.set_old_setup_aside().unwrap();
    assert_eq!(kept(), 2, "every setup has its own");

    next.keyset_id = [0x9a; 16];
    b.file().install(&next).unwrap();
    b.file().mark_cloud_purged().unwrap();
    crash_at(CrashPoint::EraseKeys);
    b.state.unenroll(&unenroll()).unwrap_err();
    assert_eq!(kept(), 2);
    b.state.unenroll(&unenroll()).unwrap();
    assert_eq!(kept(), 0);
}
