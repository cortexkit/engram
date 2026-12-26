//! Another computer took this one off the account's list.

use super::keys_out_of_date::{primary, signer, stage, TestHome};
use super::test_cloud::TestCloud;
use crate::test_support::kdf;
use crate::*;
use engram_core::control::{self, ControlRecord, RecordBody};

const SENTENCE: &str = "This computer was removed from your backups.";

fn append(chain: &mut Vec<ControlRecord>, signer: &ed25519_dalek::SigningKey, body: RecordBody) {
    let head = chain.last().unwrap();
    let record = control::sign_record(control::record_hash(head), head.seq + 1, signer, body);
    chain.push(record);
    control::verify_chain(chain).unwrap();
}

/// This computer is up to date with an account that also lists another one.
fn two_computers() -> (TestHome, EngramState, serde_json::Value, TestCloud) {
    let (path, state, capture) = primary();
    let kf = state.keystore.as_ref().unwrap();
    let ks = kf.load().unwrap().unwrap();
    let mut chain = vec![control::record_from_bytes(&ks.genesis_wire).unwrap()];
    append(
        &mut chain,
        &signer(&ks),
        RecordBody::RosterAdd {
            new_pubkey: other().verifying_key().to_bytes(),
            device_pseudonym: [25; 16],
            ts: 2,
        },
    );
    let cloud = TestCloud::start(chain, None);
    cloud.state.lock().unwrap().judge_by_key = true;
    state.settings.test_cloud_url(&cloud.url);
    kf.mark_cloud_account(ks.account_id).unwrap();
    state.check_membership();
    assert_eq!(kf.load().unwrap().unwrap().control_seq, 1);
    (path, state, capture, cloud)
}

fn other() -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&[24; 32])
}

fn remove_this_computer(state: &EngramState, cloud: &TestCloud) {
    let ks = state.enrollment().unwrap();
    append(
        &mut cloud.state.lock().unwrap().chain,
        &other(),
        RecordBody::RosterRevoke {
            revoked_pubkey: signer(&ks).verifying_key().to_bytes(),
            reason_class: 0,
            ts: 3,
        },
    );
}

#[test]
fn an_open_page_finds_out_about_the_removal_without_a_backup() {
    let _slot = kdf();
    let (_path, state, _, cloud) = two_computers();
    state.refresh_health_cache();
    let overview = || state.backup_overview(&json!({})).unwrap();
    assert_ne!(overview()["sentence"], SENTENCE);

    remove_this_computer(&state, &cloud);
    // The look runs in the background and stores nothing but its result.
    let before = std::fs::read(
        state
            .keystore
            .as_ref()
            .unwrap()
            .data_dir()
            .join("keystore.json"),
    )
    .unwrap();
    state.check_membership();
    let shown = overview();
    assert_eq!(shown["state"], "failing", "{shown}");
    assert_eq!(shown["code"], "publish_device_not_enrolled");
    assert_eq!(shown["sentence"], SENTENCE);
    let (_, detail, _, summary) = state.health_report_with_summary();
    assert!(detail.contains(SENTENCE), "{detail}");
    assert_eq!(detail.matches(SENTENCE).count(), 1, "{detail}");
    assert!(summary.unwrap().contains(SENTENCE.trim_end_matches('.')));
    let after = std::fs::read(
        state
            .keystore
            .as_ref()
            .unwrap()
            .data_dir()
            .join("keystore.json"),
    )
    .unwrap();
    assert_eq!(
        before, after,
        "the cloud's word alone changes nothing on disk"
    );
}

/// The account doesn't list a removed computer, just as a deleted account
/// doesn't, but its backups are still there for the other computers.
#[test]
fn a_removed_computer_is_not_told_that_the_backups_were_deleted() {
    let _slot = kdf();
    let (_path, state, _, cloud) = two_computers();
    remove_this_computer(&state, &cloud);
    let purge = json!({
        "confirmPhrase": "delete my cloud backups permanently",
        "accountJwt": "account.sign.in",
    });
    let refusal = state.purge(&purge).unwrap_err();
    assert_eq!(refusal.0, "device_not_enrolled", "{refusal:?}");
    let store = state.store.as_ref().unwrap();
    assert!(!store.cloud_purged().unwrap());
    assert!(store.pending_purge().unwrap().is_none());
    assert!(!state.enrollment().unwrap().cloud_purged);

    // An account that is gone lists nobody, and that still counts as deleted.
    cloud.state.lock().unwrap().answer_all = Some((404, "account not found"));
    assert_eq!(state.purge(&purge).unwrap()["purged"], true);
    assert!(state.enrollment().unwrap().cloud_purged);
}

#[test]
fn reads_on_a_removed_computer_say_that_it_was_removed() {
    let _slot = kdf();
    let (path, state, capture, cloud) = two_computers();
    let generation = stage(&state, &capture).device_seq;
    remove_this_computer(&state, &cloud);
    let refused = |refusal: (String, String)| {
        assert_eq!(refusal, ("not_in_backup".into(), SENTENCE.into()));
    };
    refused(state.backup_list(&json!({})).unwrap_err());
    refused(
        state
            .backup_browse(&json!({"generation": generation}))
            .unwrap_err(),
    );
    let ks = state.enrollment().unwrap();
    let restore = json!({
        "generation": generation, "confirm": true, "targetRoot": path.0.join("restored"),
    });
    refused(state.preflight_restore_job(&restore, &ks).unwrap_err());
    refused(state.restore_run(&restore).unwrap_err());
    let export = json!({"generationSeq": generation, "dir": path.0.join("exported")});
    refused(state.preflight_export_job(&export, &ks).unwrap_err());
    refused(state.export_generation(&export).unwrap_err());
}

#[test]
fn a_cloud_that_does_not_answer_is_no_removal() {
    let _slot = kdf();
    let (_path, state, _, cloud) = two_computers();
    let device = state.enrollment().unwrap().device_pseudonym;
    drop(cloud);
    state.check_membership();
    assert!(!state.membership.is_removed(device));
    assert_eq!(
        state.backup_list(&json!({})).unwrap_err().0,
        "cloud_read_error"
    );
}
