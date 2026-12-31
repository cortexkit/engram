use super::device_names;
use crate::backup_join::ports::ComputerList;
use crate::enrollment::{account_removal, device_name, recovery_seal::with_test_reply};
use crate::test_support::{ceremony_test_state, ceremony_test_state_at, kdf};
use crate::*;
use engram_core::control::{ControlRecord, RecordBody};
use engram_core::device_name::Registration;
use engram_worker_harness::proxy::{ProxiedRequest, ProxyFault, RecordingProxy};
use engram_worker_harness::{RuntimeAvailability, WorkerHarness};
use std::path::PathBuf;
use std::time::Duration;

mod cost;

const VAULT: &[u8] = include_bytes!("recovery-derived-key-v1/success.json");
const MACHINE: &str = "33333333333333333333333333333333";
const FP: &str = "648aa5c579fb30f38af744d97d6ec840";
const ID: &str = "01KPN6DWE00000000000000001";
const NAME: &str = "Travel laptop";

struct Home {
    state: EngramState,
    path: PathBuf,
    dir: crate::session::TestDirectory,
}

impl Home {
    fn new(url: &str) -> Self {
        let (path, state) = ceremony_test_state();
        state.settings.test_cloud_url(url);
        let dir = crate::session::TestDirectory(path.clone());
        Self { state, path, dir }
    }

    fn ks(&self) -> crate::keystore::Keystore {
        self.state.enrollment().unwrap()
    }

    fn id(&self) -> [u8; 16] {
        self.ks().device_pseudonym
    }

    fn restart(self, url: &str) -> Self {
        let Self { state, path, dir } = self;
        drop(state);
        crate::test_support::wait_for_store_closed(&path);
        let (_, state) = ceremony_test_state_at(path.clone());
        state.settings.test_cloud_url(url);
        state.reconcile_ceremony_vault().unwrap();
        Self { state, path, dir }
    }

    fn check(&self, list: Option<ComputerList>) -> Result<(), (String, String)> {
        account_removal::check(&self.state, account_removal::identity(&self.ks()), list)
    }

    fn list(&self) -> Vec<serde_json::Value> {
        self.state
            .backup_computers(&json!({"includeRemoved":true}))
            .unwrap()["items"]
            .as_array()
            .unwrap()
            .clone()
    }
}

struct Backup {
    account: [u8; 16],
    a: Home,
    b: Home,
    lost: Home,
    proxy: RecordingProxy,
    worker: WorkerHarness,
}

impl Backup {
    fn new(account: [u8; 16]) -> Option<Self> {
        let backup = Self::without_registration(account)?;
        backup.publish_registration(ID);
        Some(backup)
    }

    fn without_registration(account: [u8; 16]) -> Option<Self> {
        let runtime = match engram_worker_harness::runtime_availability() {
            RuntimeAvailability::Available(path) => path,
            RuntimeAvailability::Missing(reason) => {
                assert!(
                    !engram_worker_harness::worker_runtime_required(),
                    "{reason}"
                );
                eprintln!("SKIP real-Worker account removal: {reason}");
                return None;
            }
        };
        let worker = WorkerHarness::start(runtime, &[]).unwrap();
        let proxy = RecordingProxy::start(worker.base_url()).unwrap();
        let a = Home::new(&worker.base_url());
        let reader = worker.client_for_account(account).unwrap();
        let enrolled = with_test_reply(VAULT, || {
            a.state.enroll(&json!({
                "accountJwt":reader.account_jwt(), "quotaBytes":1_u64 << 30,
            }))
        })
        .unwrap();
        assert_eq!(enrolled["complete"], true);
        crate::test_support::publish_test_genesis(
            &a.state,
            &worker,
            reader.account_jwt(),
            1_u64 << 30,
        );
        let b = Home::new(&worker.base_url());
        let lost = Home::new(&worker.base_url());
        device_names::join(&a.state, &b.state, &worker, account, "Desk");
        device_names::join(&a.state, &lost.state, &worker, account, NAME);
        let backup = Self {
            account,
            a,
            b,
            lost,
            proxy,
            worker,
        };
        if let Some(name) = device_name::system_name() {
            backup.publish_as(&backup.a, &name, None);
        }
        for home in [&backup.a, &backup.b] {
            home.state.settings.test_cloud_url(&backup.proxy.url());
        }
        Some(backup)
    }

    fn publish_registration(&self, id: &str) {
        self.publish_as(&self.lost, NAME, Registration::from_parts(FP, id));
    }

    fn publish_as(&self, home: &Home, name: &str, registration: Option<Registration>) {
        let ks = home.ks();
        let kf = home.state.keystore.as_ref().unwrap();
        let target = crate::cloud::CloudTarget::new(self.worker.base_url(), String::new(), None);
        ensure_worker_token_resyncing(&target, &ks, Some(kf)).unwrap();
        device_name::publish_name(&target, kf, &ks, name, registration);
    }

    fn restart_a(&mut self) {
        let standby = Home::new(&self.proxy.url());
        self.a = std::mem::replace(&mut self.a, standby).restart(&self.proxy.url());
    }

    fn chain(&self) -> Vec<ControlRecord> {
        let ks = self.b.ks();
        let kf = self.b.state.keystore.as_ref().unwrap();
        let target = crate::cloud::CloudTarget::new(self.worker.base_url(), String::new(), None);
        ensure_worker_token_resyncing(&target, &ks, Some(kf)).unwrap();
        super::super::revoke::read_revoke_chain(&target, &ks)
            .unwrap()
            .0
    }

    fn counts(&self) -> (usize, usize) {
        self.chain()
            .iter()
            .fold((0, 0), |(removed, changed), record| match record.body {
                RecordBody::RosterRevoke { reason_class, .. } => {
                    assert_eq!(reason_class, 1);
                    (removed + 1, changed)
                }
                RecordBody::KeyRotate { .. } => (removed, changed + 1),
                _ => (removed, changed),
            })
    }
}

fn account(removed: bool) -> ComputerList {
    serde_json::from_value(json!({
        "self":{"machine_id":"11111111111111111111111111111111","fingerprint":"local-fingerprint"},
        "computers":if removed { json!([]) } else { json!([{"machine_id":MACHINE,"fingerprint":FP,"same_account":true,"verified_by_person":true}]) },
        "removed":if removed { json!([{"machine_id":MACHINE,"fingerprint":FP,"enrollment_id":ID}]) } else { json!([]) },
    })).unwrap()
}

fn is_removal(request: &ProxiedRequest) -> bool {
    if request.method != "POST" || !request.path.ends_with("/roster") {
        return false;
    }
    let wire: Vec<u8> =
        serde_json::from_value(request.json_body.as_ref().unwrap()["record"].clone()).unwrap();
    engram_core::control::record_from_bytes(&wire)
        .is_some_and(|record| matches!(record.body, RecordBody::RosterRevoke { .. }))
}

#[test]
fn two_account_watchers_append_one_removal_and_one_key_change() {
    let _slot = kdf();
    let Some(backup) = Backup::new([0xc1; 16]) else {
        return;
    };
    std::thread::scope(|scope| {
        let [(staged_a, send_a, a), (staged_b, send_b, b)] = [&backup.a, &backup.b].map(|home| {
            let (ready, staged) = std::sync::mpsc::channel();
            let (release, send) = std::sync::mpsc::channel();
            let reply = scope.spawn(move || {
                with_test_reply(VAULT, || {
                    account_removal::check_with_sender(
                        &home.state,
                        account_removal::identity(&home.ks()),
                        Some(account(true)),
                        |target, ks, parent, wire| {
                            ready.send(()).unwrap();
                            send.recv_timeout(Duration::from_secs(30)).unwrap();
                            account_removal::send_removal(target, ks, parent, wire)
                        },
                    )
                })
            });
            (staged, release, reply)
        });
        staged_a.recv_timeout(Duration::from_secs(30)).unwrap();
        staged_b.recv_timeout(Duration::from_secs(30)).unwrap();
        send_a.send(()).unwrap();
        send_b.send(()).unwrap();
        // A cloud read may have raced the other computer's next append. A
        // following look uses the new history without sending another removal.
        let _ = a.join().unwrap();
        let _ = b.join().unwrap();
    });
    let attempts = backup
        .proxy
        .take_requests()
        .iter()
        .filter(|request| is_removal(request))
        .count();
    // Both prepared a signed removal. The second send can stop at its
    // preflight instead of being refused by the Worker's compare-and-set.
    assert!((1..=2).contains(&attempts));
    for home in [&backup.a, &backup.b] {
        with_test_reply(VAULT, || home.check(Some(account(true)))).unwrap();
    }
    assert_eq!(backup.counts(), (1, 1));
    let a_won = backup
        .a
        .ks()
        .persisted()
        .own_account_removals()
        .contains_key(&backup.lost.id());
    let (winner, other) = if a_won {
        (&backup.a, &backup.b)
    } else {
        (&backup.b, &backup.a)
    };
    other.state.check_membership();
    if other.state.lacks_backup_keys() {
        let request = other.state.request_backup_keys().unwrap();
        let answer = winner
            .state
            .answer_key_request(request.params()["refreshBlob"].as_str().unwrap())
            .unwrap();
        other.state.add_answered_keys(&request, &answer).unwrap();
    }
    for home in [&backup.a, &backup.b] {
        let ks = home.ks();
        ks.require_current_bmks().unwrap();
        assert_eq!(ks.verified_key_epoch, Some(1));
        assert!(home.state.owed_key_change(&ks.persisted()).is_none());
        assert!(home
            .state
            .store
            .as_ref()
            .unwrap()
            .revoke_journal()
            .unwrap()
            .is_none());
    }
    let lost = hex16(&backup.lost.id());
    assert!(winner
        .list()
        .iter()
        .any(|row| row["computer"] == lost && row["removedBecause"] == "account"));
    assert!(!other
        .list()
        .iter()
        .any(|row| row["removedBecause"] == "account"));
}

#[test]
fn lost_reply_restarts_from_the_exact_signed_removal_if_and_only_if_it_landed() {
    let _slot = kdf();
    for (marker, landed) in [(0xc2, true), (0xc3, false)] {
        let Some(mut backup) = Backup::new([marker; 16]) else {
            return;
        };
        let fault = if landed {
            ProxyFault::DropResponse
        } else {
            ProxyFault::DropRequest
        };
        backup.proxy.set_fault(Some(Box::new(move |request| {
            is_removal(request).then_some(fault)
        })));
        let stopped = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            account_removal::check_with_sender(
                &backup.a.state,
                account_removal::identity(&backup.a.ks()),
                Some(account(true)),
                |target, ks, parent, wire| {
                    assert!(
                        backup.a.ks().persisted().has_unchecked_account_removal(),
                        "no durable receipt before sending"
                    );
                    // The transport can read back a successful send despite
                    // losing the reply, before this process can note it.
                    let _ = account_removal::send_removal(target, ks, parent, wire);
                    std::panic::panic_any("stopped after the unanswered removal");
                },
            )
            .unwrap();
        }))
        .unwrap_err();
        assert_eq!(
            stopped.downcast_ref::<&str>(),
            Some(&"stopped after the unanswered removal")
        );
        assert_eq!(backup.counts(), (usize::from(landed), 0));
        assert!(backup
            .proxy
            .take_requests()
            .iter()
            .any(|request| { is_removal(request) && request.fault == Some(fault) }));
        backup.restart_a();
        backup.proxy.set_fault(None);
        backup.proxy.take_requests();
        // The account lookup can no longer be consulted. An attempt alone
        // must never start a fresh removal or a key change.
        with_test_reply(VAULT, || backup.a.check(None)).unwrap();
        assert_eq!(backup.counts(), if landed { (1, 1) } else { (0, 0) });
        assert!(!backup.proxy.take_requests().iter().any(is_removal));
        assert_eq!(
            backup
                .a
                .list()
                .iter()
                .any(|row| row["removedBecause"] == "account"),
            landed
        );
        if !landed {
            with_test_reply(VAULT, || backup.a.check(Some(account(true)))).unwrap();
            assert_eq!(backup.counts(), (1, 1));
        }
    }
}

#[test]
fn an_older_recovery_key_does_not_leave_the_computer_on_the_list_and_owed_change_is_visible() {
    let _slot = kdf();
    let Some(backup) = Backup::new([0xc4; 16]) else {
        return;
    };
    let before = backup.a.ks();
    backup
        .a
        .state
        .keystore
        .as_ref()
        .unwrap()
        .update_recovery_renewal(
            &before,
            before.wrapper_locator,
            before.recovery_renewal(),
            crate::keystore::RecoveryRenewalState::matched([2; 16]),
        )
        .unwrap();
    let other_key = json!({"result":{
        "key_b64url":engram_core::jwt::b64url_encode(&[2; 32]), "recovery_key_id":hex16(&[2; 16]),
    }});
    with_test_reply(
        Box::leak(other_key.to_string().into_bytes().into_boxed_slice()),
        || backup.a.check(Some(account(true))),
    )
    .unwrap();
    assert_eq!(backup.counts(), (1, 0));
    let ks = backup.a.ks();
    assert!(!ks
        .roster_devices
        .iter()
        .any(|(_, id)| *id == backup.lost.id()));
    let note = ks.persisted().owed_removals()[0];
    assert_eq!(note.device, backup.lost.id());
    backup_app::with_test_clock(note.since_ms + 10 * 60 * 1_000, || {
        backup.a.state.refresh_health_cache();
        assert!(backup
            .a
            .state
            .health_report()
            .1
            .contains("the backup keys haven't changed yet"));
        let rows = backup.a.list();
        assert!(rows.iter().any(|row| row["computer"] == hex16(&note.device)
            && row["removed"] == true
            && row["keyChangeOwed"] == true
            && row["removedBecause"] == "account"));
    });
}

#[test]
fn a_kept_registration_survives_restart_and_a_new_sealed_record() {
    let _slot = kdf();
    let Some(mut backup) = Backup::new([0xc5; 16]) else {
        return;
    };
    backup.a.check(Some(account(false))).unwrap();
    let lost = hex16(&backup.lost.id());
    assert!(backup
        .a
        .list()
        .iter()
        .any(|row| row["computer"] == lost && row["leavesWithAccount"] == true));
    backup.publish_registration("01KPN6DWE00000000000000099");
    backup.restart_a();
    with_test_reply(VAULT, || backup.a.check(Some(account(true)))).unwrap();
    assert_eq!(backup.counts(), (1, 1));
    assert!(backup
        .a
        .list()
        .iter()
        .any(|row| row["computer"] == lost && row["removedBecause"] == "account"));
}

#[test]
fn paused_uploads_metering_and_no_credit_do_not_hold_up_account_removal() {
    let _slot = kdf();
    let Some(backup) = Backup::new([0xc6; 16]) else {
        return;
    };
    let state = &backup.a.state;
    state.signals.record(
        1,
        signals::Sourced {
            value: signals::Power::Ac,
            source: None,
        },
        signals::Sourced {
            value: signals::Network::Metered,
            source: None,
        },
    );
    assert!(state.upload_gate().metered_when_last_seen());
    let now = backup_app::now_ms();
    let refusal = backup_app::credit::Exhausted::parse(402, &json!({
        "code":"credit_exhausted", "detail":{"sinceMs":now,"deleteAfterMs":now + 30 * 24 * 60 * 60 * 1000},
    }).to_string()).unwrap();
    state
        .backup_usage_cache
        .credit
        .refused(backup.account, crate::session_wait_now_ms(), refusal);
    assert_eq!(
        state
            .upload_gate()
            .known_hold(backup.account)
            .unwrap()
            .code(),
        "out_of_credit"
    );
    state
        .store
        .as_ref()
        .unwrap()
        .with_backup_app_write(backup.account, |write| {
            write.put_pause(engram_store::BackupPause {
                started_at_ms: now,
                until_at_ms: None,
            })
        })
        .unwrap();
    assert_eq!(
        state
            .upload_gate()
            .known_hold(backup.account)
            .unwrap()
            .code(),
        "paused"
    );
    with_test_reply(VAULT, || backup.a.check(Some(account(true)))).unwrap();
    assert_eq!(backup.counts().0, 1);
}

#[test]
fn a_newly_joined_watcher_can_change_keys_without_a_cached_recovery_copy() {
    let _slot = kdf();
    let Some(backup) = Backup::new([0xcb; 16]) else {
        return;
    };
    assert!(backup.b.ks().persisted().cached_recovery_frame().is_none());
    with_test_reply(VAULT, || backup.b.check(Some(account(true)))).unwrap();
    assert_eq!(backup.counts(), (1, 1));
    assert!(backup
        .b
        .list()
        .iter()
        .any(|row| row["removedBecause"] == "account"));
}

#[test]
fn the_account_check_does_not_log_names_or_registration_members() {
    let _slot = kdf();
    let Some(backup) = Backup::new([0xc7; 16]) else {
        return;
    };
    let logs = crate::test_support::captured_log(|| {
        with_test_reply(VAULT, || backup.a.check(Some(account(true)))).unwrap();
    });
    assert!(logs
        .iter()
        .any(|line| line.contains("changed the backup keys after a computer was removed")));
    for line in logs {
        assert!(
            ![NAME, FP, ID].iter().any(|private| line.contains(private)),
            "private data in an account check log"
        );
    }
}

#[test]
fn duplicate_registration_leaves_both_computers_and_reports_it_to_health() {
    let _slot = kdf();
    let Some(backup) = Backup::new([0xc8; 16]) else {
        return;
    };
    backup.publish_as(&backup.b, "Desk", Registration::from_parts(FP, ID));
    with_test_reply(VAULT, || backup.a.check(Some(account(true)))).unwrap();
    assert_eq!(backup.counts(), (0, 0));
    assert!(backup
        .a
        .state
        .health_report()
        .1
        .contains(account_removal::AMBIGUOUS_SENTENCE));
    // Without a listed reason, the apps have no translated words for it.
    assert!(engram_module::causes::entry(
        Some(account_removal::AMBIGUOUS),
        None,
        Default::default(),
        None
    )
    .is_some());
}

#[test]
fn no_account_answer_or_no_removed_member_stays_quiet_without_sending_anything() {
    let _slot = kdf();
    let Some(backup) = Backup::new([0xc9; 16]) else {
        return;
    };
    let older = serde_json::from_value(json!({
        "self":{"machine_id":MACHINE,"fingerprint":"local-fingerprint"}, "computers":[],
    }))
    .unwrap();
    backup.proxy.take_requests();
    let logs = crate::test_support::captured_log(|| {
        backup.a.check(Some(older)).unwrap();
        backup.a.check(None).unwrap();
    });
    assert!(
        logs.is_empty(),
        "the absence of account information is not a fault"
    );
    assert!(backup.proxy.take_requests().is_empty());
    assert_eq!(backup.counts(), (0, 0));
}

#[test]
fn unknowable_account_registration_does_not_undo_the_published_registration() {
    let _slot = kdf();
    let Some(backup) = Backup::new([0xca; 16]) else {
        return;
    };
    let kf = backup.lost.state.keystore.as_ref().unwrap();
    std::fs::remove_file(kf.data_dir().join("device-name.json")).unwrap();
    backup.publish_as(&backup.lost, "Travel computer renamed", None);
    with_test_reply(VAULT, || backup.a.check(Some(account(true)))).unwrap();
    assert_eq!(backup.counts(), (1, 1));
}

#[test]
fn a_list_read_for_another_place_and_a_removal_a_person_began_change_nothing() {
    let _slot = kdf();
    let Some(backup) = Backup::new([0xd1; 16]) else {
        return;
    };
    let a = &backup.a;
    let lost = hex16(&backup.lost.id());
    let leaves = || {
        a.list()
            .iter()
            .any(|row| row["computer"] == lost && row["leavesWithAccount"] == true)
    };
    // The list was asked for before this computer got the place it has now.
    let mut earlier = account_removal::identity(&a.ks());
    earlier.2 = [9; 16];
    account_removal::check(&a.state, earlier, Some(account(false))).unwrap();
    assert!(!leaves(), "a list for another place counted here");
    a.check(Some(account(false))).unwrap();
    assert!(leaves());

    let store = a.state.store.as_ref().unwrap();
    store
        .put_revoke_journal(&engram_store::RevokeJournal {
            id: [1; 32],
            account_id: backup.account,
            target: backup.b.id(),
            attempts: vec![vec![1]],
            derivation_seed: None,
            seal_format: None,
            recovery_key_id: None,
            decline_rotation: true,
            capacity_blocked: false,
        })
        .unwrap();
    let _ = with_test_reply(VAULT, || a.check(Some(account(true))));
    assert_eq!(backup.counts(), (0, 0));
}
