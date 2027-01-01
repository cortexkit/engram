use super::*;
use crate::enrollment::recovery_renewal::{health, RecoveryHealth};
use crate::enrollment::recovery_seal::{vault_genesis, RecoverySealKey};
use serde_json::{json, Value};
use std::path::PathBuf;
use zeroize::Zeroizing;

const HOUR: u64 = 3_600_000;
const DAY: u64 = 86_400_000;
const START: u64 = 10 * DAY;
const ENROLLED: Enrollment = Enrollment {
    account: [3; 16],
    device: [4; 16],
    keyset: [5; 16],
};
const AT: At = At {
    head: [6; 32],
    copy_id: Some([1; 16]),
    copy_locator: [8; 32],
};

fn fixture(name: &str) -> Value {
    serde_json::from_str::<Value>(include_str!("replies.json")).unwrap()[name].clone()
}

fn answer(name: &str) -> Result<vault::Answer, Refusal> {
    vault::decode(&serde_json::to_vec(&fixture(name)).unwrap())
}

struct Local {
    state: EngramState,
    path: PathBuf,
}

impl Local {
    fn new() -> Self {
        let (path, state) = crate::test_support::ceremony_test_state();
        Self { state, path }
    }

    fn format_two() -> Self {
        let local = Self::new();
        let mut ks = vault_genesis(
            ENROLLED.account,
            Some(10_000_000),
            RecoverySealKey {
                id: [1; 16],
                key: Zeroizing::new([2; 32]),
            },
        )
        .unwrap();
        ks.cloud_account = true;
        local.kf().install(&ks).unwrap();
        local.remember(&[control::record_from_bytes(&ks.genesis_wire).unwrap()]);
        local
    }

    fn kf(&self) -> &KeystoreFile {
        self.state.keystore.as_ref().unwrap()
    }

    fn ks(&self) -> Keystore {
        self.kf().load().unwrap().unwrap()
    }

    fn remember(&self, chain: &[ControlRecord]) {
        let roster = control::verify_chain(chain).unwrap();
        self.kf().recovery_lock.remember(chain, &roster, false);
    }

    fn run(
        &self,
        target: &CloudTarget,
        startup: bool,
        call: impl FnMut(Vec<u8>) -> Result<vault::Answer, Refusal>,
    ) -> bool {
        rounds(
            self.kf(),
            self.state.store.as_ref().unwrap(),
            target,
            startup,
            call,
        )
    }

    fn close(self) {
        drop(self.state);
        crate::test_support::wait_for_store_closed(&self.path);
        std::fs::remove_dir_all(self.path).unwrap();
    }
}

#[test]
fn recovery_lock_looks_on_start_daily_changes_and_waiting_hourly() {
    let mut last = CompletedCall {
        enrollment: ENROLLED,
        at: AT,
        at_ms: START,
        state: LockState::Covered,
        opens_with: vec![],
    };
    assert!(due(ENROLLED, AT, START, false, None, None));
    assert!(due(ENROLLED, AT, START, true, Some(&last), None));
    assert!(!due(ENROLLED, AT, START, false, Some(&last), None));
    assert!(!due(
        ENROLLED,
        AT,
        START + DAY - 1,
        false,
        Some(&last),
        None
    ));
    assert!(due(ENROLLED, AT, START + DAY, false, Some(&last), None));
    for changed in [
        At {
            head: [10; 32],
            ..AT
        },
        At {
            copy_id: None,
            ..AT
        },
    ] {
        assert!(due(ENROLLED, changed, START, false, Some(&last), None));
    }
    assert!(due(
        Enrollment {
            device: [9; 16],
            ..ENROLLED
        },
        AT,
        START,
        false,
        Some(&last),
        None
    ));
    for state in [LockState::NeedsPerson, LockState::WrongEntry] {
        last.state = state;
        assert!(!due(ENROLLED, AT, START + HOUR, false, Some(&last), None));
    }
    last.state = LockState::Waiting;
    assert!(!due(
        ENROLLED,
        AT,
        START + HOUR - 1,
        false,
        Some(&last),
        None
    ));
    assert!(due(ENROLLED, AT, START + HOUR, false, Some(&last), None));
}

#[test]
fn recovery_lock_refusals_control_the_next_look_without_erasing_the_answer() {
    let local = Local::format_two();
    let cloud = CloudTarget::new("http://127.0.0.1:1".into(), String::new(), None);
    assert!(local.run(&cloud, true, |_| answer("covered")));
    for (name, code, interval) in [
        ("not_found", Refusal::Unsupported, DAY),
        ("unknown_method", Refusal::Unsupported, DAY),
        ("invalid_params", Refusal::InvalidParams, DAY),
        (
            "recovery_change_unfinished",
            Refusal::RecoveryChangeUnfinished,
            HOUR,
        ),
        ("account_unknown", Refusal::AccountUnknown, HOUR),
        ("account_mismatch", Refusal::AccountMismatch, DAY),
        (
            "recovery_key_unreadable",
            Refusal::RecoveryKeyUnreadable,
            DAY,
        ),
        ("store_error", Refusal::StoreError, HOUR),
    ] {
        assert!(local.run(&cloud, true, |_| answer(name)), "{name}");
        let last = local.kf().recovery_lock.refused().unwrap();
        assert!(last.refusal == code, "{name}");
        let completed = local.ks().persisted().completed_recovery_lock().unwrap();
        assert_eq!(completed.state, LockState::Covered, "{name}");
        let saved = Some(&completed);
        assert!(
            !due(
                last.enrollment,
                last.at,
                last.at_ms + interval - 1,
                false,
                saved,
                Some(last)
            ),
            "{name}"
        );
        assert!(
            due(
                last.enrollment,
                last.at,
                last.at_ms + interval,
                false,
                saved,
                Some(last)
            ),
            "{name}"
        );
        assert!(
            due(
                last.enrollment,
                last.at,
                last.at_ms,
                true,
                saved,
                Some(last)
            ),
            "{name}"
        );
        assert_eq!(
            due(
                last.enrollment,
                At {
                    head: [9; 32],
                    ..last.at
                },
                last.at_ms,
                false,
                saved,
                Some(last)
            ),
            code != Refusal::Unsupported,
            "{name}"
        );
    }
    local.close();
}

#[test]
fn recovery_lock_records_all_states_and_ignores_an_add_it_did_not_allow() {
    let local = Local::format_two();
    let cloud = CloudTarget::new("http://127.0.0.1:1".into(), String::new(), None);
    for (name, state) in [
        ("wrong_entry", LockState::WrongEntry),
        ("needs_person", LockState::NeedsPerson),
        ("waiting", LockState::Waiting),
        ("covered", LockState::Covered),
        ("add", LockState::Waiting),
    ] {
        assert!(local.run(&cloud, true, |wire| {
            let request: Value = serde_json::from_slice(&wire).unwrap();
            assert_eq!(request, json!({"method": "recovery.lock_sync", "params": {
                "purpose": "engram/recovery-lock/v1", "account_id": engram_core::ulid::encode(ENROLLED.account),
                "copy_recovery_key_id": "01010101010101010101010101010101", "entries": [], "can_add": false,
            }}));
            answer(name)
        }));
        let ks = local.ks();
        let saved = ks.persisted().completed_recovery_lock().unwrap();
        assert_eq!(saved.state, state);
        assert_eq!(saved.at.head, ks.control_head);
        assert_eq!(ks.control_seq, 0);
        assert!(!ks.unknown[OBSERVATION_FIELD]
            .to_string()
            .contains("body_b64url"));
    }
    // Even a computer that may add entries takes one only from a call that
    // allowed it.
    let (state, _, at) = round_input(local.kf()).unwrap();
    let taken = |allowed| {
        let reply = answer("add").ok().unwrap();
        complete(local.kf(), Enrollment::of(&state), at, reply, allowed)
            .ok()
            .unwrap()
            .is_some()
    };
    assert!(!taken(false));
    assert!(taken(true));
    local.close();
}

#[test]
fn recovery_lock_history_is_read_again_until_it_ends_at_the_verified_head() {
    let local = Local::format_two();
    let ks = local.ks();
    let needs = || needs_history(local.kf(), &local.ks().control_head);
    assert!(!needs());

    // This computer changed the history itself and saved only the new head.
    let mut chain = vec![control::record_from_bytes(&ks.genesis_wire).unwrap()];
    chain.push(control::sign_record(
        control::record_hash(&chain[0]),
        1,
        &SigningKey::from_bytes(&ks.device_seed),
        RecordBody::RecoveryLock {
            number: 1,
            entry: b"entry".to_vec(),
            ts: 1,
        },
    ));
    let roster = control::verify_chain(&chain).unwrap();
    local.kf().advance_verified_roster(&roster, None).unwrap();
    assert!(needs());
    local.remember(&chain);
    assert!(!needs());
    // A slow reader comes back with the history of before.
    local.remember(&chain[..1]);
    assert!(!needs());

    // As after a start.
    local.kf().recovery_lock.forget();
    assert!(needs());
    local.close();
}

#[test]
fn recovery_lock_look_skips_without_cloud_during_operations_and_after_purge() {
    let local = Local::format_two();
    let never = |_| panic!("a skipped look called the vault");
    assert!(!look_with(&local.state, true, never));
    local.state.settings.test_cloud_url("http://127.0.0.1:1");
    {
        let _busy = crate::keystore::ceremony::lock();
        assert!(!look_with(&local.state, true, never));
    }
    {
        let _busy = RunGuard::acquire(&local.state, RunKind::Lifecycle).unwrap();
        assert!(!look_with(&local.state, true, never));
    }
    {
        let _renewal = local.kf().recovery_lock.renewal.lock().unwrap();
        assert!(!look_with(&local.state, true, never));
    }
    local.kf().mark_cloud_purged().unwrap();
    let ks = local.ks();
    // A chain reader that started before the purge can still supply a tail.
    local.remember(&[control::record_from_bytes(&ks.genesis_wire).unwrap()]);
    assert!(!look_with(&local.state, true, never));
    local.close();
}

#[test]
fn recovery_lock_add_requires_readers_room_and_valid_compact_entry() {
    let open = json!({"recovery_lock_readers_pending": []});
    assert!(can_add(4_087, Some(&open)));
    assert!(!can_add(4_088, Some(&open)));
    for closed in [
        json!({}),
        json!({"recovery_lock_readers_pending": null}),
        json!({"recovery_lock_readers_pending": ["old"]}),
    ] {
        assert!(!can_add(1, Some(&closed)));
    }
    let value = fixture("other_add")["result"]["add"].clone();
    let bytes = vault::Entry::compact_add(&value).ok().unwrap();
    assert_eq!(serde_json::from_slice::<Value>(&bytes).unwrap(), value);
    for invalid in [
        json!({"body_b64url":"YQ","signature_b64url":"Yg"}),
        json!({"body_b64url":"YQ","signature_b64url":"bad=","previous_signature_b64url":null}),
        json!({"body_b64url":"YQ","signature_b64url":"Yg","previous_signature_b64url":null,"extra":1}),
        json!({"body_b64url":"YWFh".repeat(2_048),"signature_b64url":"Yg","previous_signature_b64url":null}),
    ] {
        assert!(vault::Entry::compact_add(&invalid).is_err(), "{invalid}");
    }
}

#[test]
fn recovery_lock_observation_is_scoped_survives_an_older_writer_and_drops_on_purge() {
    let local = Local::format_two();
    let kf = local.kf();
    let ks = local.ks();
    kf.record_completed_recovery_check(
        ks.account_id,
        ks.device_pseudonym,
        ks.keyset_id,
        crate::keystore::CompletedRecoveryCheck {
            at_ms: 1,
            local_key_id: None,
        },
    )
    .unwrap();
    record_for_test(kf, LockState::Covered, vec![[1; 16]]);
    let original = local.ks().persisted();
    assert_eq!(health(&original), None);
    let mut new_copy = original.clone();
    let locator = [91; 32];
    new_copy.wrapper_locator = locator;
    new_copy
        .unknown
        .record_verified_recovery_copy(crate::keystore::VerifiedRecoveryCopy {
            locator,
            ct_hash: None,
        });
    assert_eq!(health(&new_copy), None);
    let mut other = original.clone();
    other.keyset_id = [5; 16];
    assert!(other.completed_recovery_lock().is_none());
    record_for_test(kf, LockState::WrongEntry, Vec::new());
    assert_eq!(
        health(&local.ks().persisted()),
        Some(RecoveryHealth::WrongLock)
    );
    // A writer that has not learned this field passes it through unchanged.
    let carried = local.ks().unknown[OBSERVATION_FIELD].clone();
    kf.record_completed_recovery_check(
        ks.account_id,
        ks.device_pseudonym,
        ks.keyset_id,
        crate::keystore::CompletedRecoveryCheck {
            at_ms: 2,
            local_key_id: Some([1; 16]),
        },
    )
    .unwrap();
    assert_eq!(local.ks().unknown[OBSERVATION_FIELD], carried);
    assert_eq!(
        health(&local.ks().persisted()),
        Some(RecoveryHealth::WrongLock)
    );
    kf.mark_cloud_purged().unwrap();
    assert!(!local.ks().unknown.contains_key(OBSERVATION_FIELD));
    assert!(kf.recovery_lock.read().is_none());
    assert_eq!(health(&local.ks().persisted()), None);
    local.close();
}

/// What the vault says opens its backup decides, not only whose key is here.
#[test]
fn recovery_lock_warnings_follow_the_keys_that_open_the_vaults_backup() {
    let local = Local::format_two();
    let kf = local.kf();
    let ks = local.ks();
    let observed = |at_ms, local_key_id| {
        kf.record_completed_recovery_check(
            ks.account_id,
            ks.device_pseudonym,
            ks.keyset_id,
            crate::keystore::CompletedRecoveryCheck {
                at_ms,
                local_key_id,
            },
        )
        .unwrap();
    };
    let with = |state, opens_with| {
        record_for_test(kf, state, opens_with);
        health(&local.ks().persisted())
    };
    let (account, earlier) = ([1; 16], [2; 16]);

    observed(1, None);
    use LockState::*;
    for state in [Waiting, NeedsPerson] {
        assert_eq!(
            with(state, Vec::new()),
            Some(RecoveryHealth::NoLocalKey),
            "nothing opens it"
        );
        assert_eq!(with(state, vec![earlier]), None, "the earlier words do");
    }

    // This computer has a key of its own, and the account's is another one.
    observed(2, Some(earlier));
    let different = crate::keystore::RecoveryRenewalState {
        different_key: true,
        ..Default::default()
    };
    kf.update_recovery_renewal(&ks, ks.wrapper_locator, ks.recovery_renewal(), different)
        .unwrap();
    assert_eq!(
        with(NeedsPerson, vec![earlier]),
        Some(RecoveryHealth::DifferentKey)
    );
    assert_eq!(with(Covered, vec![account, earlier]), None);

    // The key was changed here, and the copy isn't sealed for the new one yet.
    let due = crate::keystore::RecoveryRenewalState {
        journal: Some(crate::keystore::RecoveryRenewalJournal {
            derivation_seed: [3; 32],
            recovery_key_id: earlier,
        }),
        ..crate::keystore::RecoveryRenewalState::matched(account)
    };
    kf.update_recovery_renewal(&ks, ks.wrapper_locator, different, due)
        .unwrap();
    assert_eq!(
        with(Covered, vec![account, earlier]),
        Some(RecoveryHealth::Due)
    );
    local.close();
}

#[test]
fn recovery_lock_replacement_starts_with_new_history_and_unenroll_erases_the_observation() {
    let local = Local::format_two();
    record_for_test(local.kf(), LockState::WrongEntry, Vec::new());
    let mut next = vault_genesis(
        ENROLLED.account,
        Some(10_000_000),
        RecoverySealKey {
            id: [1; 16],
            key: Zeroizing::new([2; 32]),
        },
    )
    .unwrap();
    next.cloud_account = true;
    next.unknown.insert(
        OBSERVATION_FIELD.into(),
        local.ks().unknown[OBSERVATION_FIELD].clone(),
    );
    let kf = local.kf();
    let cloud = CloudTarget::new("http://127.0.0.1:1".into(), String::new(), None);
    {
        let guard = crate::keystore::ceremony::lock();
        let mut ceremonies = guard.open(kf).unwrap();
        ceremonies.hold_replacement(&next).unwrap();
        guard.begin_replacement(kf, &next, || Ok(())).unwrap();
        assert!(guard.finish_replacement(kf, &mut ceremonies).unwrap());
    }
    assert!(!local.ks().unknown.contains_key(OBSERVATION_FIELD));
    assert!(!local.run(&cloud, true, |_| panic!(
        "the old history reached the new enrollment"
    )));
    local.remember(&[control::record_from_bytes(&next.genesis_wire).unwrap()]);
    assert!(local.run(&cloud, false, |wire| {
        let request: Value = serde_json::from_slice(&wire).unwrap();
        assert_eq!(request["params"]["entries"], json!([]));
        answer("waiting")
    }));
    assert_eq!(
        local
            .ks()
            .persisted()
            .completed_recovery_lock()
            .unwrap()
            .at
            .head,
        next.control_head
    );
    let guard = crate::keystore::ceremony::lock();
    guard
        .begin_erasure(
            kf,
            &crate::keystore::erasure::ErasureMarker {
                account_id: next.account_id,
                keyset_id: next.keyset_id,
                earlier_keys_too: false,
                for_new_setup: false,
            },
        )
        .unwrap();
    guard.finish_erasure(kf).unwrap();
    assert!(kf.reporting_enrollment(false).unwrap().is_none());
    drop(guard);
    local.close();
}

#[test]
fn recovery_lock_uses_only_the_matching_verified_tail_and_bounds_the_serialized_request() {
    use base64::Engine as _;
    let local = Local::format_two();
    let ks = local.ks();
    let signer = SigningKey::from_bytes(&ks.device_seed);
    let mut chain = vec![control::record_from_bytes(&ks.genesis_wire).unwrap()];
    for number in 1..=70 {
        let entry = if number == 69 {
            b"not an entry".to_vec()
        } else {
            let mut add = fixture("add")["result"]["add"].clone();
            add["body_b64url"] =
                json!(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([number as u8]));
            serde_json::to_vec(&add).unwrap()
        };
        chain.push(control::sign_record(
            control::record_hash(chain.last().unwrap()),
            u64::from(number),
            &signer,
            RecordBody::RecoveryLock {
                number,
                entry,
                ts: 1,
            },
        ));
    }
    let history = control::verify_chain(&chain).unwrap();
    local.kf().advance_verified_roster(&history, None).unwrap();
    let cloud = CloudTarget::new("http://127.0.0.1:1".into(), String::new(), None);
    // The old head's snapshot cannot be used with the new head from disk.
    assert!(!local.run(&cloud, true, |_| panic!(
        "a stale snapshot reached the vault"
    )));
    let mut wake = local.kf().recovery_lock.subscribe();
    local.remember(&chain);
    assert!(wake.has_changed().unwrap());
    wake.borrow_and_update();
    local.remember(&chain);
    assert!(!wake.has_changed().unwrap());
    assert!(local.run(&cloud, true, |wire| {
        let request: Value = serde_json::from_slice(&wire).unwrap();
        let entries = request["params"]["entries"].as_array().unwrap();
        assert_eq!(entries.len(), 64);
        assert_eq!(entries[0]["body_b64url"], "Bw"); // Number 7.
        assert_eq!(entries[62], json!({"body_b64url": "bm90IGFuIGVudHJ5", "signature_b64url": "", "previous_signature_b64url": null}));
        assert_eq!(entries[63]["body_b64url"], "Rg"); // Number 70.
        answer("covered")
    }));
    assert!(!local.run(&cloud, false, |_| panic!("unchanged history was not due")));

    let large: Vec<_> = (0..64)
        .map(|byte| vault::Entry::from_history(&vec![byte; 8_192]).0)
        .collect();
    let wire = vault::request(ENROLLED.account, AT.copy_id, &large, false);
    assert!(wire.len() <= 504 * 1024);
    let request: Value = serde_json::from_slice(&wire).unwrap();
    let entries = request["params"]["entries"].as_array().unwrap();
    let suffix = 64 - entries.len();
    assert!(suffix > 0);
    for (i, entry) in entries.iter().enumerate() {
        let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(entry["body_b64url"].as_str().unwrap())
            .unwrap();
        assert_eq!(raw, vec![(suffix + i) as u8; 8_192]);
    }
    local.close();
}

mod worker;

/// `recorded_by_the_vault.json` was recorded from a running Credential Vault with
/// made-up keys. Don't edit it; take a new recording when the contract changes.
#[test]
fn the_vaults_recorded_calls_are_made_and_read_the_same_here() {
    let recorded: Value = serde_json::from_str(include_str!("recorded_by_the_vault.json")).unwrap();
    let calls = recorded[vault::METHOD].as_array().unwrap();
    let mut states = Vec::new();
    let mut offered = None;
    for call in calls {
        let params = &call["request"]["params"];
        // The entries as they lie in the account's history.
        let entries: Vec<_> = params["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| {
                let (entry, damaged) =
                    vault::Entry::from_history(&serde_json::to_vec(entry).unwrap());
                assert!(!damaged);
                entry
            })
            .collect();
        let request = vault::request(
            engram_core::ulid::decode(params["account_id"].as_str().unwrap()).unwrap(),
            params["copy_recovery_key_id"]
                .as_str()
                .map(|id| engram_core::wire_hex::decode(id).unwrap()),
            &entries,
            params["can_add"].as_bool().unwrap(),
        );
        assert_eq!(
            serde_json::from_slice::<Value>(&request).unwrap(),
            call["request"]
        );

        let answer = vault::decode(&serde_json::to_vec(&call["response"]).unwrap())
            .ok()
            .unwrap();
        assert_eq!(
            json!(answer.opens_with),
            call["response"]["result"]["opens_with"]
        );
        states.push(answer.state);
        if let Some(add) = answer.add {
            let stored = vault::Entry::compact_add(&add).ok().unwrap();
            offered = Some(serde_json::from_slice::<Value>(&stored).unwrap());
        }
    }
    use LockState::*;
    assert_eq!(states, [Waiting, Waiting, Covered, WrongEntry, NeedsPerson]);
    // What the vault offered is what it later finds in the history as its own.
    assert_eq!(
        offered.unwrap(),
        calls[2]["request"]["params"]["entries"][0]
    );
}
