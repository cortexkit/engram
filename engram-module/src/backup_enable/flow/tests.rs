use super::*;
use crate::enrollment::tests::test_cloud::{SetupPermit, TestCloud};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

const MACHINE: &str = "0123456789abcdef0123456789abcdef";
const OTHER_MACHINE: &str = "abcdef0123456789abcdef0123456789";

fn journal(state: &EngramState, expiry: Option<u64>) -> PendingSetup {
    let file = state.keystore.as_ref().unwrap();
    let keys = vault_genesis(
        [2; 16],
        Some(1_000_000_000),
        RecoverySealKey {
            id: [4; 16],
            key: zeroize::Zeroizing::new([5; 32]),
        },
    )
    .unwrap();
    let mut pending = PendingSetup::new(
        MACHINE.parse().unwrap(),
        "lost-app-reply".into(),
        1_000_000_000,
        [4; 16],
        keys,
    );
    pending.attestation_expires_at_ms = expiry;
    file.save_backup_setup(&mut pending).unwrap();
    assert!(file.load().unwrap().is_none());
    pending
}

#[tokio::test]
async fn restart_before_the_upload_interrupts_without_installing() {
    let (path, mut state) = crate::test_support::ceremony_test_state();
    state.keystore.as_mut().unwrap().machine = Some(MACHINE.parse().unwrap());
    let original = journal(&state, None);
    let reply = reconcile(&state).await.unwrap();
    assert_eq!(
        serde_json::to_value(reply.setup).unwrap(),
        serde_json::json!({
            "state":"off", "reason":"interrupted", "requestKey":"lost-app-reply", "quotaBytes":1_000_000_000_u64,
        })
    );
    let pending = reply.pending.unwrap();
    assert_eq!(pending.keys.control_head, original.keys.control_head);
    let file = state.keystore.as_ref().unwrap();
    erase(file, pending).await.unwrap();
    assert!(file.pending_backup_setup().unwrap().is_none());
    assert!(file.load().unwrap().is_none());
    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

/// Install the setup of an account that the draft of `journal` has nothing to do
/// with.
fn old_setup(state: &EngramState) -> Vec<u8> {
    let file = state.keystore.as_ref().unwrap();
    file.enroll_for_test();
    file.mark_cloud_account([0xAA; 16]).unwrap();
    std::fs::read(file.data_dir().join("keystore.json")).unwrap()
}

/// Engram stopped after it had saved the draft, and before the old setup made
/// room for it. The draft was never sent.
#[tokio::test]
async fn restart_with_an_old_setup_beside_an_unsent_draft_keeps_the_old_one() {
    let (path, mut state) = crate::test_support::ceremony_test_state();
    state.keystore.as_mut().unwrap().machine = Some(MACHINE.parse().unwrap());
    journal(&state, None);
    let old = old_setup(&state);
    let file = state.keystore.as_ref().unwrap();
    // The keys of the old setup don't matter for this.
    file.forget_cached_keys();
    file.test_vault().remove_item("keys");
    let outcome = reconcile(&state).await.unwrap();
    assert!(outcome.setup.state == State::Off);
    assert_eq!(outcome.setup.reason, Some("interrupted"));
    assert!(!state.backup_setup.blocked());
    erase(file, outcome.pending.unwrap()).await.unwrap();
    assert!(file.pending_backup_setup().unwrap().is_none());
    assert_eq!(std::fs::read(path.join("keystore.json")).unwrap(), old);
    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

/// A draft that may be in the cloud holds the only keys of that account. Beside
/// another setup it is a conflict for a person, and never erased.
#[tokio::test]
async fn a_draft_that_may_have_been_sent_is_kept_beside_another_setup() {
    let (path, mut state) = crate::test_support::ceremony_test_state();
    state.keystore.as_mut().unwrap().machine = Some(MACHINE.parse().unwrap());
    journal(&state, Some(1));
    old_setup(&state);
    assert!(reconcile(&state).await.is_none());
    assert!(state.backup_setup.blocked());
    let file = state.keystore.as_ref().unwrap();
    assert!(file.pending_backup_setup().unwrap().is_some());
    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[tokio::test]
async fn a_draft_lies_only_beside_a_setup_whose_account_is_gone() {
    let (path, mut state) = crate::test_support::ceremony_test_state();
    state.keystore.as_mut().unwrap().machine = Some(MACHINE.parse().unwrap());
    let state = Arc::new(state);
    old_setup(&state);
    let store = state.store.as_ref().unwrap();
    store
        .put_pending_recovery_confirm(&engram_store::PendingRecoveryConfirm {
            account_id: [0xAA; 16],
            code_hash: [0; 32],
            key_epoch: 0,
            derivation_seed: None,
            reset_record: None,
            rekey_record: None,
        })
        .unwrap();
    let file = state.keystore.clone().unwrap();
    let draft = || {
        let keys = vault_genesis(
            [2; 16],
            Some(1_000_000_000),
            RecoverySealKey {
                id: [4; 16],
                key: zeroize::Zeroizing::new([5; 32]),
            },
        )
        .unwrap();
        let key = "key".to_owned();
        PendingSetup::new(MACHINE.parse().unwrap(), key, 1_000_000_000, [4; 16], keys)
    };
    let refused = save(&file, draft(), Some(Beside::now(&state))).await.1;
    assert!(matches!(refused, Err(KeystoreError::AlreadyEnrolled)));

    let gone = crate::cloud::CloudError::Rejected(404, "account not found".into());
    state.membership.observe([1; 16], Some(&gone));
    // What is left of a ceremony in the old account doesn't matter, either.
    let (draft, saved) = save(&file, draft(), Some(Beside::now(&state))).await;
    saved.unwrap();
    assert!(file.load().unwrap().is_some(), "nobody said yes yet");
    // The permit is saved only once the old setup is out of the way.
    let refused = save(&file, draft, None).await.1;
    assert!(matches!(refused, Err(KeystoreError::AlreadyEnrolled)));
    drop((state, file));
    let _ = std::fs::remove_dir_all(path);
}

/// The cloud takes its word back while the question is open. The old setup counts
/// again then, and nothing may take its place.
#[tokio::test]
async fn a_yes_changes_nothing_if_the_account_is_there_after_all() {
    let (path, mut state) = crate::test_support::ceremony_test_state();
    state.keystore.as_mut().unwrap().machine = Some(MACHINE.parse().unwrap());
    let state = Arc::new(state);
    let cancel = CancellationToken::new();
    assert!(
        make_room(&state, &cancel, None).await.is_ok(),
        "nothing is here"
    );
    let old = old_setup(&state);
    let refusal = |status, body: &str| crate::cloud::CloudError::Rejected(status, body.into());
    let gone = refusal(404, "account not found");
    let removed = refusal(403, r#"{"code":"device_not_enrolled"}"#);
    for (word, page) in [(None, State::On), (Some(&removed), State::Removed)] {
        state.membership.observe([1; 16], Some(&gone));
        assert!(state.setup_of_a_gone_account().is_some());
        state.membership.observe([1; 16], word);
        let ended = make_room(&state, &cancel, None).await.err().unwrap();
        assert!(ended.state == page);
        assert_eq!(std::fs::read(path.join("keystore.json")).unwrap(), old);
    }
    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[tokio::test]
async fn restored_vault_setup_on_a_different_computer_is_erased() {
    let (path, mut state) = crate::test_support::ceremony_test_state();
    state.keystore.as_mut().unwrap().machine = Some(OTHER_MACHINE.parse().unwrap());
    journal(&state, Some(u64::MAX));
    assert!(reconcile(&state).await.is_none());
    let file = state.keystore.as_ref().unwrap();
    assert!(file.pending_backup_setup().unwrap().is_none());
    assert!(file.load().unwrap().is_none());
    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[test]
fn enrollment_waits_for_this_computers_setup_but_not_for_a_copied_one() {
    let (path, mut state) = crate::test_support::ceremony_test_state();
    state.keystore.as_mut().unwrap().machine = Some(MACHINE.parse().unwrap());
    journal(&state, None);
    assert!(state.backup_setup.begin("other-key", 1_000_000_000).is_ok());
    let request = serde_json::json!({"accountId": crate::hex16(&[2; 16])});
    assert_eq!(state.enroll_request(&request).unwrap_err().0, "busy");
    // A vault restored from another computer brings that one's unfinished
    // setup along, which must not keep this computer from enrolling.
    state.keystore.as_mut().unwrap().machine = Some(OTHER_MACHINE.parse().unwrap());
    state.enroll_request(&request).unwrap();
    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[tokio::test]
async fn restart_after_install_removes_only_the_leftover_setup() {
    let (path, mut state) = crate::test_support::ceremony_test_state();
    state.keystore.as_mut().unwrap().machine = Some(MACHINE.parse().unwrap());
    let original = journal(&state, Some(1));
    let file = state.keystore.as_ref().unwrap();
    assert!(install(file, &original).await.unwrap().state == State::On);
    let reply = reconcile(&state).await.unwrap();
    assert_eq!(
        serde_json::to_value(reply.setup).unwrap(),
        serde_json::json!({"state":"on"})
    );
    erase(file, reply.pending.unwrap()).await.unwrap();
    assert!(file.pending_backup_setup().unwrap().is_none());
    let installed = file.load().unwrap().unwrap();
    assert!(installed.cloud_account);
    assert_eq!(installed.device_seed, original.keys.device_seed);
    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[cfg(unix)]
#[tokio::test]
async fn a_folder_that_takes_no_file_for_a_while_only_delays_the_setup() {
    use std::os::unix::fs::PermissionsExt;
    let (path, mut state) = crate::test_support::ceremony_test_state();
    state.keystore.as_mut().unwrap().machine = Some(MACHINE.parse().unwrap());
    let original = journal(&state, Some(1));
    let file = state.keystore.clone().unwrap();
    let mode = |mode| {
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    mode(0o500);
    let mut installing = Box::pin(install(&file, &original));
    let waited = tokio::time::timeout(Duration::from_millis(500), &mut installing).await;
    mode(0o700);
    assert!(waited.is_err(), "the setup gave up");
    let setup = tokio::time::timeout(Duration::from_secs(20), installing)
        .await
        .expect("the setup never tried again")
        .unwrap();
    assert!(setup.state == State::On);
    assert_eq!(
        file.load().unwrap().unwrap().device_seed,
        original.keys.device_seed
    );
    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[tokio::test(start_paused = true)]
async fn lost_confirmation_route_does_not_open_another_question() {
    let mut questions = 0;
    let outcome = confirm_token(
        &CancellationToken::new(),
        || {
            questions += 1;
            std::future::ready(Err(vault::Error::Unavailable))
        },
        || {},
    )
    .await;
    assert!(matches!(outcome, Err(setup) if setup.reason == Some("vault_unavailable")));
    assert_eq!(questions, 1);
}

#[tokio::test(start_paused = true)]
async fn unanswered_wrapper_put_never_needs_genesis_readback() {
    let mut writes = 0;
    let result = drive_upload(
        tokio::time::Instant::now(),
        |wrapper| {
            writes += 1;
            assert!(wrapper);
            std::future::ready(WriteVerdict::Unanswered)
        },
        || async {
            panic!("a wrapper PUT cannot create a first record");
        },
    )
    .await;
    assert_eq!(result, Upload::Refused);
    assert_eq!(writes, 4);
}

/// The person sees the proxy's fault, and everything else stays as without an answer.
#[tokio::test(start_paused = true)]
async fn a_proxys_fault_ends_the_upload_as_no_answer_does_but_names_itself() {
    let fault = LocalFault::Refused;
    let mut writes = 0;
    let result = drive_upload(
        tokio::time::Instant::now(),
        |_| {
            writes += 1;
            std::future::ready(WriteVerdict::NotPastProxy(fault))
        },
        || async { panic!("a wrapper PUT cannot create a first record") },
    )
    .await;
    assert_eq!(result, Upload::NotPastProxy(fault));
    assert_eq!(writes, 4);

    // Only the last request counts, and a first record that may have arrived stays open.
    let run = |replies: Vec<WriteVerdict>| async {
        let mut replies = replies.into_iter();
        drive_upload(
            tokio::time::Instant::now(),
            |_| std::future::ready(replies.next().unwrap()),
            || std::future::ready(SetupLanding::Unknown),
        )
        .await
    };
    let past = || WriteVerdict::NotPastProxy(fault);
    let lost = || WriteVerdict::Unanswered;
    assert_eq!(
        run(vec![past(), past(), past(), lost()]).await,
        Upload::Refused
    );
    assert_eq!(
        run(vec![
            WriteVerdict::Written,
            past(),
            WriteVerdict::ExpiredOrInvalid
        ])
        .await,
        Upload::Unknown
    );
}

/// A suspended account may come back, but a deleted one never does, and trying
/// again doesn't help. The person has to sign in to another account.
#[test]
fn a_deleted_account_asks_for_another_sign_in_and_a_suspended_one_does_not() {
    let answers = |code: &str| {
        let service = account_failure(account::Error::Refused {
            status: 403,
            code: code.into(),
            retry_after_s: None,
        });
        let vault = vault_failure(vault::Error::Refused {
            code: code.into(),
            reason: None,
            retry_after_ms: None,
        });
        [service, vault].map(|setup| serde_json::to_value(setup).unwrap())
    };
    for setup in answers("account_deleted") {
        assert_eq!(setup, serde_json::json!({"state": "needs_account"}));
    }
    for setup in answers("account_not_active") {
        let failed = serde_json::json!({"state": "failed", "reason": "account_not_active"});
        assert_eq!(setup, failed);
    }
}

#[test]
fn turning_on_tries_again_after_a_proxys_fault_as_after_an_unreachable_cloud() {
    let retried = |error| retryable(&account_failure(error));
    assert!(retried(account::Error::Unavailable));
    for fault in [
        LocalFault::Unreachable,
        LocalFault::Refused,
        LocalFault::SignIn,
    ] {
        assert!(retried(account::Error::Proxy(fault)), "{fault:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_lost_copy_reply_retries_the_put_before_genesis() {
    let mut writes = Vec::new();
    let result = drive_upload(
        tokio::time::Instant::now(),
        |wrapper| {
            writes.push(wrapper);
            std::future::ready(if writes.len() == 1 {
                WriteVerdict::Unanswered
            } else {
                WriteVerdict::Written
            })
        },
        || std::future::ready(SetupLanding::Unknown),
    )
    .await;
    assert_eq!(result, Upload::Applied);
    assert_eq!(writes, [true, true, false]);
}

#[tokio::test(start_paused = true)]
async fn explicit_genesis_expiry_only_settles_if_a_previous_reply_was_lost() {
    for (genesis_replies, expected) in [
        (vec![WriteVerdict::ExpiredOrInvalid], Upload::Refused),
        (
            vec![WriteVerdict::Unanswered, WriteVerdict::ExpiredOrInvalid],
            Upload::Unknown,
        ),
    ] {
        let mut replies = genesis_replies.into_iter();
        let result = drive_upload(
            tokio::time::Instant::now(),
            |wrapper| {
                std::future::ready(if wrapper {
                    WriteVerdict::Written
                } else {
                    replies.next().unwrap()
                })
            },
            || std::future::ready(SetupLanding::Unknown),
        )
        .await;
        assert_eq!(result, expected);
    }
}

#[tokio::test(start_paused = true)]
async fn an_account_that_still_removes_its_old_backup_says_until_when() {
    let until_ms = Some(1_798_100_000_000);
    let mut writes = 0;
    let result = drive_upload(
        tokio::time::Instant::now(),
        |_| {
            writes += 1;
            std::future::ready(WriteVerdict::OldBackupCleanup { until_ms })
        },
        || std::future::ready(SetupLanding::Unknown),
    )
    .await;
    assert_eq!(result, Upload::OldBackupCleanup { until_ms });
    assert_eq!(writes, 1, "asking again can't help before the cleanup ends");
}

#[test]
fn a_backup_this_computer_deleted_is_not_another_computers() {
    const HOUR_MS: u64 = 60 * 60 * 1_000;
    let _kdf_slot = crate::test_support::kdf();
    let (path, state, account) = crate::test_support::enrolled_local_state();
    let store = state.store.as_ref().unwrap();
    assert!(state.backup_setup.purged_backup(account).is_none());

    let cleanup_ends = now_ms() + 48 * HOUR_MS;
    for (reply, expected) in [
        (
            serde_json::json!({"complete":true,"cleanupUntilMs":cleanup_ends}),
            cleanup_ends..=cleanup_ends,
        ),
        // The cloud has nothing left to remove. The account service still goes
        // by the last hourly report.
        (
            serde_json::json!({"complete":true}),
            now_ms() + 3 * HOUR_MS..=now_ms() + 3 * HOUR_MS + 600_000,
        ),
    ] {
        store
            .put_pending_purge(engram_store::PendingPurge {
                account_id: account,
            })
            .unwrap();
        crate::complete_local_purge(
            &state,
            state.keystore.as_ref().unwrap(),
            store,
            account,
            reply,
        )
        .unwrap();
        let setup = state.backup_setup.purged_backup(account).unwrap();
        assert!(setup.state == State::Failed);
        assert_eq!(setup.reason, Some("old_backup_cleanup"));
        let until = setup.cleanup_until_ms.unwrap().get();
        assert!(expected.contains(&until), "{until} is not in {expected:?}");
    }
    assert!(state.backup_setup.purged_backup([9; 16]).is_none());
    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[tokio::test(start_paused = true)]
async fn eviction_of_the_recovery_copy_repeats_the_same_pair_at_most_three_times() {
    let mut writes = Vec::new();
    let result = drive_upload(
        tokio::time::Instant::now(),
        |wrapper| {
            writes.push(wrapper);
            std::future::ready(if wrapper {
                WriteVerdict::Written
            } else {
                WriteVerdict::RecoveryCopyMissing
            })
        },
        || std::future::ready(SetupLanding::Unknown),
    )
    .await;
    assert_eq!(result, Upload::Refused);
    assert_eq!(writes, [true, false, true, false, true, false, true, false]);
}

#[tokio::test]
async fn local_clock_ten_minutes_ahead_does_not_suppress_the_uploads() {
    let (path, state) = crate::test_support::ceremony_test_state();
    let expires_at_ms = now_ms() - 10 * 60 * 1000;
    let pending = Arc::new(journal(&state, Some(expires_at_ms)));
    let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", server.local_addr().unwrap());
    let target = blocking(move || CloudTarget::for_backup_setup(base))
        .await
        .unwrap();
    let task = tokio::spawn(async move {
        for expected in ["PUT /wrapper/", "POST /a/"] {
            let (mut socket, _) = server.accept().await.unwrap();
            let mut reader = BufReader::new(&mut socket);
            let mut first = String::new();
            reader.read_line(&mut first).await.unwrap();
            assert!(first.starts_with(expected), "{first}");
            let mut attested = false;
            let mut len = 0;
            loop {
                let mut header = String::new();
                assert_ne!(reader.read_line(&mut header).await.unwrap(), 0);
                let header = header.trim_end();
                if header.is_empty() {
                    break;
                }
                assert!(!header.starts_with("authorization:"));
                attested |= header == "x-engram-enable-attestation: only.fixture.jwt";
                if let Some(size) = header.strip_prefix("content-length: ") {
                    len = size.parse().unwrap();
                }
            }
            assert!(attested);
            reader.read_exact(&mut vec![0; len]).await.unwrap();
            socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 16\r\nConnection: close\r\n\r\n{\"applied\":true}").await.unwrap();
        }
    });
    let permission = account::Attestation {
        jwt: zeroize::Zeroizing::new("only.fixture.jwt".into()),
        expires_at_ms,
        received_at: tokio::time::Instant::now(),
    };
    assert_eq!(upload(&target, &pending, permission).await, Upload::Applied);
    task.await.unwrap();
    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[tokio::test(start_paused = true)]
async fn undecodable_vault_item_is_retained_and_blocks_setup() {
    use crate::keystore::vault::KeysVault;
    let (path, mut state) = crate::test_support::ceremony_test_state();
    state.keystore.as_mut().unwrap().machine = Some(MACHINE.parse().unwrap());
    let vault = state.keystore.as_ref().unwrap().test_vault();
    let mut session = vault.open().unwrap();
    session
        .put(
            "backup-setup",
            zeroize::Zeroizing::new(b"future backup setup item".to_vec()),
            None,
        )
        .unwrap();
    assert!(
        tokio::time::timeout(Duration::from_secs(3), reconcile(&state))
            .await
            .unwrap()
            .is_none()
    );
    assert!(state.backup_setup.blocked());
    assert_eq!(
        serde_json::to_value(state.backup_setup.snapshot()).unwrap(),
        serde_json::json!({"state":"failed","reason":"internal"})
    );
    assert_eq!(
        &*session.get("backup-setup").unwrap().value,
        b"future backup setup item"
    );
    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

fn setup_cloud(
    pending: &PendingSetup,
    chain: Vec<engram_core::control::ControlRecord>,
) -> TestCloud {
    let device = ed25519_dalek::SigningKey::from_bytes(&pending.keys.device_seed)
        .verifying_key()
        .to_bytes();
    let fake = TestCloud::start(chain, Some(device));
    fake.state.lock().unwrap().setup_permit = Some(SetupPermit {
        jwt: "test.permission.jwt".into(),
        account: crate::hex16(&pending.keys.account_id),
        locator: crate::hex32(&pending.keys.wrapper_locator),
        copy_hash: *blake3::hash(&pending.keys.wrapper_wire).as_bytes(),
        genesis_hash: pending.keys.control_head,
        now_ms: 1_797_930_000_000,
        expiry_ms: 1_797_930_300_000,
    });
    fake
}

#[tokio::test]
async fn restart_after_a_lost_genesis_reply_installs_the_same_keys_by_sealed_sync() {
    let (path, mut state) = crate::test_support::ceremony_test_state();
    state.keystore.as_mut().unwrap().machine = Some(MACHINE.parse().unwrap());
    let original = journal(&state, Some(1_797_930_300_000));
    let cloud = setup_cloud(&original, Vec::new());
    cloud.state.lock().unwrap().setup_drop_genesis_reply = true;
    state.settings.test_cloud_url(&cloud.url);
    let base = cloud.url.clone();
    let expected_key = zeroize::Zeroizing::new(original.keys.device_seed);
    blocking(move || {
        let target = CloudTarget::for_backup_setup(base).unwrap();
        assert_eq!(
            target.put_setup_wrapper(&original.keys, "test.permission.jwt"),
            WriteVerdict::Written
        );
        assert_eq!(
            target.post_setup_genesis(&original.keys, original.quota_bytes, "test.permission.jwt"),
            WriteVerdict::Unanswered
        );
    })
    .await;
    // Drop the attempt's keys and attestation, leaving only the vault journal.
    let outcome = reconcile(&state).await.unwrap();
    assert!(outcome.setup.state == State::On);
    let installed = state.keystore.as_ref().unwrap().load().unwrap().unwrap();
    assert_eq!(&installed.device_seed, &*expected_key);
    let recorded = cloud.state.lock().unwrap();
    assert_eq!(recorded.chain.len(), 1);
    assert_eq!(
        recorded
            .requests
            .iter()
            .filter(|(method, path)| method == "POST" && path.ends_with("/lifecycle"))
            .count(),
        1
    );
    assert!(recorded
        .requests
        .iter()
        .any(|(method, path)| method == "POST" && path.ends_with("/sync")));
    drop(recorded);
    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[tokio::test]
async fn a_different_first_computer_refuses_the_copy_and_does_not_install_our_keys() {
    let (path, mut state) = crate::test_support::ceremony_test_state();
    state.keystore.as_mut().unwrap().machine = Some(MACHINE.parse().unwrap());
    let original = Arc::new(journal(&state, Some(1_797_930_300_000)));
    let other = vault_genesis(
        original.keys.account_id,
        Some(original.quota_bytes),
        RecoverySealKey {
            id: [4; 16],
            key: zeroize::Zeroizing::new([5; 32]),
        },
    )
    .unwrap();
    let first = engram_core::control::record_from_bytes(&other.genesis_wire).unwrap();
    let cloud = setup_cloud(&original, vec![first]);
    let base = cloud.url.clone();
    let target = blocking(move || CloudTarget::for_backup_setup(base))
        .await
        .unwrap();
    let permission = account::Attestation {
        jwt: zeroize::Zeroizing::new("test.permission.jwt".into()),
        received_at: tokio::time::Instant::now(),
        expires_at_ms: 1_797_930_300_000,
    };
    assert_eq!(
        upload(&target, &original, permission).await,
        Upload::Competing
    );
    assert!(state.keystore.as_ref().unwrap().load().unwrap().is_none());
    let recorded = cloud.state.lock().unwrap();
    assert_eq!(recorded.chain.len(), 1);
    assert_eq!(
        engram_core::control::record_hash(&recorded.chain[0]),
        other.control_head
    );
    assert_eq!(recorded.requests.len(), 2);
    drop(recorded);
    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[tokio::test]
async fn restart_can_discard_an_unlanded_genesis_after_the_workers_grace_window() {
    let (path, mut state) = crate::test_support::ceremony_test_state();
    state.keystore.as_mut().unwrap().machine = Some(MACHINE.parse().unwrap());
    let expiry = 1_797_930_300_000;
    let pending = journal(&state, Some(expiry));
    let cloud = setup_cloud(&pending, Vec::new());
    cloud
        .state
        .lock()
        .unwrap()
        .setup_permit
        .as_mut()
        .unwrap()
        .now_ms = expiry + EXPIRY_MARGIN_MS + 1_000;
    state.settings.test_cloud_url(&cloud.url);
    let outcome = tokio::time::timeout(Duration::from_secs(5), reconcile(&state))
        .await
        .unwrap()
        .unwrap();
    assert!(outcome.setup.state == State::Off);
    assert_eq!(outcome.setup.reason, Some("interrupted"));
    assert!(state.keystore.as_ref().unwrap().load().unwrap().is_none());
    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

/// The cloud doesn't know the account at all before its first record. Without
/// that record, the setup must end nevertheless.
#[tokio::test]
async fn restart_discards_a_setup_whose_account_the_cloud_never_saw() {
    let (path, mut state) = crate::test_support::ceremony_test_state();
    state.keystore.as_mut().unwrap().machine = Some(MACHINE.parse().unwrap());
    let expiry = 1_797_930_300_000;
    let pending = journal(&state, Some(expiry));
    let cloud = setup_cloud(&pending, Vec::new());
    {
        let mut cloud = cloud.state.lock().unwrap();
        cloud.setup_permit.as_mut().unwrap().now_ms = expiry + EXPIRY_MARGIN_MS;
        cloud.answer_all = Some((404, "account not found"));
    }
    state.settings.test_cloud_url(&cloud.url);
    let outcome = tokio::time::timeout(Duration::from_secs(5), reconcile(&state))
        .await
        .expect("the setup never ends")
        .unwrap();
    assert_eq!(outcome.setup.reason, Some("interrupted"));
    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[tokio::test(start_paused = true)]
async fn restart_waits_for_the_workers_grace_window_before_it_discards_the_keys() {
    let (path, mut state) = crate::test_support::ceremony_test_state();
    state.keystore.as_mut().unwrap().machine = Some(MACHINE.parse().unwrap());
    let expiry = 1_797_930_300_000;
    let pending = journal(&state, Some(expiry));
    let cloud = setup_cloud(&pending, Vec::new());
    let set_time = |now_ms| {
        let mut cloud = cloud.state.lock().unwrap();
        cloud.setup_permit.as_mut().unwrap().now_ms = now_ms;
    };
    let reads = || {
        let cloud = cloud.state.lock().unwrap();
        let is_read = |(method, path): &&(String, String)| {
            method == "GET" && path.ends_with("/sync-challenge")
        };
        cloud.requests.iter().filter(is_read).count()
    };
    // Until the window ends, a genesis sent before the restart may still land.
    // Discarding its keys then would lock the account's only backup.
    set_time(expiry + EXPIRY_MARGIN_MS - 1_000);
    state.settings.test_cloud_url(&cloud.url);
    let time_passes = async {
        while reads() == 0 {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        set_time(expiry + EXPIRY_MARGIN_MS);
    };
    let settled = async { tokio::join!(reconcile(&state), time_passes).0 };
    let outcome = tokio::time::timeout(Duration::from_secs(600), settled).await;
    assert_eq!(outcome.unwrap().unwrap().setup.reason, Some("interrupted"));
    assert_eq!(reads(), 2, "the first answer came too early to decide");
    drop(state);
    let _ = std::fs::remove_dir_all(path);
}

#[tokio::test(start_paused = true)]
async fn shutdown_can_drop_a_setup_waiting_to_retry_genesis() {
    let (sent, mut writes) = tokio::sync::mpsc::unbounded_channel();
    let task = tokio::spawn(async move {
        drive_upload(
            tokio::time::Instant::now(),
            |wrapper| {
                sent.send(wrapper).unwrap();
                std::future::ready(if wrapper {
                    WriteVerdict::Written
                } else {
                    WriteVerdict::Unanswered
                })
            },
            || std::future::ready(SetupLanding::Unknown),
        )
        .await
    });
    assert_eq!(writes.recv().await, Some(true));
    assert_eq!(writes.recv().await, Some(false));
    let now = tokio::time::Instant::now();
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    assert_eq!(tokio::time::Instant::now(), now);
    assert_eq!(writes.recv().await, None);
}

#[tokio::test]
async fn setup_after_leaving_an_account_only_looks_at_the_one_the_computer_is_in() {
    use crate::enrollment::{
        account_admission::tests::{Answer, Vault},
        account_change::tests::{apply, install, recording, NEW, OLD},
    };

    let dir = tempfile::tempdir().unwrap();
    let (vault, connection) = Vault::start(dir.path()).await;
    let (_, mut state) = crate::test_support::ceremony_test_state_at(dir.path().join("engram"));
    install(&state, OLD);
    state.connection_file_path = connection;
    let state = Arc::new(state);
    // Nobody listens there, so the page that asks the account says so.
    let client = account::Client::new("http://127.0.0.1:9".into()).unwrap();
    let page = || async {
        let cancel = CancellationToken::new();
        let check = preflight(&state, &client, &cancel, None).await;
        serde_json::to_value(check.setup).unwrap()["state"].clone()
    };

    apply(&state, recording("left_or_removed"));
    vault.answer(Answer::Token(OLD, [1; 16]));
    assert_eq!(page().await, "needs_account", "it is in no account");
    apply(&state, recording("in_another_account"));
    assert_eq!(
        page().await,
        "needs_account",
        "the vault is still signed in to the account that the computer left"
    );
    vault.answer(Answer::Token(NEW, [2; 16]));
    assert_ne!(page().await, "needs_account");
}
