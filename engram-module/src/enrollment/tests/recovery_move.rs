use super::test_cloud::TestCloud;
use super::wrapper_signed::enrolled_worker;
use crate::enrollment::recovery_move::{
    execute, handle, overview, prepare, MoveRefusal, Prepared, DECLINED_LINE, READY_LINE,
};
use crate::enrollment::recovery_renewal::check_all;
use crate::enrollment::recovery_seal::RecoverySealKey;
use crate::test_support::{ceremony_test_state, kdf};
use crate::*;
use ed25519_dalek::SigningKey;
use engram_core::control::{self, ControlRecord, RecordBody};
use engram_core::wrapper::{open_wrapper, parse_wrapper_frame, seal_wrapper_v2};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use zeroize::Zeroizing;

type Refusal = (String, String);

const WAITING_UNNAMED: &str =
    "Waiting for another computer to update before backups use your vault's recovery key";

fn key(tag: u8) -> RecoverySealKey {
    RecoverySealKey {
        id: [tag; 16],
        key: Zeroizing::new([tag; 32]),
    }
}

fn key_one(_: &EngramState) -> Result<RecoverySealKey, Refusal> {
    Ok(key(1))
}

fn no_vault(_: &EngramState) -> Result<RecoverySealKey, Refusal> {
    panic!("the vault must not be consulted here")
}

fn declined(_: String) -> std::future::Ready<Result<(), crate::operator_confirm::Refusal>> {
    std::future::ready(Err(crate::operator_confirm::Refusal::new(
        "operator_declined",
        "operator_declined",
    )))
}

struct Local {
    path: PathBuf,
    state: Arc<EngramState>,
}

impl Local {
    fn wrap((path, state): (PathBuf, EngramState)) -> Self {
        Self {
            path,
            state: Arc::new(state),
        }
    }

    /// A cloud enrollment whose recovery copy is still format 1.
    fn format_one() -> Self {
        let local = Self::wrap(ceremony_test_state());
        let claims =
            engram_core::jwt::b64url_encode(json!({"sub": "ab".repeat(16)}).to_string().as_bytes());
        local
            .state
            .enroll_legacy(
                &json!({"accountJwt": format!("h.{claims}.s"), "quotaBytes": 10_000_000}),
            )
            .unwrap();
        let ks = local.load();
        assert!(ks.is_cloud_enrollment());
        assert!(parse_wrapper_frame(&ks.wrapper_wire)
            .unwrap()
            .recovery_key_id
            .is_none());
        local
    }

    fn kf(&self) -> &keystore::KeystoreFile {
        self.state.keystore.as_ref().unwrap()
    }

    fn load(&self) -> keystore::Keystore {
        self.kf().load().unwrap().unwrap()
    }

    /// The start-up and daily check.
    fn check(
        &self,
        target: &cloud::CloudTarget,
        get_key: impl Fn() -> Result<RecoverySealKey, Refusal>,
    ) -> Result<(), Refusal> {
        ensure_worker_token_resyncing(target, &self.load(), Some(self.kf())).unwrap();
        check_all(
            target,
            self.kf(),
            self.state.store.as_ref().unwrap(),
            self.load(),
            get_key,
        )
    }

    fn health(&self) -> Option<String> {
        self.state.refresh_health_cache();
        self.state
            .health_cache
            .read()
            .unwrap()
            .recovery_move_health
            .clone()
    }

    fn overview(&self) -> Option<serde_json::Value> {
        overview(&self.load())
    }

    fn clear(self) {
        drop(self.state);
        std::fs::remove_dir_all(self.path).unwrap();
    }
}

fn signer(ks: &keystore::Keystore) -> SigningKey {
    SigningKey::from_bytes(&ks.device_seed)
}

/// A fake Worker holding the local genesis, a second computer `member`, and
/// the current format-1 copy.
fn fake_worker(ks: &keystore::Keystore, member: &SigningKey) -> (TestCloud, [u8; 16]) {
    let genesis = control::record_from_bytes(&ks.genesis_wire).unwrap();
    let pubkey = member.verifying_key().to_bytes();
    let pseudonym = engram_core::cloud::sync::device_pseudonym(&pubkey);
    let added = control::sign_record(
        control::record_hash(&genesis),
        1,
        &signer(ks),
        RecordBody::RosterAdd {
            new_pubkey: pubkey,
            device_pseudonym: pseudonym,
            ts: 0,
        },
    );
    let server = TestCloud::start(vec![genesis, added], None);
    server
        .state
        .lock()
        .unwrap()
        .wrappers
        .insert(hex32(&ks.wrapper_locator), ks.wrapper_wire.clone());
    (server, pseudonym)
}

fn params(server: &TestCloud) -> serde_json::Value {
    json!({"workerUrl": server.url})
}

fn target(server: &TestCloud) -> cloud::CloudTarget {
    cloud::CloudTarget::new(server.url.clone(), String::new(), None)
}

fn sent_renewals(server: &TestCloud) -> usize {
    server
        .state
        .lock()
        .unwrap()
        .sent
        .iter()
        .filter(|wire| {
            matches!(
                control::record_from_bytes(wire).map(|record| record.body),
                Some(RecordBody::RecoveryRenew { .. })
            )
        })
        .count()
}

fn append(server: &TestCloud, sign: impl FnOnce(&ControlRecord) -> ControlRecord) {
    let mut cloud = server.state.lock().unwrap();
    let record = sign(cloud.chain.last().unwrap());
    cloud.chain.push(record);
    control::verify_chain(&cloud.chain).unwrap();
}

#[test]
fn recovery_move_waits_for_an_unreported_computer_until_it_is_removed() {
    let _kdf = kdf();
    let local = Local::format_one();
    let ks = local.load();
    let member = SigningKey::from_bytes(&[0x95; 32]);
    let (server, pseudonym) = fake_worker(&ks, &member);
    server.state.lock().unwrap().readers_pending = vec![pseudonym];
    let target = target(&server);

    // Unnamed: the line says "another computer" and no vault call is made.
    local
        .check(&target, || panic!("waiting must not consult the vault"))
        .unwrap();
    assert_eq!(local.health().as_deref(), Some(WAITING_UNNAMED));

    // Once the computer's sealed name is readable, the line names it.
    let record = engram_core::device_name::seal(
        ks.bmk_ref_for_epoch(0).unwrap(),
        &ks.keyset_id,
        &ks.account_id,
        pseudonym,
        0,
        "Beech travel computer",
    )
    .unwrap();
    target.put_device_name(&ks.account_id, &record).unwrap();
    local
        .check(&target, || panic!("waiting must not consult the vault"))
        .unwrap();
    assert_eq!(
        local.health().as_deref(),
        Some("Waiting for Beech travel computer to update before backups use your vault's recovery key")
    );
    assert_eq!(
        local.overview(),
        Some(json!({"state": "waiting", "waitingFor": ["Beech travel computer"]}))
    );

    // The op refuses before any prompt or append.
    let refusal = match prepare(&local.state, &params(&server), no_vault) {
        Err(refusal) => refusal,
        Ok(_) => panic!("prepare must refuse while a computer has not updated"),
    };
    assert_eq!(refusal.0, "readers_not_ready");
    assert!(refusal.1.contains("Beech travel computer"), "{refusal:?}");
    assert_eq!(sent_renewals(&server), 0);

    // Removing that computer unblocks the move. The Worker lists only active
    // roster computers, so the removal also clears its pending report.
    append(&server, |head| {
        control::sign_record(
            control::record_hash(head),
            head.seq + 1,
            &signer(&ks),
            RecordBody::RosterRevoke {
                revoked_pubkey: member.verifying_key().to_bytes(),
                reason_class: 0,
                ts: 0,
            },
        )
    });
    server.state.lock().unwrap().readers_pending.clear();
    local.check(&target, || Ok(key(1))).unwrap();
    assert_eq!(local.health().as_deref(), Some(READY_LINE));
    assert_eq!(
        local.overview(),
        Some(json!({"state": "ready", "waitingFor": []}))
    );
    assert_eq!(sent_renewals(&server), 0, "the check alone never moves");
    drop(server);
    local.clear();
}

/// The question can be open for minutes, and the yes is about one account.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_move_stops_if_the_account_is_another_one_after_the_yes() {
    let _kdf = kdf();
    let local = Local::format_one();
    let member = SigningKey::from_bytes(&[0x95; 32]);
    let (server, _) = fake_worker(&local.load(), &member);
    let home = local.state.keystore.as_ref().unwrap().data_dir();
    let left = move |_| {
        std::fs::remove_file(home.join("keystore.json")).unwrap();
        std::future::ready(Ok(()))
    };
    let refused = handle(&local.state, params(&server), key_one, left).await;
    let Err(MoveRefusal::Operation(error)) = refused else {
        panic!("it must not go on")
    };
    assert_eq!(error.legacy.0, "account_changed");
    assert_eq!(sent_renewals(&server), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_move_decline_is_recorded_and_the_op_moves_later() {
    let _kdf = kdf();
    let local = Local::format_one();
    let ks = local.load();
    assert!(!ks.genesis_recovery_confirmed);
    let member = SigningKey::from_bytes(&[0x95; 32]);
    let (server, _) = fake_worker(&ks, &member);
    let summaries = Arc::new(std::sync::Mutex::new(Vec::new()));

    let seen = Arc::clone(&summaries);
    let refusal = handle(&local.state, params(&server), key_one, move |summary| {
        seen.lock().unwrap().push(summary);
        declined(String::new())
    })
    .await
    .unwrap_err();
    let MoveRefusal::Confirmation(refusal) = refusal else {
        panic!("expected a confirmation refusal")
    };
    assert_eq!(refusal.code, "operator_declined");
    assert_eq!(
        summaries.lock().unwrap().as_slice(),
        [crate::approval::recovery_move_summary()]
    );
    assert!(
        crate::operator_confirm::summary(crate::approval::recovery_move_summary()).is_ok(),
        "the prompt text must fit the computer's check"
    );
    assert_eq!(sent_renewals(&server), 0);
    assert_eq!(local.health().as_deref(), Some(DECLINED_LINE));
    assert_eq!(
        local.overview(),
        Some(json!({"state": "declined", "waitingFor": []}))
    );

    // The daily check keeps the decline and does not consult the vault.
    let target = target(&server);
    let checked = {
        let local = &local;
        let target = target.clone();
        tokio::task::block_in_place(move || {
            local.check(&target, || panic!("a declined move is not re-offered"))
        })
    };
    checked.unwrap();
    assert_eq!(local.health().as_deref(), Some(DECLINED_LINE));

    // Running the op again asks once more and moves.
    let prompts = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&prompts);
    let reply = handle(&local.state, params(&server), key_one, move |_| {
        counted.fetch_add(1, Ordering::SeqCst);
        std::future::ready(Ok(()))
    })
    .await
    .unwrap();
    assert_eq!(reply, json!({"moved": true}));
    assert_eq!(prompts.load(Ordering::SeqCst), 1);
    assert_eq!(sent_renewals(&server), 1);
    let moved = local.load();
    assert_eq!(
        parse_wrapper_frame(&moved.wrapper_wire)
            .unwrap()
            .recovery_key_id,
        Some([1; 16])
    );
    assert_eq!(moved.recovery_renewal().last_matched_id, Some([1; 16]));
    assert!(moved.recovery_renewal().journal.is_none());
    assert!(
        moved.genesis_recovery_confirmed,
        "the old code's pending confirmation is cleared by the move"
    );
    assert_eq!(moved.bmks, ks.bmks);
    assert_eq!(local.health(), None);
    assert_eq!(local.overview(), None);
    drop(server);
    local.clear();
}

/// Another computer's RecoveryRenew with its own format-2 copy.
fn peer_move(
    ks: &keystore::Keystore,
    head: &ControlRecord,
    member: &SigningKey,
) -> (ControlRecord, Vec<u8>) {
    let recovery_signer = SigningKey::from_bytes(&[0x97; 32]);
    let genesis = control::record_from_bytes(&ks.genesis_wire).unwrap();
    let payload = engram_core::account::build_wrapper_payload(
        &ks.keyset_id,
        &ks.bmks,
        &recovery_signer,
        &control::record_hash(&genesis),
    );
    let wire = seal_wrapper_v2(
        &key(1).key,
        &ks.account_id,
        &ks.keyset_id,
        0,
        key(1).id,
        [0x91; 24],
        &payload,
    )
    .unwrap();
    let record = control::sign_record(
        control::record_hash(head),
        head.seq + 1,
        member,
        RecordBody::RecoveryRenew {
            new_recovery_authority_pubkey: recovery_signer.verifying_key().to_bytes(),
            new_wrapper_locator: [0x93; 32],
            new_wrapper_ct_hash: *blake3::hash(&wire).as_bytes(),
            wrapper_epoch: 0,
            ts: 0,
        },
    );
    (record, wire)
}

#[test]
fn recovery_move_approval_is_dropped_when_another_computer_already_moved() {
    let _kdf = kdf();
    let local = Local::format_one();
    let ks = local.load();
    let member = SigningKey::from_bytes(&[0x95; 32]);
    let (server, _) = fake_worker(&ks, &member);
    let params = params(&server);
    let Ok(Prepared::Confirm(approved)) = prepare(&local.state, &params, key_one) else {
        panic!("the gate is open and the account has not moved");
    };

    // While the person was answering, the other computer moved the account.
    {
        let mut cloud = server.state.lock().unwrap();
        let (record, wire) = peer_move(&ks, cloud.chain.last().unwrap(), &member);
        cloud.wrappers.insert(hex32(&[0x93; 32]), wire);
        cloud.chain.push(record);
    }
    let chain_len = server.state.lock().unwrap().chain.len();
    assert_eq!(
        execute(&local.state, &params, approved).unwrap(),
        json!({"moved": true})
    );
    assert_eq!(
        sent_renewals(&server),
        0,
        "the approval is dropped silently"
    );
    assert_eq!(server.state.lock().unwrap().chain.len(), chain_len);
    assert_eq!(local.load().wrapper_locator, [0x93; 32]);
    assert_eq!(local.health(), None);

    // A later check sees format 2 and does nothing; the op does not prompt.
    local.check(&target(&server), || Ok(key(1))).unwrap();
    assert!(matches!(
        prepare(&local.state, &params, no_vault),
        Ok(Prepared::Moved)
    ));
    assert_eq!(sent_renewals(&server), 0);
    drop(server);
    local.clear();
}

#[test]
fn recovery_move_readers_not_ready_after_the_prompt_waits_and_appends_nothing() {
    let _kdf = kdf();
    let local = Local::format_one();
    let ks = local.load();
    let member = SigningKey::from_bytes(&[0x96; 32]);
    let (server, pseudonym) = fake_worker(&ks, &member);
    let params = params(&server);
    let Ok(Prepared::Confirm(approved)) = prepare(&local.state, &params, key_one) else {
        panic!("the gate is open");
    };
    // A computer is reported below the reader after the gate check.
    server.state.lock().unwrap().readers_pending = vec![pseudonym];
    let refusal = execute(&local.state, &params, approved).unwrap_err();
    assert_eq!(
        refusal,
        ("readers_not_ready".into(), WAITING_UNNAMED.into())
    );
    let chain_len = server.state.lock().unwrap().chain.len();
    assert_eq!(chain_len, 2, "nothing was appended");
    assert_eq!(local.health().as_deref(), Some(WAITING_UNNAMED));
    let journal = local.load().recovery_renewal().journal.unwrap();
    assert_eq!(journal.recovery_key_id, [1; 16]);
    let uploaded = server.state.lock().unwrap().wrappers.len();
    assert_eq!(uploaded, 2);

    // After the computer updates, the person runs the op again; the journal
    // reproduces the same copy at the same locator.
    server.state.lock().unwrap().readers_pending.clear();
    let Ok(Prepared::Confirm(approved)) = prepare(&local.state, &params, key_one) else {
        panic!("the gate reopened");
    };
    assert_eq!(
        execute(&local.state, &params, approved).unwrap(),
        json!({"moved": true})
    );
    let cloud = server.state.lock().unwrap();
    assert_eq!(cloud.wrappers.len(), uploaded, "the retry reused the copy");
    assert_eq!(cloud.chain.len(), chain_len + 1);
    drop(cloud);
    assert_eq!(local.health(), None);
    drop(server);
    local.clear();
}

fn capture_source(path: &std::path::Path) -> serde_json::Value {
    let source = path.join("move-source");
    std::fs::create_dir_all(source.join("tree")).unwrap();
    std::fs::write(source.join("tree/data"), b"kept backing up").unwrap();
    let descriptor = path.join("move-catalog.json");
    std::fs::write(
        &descriptor,
        r#"{"schema_version":1,"module_id":"configs","entries":[
          {"entry_id":"configs/tree","class":"portable","mechanism":"filetree","path":"tree"}
        ]}"#,
    )
    .unwrap();
    json!({"descriptorPath": descriptor, "sourceRoot": source, "captureOnly": true})
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recovery_move_real_worker_two_computers_move_once_and_the_peer_keeps_backing_up() {
    let _kdf = kdf();
    let account = [0x9d; 16];
    let Some((worker, path_a, a, old_code)) =
        tokio::task::block_in_place(|| enrolled_worker(account))
    else {
        return;
    };
    let a = Local {
        path: path_a,
        state: Arc::new(a),
    };
    let b = Local::wrap(ceremony_test_state());
    let url = worker.base_url();
    a.state.settings.test_cloud_url(&url);
    b.state.settings.test_cloud_url(&url);
    let params = json!({});
    let target_a = cloud::CloudTarget::new(url.clone(), String::new(), None);
    let target_b = cloud::CloudTarget::new(url.clone(), String::new(), None);
    let old = a.load();

    tokio::task::block_in_place(|| {
        // The second computer is on the roster but has not reported a reader.
        let other = fold_scale_worker::second_device(&worker, &a.state);
        b.kf().install(&other).unwrap();
        a.check(&target_a, || panic!("waiting must not consult the vault"))
            .unwrap();
    });
    assert_eq!(a.health().as_deref(), Some(WAITING_UNNAMED));
    let refusal = handle(
        &a.state,
        params.clone(),
        no_vault,
        |_| -> std::future::Ready<Result<(), crate::operator_confirm::Refusal>> {
            panic!("no prompt while a computer has not updated")
        },
    )
    .await
    .unwrap_err();
    let MoveRefusal::Operation(error) = refusal else {
        panic!("expected a readiness refusal")
    };
    assert_eq!(error.legacy.0, "readers_not_ready");

    // The second computer's new build reports reader 2 when it mints a token.
    tokio::task::block_in_place(|| {
        ensure_worker_token_resyncing(&target_b, &b.load(), Some(b.kf())).unwrap();
        sync_chain(&target_b, &b.load(), b.kf()).unwrap();
        a.check(&target_a, || Ok(key(1))).unwrap();
    });
    assert_eq!(a.health().as_deref(), Some(READY_LINE));

    let prompts = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&prompts);
    let reply = handle(&a.state, params.clone(), key_one, move |_| {
        counted.fetch_add(1, Ordering::SeqCst);
        std::future::ready(Ok(()))
    })
    .await
    .unwrap();
    assert_eq!(reply, json!({"moved": true}));
    assert_eq!(prompts.load(Ordering::SeqCst), 1);

    tokio::task::block_in_place(|| {
        let chain = decode_verified_chain(&target_a.get_chain(&account, 0).unwrap()).unwrap();
        assert!(matches!(
            chain.last().unwrap().body,
            RecordBody::RecoveryRenew { .. }
        ));
        let chain_len = chain.len();
        // The old code opens nothing: its copy is retired, and the new copy
        // is sealed with the vault's key.
        assert!(target_a
            .get_wrapper(&old.wrapper_locator)
            .unwrap()
            .is_none());
        let moved = a.load();
        let wire = target_a
            .get_wrapper(&moved.wrapper_locator)
            .unwrap()
            .unwrap();
        assert_eq!(moved.wrapper_wire, wire);
        assert!(open_wrapper(&old_code, &account, &old.keyset_id, &wire).is_err());
        assert_eq!(a.health(), None);

        // The other computer refreshes its cached copy and keeps its keys,
        // with no new enrollment and no renewal of its own.
        let before = b.load();
        assert_eq!(
            b.state.backup_overview(&json!({})).unwrap()["recoveryKey"],
            json!({"set": false, "id": null})
        );
        b.check(&target_b, || Ok(key(1))).unwrap();
        let refreshed = b.load();
        assert_eq!(refreshed.wrapper_wire, wire);
        assert_eq!(
            b.state.backup_overview(&json!({})).unwrap()["recoveryKey"],
            json!({"set": true, "id": "01".repeat(16)})
        );
        assert_eq!(refreshed.recovery_renewal().last_matched_id, Some([1; 16]));
        assert_eq!(refreshed.device_seed, before.device_seed);
        assert_eq!(refreshed.bmks, before.bmks);
        assert_eq!(b.health(), None);
        assert_eq!(
            decode_verified_chain(&target_b.get_chain(&account, 0).unwrap())
                .unwrap()
                .len(),
            chain_len,
            "no silent renewal"
        );

        // It keeps backing up with its existing enrollment.
        let capture = capture_source(&b.path);
        let staged = b.state.backup_run_management(&capture).unwrap();
        let published = b
            .state
            .backup_publish(&json!({"generation": staged["generation"]}))
            .unwrap();
        assert_eq!(published["published"], true);

        let revoke =
            json!({"confirm": true, "devicePseudonym": hex16(&refreshed.device_pseudonym)});
        let vault = include_bytes!("recovery-derived-key-v1/success.json");
        enrollment::recovery_seal::with_test_reply(vault, || {
            let approval = crate::approval::prepare_call(&a.state, REVOKE_OP, &revoke).unwrap();
            let summary = approval.summary.unwrap();
            assert!(
                summary.contains("your recovery key still works"),
                "{summary}"
            );
            assert!(!summary.contains("old recovery code"), "{summary}");
            let reply = a
                .state
                .revoke_prepared(&revoke, approval.revoke.as_ref())
                .unwrap();
            assert_eq!(reply["revoked"], true);
            assert_eq!(reply["complete"], true);
            assert_eq!(reply["keyEpoch"], 1);
            assert!(reply.get("recoveryCode").is_none());

            let chain = decode_verified_chain(&target_a.get_chain(&account, 0).unwrap()).unwrap();
            let roster = control::verify_chain(&chain).unwrap();
            assert!(!roster
                .devices
                .values()
                .any(|id| id == &refreshed.device_pseudonym));
            assert!(matches!(
                chain.last().unwrap().body,
                RecordBody::KeyRotate { .. }
            ));
            assert_ne!(roster.wrapper_locator, moved.wrapper_locator);
            let wire = target_a
                .get_wrapper(&roster.wrapper_locator)
                .unwrap()
                .unwrap();
            let key = a.state.recovery_seal_key().unwrap();
            let frame = parse_wrapper_frame(&wire).unwrap();
            assert_eq!(frame.format, engram_core::wrapper::WRAPPER_FORMAT_V2);
            assert_eq!(frame.recovery_key_id, Some(key.id));
            assert_eq!(
                engram_core::wrapper::open_wrapper_v2(&key.key, &account, &old.keyset_id, &wire)
                    .unwrap()
                    .0,
                1
            );
            assert_eq!(
                a.state.backup_overview(&json!({})).unwrap()["recoveryKey"],
                json!({"set": true, "id": hex16(&key.id)})
            );
        });
    });
    drop(worker);
    a.clear();
    b.clear();
}
