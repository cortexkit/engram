use super::*;
use crate::restore_runtime::preview::tests::JoinFixture;
use engram_core::control::{self, RecordBody};
use engram_worker_harness::proxy::{ProxyFault, RecordingProxy};

pub(super) fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
}

pub(super) fn planned(fixture: &JoinFixture) -> Value {
    let mut plan = plan();
    plan["backup"] = fixture.picked.clone();
    plan["backup"]["account_id"] = json!(engram_core::ulid::encode(fixture.account));
    plan["backup"]["made_at_ms"] = json!(1);
    plan["modules"] =
        json!([{"module":"example","how":"copy","version":"1.0.0","entries":["example/unit-00"]}]);
    plan
}

pub(super) fn fresh(
    fixture: &JoinFixture,
    url: &str,
) -> (crate::ProvisionalDirectory, EngramState) {
    let (path, mut state) = crate::test_support::ceremony_test_state();
    fixture.configure(&mut state, RUN, url);
    (crate::ProvisionalDirectory::new(path), state)
}

pub(super) fn records(fixture: &JoinFixture) -> Vec<control::ControlRecord> {
    let target = fixture.target();
    crate::decode_verified_chain(
        &target
            .get_chain_with_account_jwt(&fixture.account, 0)
            .unwrap(),
    )
    .unwrap()
}

pub(super) fn no_join(fixture: &JoinFixture, state: &EngramState, length: usize) {
    assert_eq!(
        tokio::task::block_in_place(|| records(fixture).len()),
        length
    );
    assert!(!state.keystore.as_ref().unwrap().exists());
    assert!(state
        .store
        .as_ref()
        .unwrap()
        .pending_recovery_confirm()
        .unwrap()
        .is_none());
}

fn counts(chain: &[control::ControlRecord]) -> (usize, usize) {
    let resets = chain
        .iter()
        .filter(|record| matches!(record.body, RecordBody::RecoveryReset { .. }))
        .count();
    let rekeys = chain
        .iter()
        .filter(|record| matches!(record.body, RecordBody::RosterRekey { .. }))
        .count();
    (resets, rekeys)
}

pub(super) fn ready() -> Value {
    json!({"restore_run":RUN})
}

pub(super) async fn record_refusals(samples: &mut vectors::Samples) {
    let Some(mut fixture) = tokio::task::block_in_place(JoinFixture::start) else {
        return;
    };
    let url = fixture.worker.base_url();
    let (_cleanup, state) = fresh(&fixture, &url);
    let core = Arc::new(Mutex::new(Core::new(planned(&fixture))));
    let state = connect(state, Arc::clone(&core));
    JoinFixture::forget_key(&state, true);
    assert_eq!(
        samples
            .invoke("ready_needs_recovery_key", &state, READY, ready())
            .await,
        Err("needs_recovery_key".into())
    );
    samples.expect_detail("ready_needs_recovery_key", Value::Null);
    no_join(&fixture, &state, 1);
    JoinFixture::forget_key(&state, false);

    for (field, wrong, name) in [
        (
            "backup.manifest_id",
            json!("fe".repeat(16)),
            "ready_vault_other_manifest",
        ),
        (
            "backup.commit_hash",
            json!("fd".repeat(32)),
            "ready_vault_other_commit",
        ),
        (
            "backup.device",
            json!("fc".repeat(16)),
            "ready_vault_other_device",
        ),
        (
            "account_id",
            json!(engram_core::ulid::encode([0x42; 16])),
            "ready_vault_other_account",
        ),
        ("run", json!("rr_other_run"), "ready_vault_other_run"),
    ] {
        let old = JoinFixture::change_vault(&state, field, wrong);
        assert_eq!(
            samples.invoke(name, &state, READY, ready()).await,
            Err("plan_changed".into())
        );
        JoinFixture::change_vault(&state, field, old);
        no_join(&fixture, &state, 1);
    }

    JoinFixture::key_mode(&state, 3);
    assert_eq!(
        samples
            .invoke("ready_vault_unavailable", &state, READY, ready())
            .await,
        Err("restore_vault_unavailable".into())
    );
    JoinFixture::key_mode(&state, 0);
    let old_id = JoinFixture::change_vault(&state, "recovery_key_id", json!("fe".repeat(16)));
    let old_key = JoinFixture::change_vault(
        &state,
        "key_b64url",
        json!(engram_core::jwt::b64url_encode(&[0x54; 32])),
    );
    assert_eq!(
        samples
            .invoke("ready_other_key", &state, READY, ready())
            .await,
        Err("recovery_other_key".into())
    );
    samples.expect_detail(
        "ready_other_key",
        json!({"needs_key_id":"ec6a224f51624fcb0da9f4f8cb2fd9dd"}),
    );
    no_join(&fixture, &state, 1);

    JoinFixture::change_vault(&state, "recovery_key_id", old_id);
    assert_eq!(
        samples
            .invoke("ready_recovery_incomplete", &state, READY, ready())
            .await,
        Err("recovery_incomplete".into())
    );
    JoinFixture::change_vault(&state, "key_b64url", old_key);
    no_join(&fixture, &state, 1);

    tokio::task::block_in_place(|| fixture.set_backup_removed(true));
    assert_eq!(
        samples
            .invoke(
                "ready_picked_backup_removed_before_join",
                &state,
                READY,
                ready()
            )
            .await,
        Err("restore_backup_unavailable".into())
    );
    no_join(&fixture, &state, 1);
    tokio::task::block_in_place(|| fixture.set_backup_removed(false));

    let (_foreign_cleanup, foreign) = fresh(&fixture, &url);
    tokio::task::block_in_place(|| {
        foreign.enroll_legacy(&json!({"localOnly":true})).unwrap();
        let keys = foreign.enrollment().unwrap();
        assert_ne!(keys.account_id, fixture.account);
        foreign
            .keystore
            .as_ref()
            .unwrap()
            .mark_cloud_account(keys.account_id)
            .unwrap();
    });
    let foreign = connect(foreign, Arc::clone(&core));
    assert_eq!(
        JoinFixture::sources(&foreign).await["code"],
        "restore_other_backup"
    );
    assert_eq!(
        samples
            .invoke("ready_other_backup", &foreign, READY, ready())
            .await,
        Err("restore_other_backup".into())
    );
    no_join(&fixture, &state, 1);

    // The two running replies are admission and the last proof check. After
    // the rekey, but before obtaining a pin, the service ends the run.
    core.lock().unwrap().running_replies_left = Some(2);
    assert_eq!(
        samples
            .invoke("ready_run_stopped_after_join", &state, READY, ready())
            .await,
        Err("run_unknown".into())
    );
    samples.expect_detail(
        "ready_run_stopped_after_join",
        json!({"reason":"not_running","state":"stopped"}),
    );
    assert_eq!(
        counts(&tokio::task::block_in_place(|| records(&fixture))),
        (1, 1)
    );
    assert!(state.enrollment().is_some());
    assert!(ledger::lookup(&state, RUN).unwrap().is_none());
    assert!(!core
        .lock()
        .unwrap()
        .requests
        .iter()
        .any(|call| call["op"] == "restore.backup_ready"));

    let proxy = tokio::task::block_in_place(|| RecordingProxy::start(url.clone()).unwrap());
    let (_raced_cleanup, raced) = fresh(&fixture, &proxy.url());
    let raced = connect(raced, Arc::new(Mutex::new(Core::new(planned(&fixture)))));
    for (status, name, code) in [
        (429, "ready_restore_rate_limited", "restore_rate_limited"),
        (503, "ready_cloud_unavailable", "restore_cloud_unavailable"),
    ] {
        proxy.set_fault(Some(Box::new(move |request| {
            request
                .path
                .split('?')
                .next()
                .is_some_and(|path| path.ends_with("/chain"))
                .then_some(ProxyFault::Status(status))
        })));
        assert_eq!(
            samples.invoke(name, &raced, READY, ready()).await,
            Err(code.into())
        );
        no_join(&fixture, &raced, 3);
    }
    proxy.set_fault(Some(tokio::task::block_in_place(|| {
        fixture.contend_at_reset(3)
    })));
    assert_eq!(
        samples
            .invoke("ready_account_busy", &raced, READY, ready())
            .await,
        Err("restore_account_busy".into())
    );
    assert_eq!(
        counts(&tokio::task::block_in_place(|| records(&fixture))),
        (4, 1)
    );
    assert!(raced
        .store
        .as_ref()
        .unwrap()
        .pending_recovery_confirm()
        .unwrap()
        .is_none());
    assert_eq!(
        invoke(&raced, READY, ready()).await,
        Ok(json!({"ready":true}))
    );
    assert_eq!(
        counts(&tokio::task::block_in_place(|| records(&fixture))),
        (5, 2)
    );

    tokio::task::block_in_place(|| fixture.extend_history(4095));
    let (_full_cleanup, full) = fresh(&fixture, &url);
    let full = connect(full, Arc::new(Mutex::new(Core::new(planned(&fixture)))));
    assert_eq!(
        samples
            .invoke("ready_account_full", &full, READY, ready())
            .await,
        Err("restore_account_full".into())
    );
    no_join(&fixture, &full, 4095);

    let legacy = tokio::task::block_in_place(|| JoinFixture::with_legacy_copy(true)).unwrap();
    let (_legacy_cleanup, older) = fresh(&legacy, &legacy.worker.base_url());
    let older = connect(older, Arc::new(Mutex::new(Core::new(planned(&legacy)))));
    assert_eq!(
        samples
            .invoke("ready_recovery_uses_old_code", &older, READY, ready())
            .await,
        Err("recovery_uses_old_code".into())
    );
    no_join(&legacy, &older, 1);
}

#[test]
fn ready_survives_abandoned_caller_waits_for_pin_and_does_not_repeat_join() {
    let Some(fixture) = JoinFixture::start() else {
        return;
    };
    let proxy = Arc::new(RecordingProxy::start(fixture.worker.base_url()).unwrap());
    let (observed, reached) = tokio::sync::oneshot::channel();
    let (release, resume) = std::sync::mpsc::channel();
    let mut hold = Some((observed, resume));
    proxy.hold_responses(Box::new(move |request| {
        if request.method == "POST" && request.path.ends_with("/recovery") {
            let (observed, resume) = hold.take()?;
            Some(Box::new(move || {
                observed.send(()).unwrap();
                resume.recv_timeout(Duration::from_secs(30)).unwrap();
            }))
        } else {
            None
        }
    }));
    let (_cleanup, state) = fresh(&fixture, &proxy.url());
    let core = Arc::new(Mutex::new(Core::new(planned(&fixture))));
    let probe = Arc::clone(&proxy);
    let first_ack = std::sync::atomic::AtomicBool::new(true);
    core.lock().unwrap().ready_probe = Some(Box::new(move || {
        if first_ack.swap(false, std::sync::atomic::Ordering::SeqCst) {
            let history = probe.take_requests();
            assert!(
                history.iter().any(|request| {
                    pin_operation(request, "pin_set") && request.response_body_bytes.is_some()
                }),
                "backup_ready preceded the pin answer"
            );
        }
    }));
    runtime().block_on(async {
        let state = connect(state, Arc::clone(&core));
        let first = tokio::spawn({
            let state = Arc::clone(&state);
            async move { invoke(&state, READY, ready()).await }
        });
        tokio::time::timeout(Duration::from_secs(30), reached)
            .await
            .unwrap()
            .unwrap();
        let mut second = tokio::spawn({
            let state = Arc::clone(&state);
            async move { invoke(&state, READY, ready()).await }
        });
        first.abort();
        assert!(first.await.unwrap_err().is_cancelled());
        assert!(
            tokio::time::timeout(Duration::from_millis(100), &mut second)
                .await
                .is_err()
        );
        assert!(core
            .lock()
            .unwrap()
            .requests
            .iter()
            .all(|call| call["op"] != "restore.backup_ready"));
        release.send(()).unwrap();
        assert_eq!(second.await.unwrap(), Ok(json!({"ready":true})));
        assert_eq!(
            invoke(&state, READY, ready()).await,
            Ok(json!({"ready":true}))
        );
        assert_eq!(
            counts(&tokio::task::block_in_place(|| records(&fixture))),
            (1, 1)
        );
        assert!(state
            .store
            .as_ref()
            .unwrap()
            .pending_recovery_confirm()
            .unwrap()
            .is_none());
    });
}

#[test]
fn ready_reconciles_lost_reset_and_rekey_replies_at_4094_after_key_reentry() {
    let Some(mut fixture) = JoinFixture::start() else {
        return;
    };
    fixture.extend_history(4094);
    let proxy = RecordingProxy::start(fixture.worker.base_url()).unwrap();
    let (mut lose_reset, mut lose_rekey) = (true, true);
    proxy.set_fault(Some(Box::new(move |request| {
        if request.method != "POST" {
            return None;
        }
        if request.path.ends_with("/recovery") && std::mem::take(&mut lose_reset) {
            return Some(ProxyFault::DropResponse);
        }
        if request.path.ends_with("/roster") && std::mem::take(&mut lose_rekey) {
            return Some(ProxyFault::DropResponse);
        }
        None
    })));
    let (_cleanup, state) = fresh(&fixture, &proxy.url());
    runtime().block_on(async {
        let state = connect(state, Arc::new(Mutex::new(Core::new(planned(&fixture)))));
        JoinFixture::forget_key(&state, true);
        assert_eq!(
            invoke(&state, READY, ready()).await,
            Err("needs_recovery_key".into())
        );
        no_join(&fixture, &state, 4094);
        JoinFixture::forget_key(&state, false);
        assert_eq!(
            JoinFixture::try_key(&state).await["result"]["state"],
            "opens"
        );
        assert_eq!(
            invoke(&state, READY, ready()).await,
            Ok(json!({"ready":true}))
        );
        let chain = tokio::task::block_in_place(|| records(&fixture));
        assert_eq!(chain.len(), 4096);
        assert_eq!(counts(&chain), (1, 1));
        assert_eq!(
            invoke(&state, READY, ready()).await,
            Ok(json!({"ready":true}))
        );
    });
    let dropped = proxy
        .take_requests()
        .into_iter()
        .filter(|request| request.fault == Some(ProxyFault::DropResponse))
        .count();
    assert_eq!(dropped, 2);
}

#[test]
fn ready_resumes_after_each_durable_recovery_write() {
    use crate::enrollment::lifecycle::recovery_interrupt::{self, Stage};
    use crate::test_support::ceremony_test_state_at;

    let Some(fixture) = JoinFixture::start() else {
        return;
    };
    let url = fixture.worker.base_url();
    runtime().block_on(async {
        for (index, stage) in [
            Stage::ResetRecorded,
            Stage::ResetLanded,
            Stage::LostComputers,
            Stage::BootstrapInstalled,
            Stage::AccountsPruned,
            Stage::OperationalKeyPrepared,
            Stage::RekeyRecorded,
            Stage::RekeyLanded,
            Stage::OperationalKeyInstalled,
            Stage::WitnessCleared,
        ]
        .into_iter()
        .enumerate()
        {
            let (_cleanup, state) = fresh(&fixture, &url);
            let kf = state.keystore.as_ref().unwrap();
            let path = kf.data_dir();
            recovery_interrupt::at(kf, stage);
            let core = Arc::new(Mutex::new(Core::new(planned(&fixture))));
            let state = connect(state, Arc::clone(&core));
            assert_eq!(
                invoke(&state, READY, ready()).await,
                Err("restore_cloud_unavailable".into()),
                "at {stage:?}"
            );
            recovery_interrupt::assert_reached(state.keystore.as_ref().unwrap());
            if stage == Stage::BootstrapInstalled {
                let keys = state.keystore.as_ref().unwrap();
                assert_eq!(keys.load().unwrap().unwrap().account_generation, 1);
                // Simulate an earlier version that saved zero instead of the
                // account's actual generation before exchanging device keys.
                keys.advance_account_generation(0).unwrap();
            }
            assert!(ledger::lookup(&state, RUN).unwrap().is_none());
            assert!(!core
                .lock()
                .unwrap()
                .requests
                .iter()
                .any(|call| call["op"] == "restore.backup_ready"));
            drop(state);

            let (_, mut reopened) = tokio::task::block_in_place(|| ceremony_test_state_at(path));
            fixture.configure(&mut reopened, RUN, &url);
            let state = connect(reopened, core);
            assert_eq!(
                invoke(&state, READY, ready()).await,
                Ok(json!({"ready":true})),
                "after {stage:?}"
            );
            let chain = tokio::task::block_in_place(|| records(&fixture));
            assert_eq!(counts(&chain), (index + 1, index + 1), "after {stage:?}");
            let local = state.enrollment().unwrap();
            assert_eq!(local.account_generation, 1);
            let roster = control::verify_chain(&chain).unwrap();
            let key = ed25519_dalek::SigningKey::from_bytes(&local.device_seed);
            assert_eq!(
                roster.devices.get(&key.verifying_key().to_bytes()),
                Some(&local.device_pseudonym)
            );
            assert!(state
                .store
                .as_ref()
                .unwrap()
                .pending_recovery_confirm()
                .unwrap()
                .is_none());
        }
    });
}

#[test]
fn ready_does_not_expose_restore_credentials_in_replies_logs_or_files() {
    use crate::restore_runtime::preview::tests::Log;

    let Some(fixture) = JoinFixture::start() else {
        return;
    };
    let (_cleanup, state) = fresh(&fixture, &fixture.worker.base_url());
    let log = Log::default();
    let writer = log.clone();
    let listener = tracing_subscriber::fmt()
        .without_time()
        .with_max_level(tracing::Level::TRACE)
        .with_writer(move || writer.clone())
        .finish();
    let _subscriber = tracing::subscriber::set_default(listener);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (state, replies) = rt.block_on(async {
        let state = connect(state, Arc::new(Mutex::new(Core::new(planned(&fixture)))));
        let original = JoinFixture::change_vault(&state, "backup.device", json!("fe".repeat(16)));
        let refused = dispatch(&state, READY, ready()).await;
        assert_eq!(refused.1["code"], "plan_changed");
        JoinFixture::change_vault(&state, "backup.device", original);
        let ready = dispatch(&state, READY, ready()).await;
        assert_eq!(ready.1["result"], json!({"ready":true}));
        (state, [refused.1, ready.1])
    });
    let mut observed = serde_json::to_vec(&replies).unwrap();
    observed.extend(log.0.lock().unwrap().iter().copied());
    fixture.assert_no_join_credentials(&state, &observed);
}
