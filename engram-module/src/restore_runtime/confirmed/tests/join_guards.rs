use super::{
    join::{fresh, no_join, planned, ready, records, runtime},
    *,
};
use crate::{
    enrollment::lifecycle::RestoreRecoveryProof, restore_runtime::preview::tests::JoinFixture,
};
use engram_core::control::RecordBody;
use engram_worker_harness::proxy::RecordingProxy;

fn assert_no_account_writes(proxy: &RecordingProxy) {
    let writes: Vec<_> = proxy
        .take_requests()
        .into_iter()
        .filter(|request| {
            request.method == "POST"
                && (request.path.ends_with("/recovery") || request.path.ends_with("/roster"))
        })
        .map(|request| request.path)
        .collect();
    assert!(writes.is_empty(), "unexpected reset or rekey: {writes:?}");
}

#[test]
fn ready_does_not_join_if_confirmation_changes_during_proof() {
    let Some(fixture) = JoinFixture::start() else {
        return;
    };
    runtime().block_on(async {
        for (changed, code) in [
            (None, "run_unknown"),
            (Some("plan"), "plan_changed"),
            (Some("backup"), "plan_changed"),
        ] {
            let proxy = tokio::task::block_in_place(|| {
                RecordingProxy::start(fixture.worker.base_url()).unwrap()
            });
            let core = Arc::new(Mutex::new(Core::new(planned(&fixture))));
            let service = Arc::clone(&core);
            let manifest = format!(
                "/restore-preview/object/{}",
                fixture.picked["manifest_id"].as_str().unwrap()
            );
            let mut change = Some(changed);
            proxy.set_fault(Some(Box::new(move |request| {
                if request.method == "GET" && request.path.ends_with(&manifest) {
                    if let Some(changed) = change.take() {
                        let mut service = service.lock().unwrap();
                        assert_eq!(service.requests.len(), 1, "the original plan was admitted");
                        match changed {
                            Some("plan") => service.plan["this_computer"] = json!(true),
                            Some("backup") => {
                                service.plan["backup"]["manifest_id"] = json!("fe".repeat(16))
                            }
                            _ => service.state = "stopped",
                        }
                        service.digest = plan_digest(&service.plan);
                    }
                }
                None
            })));
            let (_cleanup, state) = fresh(&fixture, &proxy.url());
            let state = connect(state, core);
            let reply = invoke(&state, READY, ready()).await;
            // A final readiness refusal would not undo a recovery reset
            // already appended to the account history.
            no_join(&fixture, &state, 1);
            assert_no_account_writes(&proxy);
            assert_eq!(reply, Err(code.into()), "confirmation change: {changed:?}");
            assert!(ledger::lookup(&state, RUN).unwrap().is_none());
        }
    });
}

#[test]
fn ready_sends_no_reset_with_only_one_history_slot_left() {
    let Some(mut fixture) = JoinFixture::start() else {
        return;
    };
    fixture.extend_history(4095);
    let proxy = RecordingProxy::start(fixture.worker.base_url()).unwrap();
    let (_cleanup, state) = fresh(&fixture, &proxy.url());
    runtime().block_on(async {
        let state = connect(state, Arc::new(Mutex::new(Core::new(planned(&fixture)))));
        assert_eq!(
            invoke(&state, READY, ready()).await,
            Err("restore_account_full".into())
        );
        no_join(&fixture, &state, 4095);
        assert_no_account_writes(&proxy);
    });
}

fn prove(
    executor: &tokio::runtime::Runtime,
    state: &EngramState,
    plan: &Plan,
) -> Result<RestoreRecoveryProof, (String, String)> {
    executor
        .block_on(crate::restore_runtime::preview::prove_join(
            state, RUN, plan,
        ))
        .map_err(|refusal| refusal.error)
}

fn race_each_proof(
    fixture: &mut JoinFixture,
    executor: &tokio::runtime::Runtime,
    state: &EngramState,
    plan: &Plan,
) {
    let before = records(fixture);
    let mut advances = 0;
    let result = state.recover_for_restore(fixture.account, || {
        let proof = prove(executor, state, plan)?;
        assert_eq!(proof.chain.len(), before.len() + advances);
        // Another computer adds a signed GC plan. It advances the head without
        // changing the roster, wrapper, or the backup selected by this run.
        advances += 1;
        fixture.extend_history((before.len() + advances) as u64);
        Ok(proof)
    });
    assert_eq!(result.unwrap_err().0, "restore_account_busy");
    assert_eq!(advances, 3, "each completed proof had to be retried");
    let after = records(fixture);
    assert_eq!(&after[..before.len()], before);
    assert_eq!(after.len(), before.len() + advances);
    assert!(after[before.len()..]
        .iter()
        .all(|record| matches!(record.body, RecordBody::GcPlan { .. })));
    assert!(state
        .store
        .as_ref()
        .unwrap()
        .pending_recovery_confirm()
        .unwrap()
        .is_none());
}

#[test]
fn restore_retries_a_moved_head_without_sending_a_reset() {
    let Some(mut fixture) = JoinFixture::start() else {
        return;
    };
    let proxy = RecordingProxy::start(fixture.worker.base_url()).unwrap();
    let (_cleanup, state) = fresh(&fixture, &proxy.url());
    let plan = Plan::from_value(planned(&fixture)).unwrap();
    let executor = runtime();
    race_each_proof(&mut fixture, &executor, &state, &plan);
    assert_no_account_writes(&proxy);
    executor.block_on(async { no_join(&fixture, &state, 4) });
}

#[test]
fn restore_retries_a_moved_head_without_installing_missing_backup_keys() {
    let Some(mut fixture) = JoinFixture::start() else {
        return;
    };
    let plan = Plan::from_value(planned(&fixture)).unwrap();
    let executor = runtime();
    let (_original, enrolled) = fresh(&fixture, &fixture.worker.base_url());
    assert_eq!(
        enrolled.recover_for_restore(fixture.account, || prove(&executor, &enrolled, &plan)),
        Ok(true)
    );
    let mut keys = enrolled.enrollment().unwrap();
    let expected_bmks = std::mem::take(&mut keys.bmks);
    assert!(!expected_bmks.is_empty());

    let proxy = RecordingProxy::start(fixture.worker.base_url()).unwrap();
    let (_cleanup, state) = fresh(&fixture, &proxy.url());
    let file = state.keystore.as_ref().unwrap();
    // This computer still has its roster identity, but lacks the backup keys.
    file.install(&keys).unwrap();
    let vault_before = file.test_vault().item("keys").unwrap();
    race_each_proof(&mut fixture, &executor, &state, &plan);
    assert_no_account_writes(&proxy);
    assert!(file
        .test_vault()
        .item("keys")
        .is_some_and(|item| item == vault_before));
    assert!(state.enrollment().unwrap().bmks.is_empty());

    // With no further writer, the same proof repairs the original enrollment.
    let stable = records(&fixture);
    assert_eq!(
        state.recover_for_restore(fixture.account, || prove(&executor, &state, &plan)),
        Ok(true)
    );
    assert_no_account_writes(&proxy);
    assert_eq!(records(&fixture), stable);
    file.forget_cached_keys();
    let repaired = file.load().unwrap().unwrap();
    assert!(repaired.bmks == expected_bmks);
    assert!(repaired.device_seed == keys.device_seed);
}

#[test]
fn restore_joins_without_publishing_a_computer_name() {
    use crate::{cloud::CloudTarget, enrollment::device_name};

    let Some(fixture) = JoinFixture::start() else {
        return;
    };
    let proxy = RecordingProxy::start(fixture.worker.base_url()).unwrap();
    let (_cleanup, state) = fresh(&fixture, &proxy.url());
    let plan = Plan::from_value(planned(&fixture)).unwrap();
    let executor = runtime();
    let name = "Restore test computer";
    let previous = device_name::TEST_NAME.replace(Some(name));
    let result = state.recover_for_restore(fixture.account, || prove(&executor, &state, &plan));
    device_name::TEST_NAME.set(previous);
    assert_eq!(result, Ok(true));
    assert_eq!(records(&fixture).len(), 3);

    let file = state.keystore.as_ref().unwrap();
    let marker = file.data_dir().join("device-name.json");
    let name_write = |request: &engram_worker_harness::proxy::ProxiedRequest| {
        request.method == "PUT" && request.path.ends_with("/device-name")
    };
    assert!(!proxy.take_requests().iter().any(name_write));
    assert!(!marker.exists());

    // The joined device can publish a name once asked to do so normally.
    let target = CloudTarget::new(proxy.url(), String::new(), None);
    let keys = file.load().unwrap().unwrap();
    target.ensure_worker_token(&keys).unwrap();
    device_name::publish_name(&target, file, &keys, name, None);
    assert!(proxy.take_requests().iter().any(name_write));
    assert!(marker.exists());
}

#[test]
fn restore_refuses_while_first_backup_setup_is_running() {
    use crate::backup_enable::{handle, ENABLE};

    let Some(fixture) = JoinFixture::start() else {
        return;
    };
    let proxy = RecordingProxy::start(fixture.worker.base_url()).unwrap();
    let (_cleanup, mut state) = fresh(&fixture, &proxy.url());
    state.keystore.as_mut().unwrap().machine =
        Some("0123456789abcdef0123456789abcdef".parse().unwrap());
    let state = Arc::new(state);
    // Admit the ordinary setup, then leave its task on a parked runtime so
    // it cannot finish its preflight while the restore is being refused.
    let setup_executor = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let setup = setup_executor.block_on(async {
        tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                let result = handle(
                    &state,
                    ENABLE,
                    json!({"requestKey": "first-backup", "quotaBytes": 1_000_000_000_u64}),
                    None,
                )
                .await;
                match result {
                    Err(refusal) if refusal.code == "busy" => {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                    result => break result,
                }
            }
        })
        .await
        .expect("backup setup could not be admitted")
        .unwrap()
    });
    assert_eq!(setup["setup"]["state"], "setting_up");
    let file = state.keystore.as_ref().unwrap();
    assert!(file.pending_backup_setup().unwrap().is_none());

    let executor = runtime();
    let plan = Plan::from_value(planned(&fixture)).unwrap();
    let error = state
        .recover_for_restore(fixture.account, || prove(&executor, &state, &plan))
        .unwrap_err();
    assert_eq!(error.0, "busy");
    executor.block_on(async { no_join(&fixture, &state, 1) });
    assert!(file.test_vault().item("keys").is_none());
    assert!(file.pending_backup_setup().unwrap().is_none());
    assert!(proxy.take_requests().is_empty());
}

#[test]
fn restore_leaves_enrollment_intact_when_vault_keys_are_temporarily_unavailable() {
    use crate::keystore::vault::VaultError;

    let Some(fixture) = JoinFixture::start() else {
        return;
    };
    let proxy = RecordingProxy::start(fixture.worker.base_url()).unwrap();
    let (_cleanup, state) = fresh(&fixture, &proxy.url());
    let plan = Plan::from_value(planned(&fixture)).unwrap();
    let executor = runtime();
    let recover = || state.recover_for_restore(fixture.account, || prove(&executor, &state, &plan));
    assert_eq!(recover(), Ok(true));
    proxy.take_requests();
    let file = state.keystore.as_ref().unwrap();
    let vault = file.test_vault();
    let path = file.data_dir().join("keystore.json");
    let disk_before = fs::read(&path).unwrap();
    let (version, bytes) = vault.item("keys").unwrap();

    for outage in ["locked", "not answering", "startup list omits keys"] {
        file.forget_cached_keys();
        match outage {
            "locked" => vault.state().refuse_all = Some(VaultError::Unavailable("locked".into())),
            "not answering" => file.simulate_vault_outage(),
            // A vault that is still starting can answer with an empty list.
            // One missing observation must not mean the keys are lost.
            _ => vault.remove_item("keys"),
        }
        assert_eq!(recover().unwrap_err().0, "keys_unavailable", "{outage}");
        assert_eq!(fs::read(&path).unwrap(), disk_before, "{outage}");
        assert!(proxy.take_requests().is_empty(), "{outage}");
        assert!(file.reporting_enrollment(false).unwrap().is_some());

        vault.state().refuse_all = None;
        if outage == "startup list omits keys" {
            assert!(vault.item("keys").is_none());
            vault.set_item("keys", version, bytes.clone());
            assert!(file.load().unwrap().is_some());
        } else {
            file.end_vault_outage();
        }
        assert!(vault
            .item("keys")
            .is_some_and(|item| item == (version, bytes.clone())));
    }
    assert_eq!(records(&fixture).len(), 3);
    assert!(state
        .store
        .as_ref()
        .unwrap()
        .pending_recovery_confirm()
        .unwrap()
        .is_none());
}
