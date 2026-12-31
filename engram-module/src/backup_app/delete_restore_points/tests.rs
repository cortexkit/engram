use super::*;
use crate::test_support;
use engram_core::control::{record_from_bytes, RecordBody};
use engram_worker_harness::{
    proxy::{ProxiedRequest, ProxyFault, RecordingProxy},
    V2Credential, WorkerHarness,
};
use std::time::Duration;
use subc_protocol::{session::OperatorConfirmReply, FrameType};

mod read_refusals;
mod removed_computer;

#[test]
fn worker_refusal_preserves_the_full_ranks_detail() {
    let ranks = (1..=256)
        .map(|generation| json!({"generation":generation,"reason":"in_use"}))
        .collect::<Vec<_>>();
    let detail = json!({"ranks":ranks});
    let body = json!({"code":"restore_point_in_use","detail": detail}).to_string();
    let refusal = worker_refusal(&cloud::CloudError::Rejected(409, body)).unwrap();
    assert_eq!(refusal.code, "restore_point_in_use");
    assert_eq!(refusal.detail, detail);
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
}

struct Call {
    incoming: mpsc::Receiver<Frame>,
    task: tokio::task::JoinHandle<()>,
}

impl Call {
    async fn route(state: &Arc<EngramState>, params: Value, desktop: bool) -> Self {
        Self::route_method(state, OPERATION, params, desktop).await
    }

    async fn route_method(
        state: &Arc<EngramState>,
        method: &str,
        params: Value,
        desktop: bool,
    ) -> Self {
        let (writer, mut incoming) = mpsc::channel(10);
        let bind = if desktop {
            test_support::desktop_management_bind_frame()
        } else {
            test_support::management_bind_frame(json!({"kind":"direct"}), Value::Null)
        };
        crate::handle_frame(bind, &writer, state).await.unwrap();
        assert_eq!(
            incoming.recv().await.unwrap().header.ty,
            FrameType::Response
        );
        let state = Arc::clone(state);
        let request = Frame::build(
            FrameType::Request,
            crate::control_flags(),
            9,
            3,
            10,
            serde_json::to_vec(&json!({"method":method,"params":params})).unwrap(),
        )
        .unwrap();
        let task = tokio::spawn(async move {
            crate::handle_management_request(request, &writer, &state)
                .await
                .unwrap();
        });
        Self { incoming, task }
    }

    async fn next(&mut self, ty: FrameType) -> (u64, Value) {
        let frame = tokio::time::timeout(Duration::from_secs(30), self.incoming.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            frame.header.ty,
            ty,
            "{}",
            String::from_utf8_lossy(&frame.body)
        );
        (
            frame.header.corr,
            serde_json::from_slice(&frame.body).unwrap(),
        )
    }

    async fn confirm(&mut self, computer: &str) -> u64 {
        let (corr, prompt) = self.next(FrameType::Request).await;
        assert_eq!(prompt["op"], "operator.confirm");
        assert!(prompt.get("kind").is_none());
        assert!(prompt["summary"].as_str().unwrap().contains(computer));
        corr
    }

    async fn reply(mut self, ty: FrameType) -> Value {
        let (corr, mut body) = self.next(ty).await;
        assert_eq!(corr, 10);
        self.task.await.unwrap();
        assert!(self.incoming.try_recv().is_err());
        if ty == FrameType::Response {
            body["result"].take()
        } else {
            body
        }
    }
}

fn approve(state: &EngramState, corr: u64) {
    let reply = Frame::build(
        FrameType::Response,
        crate::control_flags(),
        0,
        0,
        corr,
        serde_json::to_vec(&OperatorConfirmReply::confirmed()).unwrap(),
    )
    .unwrap();
    assert!(state.operator.reply(&reply));
}

fn with_operator(mut state: EngramState) -> Arc<EngramState> {
    state.operator = crate::operator_confirm::Connection::new(&["operator.confirm".into()]);
    Arc::new(state)
}

fn deletion_wire(request: &ProxiedRequest) -> Option<Vec<u8>> {
    if request.method != "POST" || !request.path.ends_with("/lifecycle") {
        return None;
    }
    let wire =
        serde_json::from_value::<Vec<u8>>(request.json_body.as_ref()?["record"].clone()).ok()?;
    let record = record_from_bytes(&wire)?;
    matches!(
        record.body,
        RecordBody::Lifecycle(LifecycleAct::DeleteGenerations { .. })
    )
    .then_some(wire)
}

fn change_manifest(worker: &WorkerHarness, ks: &keystore::Keystore, rank: u64, manifest: [u8; 16]) {
    let mut client = worker.client_for_account(ks.account_id).unwrap();
    client
        .mint_worker_token(
            ks.account_id,
            &ed25519_dalek::SigningKey::from_bytes(&ks.device_seed),
            ks.control_head,
            ks.account_generation,
        )
        .unwrap();
    let sql = format!(
        "UPDATE v3_generations SET manifest_id=X'{}' WHERE device=X'{}' AND rank={rank}",
        hex16(&manifest),
        hex16(&ks.device_pseudonym)
    );
    let reply = client
        .post_v2(
            ks.account_id,
            "test-v3",
            &json!({
                "operation":"sweep_fixture", "data":{"action":"sql", "sql":sql},
            }),
            V2Credential::WorkerToken,
        )
        .unwrap();
    assert_eq!(reply.status, 200, "{}", reply.text());
}

#[test]
fn real_worker_rechecks_the_binding_and_replays_a_lost_reply_across_restart() {
    let _kdf = test_support::kdf();
    let (worker, path, state, capture) =
        test_support::upload_retry_fixture([0xd1; 16]).expect("a real Worker is required");
    assert_eq!(
        state.backup_run_management(&capture).unwrap()["published"],
        true
    );
    let first = state
        .store
        .as_ref()
        .unwrap()
        .newest_published_generation()
        .unwrap()
        .unwrap();
    std::fs::write(path.join("upload-source/tree/data.bin"), vec![0x34; 96_000]).unwrap();
    assert_eq!(
        state.backup_run_management(&capture).unwrap()["published"],
        true
    );
    let ks = state.enrollment().unwrap();
    let computer = hex16(&ks.device_pseudonym);
    let kf = state.keystore.as_ref().unwrap();
    let target = cloud::CloudTarget::new(worker.base_url(), String::new(), None);
    target.ensure_worker_token(&ks).unwrap();
    device_name::publish_name(&target, kf, &ks, "Kitchen table", None);
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let stage = path.join("staging").join(hex16(&first.pub_id));
    std::fs::create_dir_all(&stage).unwrap();
    std::fs::write(stage.join("test-staging"), "cached staging").unwrap();
    let rank = first.device_seq;
    let state = with_operator(state);
    let runtime = runtime();
    let preview = json!({
        "requestKey":"preview", "computer":computer, "generations":[rank], "dryRun":true, "workerUrl":proxy.url()
    });
    let mut act = runtime.block_on(async {
        let no_op = json!({"computer": computer, "olderThan":0,"requestKey":"empty","workerUrl":proxy.url()});
        let empty = Call::route(&state, no_op, false).await.reply(FrameType::Response).await;
        assert_eq!(empty["deleted"], false);
        assert_eq!(empty["delete"], json!([]));
        let plan = Call::route(&state, preview.clone(), false).await.reply(FrameType::Response).await;
        assert_eq!(plan["delete"][0]["manifestId"], hex16(&first.manifest_object_id));
        let mut act = preview.clone();
        act["dryRun"] = json!(false);
        act["viewDigest"] = plan["viewDigest"].clone();
        assert_eq!(act["viewDigest"].as_str().unwrap().len(), 64);

        tokio::task::block_in_place(|| change_manifest(&worker, &ks, rank, [0x45; 16]));
        act["requestKey"] = json!("stale-preview");
        let changed = Call::route(&state, act.clone(), true).await.reply(FrameType::Error).await;
        assert_eq!(changed["code"], "restore_point_changed");
        assert_eq!(changed["detail"]["ranks"][0]["generation"], rank);
        assert_eq!(Call::route(&state, preview.clone(), true).await.reply(FrameType::Response).await, plan);
        tokio::task::block_in_place(|| change_manifest(&worker, &ks, rank, first.manifest_object_id));

        act["requestKey"] = json!("changed-after-prompt");
        let mut call = Call::route(&state, act.clone(), false).await;
        let prompt = call.confirm(&format!("\"Kitchen table\" ({computer})")).await;
        tokio::task::block_in_place(|| change_manifest(&worker, &ks, rank, [0x46; 16]));
        approve(&state, prompt);
        assert_eq!(call.reply(FrameType::Error).await["code"], "restore_point_changed");
        tokio::task::block_in_place(|| change_manifest(&worker, &ks, rank, first.manifest_object_id));

        act["requestKey"] = json!("in-use");
        let mut call = Call::route(&state, act.clone(), false).await;
        let prompt = call.confirm(&computer).await;
        let verify = RunGuard::acquire(&state, crate::RunKind::Verify).unwrap();
        state.note_generation_read(ks.account_id, ks.device_pseudonym, rank);
        approve(&state, prompt);
        assert_eq!(call.reply(FrameType::Error).await["code"], "restore_point_in_use");
        drop(verify);
        act
    });
    assert!(!proxy
        .take_requests()
        .iter()
        .any(|r| deletion_wire(r).is_some()));

    act["requestKey"] = json!("lost-reply");
    let worker_url = worker.base_url();
    let direct_ks = state.enrollment().unwrap();
    let mut attempts = 0;
    proxy.set_fault(Some(Box::new(move |r| {
        if deletion_wire(r).is_some() {
            attempts += 1;
            if attempts == 1 {
                // Advance the control head after the daemon signed but before
                // the Worker receives its first deletion wire.
                let direct = cloud::CloudTarget::new(worker_url.clone(), String::new(), None);
                direct.ensure_worker_token(&direct_ks).unwrap();
                let signer = ed25519_dalek::SigningKey::from_bytes(&direct_ks.device_seed);
                direct
                    .quota_adjust(direct_ks.account_id, &signer, 3_000_000_000)
                    .unwrap();
                return None;
            }
            return Some(ProxyFault::DropResponse);
        }
        if attempts >= 2 && r.path.contains("/chain?") {
            // Hide commit readback as well so the first process cannot finish.
            return Some(ProxyFault::Status(400));
        }
        None
    })));
    runtime.block_on(async {
        let mut call = Call::route(&state, act.clone(), true).await;
        let prompt = call.confirm(&computer).await;
        approve(&state, prompt);
        assert_eq!(
            call.reply(FrameType::Error).await["code"],
            "cloud_unreachable"
        );
    });
    let wires = proxy
        .take_requests()
        .iter()
        .filter_map(deletion_wire)
        .collect::<Vec<_>>();
    assert_eq!(wires.len(), 2);
    assert_ne!(wires[0], wires[1]);
    let signed = record_from_bytes(&wires[1]).unwrap();
    assert_eq!(
        signed.body,
        RecordBody::Lifecycle(LifecycleAct::DeleteGenerations {
            device: ks.device_pseudonym,
            ranks: vec![(rank, first.manifest_object_id)],
        })
    );
    let pending = state
        .store
        .as_ref()
        .unwrap()
        .backup_request_pending(
            ks.account_id,
            OPERATION,
            "lost-reply",
            super::super::now_ms(),
        )
        .unwrap()
        .unwrap();
    let saved: Journal = serde_json::from_slice(&pending.journal).unwrap();
    assert_eq!(saved.wire, wires[1]);
    assert!(stage.exists());

    proxy.set_fault(None);
    drop(state);
    let (_, reopened) = test_support::ceremony_test_state_at(path.clone());
    let state = with_operator(reopened);
    let expected = saved.plan.reply(Some(true));
    runtime.block_on(async {
        let result = Call::route(&state, act.clone(), true)
            .await
            .reply(FrameType::Response)
            .await;
        assert_eq!(result, expected);
        assert!(!stage.exists());
        let store = state.store.as_ref().unwrap();
        assert!(store
            .restore_point_marked_deleted(
                ks.account_id,
                ks.device_pseudonym,
                rank,
                first.manifest_object_id
            )
            .unwrap());

        // A final answer replay does not repeat staging cleanup.
        std::fs::create_dir_all(&stage).unwrap();
        assert_eq!(
            Call::route(&state, act.clone(), true)
                .await
                .reply(FrameType::Response)
                .await,
            expected
        );
        assert!(stage.exists());
        act["viewDigest"] = json!("a different digest");
        assert_eq!(
            Call::route(&state, act, true)
                .await
                .reply(FrameType::Error)
                .await["code"],
            "request_key_reused"
        );
    });
    let replayed = proxy
        .take_requests()
        .iter()
        .filter_map(deletion_wire)
        .collect::<Vec<_>>();
    assert_eq!(replayed, vec![wires[1].clone()]);
    let synced = state.enrollment().unwrap();
    let target = cloud::CloudTarget::new(worker.base_url(), String::new(), None);
    crate::ensure_worker_token_resyncing(&target, &synced, state.keystore.as_ref()).unwrap();
    let records = target
        .get_chain_device_or_account(&ks.account_id, 0)
        .unwrap();
    let deletes = records
        .iter()
        .filter(|wire| {
            matches!(
                record_from_bytes(wire).unwrap().body,
                RecordBody::Lifecycle(LifecycleAct::DeleteGenerations { .. })
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(deletes, vec![&wires[1]]);
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn a_deletion_names_the_proxy_that_kept_it_from_the_cloud() {
    use crate::https::test_proxy::{refusing_proxy, run_child, server};
    let (server, proxy) = (server(), refusing_proxy("403 Forbidden"));
    run_child(
        "backup_app::delete_restore_points::tests::deletes_behind_a_proxy",
        server.address,
        &[("HTTPS_PROXY", &proxy.proxy_url("http")), ("HOME", "/tmp")],
    );
}

#[test]
#[ignore = "runs in a child process with a proxy"]
fn deletes_behind_a_proxy() {
    use crate::https::{test_proxy::server_url, LocalFault};
    let seal_key = crate::enrollment::recovery_seal::RecoverySealKey {
        id: [1; 16],
        key: zeroize::Zeroizing::new([1; 32]),
    };
    let mut ks =
        crate::enrollment::recovery_seal::vault_genesis([0x96; 16], Some(10_000_000), seal_key)
            .unwrap();
    ks.cloud_account = true;
    let (path, state) = test_support::ceremony_test_state();
    let _home = crate::session::TestDirectory(path);
    state.keystore.as_ref().unwrap().write_legacy_for_test(&ks);
    state.settings.test_cloud_url(&server_url());
    let state = with_operator(state);
    let fault = LocalFault::Refused;

    // The preview, as an app gets it.
    let shown = runtime().block_on(async {
        let ask = json!({"computer":hex16(&ks.device_pseudonym), "olderThan":0,
            "dryRun":true, "requestKey":"preview"});
        let call = Call::route(&state, ask, false).await;
        call.reply(FrameType::Error).await
    });
    assert_eq!(shown["code"], fault.code(), "{shown}");
    assert_eq!(shown["message"], fault.message(), "{shown}");

    // The proxy gets in the way later: while the deletion is signed or sent.
    let plan = || -> Plan {
        serde_json::from_value(json!({
            "device":ks.device_pseudonym, "account_generation":ks.account_generation,
            "points":[{"rank":1, "manifest":([2_u8; 16]), "new_bytes":null, "captured_at":1}],
            "keep":[], "remaining":0, "estimate":null,
        }))
        .unwrap()
    };
    let signer = ks.device_pseudonym;
    let cloud = || {
        let target = state.cloud_target_for_publish(&json!({})).unwrap().unwrap();
        // The sign-in fails as well. The target keeps what it signs in with, so its
        // next request tries again, like one whose sign-in ran out.
        assert!(target.ensure_worker_token(&ks).is_err());
        let ks = state.enrollment().unwrap();
        Cloud { target, ks }
    };
    let names_the_proxy = |refusal: Refusal, code: &str, sentence: &str| {
        // The code stays until the refusal leaves, because retries go by it.
        assert_eq!(refusal.code, code);
        let message = refusal.detail["message"].as_str().unwrap().to_owned();
        assert_eq!(message, fault.mark(sentence));
        let named = crate::https::name_local_fault((refusal.code, message));
        assert_eq!(named, (fault.code().into(), fault.message().into()));
    };
    names_the_proxy(
        cloud().sign(&plan(), signer).unwrap_err(),
        "cloud_read_error",
        "Your backup's history could not be read.",
    );
    let request = RequestKey::parse(OPERATION, &mut json!({"requestKey":"delete"})).unwrap();
    let scope = Scope::read(&state).unwrap();
    let record = engram_core::control::sign_record(
        ks.control_head,
        ks.control_seq + 1,
        &ed25519_dalek::SigningKey::from_bytes(&ks.device_seed),
        RecordBody::Lifecycle(LifecycleAct::DeleteGenerations {
            device: signer,
            ranks: plan().ranks(),
        }),
    );
    let journal = Journal {
        plan: plan(),
        signer,
        wire: engram_core::control::record_to_bytes(&record),
    };
    let pending = request.record_pending(&scope, journal.encode()).unwrap();
    let guard =
        RunGuard::acquire_for_deletion(&state, scope.account, signer, &journal.plan.ranks())
            .unwrap();
    names_the_proxy(
        post(&state, &request, &scope, guard, cloud(), pending, journal).unwrap_err(),
        "cloud_unreachable",
        "The cloud did not confirm the deletion; retry the same requestKey.",
    );
    assert!(
        request.pending(&scope).unwrap().is_some(),
        "the same request key goes on with the signed deletion"
    );
}
