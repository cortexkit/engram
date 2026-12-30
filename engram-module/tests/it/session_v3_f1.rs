//! Process-crash proofs for the v3 session lease and checkpoint boundary.

use super::*;

fn operation(request: &ProxiedRequest, operation: &str) -> bool {
    request
        .json_body
        .as_ref()
        .is_some_and(|body| body["operation"] == operation)
}

#[test]
#[cfg(unix)]
fn f1_orderly_module_stop_releases_the_device_lease_real_worker() {
    if support::run_as_ckdev_test() {
        return;
    }
    let _kdf = support::kdf();
    let _serial = serial();
    let Some(runtime) = required_runtime() else {
        return;
    };
    let worker = WorkerHarness::start(runtime, &[]).unwrap();
    let account = [0xf8; 16];
    let mut client = worker.client_for_account(account).unwrap();
    let jwt = client.account_jwt().to_owned();
    let url = worker.base_url();
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap()
        .block_on(async {
            let (daemon, module, mut stream, route) = open_engram_route_with_storage().await;
            let (_, keys) =
                enroll_and_publish_for_recovery(&mut stream, route, &daemon.temp_dir, &url, &jwt)
                    .await;
            tokio::task::block_in_place(|| {
                client
                    .mint_worker_token(
                        account,
                        &SigningKey::from_bytes(&bytes(&keys, "device_seed")),
                        bytes(&keys, "control_head"),
                        keys["account_generation"].as_u64().unwrap() as u32,
                    )
                    .unwrap()
            });
            let session = [0xf9; 16];
            let params = json!({"sessionRef":hex(&session),"workerUrl":url,"accountJwt":jwt});
            rpc(&mut stream, route, 50, "session.register", params.clone()).await;
            let _ = rpc_error(&mut stream, route, 51, "session.admit", params).await;
            let acquire = || {
                client
                    .post_v2(
                        account,
                        "session",
                        &json!({"operation":"v3.device_lease", "instance_id":hex(&[0x89;16])}),
                        V2Credential::WorkerToken,
                    )
                    .unwrap()
            };
            let before = tokio::task::block_in_place(acquire);
            assert_eq!(
                before.status,
                409,
                "the process did not hold the lease: {}",
                before.text()
            );
            assert_eq!(
                before.json().unwrap()["code"],
                "device_lease_other_instance"
            );
            module.stop().await;
            let after = tokio::task::block_in_place(acquire);
            assert_eq!(
                after.status,
                200,
                "the stopped process still holds the lease: {}",
                after.text()
            );
            assert_eq!(after.json().unwrap()["term"], 2);
        });
}

#[test]
fn f1_kill_after_upload_reuses_tail_receipts_in_a_fresh_term_real_worker() {
    crash_checkpoint(false);
}

#[test]
fn f1_kill_after_cas_before_local_commit_recognizes_landed_head_real_worker() {
    crash_checkpoint(true);
}

fn crash_checkpoint(after_cas: bool) {
    if support::run_as_ckdev_test() {
        return;
    }
    let _kdf = support::kdf();
    let _serial = serial();
    let Some(runtime) = required_runtime() else {
        return;
    };
    let mut worker = WorkerHarness::start(runtime, &[]).unwrap();
    let account = [if after_cas { 0xf2 } else { 0xf1 }; 16];
    let mut client = worker.client_for_account(account).unwrap();
    let jwt = client.account_jwt().to_owned();
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let url = proxy.url();
    tokio::runtime::Builder::new_multi_thread().enable_all().worker_threads(2).build().unwrap().block_on(async {
        let (daemon, module, mut stream, route) = open_engram_route_with_storage().await;
        let (_, keys) = enroll_and_publish_for_recovery(&mut stream, route, &daemon.temp_dir, &url, &jwt).await;
        tokio::task::block_in_place(|| client.mint_worker_token(account, &SigningKey::from_bytes(&bytes(&keys,"device_seed")), bytes(&keys,"control_head"), keys["account_generation"].as_u64().unwrap() as u32).unwrap());
        let session = [0xf3;16];
        let params = json!({"sessionRef":hex(&session),"workerUrl":url,"accountJwt":jwt});
        rpc(&mut stream, route, 40, "session.register", params.clone()).await;
        let first = rpc_error(&mut stream, route, 41, "session.admit", params.clone()).await;
        assert_eq!(first["code"], "lease_acquiring", "{first}");
        proxy.take_requests();
        let forwarded = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        if after_cas {
            let signal = forwarded.clone();
            proxy.set_fault(Some(Box::new(move |request| {
                if operation(request,"v3.session_cas") {
                    signal.store(true, std::sync::atomic::Ordering::SeqCst);
                    Some(ProxyFault::DelayResponse(std::time::Duration::from_secs(30)))
                } else { None }
            })));
        } else {
            proxy.set_refusal(Some(Box::new(|request| operation(request,"v3.session_cas"))));
        }
        let mut append = params.clone(); append["walBytes"] = json!("68656c6c6f");
        let (module, before) = if after_cas {
            let operation = tokio::spawn(async move { rpc(&mut stream, route, 42,"session.admit",append).await });
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(15);
            loop {
                let head = tokio::task::block_in_place(|| client.post_v2(account,"session",&json!({"operation":"v3.container_read","session_ref":hex(&session)}),V2Credential::WorkerToken).unwrap().json().unwrap());
                if forwarded.load(std::sync::atomic::Ordering::SeqCst) && head["container"]["head"]["seq"] == 1 { break; }
                assert!(tokio::time::Instant::now()<deadline,"CAS never reached Worker: {head}");
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            operation.abort();
            // The Worker accepted the head, but its response is still held by
            // the proxy, so the process cannot yet record a local checkpoint
            // for the accepted head.
            let restarted = support::crash_and_restart_engram_route(&daemon,module).await;
            (restarted,proxy.take_requests())
        } else {
            let admitted = rpc(&mut stream,route,42,"session.admit",append).await;
            assert!(!admitted["result"]["writerUpload"]["error"].is_null(),"CAS interruption was not reached: {admitted}");
            let recorded = proxy.take_requests();
            (support::crash_and_restart_engram_route(&daemon,module).await, recorded)
        };
        let (_new_module,mut stream,route) = module;
        proxy.set_refusal(None); proxy.set_fault(None);
        let cas = before.iter().find(|request| operation(request,"v3.session_cas")).unwrap().json_body.as_ref().unwrap();
        let token_id = cas["token"]["object_id"].as_str().unwrap().to_owned();
        let token_batch = cas["token"]["batch_id"].as_str().unwrap().to_owned();
        let uploads: BTreeSet<_> = before.iter().filter(|request| request.method=="PUT" && request.path.starts_with("/o/")).map(|request| request.path.clone()).collect();
        assert!(uploads.len()>=2,"both tail and token must be confirmed before the crash");
        let second = rpc_error(&mut stream,route,43,"session.admit",params.clone()).await;
        assert_eq!(second["code"],"lease_acquiring","a second daemon instance must not adopt a live instance's lease: {second}");
        let refusal_run = proxy.take_requests();
        assert!(refusal_run.iter().any(|r| operation(r,"v3.device_lease")));
        assert!(!refusal_run.iter().any(|r| operation(r,"v3.container_bind") || operation(r,"v3.container_take")),"another instance's live device lease must be refused before binding");
        let expiry: u64 = tokio::task::block_in_place(|| {
            let rows = worker.account_rows(account, "SELECT expires_at FROM v3_device_leases").unwrap();
            assert_eq!(rows.len(), 1);
            rows[0][0].as_ref().unwrap().parse().unwrap()
        });
        // Move only the session route's clock past the grant. The device's
        // signed sign-in request (DeviceAuth) and the token mint check their
        // timestamps against the real clock, so they must keep the real time.
        proxy.set_fault(Some(Box::new(move |request| {
            request.path.ends_with("/session").then_some(ProxyFault::ForwardAt(expiry))
        })));
        // A nonempty head is verified independently before admission opens.
        // No attempt during that verification may append another byte.
        let deadline=tokio::time::Instant::now()+std::time::Duration::from_secs(90);
        let mut correlation=44;
        let settled=loop {
            let frame=route_request_with(&mut stream,route,correlation,json!({"method":"session.admit","params":params}),CLOUD_WORK_TIMEOUT).await;
            let reply:Value=serde_json::from_slice(&frame.body).unwrap(); correlation+=1;
            if frame.header.ty==FrameType::Response { break reply; }
            assert_eq!(reply["code"],"lease_acquiring","{reply}");
            assert!(tokio::time::Instant::now()<deadline,"takeover verification did not finish: {reply}");
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        };
        assert!(settled["result"]["writerUpload"]["error"].is_null(),"{settled}");
        let resumed=proxy.take_requests();
        assert!(!resumed.iter().any(|r| r.method=="PUT" && uploads.contains(&r.path)),"a confirmed upload was sent again: {resumed:?}");
        assert!(!resumed.iter().any(|r| r.json_body.as_ref().is_some_and(|b| matches!(b["operation"].as_str(),Some("session_claim"|"session_claim_batch"|"session_tail"|"token_head_cas"|"lease_read"|"session_roots_attest")))));
        let head=tokio::task::block_in_place(|| client.post_v2(account,"session",&json!({"operation":"v3.container_read","session_ref":hex(&session)}),V2Credential::WorkerToken).unwrap().json().unwrap());
        assert_eq!(head["container"]["head"]["seq"],1,"{head}");
        if after_cas {
            assert_eq!(head["container"]["head"]["token_object_id"],token_id);
            assert!(!resumed.iter().any(|r| operation(r,"v3.session_cas")),"already-landed intent was resent");
        } else {
            assert_ne!(head["container"]["head"]["token_object_id"],token_id);
            assert!(resumed.iter().any(|r| operation(r,"v3.session_cas")));
            tokio::task::block_in_place(|| prove_abandoned_token_refunded(&mut worker,&client,account,&token_id,&token_batch));
        }
    });
}

fn prove_abandoned_token_refunded(
    worker: &mut WorkerHarness,
    client: &engram_worker_harness::WorkerClient,
    account: [u8; 16],
    token: &str,
    batch: &str,
) {
    let before = client
        .get_v2(account, "state", V2Credential::WorkerToken)
        .unwrap()
        .json()
        .unwrap()["used_bytes"]
        .as_u64()
        .unwrap();
    let stored = client.get_object(token).unwrap();
    assert_eq!(stored.status, 200, "{}", stored.text());
    let length = stored.body.len() as u64;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let at = now + 2 * 24 * 60 * 60 * 1000;
    let hook = |body: Value| {
        let reply = client
            .post_v2_with_header(
                account,
                "test-v3",
                &body,
                V2Credential::WorkerToken,
                "x-engram-test-now-ms",
                &at.to_string(),
            )
            .unwrap();
        assert_eq!(reply.status, 200, "{}", reply.text());
    };
    hook(json!({"operation":"run_alarm","task":"PublishExpiry"}));
    hook(json!({"operation":"run_alarm","task":"ResolveAbandoned"}));
    assert_eq!(
        worker
            .account_rows(
                account,
                &format!("SELECT state FROM v3_claim_batches WHERE batch_id=x'{batch}'")
            )
            .unwrap(),
        vec![vec![Some("3".into())]]
    );
    for phase in ["Mark", "Scan", "Delete", "Verify"] {
        hook(json!({"operation":"run_sweep_phase","phase":phase}));
    }
    let after = client
        .get_v2(account, "state", V2Credential::WorkerToken)
        .unwrap()
        .json()
        .unwrap()["used_bytes"]
        .as_u64()
        .unwrap();
    assert_eq!(
        before - after,
        length,
        "abandoned token bytes were not refunded"
    );
}
