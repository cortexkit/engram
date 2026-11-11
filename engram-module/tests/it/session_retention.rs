use super::*;
use engram_core::{
    cloud::token::SignedToken,
    commit::{DecodedSessionCommit, SignedSessionCommitV2},
    session_index::RunningSha256,
};
use engram_worker_harness::HarnessBindings;

const SESSION: [u8; 16] = [0xa1; 16];

struct RetentionDevice<'a> {
    worker: &'a WorkerHarness,
    session_url: String,
    _session_proxy: Option<RecordingProxy>,
    daemon: support::TestDaemon,
    _module: subc_daemon::SupervisedModule,
    operator: tokio::net::TcpStream,
    operator_route: (u16, u32),
    _mc: subc_daemon::SupervisedModule,
    stream: tokio::net::TcpStream,
    stream_route: (u16, u32),
    _entorhinal: subc_daemon::SupervisedModule,
    cuts: tokio::net::TcpStream,
    cut_route: (u16, u32),
    keys: Value,
    recovery_code: String,
}

impl<'a> RetentionDevice<'a> {
    async fn enroll(worker: &'a WorkerHarness, jwt: &str) -> Self {
        let proxy =
            tokio::task::block_in_place(|| RecordingProxy::start(worker.base_url()).unwrap());
        let mut device = Self::enroll_at(worker, &proxy.url(), jwt).await;
        device._session_proxy = Some(proxy);
        device
    }

    async fn enroll_at(worker: &'a WorkerHarness, url: &str, jwt: &str) -> Self {
        let (daemon, module, mut operator, operator_route, handle) =
            open_supervised_engram_for_door().await;
        let (recovery_code, keys) = enroll_and_publish_for_old_plan_sessions(
            worker,
            &mut operator,
            operator_route,
            &daemon.temp_dir,
            url,
            jwt,
        )
        .await;
        configure_door_cloud(&daemon, url, jwt);
        let (mc, stream, stream_route) = open_door_participant(&daemon, &handle, "mc").await;
        let (entorhinal, cuts, cut_route) =
            open_door_participant(&daemon, &handle, "entorhinal").await;
        Self {
            worker,
            session_url: url.into(),
            _session_proxy: None,
            daemon,
            _module: module,
            operator,
            operator_route,
            _mc: mc,
            stream,
            stream_route,
            _entorhinal: entorhinal,
            cuts,
            cut_route,
            keys,
            recovery_code,
        }
    }

    async fn recover(worker: &'a WorkerHarness, jwt: &str, account: [u8; 16], code: &str) -> Self {
        let (daemon, module, mut operator, operator_route, handle) =
            open_supervised_engram_for_door().await;
        recover_on_fresh_machine(
            &mut operator,
            operator_route,
            &worker.base_url(),
            jwt,
            account,
            code,
        )
        .await;
        configure_door_cloud(&daemon, &worker.base_url(), jwt);
        let (mc, stream, stream_route) = open_door_participant(&daemon, &handle, "mc").await;
        let (entorhinal, cuts, cut_route) =
            open_door_participant(&daemon, &handle, "entorhinal").await;
        let keys = read_keystore(&daemon.temp_dir);
        Self {
            worker,
            session_url: worker.base_url(),
            _session_proxy: None,
            daemon,
            _module: module,
            operator,
            operator_route,
            _mc: mc,
            stream,
            stream_route,
            _entorhinal: entorhinal,
            cuts,
            cut_route,
            keys,
            recovery_code: code.into(),
        }
    }

    async fn call(&mut self, method: &str, params: Value) -> Value {
        self.door_rpc(false, 100, method, params).await["result"].clone()
    }

    fn lease_snapshot(&self) -> Value {
        let read_local = || -> rusqlite::Result<Value> {
            use rusqlite::OptionalExtension;
            let db = rusqlite::Connection::open_with_flags(
                self.daemon.temp_dir.join("data/cortexkit/engram/store.db"),
                rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
            )?;
            db.busy_timeout(std::time::Duration::from_millis(250))?;
            db.query_row(
                "SELECT state,classification_term,pub_ok,acquire_id,ack_through_seq,renewal_deadline_unix_ms,loss_cause FROM lease_state WHERE session_ref=?1",
                rusqlite::params![SESSION.as_slice()],
                |row| Ok(json!({
                    "state":row.get::<_,String>(0)?,
                    "term":row.get::<_,Option<i64>>(1)?,
                    "pubOk":row.get::<_,String>(2)?,
                    "acquireId":row.get::<_,Option<Vec<u8>>>(3)?.map(|id|hex(&id)),
                    "ackThroughSeq":row.get::<_,i64>(4)?,
                    "renewalDeadlineUnixMs":row.get::<_,Option<i64>>(5)?,
                    "lossCause":row.get::<_,Option<String>>(6)?,
                })),
            ).optional().map(|row|row.unwrap_or(Value::Null))
        };
        let local = read_local().unwrap_or_else(|error| json!({"readError":error.to_string()}));
        let cloud = tokio::task::block_in_place(|| -> Result<Value,String> {
            let keys = read_keystore(&self.daemon.temp_dir);
            let account = bytes::<16>(&keys,"account_id");
            let mut client = self.worker.client_for_account(account)?;
            client.mint_worker_token(account,&SigningKey::from_bytes(&bytes::<32>(&keys,"device_seed")),bytes::<32>(&keys,"control_head"),keys["account_generation"].as_u64().unwrap() as u32)?;
            let response = client.post_v2(account,"session",&json!({"operation":"lease_read","session_ref":SESSION,"device":bytes::<16>(&keys,"device_pseudonym")}),V2Credential::WorkerToken)?;
            let body = response.json()?;
            Ok(json!({"status":response.status,"body":body,"device":hex(&bytes::<16>(&keys,"device_pseudonym"))}))
        }).unwrap_or_else(|error|json!({"readError":error}));
        json!({"local":local,"cloud":cloud})
    }

    async fn door_rpc(&mut self, cuts: bool, corr: u64, method: &str, params: Value) -> Value {
        let started = tokio::time::Instant::now();
        let deadline = started + std::time::Duration::from_secs(60);
        let mut attempts = 0;
        let mut last_refusal = None;
        loop {
            let (stream, route) = if cuts {
                (&mut self.cuts, self.cut_route)
            } else {
                (&mut self.stream, self.stream_route)
            };
            let frame = route_request_with(
                stream,
                route,
                corr,
                json!({"method":method,"params":params}),
                deadline
                    .saturating_duration_since(tokio::time::Instant::now())
                    .min(CLOUD_WORK_TIMEOUT),
            )
            .await;
            let reply: Value = serde_json::from_slice(&frame.body).unwrap();
            if frame.header.ty == FrameType::Response {
                if attempts > 0 {
                    eprintln!("retention-door recovered method={method} attempts={attempts} elapsed_ms={} snapshot={}",started.elapsed().as_millis(),self.lease_snapshot());
                }
                return reply;
            }
            assert_eq!(
                frame.header.ty,
                FrameType::Error,
                "unexpected door frame: {reply}"
            );
            let code = reply["code"].as_str().unwrap_or("");
            let snapshot = self.lease_snapshot();
            let observation = json!({"code":code,"local":snapshot["local"]});
            if last_refusal.as_ref() != Some(&observation) {
                eprintln!("retention-door refused method={method} attempt={attempts} elapsed_ms={} error={reply} snapshot={snapshot}",started.elapsed().as_millis());
                last_refusal = Some(observation);
            }
            // A Retry refusal is not evidence of a lost lease. Observe the
            // existing holder and let the daemon's renewal finish; never force
            // acquisition or admit extra records to make a test recover.
            if code == "lease_not_active" {
                assert!(
                    snapshot["local"]["state"].is_string(),
                    "missing lease evidence: {snapshot}"
                );
                assert_ne!(
                    snapshot["local"]["state"], "local_only",
                    "lease was lost instead of renewing: {snapshot}"
                );
                assert_eq!(
                    snapshot["cloud"]["status"], 200,
                    "cannot verify cloud lease: {snapshot}"
                );
                assert_eq!(
                    snapshot["cloud"]["body"]["holder"], snapshot["cloud"]["device"],
                    "lease belongs to another device: {snapshot}"
                );
                assert_eq!(
                    snapshot["cloud"]["body"]["unexpired"], true,
                    "cloud lease expired: {snapshot}"
                );
            }
            assert!(
                door_retryable(method, code) && tokio::time::Instant::now() < deadline,
                "{method} failed after {attempts} retries: {reply}; lease={snapshot}"
            );
            attempts += 1;
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    }

    async fn cut_rpc(&mut self, corr: u64, method: &str, params: Value) -> Value {
        self.door_rpc(true, corr, method, params).await
    }

    async fn wait_cut(&mut self, id: [u8; 16], field: &str, wanted: &str) -> Value {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(180);
        loop {
            let reply = self
                .cut_rpc(900, "cut.status", json!({"cutId":hex(&id)}))
                .await;
            let actual = if field == "state" {
                &reply["result"]["state"]
            } else {
                &reply["result"][field]["state"]
            };
            if actual == wanted {
                return reply["result"].clone();
            }
            assert!(
                actual != "failed" && reply["result"]["state"] != "failed",
                "cut failed instead of {wanted}: {reply}"
            );
            assert!(
                tokio::time::Instant::now() < deadline,
                "cut never reached {field}={wanted}: {reply}"
            );
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    }

    async fn admit(&mut self, from: usize, payload: &[u8]) {
        for (n, chunk) in payload.chunks(1_048_576).enumerate() {
            let end = from + n * 1_048_576 + chunk.len();
            let reply = self
                .call(
                    "session.admit",
                    json!({"sessionRef":hex(&SESSION),"fromOffset":end-chunk.len(),"bytes":hex(chunk)}),
                )
                .await;
            assert_eq!(reply["durableOffset"], end);
        }
    }

    async fn cover(&mut self, end: usize) {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(180);
        loop {
            let reply = self
                .call("session.cover", json!({"sessionRef":hex(&SESSION)}))
                .await;
            if reply["cloudOffset"].as_u64() == Some(end as u64) {
                return;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "cloud cover stalled: {reply}"
            );
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    }

    fn client(
        &self,
        worker: &WorkerHarness,
        account: [u8; 16],
    ) -> engram_worker_harness::WorkerClient {
        let keys = read_keystore(&self.daemon.temp_dir);
        let mut client = worker.client_for_account(account).unwrap();
        client
            .mint_worker_token(
                account,
                &SigningKey::from_bytes(&bytes::<32>(&keys, "device_seed")),
                bytes::<32>(&keys, "control_head"),
                keys["account_generation"].as_u64().unwrap() as u32,
            )
            .unwrap();
        client
    }

    fn signed_head(&self, worker: &WorkerHarness, account: [u8; 16]) -> SignedSessionCommitV2 {
        let client = self.client(worker, account);
        let status = client
            .post_v2(
                account,
                "session",
                &json!({"operation":"lease_read","session_ref":SESSION}),
                V2Credential::WorkerToken,
            )
            .unwrap()
            .json()
            .unwrap();
        let token_id = fixed_hex(status["currentObjectId"].as_str().unwrap());
        let token =
            SignedToken::decode_plaintext(&session_fixture_open(&client, &self.keys, token_id))
                .unwrap();
        let reference = token
            .body
            .folded_commit
            .as_ref()
            .expect("folded cloud head");
        let wire = session_fixture_open(&client, &self.keys, reference.object_id);
        assert!(wire.starts_with(b"ESC2"), "plane three must publish ESC2");
        let DecodedSessionCommit::V2(signed) =
            DecodedSessionCommit::decode_plaintext(&wire).unwrap()
        else {
            panic!("plane three must publish ESC2")
        };
        let key = SigningKey::from_bytes(&bytes::<32>(&self.keys, "device_seed"));
        assert!(
            signed.verify(&key.verifying_key()),
            "cloud floor must be signed by the holder"
        );
        assert_eq!(signed.commit_hash().unwrap(), reference.commit_hash);
        signed
    }

    async fn trim(&mut self, floor: usize) {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(180);
        loop {
            let reply = self
                .call(
                    "session.trim",
                    json!({"sessionRef":hex(&SESSION),"floor":floor}),
                )
                .await;
            assert_eq!(reply["requestedFloor"], floor);
            if reply["committedFloor"].as_u64() == Some(floor as u64) {
                return;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "trim floor never committed: {reply}"
            );
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    }

    async fn fold(&mut self, _worker: &WorkerHarness, jwt: &str) {
        // Empty operator admissions drive the production barrier-count trigger
        // without adding records or changing the participant's stream end.
        for barrier in 0..64 {
            let reply = rpc(
                &mut self.operator,
                self.operator_route,
                200 + barrier,
                "session.admit",
                json!({"sessionRef":hex(&SESSION),"workerUrl":self.session_url,"accountJwt":jwt}),
            )
            .await;
            assert!(
                reply["result"]["writerUpload"]["error"].is_null(),
                "fold progress failed: {reply}"
            );
        }
    }
}

fn door_retryable(method: &str, code: &str) -> bool {
    matches!(
        (method, code),
        (
            "session.checkpoint" | "session.trim" | "cut.release",
            "unavailable"
        ) | (
            "session.trim",
            "trim_cut_reserved"
                | "trim_checkpoint_uncovered"
                | "cut_pending_handoff"
                | "trim_unavailable_legacy"
        ) | ("session.trim" | "cut.release", "lease_not_active")
            | ("session.admit", "lease_acquiring" | "unavailable")
            | ("session.read" | "session.cover", "unavailable")
            | (
                "cut.seal"
                    | "cut.abort"
                    | "cut.handoff"
                    | "cut.takeover"
                    | "cut.read"
                    | "cut.status",
                "unavailable"
            )
    )
}

fn retention_worker(plane: u64) -> Option<WorkerHarness> {
    let wrangler = required_runtime()?;
    Some(
        WorkerHarness::start_with_bindings(
            wrangler,
            &[],
            HarnessBindings {
                cloud_plane_version: plane,
                ..Default::default()
            },
        )
        .expect("start real Worker at requested plane"),
    )
}

#[test]
fn session_trim_checkpoint_floor_and_cut_digest_real_worker() {
    if support::run_as_ckdev_test() {
        return;
    }
    let _kdf = support::kdf();
    let _serial = serial();
    let Some(worker) = retention_worker(3) else {
        return;
    };
    let account = [0xf1; 16];
    let jwt = worker
        .client_for_account(account)
        .unwrap()
        .account_jwt()
        .to_owned();
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap()
        .block_on(async {
            let mut device = RetentionDevice::enroll(&worker, &jwt).await;
            // The checkpoint declares that this stream rebuilds from the trim
            // floor through the payload end, starting at a record boundary.
            // Its nonempty SHA tail checks resumption between compression blocks;
            // distinct prefix and suffix patterns expose replay from zero.
            let floor = 1_048_576 + 17;
            let payload: Vec<u8> = (0..8 * 1_048_576)
                .map(|at| ((at * 7 + at / floor * 13) % 251) as u8)
                .collect();
            device.admit(0, &payload[..floor]).await;
            device.admit(floor, &payload[floor..]).await;
            device.cover(payload.len()).await;
            let checkpoint = device.call("session.checkpoint", json!({"sessionRef":hex(&SESSION),"start":floor,"end":payload.len()})).await;
            assert_eq!(checkpoint, json!({"start":floor,"end":payload.len()}));
            let requested = device.call("session.trim", json!({"sessionRef":hex(&SESSION),"floor":floor})).await;
            assert_eq!(requested["requestedFloor"], floor);
            device.fold(&worker, &jwt).await;
            device.trim(floor).await;
            let head = tokio::task::block_in_place(|| device.signed_head(&worker, account));
            let signed_stream = head.body.streams.iter().find(|stream| stream.label == "reserved:mc").unwrap();
            assert_eq!(signed_stream.floor, floor as u64);
            let below = rpc_error(&mut device.stream, device.stream_route, 101, "session.read", json!({"sessionRef":hex(&SESSION),"fromOffset":floor-1,"limit":1})).await;
            assert_eq!(below["code"], "below_floor");
            assert_eq!(below["detail"]["floor"], floor);
            let summary = device.call("session.digest", json!({"sessionRef":hex(&SESSION)})).await;
            assert_eq!(summary["end"], payload.len());
            assert_eq!(summary["floor"], floor);
            let chaining = fixed_hex::<32>(summary["midstate"]["chaining"].as_str().unwrap());
            let tail = decode_hex(summary["midstate"]["tail"].as_str().unwrap());
            let mut verifier = RunningSha256::from_parts(chaining, &tail, floor as u64).expect("digest midstate must resume at the committed floor");
            let mut from = floor;
            while from < payload.len() {
                let reply = rpc(&mut device.stream, device.stream_route, 104, "session.read", json!({"sessionRef":hex(&SESSION),"fromOffset":from,"limit":777777})).await;
                let chunk = read_bytes(&reply);
                assert!(!chunk.is_empty(), "retained digest read must make progress");
                from += chunk.len();
                verifier.update(&chunk);
            }
            assert_eq!(summary["digest"], hex(&verifier.finish()), "digest midstate verifies the retained suffix without a cut");
            use sha2::{Digest, Sha256};
            assert_eq!(summary["digest"], hex(&Sha256::digest(&payload)));
            let cut = [0xa2; 16];
            device.cut_rpc(102, "cut.seal", json!({"cutId":hex(&cut),"items":[cut_item(SESSION,"reserved:mc",&payload)]})).await;
            device.wait_cut(cut, "state", "published").await;
            let mut suffix = Vec::new();
            let mut digest = None;
            while floor + suffix.len() < payload.len() {
                let reply = device.door_rpc(false, 103, "session.read", json!({"sessionRef":hex(&SESSION),"fromOffset":floor+suffix.len(),"limit":777777,"cutId":hex(&cut)})).await;
                let result = &reply["result"];
                assert_eq!(result["floor"], floor);
                assert_eq!(result["streamEnd"], payload.len());
                assert_eq!(result["midstate"], summary["midstate"]);
                if digest.is_none() {
                    let chaining = fixed_hex::<32>(result["midstate"]["chaining"].as_str().unwrap());
                    let tail = decode_hex(result["midstate"]["tail"].as_str().unwrap());
                    assert_eq!(chaining, signed_stream.sha_chaining);
                    assert_eq!(tail, signed_stream.sha_tail);
                    digest = Some(RunningSha256::from_parts(chaining, &tail, floor as u64).unwrap());
                }
                let chunk = read_bytes(&reply);
                assert!(!chunk.is_empty(), "floor read must make progress");
                digest.as_mut().unwrap().update(&chunk);
                suffix.extend(chunk);
                use sha2::{Digest, Sha256};
                assert_eq!(result["digest"], hex(&Sha256::digest(&payload)));
            }
            assert_eq!(suffix, payload[floor..], "reading from the committed floor returns exact bytes");
            assert_eq!(digest.unwrap().finish().as_slice(), Sha256::digest(&payload).as_slice(), "midstate plus floor suffix reconstructs the cut digest");
        });
}

fn decode_hex(encoded: &str) -> Vec<u8> {
    (0..encoded.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&encoded[at..at + 2], 16).unwrap())
        .collect()
}

#[test]
fn session_trim_prunes_local_wal_and_index_only_below_floor_real_worker() {
    if support::run_as_ckdev_test() {
        return;
    }
    let _kdf = support::kdf();
    let _serial = serial();
    let Some(worker) = retention_worker(3) else {
        return;
    };
    let account = [0xf2; 16];
    let jwt = worker
        .client_for_account(account)
        .unwrap()
        .account_jwt()
        .to_owned();
    tokio::runtime::Builder::new_multi_thread().enable_all().worker_threads(2).build().unwrap().block_on(async {
        let mut device = RetentionDevice::enroll(&worker, &jwt).await;
        let floor = 4 * 1_048_576;
        let payload = packed_fixture_bytes(8 * 1_048_576, 71);
        use sha2::{Digest, Sha256};
        let prefix_digest = hex(&Sha256::digest(&payload[..floor]));
        device.admit(0, &payload).await;
        device.cover(payload.len()).await;
        let db = rusqlite::Connection::open(device.daemon.temp_dir.join("data/cortexkit/engram/store.db")).unwrap();
        let count = |sql: &str| -> u64 {
            db.query_row(sql, rusqlite::params![SESSION.as_slice(), floor as u64], |r| r.get(0)).unwrap()
        };
        assert!(count("SELECT count(*) FROM session_record_index WHERE session_ref=?1 AND end_offset<=?2") > 0, "prune fixture must start with below-floor index rows");
        device.call("session.checkpoint", json!({"sessionRef":hex(&SESSION),"start":floor,"end":payload.len()})).await;
        device.call("session.trim", json!({"sessionRef":hex(&SESSION),"floor":floor})).await;
        device.fold(&worker, &jwt).await;
        device.trim(floor).await;
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(180);
        loop {
            let below = count("SELECT count(*) FROM session_record_index WHERE session_ref=?1 AND end_offset<=?2");
            if below == 0 { break; }
            assert!(tokio::time::Instant::now() < deadline, "settled and attested floor must prune local index rows: {below} remain");
            device.cover(payload.len()).await;
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        let head = tokio::task::block_in_place(|| device.signed_head(&worker, account));
        assert_eq!(head.body.streams[0].floor, floor as u64);
        assert!(count("SELECT count(*) FROM session_record_index WHERE session_ref=?1 AND start_offset>=?2") > 0, "index rows at and above the floor remain");
        let summary = device.call("session.digest", json!({"sessionRef":hex(&SESSION),"end":floor})).await;
        assert_eq!(summary["end"], floor);
        assert_eq!(summary["floor"], floor);
        assert_eq!(summary["digest"], prefix_digest, "the signed floor preserves the full-prefix digest after its index rows are pruned");
        let cutoff = head.body.history.retention_floor;
        assert!(cutoff > 1, "prune fixture must advance the WAL sequence floor");
        let below_wal: u64 = db.query_row("SELECT count(*) FROM session_wal_records WHERE session_ref=?1 AND seq<?2", rusqlite::params![SESSION.as_slice(), cutoff], |r| r.get(0)).unwrap();
        assert_eq!(below_wal, 0, "below-floor WAL rows are gone");
        let kept_wal: u64 = db.query_row("SELECT count(*) FROM session_wal_records WHERE session_ref=?1 AND seq>=?2", rusqlite::params![SESSION.as_slice(), cutoff], |r| r.get(0)).unwrap();
        assert!(kept_wal > 0, "WAL rows at and above the sequence floor remain");
        let client = tokio::task::block_in_place(|| device.client(&worker, account));
        let status = tokio::task::block_in_place(|| client.post_v2(account,"session",&json!({"operation":"lease_read","session_ref":SESSION}),V2Credential::WorkerToken).unwrap().json().unwrap());
        let completed: u64 = db.query_row("SELECT completed_token_seq FROM writer_fold_watermarks WHERE session_ref=?1", rusqlite::params![SESSION.as_slice()], |r| r.get(0)).unwrap();
        assert!(status["lastSettledTokenSeq"].as_u64().unwrap() >= completed, "prune follows cloud settlement");
    });
}

#[test]
fn session_trim_plane_two_refuses_without_cloud_changes_real_worker() {
    if support::run_as_ckdev_test() {
        return;
    }
    let _kdf = support::kdf();
    let _serial = serial();
    let Some(worker) = retention_worker(2) else {
        return;
    };
    let account = [0xf3; 16];
    let jwt = worker
        .client_for_account(account)
        .unwrap()
        .account_jwt()
        .to_owned();
    tokio::runtime::Builder::new_multi_thread().enable_all().worker_threads(2).build().unwrap().block_on(async {
        let mut device = RetentionDevice::enroll(&worker, &jwt).await;
        device.admit(0, &[0x71;128]).await;
        device.cover(128).await;
        device.fold(&worker, &jwt).await;
        let client = tokio::task::block_in_place(|| device.client(&worker, account));
        let snapshot = || {
            let state = cloud_state(&worker, account);
            let status = client.post_v2(account,"session",&json!({"operation":"lease_read","session_ref":SESSION}),V2Credential::WorkerToken).unwrap().json().unwrap();
            json!({"used":state["used_bytes"],"objects":state["object_states"],"pending":state["pending_deletion"],"head":status["currentObjectId"],"seq":status["tokenSeq"]})
        };
        let before = tokio::task::block_in_place(snapshot);
        for (method, params) in [
            ("session.checkpoint",json!({"sessionRef":hex(&SESSION),"start":64,"end":128})),
            ("session.trim",json!({"sessionRef":hex(&SESSION),"floor":64})),
        ] {
            let error = rpc_error(&mut device.stream, device.stream_route, 110, method, params).await;
            assert_eq!(error["code"], "plane_version_unsupported", "plane two must refuse {method} before changing retention state");
        }
        assert_eq!(tokio::task::block_in_place(snapshot), before, "plane refusals must not change the cloud");
        let db = rusqlite::Connection::open(device.daemon.temp_dir.join("data/cortexkit/engram/store.db")).unwrap();
        for table in ["session_checkpoints", "session_trim_requests"] {
            let n: u64 = db.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0)).unwrap();
            assert_eq!(n, 0, "plane refusals must not write {table}");
        }
    });
}

#[test]
fn session_trim_cut_reservation_blocks_until_release_real_worker() {
    if support::run_as_ckdev_test() {
        return;
    }
    let _kdf = support::kdf();
    let _serial = serial();
    let Some(worker) = retention_worker(3) else {
        return;
    };
    let account = [0xf4; 16];
    let jwt = worker
        .client_for_account(account)
        .unwrap()
        .account_jwt()
        .to_owned();
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap()
        .block_on(async {
            let mut device = RetentionDevice::enroll_at(&worker, &proxy.url(), &jwt).await;
            let payload = packed_fixture_bytes(8 * 1_048_576, 72);
            let floor = 1_048_576;
            device.admit(0, &payload).await;
            device.cover(payload.len()).await;
            device
                .call(
                    "session.checkpoint",
                    json!({"sessionRef":hex(&SESSION),"start":floor,"end":payload.len()}),
                )
                .await;
            let cut = [0xa3; 16];
            let suffix = format!("/cut/{}", hex(&cut));
            // Keep the manifest unsent so abandoning the move deterministically
            // writes the first receipt. Abort receipts must still reach the Worker.
            proxy.set_fault(Some(Box::new(move |request| {
                (request.method == "PUT"
                    && request.path.ends_with(&suffix)
                    && request.request_body_bytes > ABORT_WIRE_LEN)
                    .then_some(ProxyFault::DropRequest)
            })));
            device
                .cut_rpc(
                    120,
                    "cut.seal",
                    json!({"cutId":hex(&cut),"items":[cut_item(SESSION,"reserved:mc",&payload)]}),
                )
                .await;
            wait_manifest_attempt(&proxy, cut).await;
            let head = tokio::task::block_in_place(|| device.signed_head(&worker, account));
            assert!(
                head.body.reservations.iter().any(|r| r.cut_id == cut),
                "pending cut must reserve the signed session history"
            );
            let refused = rpc_error(
                &mut device.stream,
                device.stream_route,
                121,
                "session.trim",
                json!({"sessionRef":hex(&SESSION),"floor":floor}),
            )
            .await;
            assert_eq!(
                refused["code"], "trim_cut_reserved",
                "reservation blocks trim before release"
            );
            let aborted = device
                .cut_rpc(125, "cut.abort", json!({"cutId":hex(&cut)}))
                .await;
            assert_eq!(aborted["result"]["state"], "aborted");
            proxy.set_fault(None);
            let released = device
                .cut_rpc(122, "cut.release", json!({"cutId":hex(&cut)}))
                .await;
            assert_eq!(released["result"]["outcome"], "aborted");
            assert_eq!(
                released["result"]["reservationDropped"], true,
                "release must fold away the signed reservation"
            );
            let head = tokio::task::block_in_place(|| device.signed_head(&worker, account));
            assert!(head.body.reservations.iter().all(|r| r.cut_id != cut));
            device.trim(floor).await;
            let head = tokio::task::block_in_place(|| device.signed_head(&worker, account));
            assert_eq!(
                head.body.streams[0].floor, floor as u64,
                "trim proceeds after cut release"
            );
        });
}

#[test]
fn session_trim_moved_cut_release_unblocks_receiver_real_worker() {
    if support::run_as_ckdev_test() {
        return;
    }
    let _kdf = support::kdf();
    let _serial = serial();
    let Some(worker) = retention_worker(3) else {
        return;
    };
    let account = [0xf7; 16];
    let jwt = worker
        .client_for_account(account)
        .unwrap()
        .account_jwt()
        .to_owned();
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .worker_threads(2)
        .build()
        .unwrap()
        .block_on(async {
            let mut a = RetentionDevice::enroll(&worker, &jwt).await;
            let payload = packed_fixture_bytes(8 * 1_048_576, 73);
            let floor = 1_048_576;
            a.admit(0, &payload).await;
            a.cover(payload.len()).await;
            a.call(
                "session.checkpoint",
                json!({"sessionRef":hex(&SESSION),"start":floor,"end":payload.len()}),
            )
            .await;
            let cut = [0xa4; 16];
            a.cut_rpc(
                130,
                "cut.seal",
                json!({"cutId":hex(&cut),"items":[cut_item(SESSION,"reserved:mc",&payload)]}),
            )
            .await;
            a.wait_cut(cut, "state", "published").await;
            let refused = rpc_error(
                &mut a.stream,
                a.stream_route,
                131,
                "session.trim",
                json!({"sessionRef":hex(&SESSION),"floor":floor}),
            )
            .await;
            assert_eq!(
                refused["code"], "trim_cut_reserved",
                "reservation blocks trim before release"
            );
            let mut b = RetentionDevice::recover(&worker, &jwt, account, &a.recovery_code).await;
            let _diagnostics = CutModuleDiagnostics(vec![a._module.clone(), b._module.clone()]);
            b.cut_rpc(138, "cut.read", json!({"cutId":hex(&cut)})).await;
            a.cut_rpc(132, "cut.handoff", json!({"cutId":hex(&cut)}))
                .await;
            a.wait_cut(cut, "handoff", "released").await;
            b.cut_rpc(133, "cut.takeover", json!({"cutId":hex(&cut)}))
                .await;
            b.wait_cut(cut, "takeover", "taken").await;
            b.cover(payload.len()).await;
            b.call(
                "session.checkpoint",
                json!({"sessionRef":hex(&SESSION),"start":floor,"end":payload.len()}),
            )
            .await;
            let refused = rpc_error(
                &mut b.stream,
                b.stream_route,
                135,
                "session.trim",
                json!({"sessionRef":hex(&SESSION),"floor":floor}),
            )
            .await;
            assert_eq!(
                refused["code"], "trim_cut_reserved",
                "the receiver inherits the signed reservation"
            );
            let release = b
                .cut_rpc(136, "cut.release", json!({"cutId":hex(&cut)}))
                .await;
            assert_eq!(release["result"]["outcome"], "published");
            assert_eq!(
                release["result"]["reservationDropped"], true,
                "receiver release folds away the reservation"
            );
            b.trim(floor).await;
            let head = tokio::task::block_in_place(|| b.signed_head(&worker, account));
            assert!(head.body.reservations.iter().all(|r| r.cut_id != cut));
            assert_eq!(head.body.streams[0].floor, floor as u64);
            let refused = rpc_error(
                &mut a.stream,
                a.stream_route,
                137,
                "session.trim",
                json!({"sessionRef":hex(&SESSION),"floor":floor}),
            )
            .await;
            assert_eq!(
                refused["code"], "container_handed_off",
                "the source may not trim after handing off its container"
            );
            let refused = rpc_error(
                &mut a.stream,
                a.stream_route,
                139,
                "session.admit",
                json!({"sessionRef":hex(&SESSION),"fromOffset":payload.len(),"bytes":"ff"}),
            )
            .await;
            assert_eq!(
                refused["code"], "container_handed_off",
                "the source may not append after handing off its container"
            );
        });
}
