use ed25519_dalek::{Signer, SigningKey};
use engram_core::control::{record_hash, record_to_bytes, sign_record, RecordBody};
use engram_core::jwt::{b64url_encode, ENGRAM_ENABLE_AUD, ENGRAM_ENABLE_PURPOSE};
use engram_worker_harness::{hex, RuntimeAvailability, V2Credential, WorkerHarness};
use reqwest::blocking::{RequestBuilder, Response};
use serde_json::{json, Value};

#[path = "backup_enable/quota.rs"]
mod quota;
#[path = "backup_enable/report.rs"]
mod report;
#[path = "backup_enable/wrappers.rs"]
mod wrappers;

const HEADER: &str = "x-engram-enable-attestation";
const MIN_QUOTA: u64 = 1_000_000_000;
const MAX_QUOTA: u64 = 50_000_000_000;

fn runtime() -> Option<WorkerHarness> {
    match engram_worker_harness::runtime_availability() {
        RuntimeAvailability::Available(path) => Some(WorkerHarness::start(path, &[]).unwrap()),
        RuntimeAvailability::Missing(reason) => {
            assert!(
                !engram_worker_harness::worker_runtime_required(),
                "{reason}"
            );
            eprintln!("SKIP backup enable Worker: {reason}");
            None
        }
    }
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

struct Setup {
    account: [u8; 16],
    signer: SigningKey,
    device: [u8; 16],
    locator: [u8; 32],
    wrapper: Vec<u8>,
    head: [u8; 32],
    wire: Vec<u8>,
}

impl Setup {
    fn new(account: [u8; 16], marker: u8) -> Self {
        let signer = SigningKey::from_bytes(&[marker; 32]);
        let device = engram_core::cloud::sync::device_pseudonym(&signer.verifying_key().to_bytes());
        let locator = [marker; 32];
        let mut wrapper = vec![marker; 96];
        wrapper[..4].copy_from_slice(b"ENGW");
        let record = sign_record(
            [0; 32],
            0,
            &signer,
            RecordBody::Genesis {
                account_id: account,
                keyset_id: [marker; 16],
                device_pseudonym: device,
                recovery_authority_pubkey: SigningKey::from_bytes(&[2; 32])
                    .verifying_key()
                    .to_bytes(),
                bmk_commitment: [3; 32],
                wrapper_locator: locator,
                ts: 1,
            },
        );
        Self {
            account,
            signer,
            device,
            locator,
            wrapper,
            head: record_hash(&record),
            wire: record_to_bytes(&record),
        }
    }

    fn permission(&self, issued: u64, nonce: &str) -> String {
        // The harness publishes the public half of this fixed test key as one of
        // the account service's signing keys, so the Worker accepts the token.
        let key = SigningKey::from_bytes(&[0xA5; 32]);
        let header = br#"{"alg":"EdDSA","kid":"engram-real-worker-e2e"}"#;
        let account = engram_core::ulid::encode(self.account);
        let claims = json!({
            "iss": "https://account.cortexkit.io", "aud": ENGRAM_ENABLE_AUD,
            "purpose": ENGRAM_ENABLE_PURPOSE, "sub": account, "account_id": account,
            "iat": issued, "exp": issued + 300, "jti": nonce,
            "wrapper_locator": b64url_encode(&self.locator),
            "wrapper_ct_hash": b64url_encode(blake3::hash(&self.wrapper).as_bytes()),
            "genesis_hash": b64url_encode(&self.head),
        });
        let input = format!(
            "{}.{}",
            b64url_encode(header),
            b64url_encode(claims.to_string().as_bytes())
        );
        format!(
            "{input}.{}",
            b64url_encode(&key.sign(input.as_bytes()).to_bytes())
        )
    }

    fn path(&self) -> String {
        format!("/a/{}/lifecycle", hex(&self.account))
    }

    fn genesis(&self, quota: u64) -> Value {
        json!({"operation": "genesis_create", "account_generation": 1, "quota_bytes": quota,
               "device": self.device, "control_head": self.head, "control_record": self.wire})
    }

    fn put(&self, worker: &WorkerHarness) -> RequestBuilder {
        http().put(format!(
            "{}/wrapper/{}",
            worker.base_url(),
            hex(&self.locator)
        ))
    }

    fn post(&self, worker: &WorkerHarness, quota: u64) -> RequestBuilder {
        http()
            .post(format!("{}{}", worker.base_url(), self.path()))
            .header("content-type", "application/json")
            .body(self.genesis(quota).to_string())
    }
}

fn http() -> reqwest::blocking::Client {
    engram_worker_harness::local_http_client()
        .no_proxy()
        .build()
        .unwrap()
}

fn sent(request: RequestBuilder, attestation: &str) -> Response {
    request.header(HEADER, attestation).send().unwrap()
}

fn check(response: Response, expected: u16, expected_body: Option<&str>) {
    let status = response.status().as_u16();
    let body = response.text().unwrap();
    assert_eq!(status, expected, "{body}");
    if let Some(expected_body) = expected_body {
        let code = serde_json::from_str::<Value>(&body)
            .ok()
            .and_then(|value| value["code"].as_str().map(str::to_owned));
        assert_eq!(code.as_deref().unwrap_or(&body), expected_body);
    }
}

#[test]
fn attestation_only_uploads_and_acknowledges_lost_replies() {
    let Some(worker) = runtime() else { return };
    let setup = Setup::new([0xab; 16], 0x41);
    let att = setup.permission(now_secs(), "original");
    let fresh = setup.permission(now_secs(), "fresh");
    drop(sent(setup.put(&worker).body(setup.wrapper.clone()), &att));
    for token in [&att, &fresh] {
        check(
            sent(setup.put(&worker).body(setup.wrapper.clone()), token),
            200,
            Some("exists"),
        );
    }
    drop(sent(setup.post(&worker, MAX_QUOTA), &att));
    for token in [&att, &fresh] {
        check(
            sent(setup.post(&worker, MAX_QUOTA), token),
            200,
            Some(r#"{"applied":true}"#),
        );
    }
    let mut client = worker.client_for_account(setup.account).unwrap();
    client
        .mint_worker_token(setup.account, &setup.signer, setup.head, 1)
        .unwrap();
    let raise = sign_record(
        setup.head,
        1,
        &setup.signer,
        RecordBody::Lifecycle(engram_core::control::LifecycleAct::QuotaRaise {
            quota_bytes: MAX_QUOTA + 1,
        }),
    );
    let response = client
        .post_v2(
            setup.account,
            "lifecycle",
            &json!({"operation":"signed_act", "record":record_to_bytes(&raise)}),
            V2Credential::WorkerToken,
        )
        .unwrap();
    assert_eq!(response.status, 200, "{}", response.text());
    check(
        sent(setup.post(&worker, MAX_QUOTA), &fresh),
        200,
        Some(r#"{"applied":true}"#),
    );
    check(
        sent(setup.put(&worker).body(setup.wrapper.clone()), &att),
        403,
        Some("wrapper_signature_required"),
    );
    let other = Setup::new(setup.account, 0x42);
    check(
        sent(
            other.post(&worker, MIN_QUOTA),
            &other.permission(now_secs(), "different"),
        ),
        409,
        Some("genesis_exists"),
    );
}

#[test]
fn attestation_only_refuses_unbound_uploads_and_bad_limits() {
    let Some(worker) = runtime() else { return };
    let setup = Setup::new([0xac; 16], 0x43);
    let att = setup.permission(now_secs(), "valid");
    let wrong = Setup::new([0xad; 16], 0x44);
    check(sent(wrong.post(&worker, MIN_QUOTA), &att), 401, None);
    let expired = setup.permission(now_secs() - 301, "expired");
    check(
        sent(setup.put(&worker).body(setup.wrapper.clone()), &expired),
        401,
        None,
    );
    check(sent(setup.post(&worker, MIN_QUOTA), &expired), 401, None);
    check(setup.post(&worker, MIN_QUOTA).send().unwrap(), 401, None);
    check(
        setup
            .put(&worker)
            .body(setup.wrapper.clone())
            .send()
            .unwrap(),
        401,
        None,
    );
    check(
        sent(setup.post(&worker, MIN_QUOTA), "not.a.permission"),
        401,
        None,
    );
    let mut changed = setup.wrapper.clone();
    changed[4] ^= 1;
    check(sent(setup.put(&worker).body(changed), &att), 403, None);
    check(
        sent(wrong.put(&worker).body(setup.wrapper.clone()), &att),
        403,
        None,
    );
    let other = Setup::new(setup.account, 0x45);
    check(
        sent(other.post(&worker, MIN_QUOTA), &att),
        403,
        Some("engram_enable_attestation_binding_mismatch"),
    );
    check(
        sent(setup.put(&worker).body(setup.wrapper.clone()), &att),
        200,
        Some("stored"),
    );
    for limit in [MIN_QUOTA - 1, MAX_QUOTA + 1, u64::MAX] {
        check(
            sent(setup.post(&worker, limit), &att),
            400,
            Some("quota_out_of_range"),
        );
    }
    check(
        sent(setup.post(&worker, MIN_QUOTA), &att),
        200,
        Some(r#"{"applied":true}"#),
    );
}

#[test]
fn attestation_only_is_denied_on_every_other_edge_route_and_lifecycle_operation() {
    let Some(worker) = runtime() else { return };
    let setup = Setup::new([0xae; 16], 0x46);
    let att = setup.permission(now_secs(), "restricted");
    let a = format!("/a/{}", hex(&setup.account));
    let index = format!("{a}/session-index/{}/{}", "01".repeat(16), "02".repeat(16));
    let object = format!("/o/{}", "03".repeat(32));
    let wrapper = format!("/wrapper/{}", hex(&setup.locator));
    let routes = [
        ("GET", "/health".into()),
        ("GET", "/.well-known/jwks.json".into()),
        ("GET", object.clone()),
        ("PUT", object),
        ("GET", wrapper.clone()),
        ("POST", wrapper),
        ("GET", format!("{a}/state")),
        ("GET", format!("{a}/roster")),
        ("GET", format!("{a}/chain")),
        ("GET", format!("{a}/generations")),
        ("GET", format!("{a}/sync-challenge")),
        ("POST", format!("{a}/roster")),
        ("POST", format!("{a}/recovery")),
        ("POST", format!("{a}/publish")),
        ("POST", format!("{a}/restore")),
        ("POST", format!("{a}/session")),
        ("POST", format!("{a}/sync")),
        ("POST", format!("{a}/test-retain-row")),
        ("POST", format!("{a}/test-usage")),
        ("POST", format!("{a}/test-v3")),
        ("POST", format!("{a}/auth")),
        ("PUT", format!("{a}/device-name")),
        ("DELETE", format!("{a}/purge")),
        ("POST", format!("{index}/declare")),
        ("POST", format!("{index}/chunk")),
        ("POST", format!("{index}/finalize")),
        ("GET", setup.path()),
        ("GET", "/not-an-edge-route".into()),
    ];
    const FORBIDDEN: &str = "engram_enable_attestation_forbidden";
    for (method, path) in routes {
        let response = sent(
            http().request(
                method.parse().unwrap(),
                format!("{}{path}", worker.base_url()),
            ),
            &att,
        );
        assert_eq!(response.status(), 403, "{method} {path}");
        check(response, 403, Some(FORBIDDEN));
    }
    for operation in [
        "signed_act",
        "quota_set",
        "purge_request",
        "retention_policy_set",
        "release_entry_floor",
        "release_entry_floors",
        "delete_generations",
        "reclaim_unknown",
        "reseed",
        "reseed_confirm",
        "reseed_override",
        "quota_lower",
        "future_operation",
    ] {
        let request = http()
            .post(format!("{}{}", worker.base_url(), setup.path()))
            .header("content-type", "application/json")
            .body(json!({"operation": operation}).to_string());
        check(sent(request, &att), 403, Some(FORBIDDEN));
    }
    check(
        sent(
            setup.post(&worker, MIN_QUOTA).bearer_auth("invalid-bearer"),
            &att,
        ),
        401,
        None,
    );
}

fn control(worker: &WorkerHarness, account: [u8; 16], body: Value) -> Value {
    let response = worker
        .client_for_account(account)
        .unwrap()
        .post_v2(
            account,
            "test-usage?quiet=1",
            &body,
            V2Credential::AccountJwt,
        )
        .unwrap();
    assert_eq!(response.status, 200, "{}", response.text());
    response.json().unwrap()
}

#[test]
fn attestation_only_does_not_resume_enrollment_during_purge() {
    let Some(worker) = runtime() else { return };
    let setup = Setup::new([0xaf; 16], 0x47);
    let att = setup.permission(now_secs(), "before-purge");
    check(
        sent(setup.put(&worker).body(setup.wrapper.clone()), &att),
        200,
        Some("stored"),
    );
    check(sent(setup.post(&worker, MIN_QUOTA), &att), 200, None);
    let mut client = worker.client_for_account(setup.account).unwrap();
    client
        .mint_worker_token(setup.account, &setup.signer, setup.head, 1)
        .unwrap();
    let purge = sign_record(
        setup.head,
        1,
        &setup.signer,
        RecordBody::Lifecycle(engram_core::control::LifecycleAct::PurgeRequest),
    );
    let response = client
        .post_v2(
            setup.account,
            "lifecycle",
            &json!({"operation":"signed_act", "record":record_to_bytes(&purge)}),
            V2Credential::WorkerToken,
        )
        .unwrap();
    assert_eq!(response.status, 200, "{}", response.text());
    check(
        sent(setup.put(&worker).body(setup.wrapper.clone()), &att),
        409,
        Some("purge_in_progress"),
    );
    check(
        sent(setup.post(&worker, MIN_QUOTA), &att),
        409,
        Some("purge_in_progress"),
    );
}

/// Holds a request at `stage`, after the edge admitted it, until its permission
/// ends, and expects the account object to refuse it then.
fn expires_at(worker: &WorkerHarness, setup: &Setup, stage: &str, request: RequestBuilder) {
    let pause = |armed| {
        let mut body = json!({"op":"purge_pause", "stage":stage});
        if let Some(armed) = armed {
            body["armed"] = Value::Bool(armed);
        }
        control(worker, setup.account, body)["entered"] == true
    };
    pause(Some(true));
    let issued = now_secs() - 294;
    let att = setup.permission(issued, stage);
    std::thread::scope(|scope| {
        let request = scope.spawn(move || sent(request, &att));
        while !pause(None) {
            assert!(now_secs() < issued + 300, "request never reached {stage}");
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        while now_secs() < issued + 300 {
            std::thread::sleep(std::time::Duration::from_millis(25));
        }
        pause(Some(false));
        check(
            request.join().unwrap(),
            401,
            Some("engram_enable_attestation_expired"),
        );
    });
}

#[test]
fn a_permission_that_ends_after_the_edge_check_stores_nothing() {
    let Some(worker) = runtime() else { return };
    let setup = Setup::new([0xb0; 16], 0x48);
    let copy = || setup.put(&worker).body(setup.wrapper.clone());
    expires_at(&worker, &setup, "wrapper_commit", copy());
    // The refused copy left no ownership, so the same one is stored anew.
    let fresh = setup.permission(now_secs(), "still-live");
    check(sent(copy(), &fresh), 200, Some("stored"));

    // A computer that finds itself not enrolled after the end of its permission
    // starts over with new keys. A first record that landed later would lock it out.
    let genesis = setup.post(&worker, 1_000_000_000);
    expires_at(&worker, &setup, "genesis_commit", genesis);
    // Another first record is admitted only while none is stored.
    let other = Setup::new([0xb0; 16], 0x49);
    let permission = other.permission(now_secs(), "started-over");
    let copy = other.put(&worker).body(other.wrapper.clone());
    check(sent(copy, &permission), 200, Some("stored"));
    let genesis = other.post(&worker, 1_000_000_000);
    check(sent(genesis, &permission), 200, None);
}

/// Without the vault's yes, a sign-in alone begins no backup, also if a release
/// lost the setting that asks for it.
#[test]
fn a_missing_setting_leaves_the_attestation_on() {
    let Some(mut worker) = runtime() else { return };
    std::fs::write(worker.persist_dir().join("attestation-setting-missing"), []).unwrap();
    worker.restart().unwrap();
    let setup = Setup::new([0xb7; 16], 0x4c);
    let jwt = worker
        .client_for_account(setup.account)
        .unwrap()
        .account_jwt()
        .to_owned();
    let copy = setup.put(&worker).body(setup.wrapper.clone());
    let refused = copy.bearer_auth(&jwt).send().unwrap();
    assert!(!refused.status().is_success(), "{}", refused.status());
    check(
        setup
            .post(&worker, MIN_QUOTA)
            .bearer_auth(&jwt)
            .send()
            .unwrap(),
        403,
        Some("engram_enable_attestation_required"),
    );
    let att = setup.permission(now_secs(), "with-attestation");
    check(
        sent(setup.put(&worker).body(setup.wrapper.clone()), &att),
        200,
        None,
    );
    check(
        sent(setup.post(&worker, MIN_QUOTA), &att),
        200,
        Some(r#"{"applied":true}"#),
    );
}
