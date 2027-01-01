//! Restore-preview contract against the actual edge, account object and R2.

use ed25519_dalek::{Signer, SigningKey};
use engram_core::control::{record_hash, record_to_bytes, sign_record, LifecycleAct, RecordBody};
use engram_core::envelope::{self, Encoding, ObjectContext, ObjectType};
use engram_core::{jwt, restore_preview as preview, ulid};
use engram_worker_harness::{self as runtime, hex, V2Credential, WorkerClient, WorkerHarness};
use reqwest::blocking::{RequestBuilder, Response};
use serde_json::{json, Value};

const ID: [u8; 16] = [0x61; 16];
const DEVICE: [u8; 16] = [0x62; 16];
const JTI: [u8; 16] = [0x63; 16];
const ROOT: [u8; 16] = [0x64; 16];
const LOCATOR: [u8; 32] = [0x65; 32];
const CLOCK: &str = "x-engram-test-now-ms";

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

fn start(enabled: bool, strict: bool, erase: bool) -> Option<WorkerHarness> {
    start_with_objects(enabled, strict, erase, &[])
}

fn start_with_objects(
    enabled: bool,
    strict: bool,
    erase: bool,
    objects: &[runtime::R2Fixture],
) -> Option<WorkerHarness> {
    let mut harness = WorkerHarness::start(runtime::runtime_or_skip()?, objects).unwrap();
    for (condition, marker) in [
        (enabled, "restore-preview-enabled"),
        (strict, "restore-token-required"),
        (erase, "account-erase-test"),
        (erase, "account-erase-enabled"),
    ] {
        if condition {
            mark(&harness, marker);
        }
    }
    if enabled || strict || erase {
        harness.restart().unwrap();
    }
    Some(harness)
}

fn mark(harness: &WorkerHarness, marker: &str) {
    std::fs::write(harness.persist_dir().join(marker), []).unwrap();
}

fn recovery_key() -> SigningKey {
    SigningKey::from_bytes(&[0x41; 32])
}

struct Account {
    client: WorkerClient,
    roster_key: SigningKey,
    roster_device: [u8; 16],
    head: [u8; 32],
}

fn enroll(harness: &WorkerHarness) -> Account {
    let roster_key = SigningKey::from_bytes(&[0x42; 32]);
    let roster_device =
        engram_core::cloud::sync::device_pseudonym(&roster_key.verifying_key().to_bytes());
    let record = sign_record(
        [0; 32],
        0,
        &roster_key,
        RecordBody::Genesis {
            account_id: ID,
            keyset_id: [0x45; 16],
            device_pseudonym: roster_device,
            recovery_authority_pubkey: recovery_key().verifying_key().to_bytes(),
            bmk_commitment: [0x46; 32],
            wrapper_locator: LOCATOR,
            ts: 1,
        },
    );
    let head = record_hash(&record);
    let mut client = harness.client_for_account(ID).unwrap();
    let reply = client.post_v2(ID, "lifecycle", &json!({
        "operation":"genesis_create", "account_generation":1, "quota_bytes":1000000,
        "device":roster_device, "control_head":head, "control_record":record_to_bytes(&record),
    }), V2Credential::AccountJwt).unwrap();
    assert_eq!(reply.status, 200, "{}", reply.text());
    client.mint_worker_token(ID, &roster_key, head, 1).unwrap();
    Account {
        client,
        roster_key,
        roster_device,
        head,
    }
}

fn url(harness: &WorkerHarness, path: &str) -> String {
    format!("{}/a/{}/{path}", harness.base_url(), hex(&ID))
}

fn http() -> reqwest::blocking::Client {
    runtime::local_http_client()
        .timeout(std::time::Duration::from_secs(30))
        .build()
        .unwrap()
}

fn sign_token(typ: &str, claims: Value) -> String {
    // The local harness serves this synthetic account signing key via JWKS.
    let key = SigningKey::from_bytes(&[0xa5; 32]);
    let header = json!({"alg":"EdDSA","kid":"engram-real-worker-e2e","typ":typ});
    let wire = |value: Value| jwt::b64url_encode(value.to_string().as_bytes());
    let message = format!("{}.{}", wire(header), wire(claims));
    format!(
        "{message}.{}",
        jwt::b64url_encode(&key.sign(message.as_bytes()).to_bytes())
    )
}

fn claims(device: [u8; 16], now: u64) -> Value {
    json!({
        "account": ulid::encode(ID), "device":ulid::encode(device), "jti":ulid::encode(JTI),
        "aud": "cortexkit-engram:restore", "iat": now / 1000, "exp": now / 1000 + 900,
    })
}

fn token(now: u64) -> String {
    sign_token("ck-worker+jwt", claims(DEVICE, now))
}

fn proof(
    request: RequestBuilder,
    signer: &SigningKey,
    head: [u8; 32],
    jti: [u8; 16],
) -> RequestBuilder {
    let signature = signer.sign(&preview::signing_message(ID, head, jti));
    request
        .header(preview::HEAD_HEADER, hex(&head))
        .header(preview::SIGNATURE_HEADER, hex(&signature.to_bytes()))
}

fn check(response: Response, status: u16) -> Response {
    let actual = response.status().as_u16();
    if actual != status {
        panic!(
            "{}: expected {status}, got {actual}: {}",
            response.url().clone(),
            response.text().unwrap()
        );
    }
    response
}

fn private(response: &Response) {
    assert_eq!(response.headers().get("cache-control").unwrap(), "no-store");
}

fn response_json(response: Response) -> Value {
    serde_json::from_slice(&response.bytes().unwrap()).unwrap()
}

trait JsonBody {
    fn with_json(self, body: &Value) -> Self;
}

impl JsonBody for RequestBuilder {
    fn with_json(self, body: &Value) -> Self {
        self.header("content-type", "application/json")
            .body(body.to_string())
    }
}

fn refusal(request: RequestBuilder, status: u16, code: &str) -> Value {
    let response = check(request.send().unwrap(), status);
    private(&response);
    let body = response_json(response);
    assert_eq!(body["code"], code);
    body
}

fn list(h: &WorkerHarness, head: [u8; 32], now: u64) -> RequestBuilder {
    proof(
        http()
            .get(url(h, "restore-preview/backups"))
            .bearer_auth(token(now))
            .header(CLOCK, now),
        &recovery_key(),
        head,
        JTI,
    )
}

#[test]
fn restore_preview_switched_off_answers_before_authentication() {
    let Some(h) = start(false, false, false) else {
        return;
    };
    let unknown = check(http().get(url(&h, "unknown")).send().unwrap(), 404)
        .text()
        .unwrap();
    let now = now_ms();
    for request in [
        http()
            .get(url(&h, "restore-preview/backups"))
            .bearer_auth("broken"),
        http().get(url(&h, "restore-preview/object/not-a-hex-id")),
        http().get(url(&h, "chain")).bearer_auth(token(now)),
        http().post(url(&h, "recovery")).bearer_auth(token(now)),
        http()
            .get(format!("{}/wrapper/{}", h.base_url(), hex(&LOCATOR)))
            .bearer_auth(token(now)),
    ] {
        let response = check(request.send().unwrap(), 404);
        private(&response);
        assert_eq!(response.text().unwrap(), unknown);
    }
}

#[test]
fn restore_preview_credential_method_account_and_header_boundary() {
    let Some(h) = start(true, true, false) else {
        return;
    };
    let account = enroll(&h);
    let now = now_ms();
    let get = || {
        http()
            .get(url(&h, "restore-preview/backups"))
            .header(CLOCK, now)
    };
    let attestation = sign_token(
        "JWT",
        json!({
            "iss":"https://account.cortexkit.io", "aud":"cortexkit-account:engram-enable", "sub":hex(&ID),
            "iat":now / 1000, "exp":now / 1000 + 30, "purpose":"engram-enable",
            "wrapper_locator":jwt::b64url_encode(&LOCATOR), "wrapper_ct_hash":jwt::b64url_encode(&[0;32]),
            "genesis_hash":jwt::b64url_encode(&[0;32]),
        }),
    );
    for request in [
        get().bearer_auth(account.client.account_jwt()),
        get().bearer_auth(account.client.worker_token().unwrap()),
        get().header("x-engram-enable-attestation", &attestation),
        get()
            .bearer_auth(token(now))
            .header("x-engram-enable-attestation", attestation),
        get().header(
            "x-engram-internal-restore-token",
            format!(
                "{}:{}:{}:{}",
                hex(&ID),
                hex(&DEVICE),
                hex(&JTI),
                now / 1000 + 900
            ),
        ),
    ] {
        refusal(
            proof(request, &recovery_key(), account.head, JTI),
            401,
            "invalid_restore_token",
        );
    }
    let mut wrong_account = claims(DEVICE, now);
    wrong_account["account"] = json!(ulid::encode([0x99; 16]));
    refusal(
        proof(
            get().bearer_auth(sign_token("ck-worker+jwt", wrong_account)),
            &recovery_key(),
            account.head,
            JTI,
        ),
        403,
        "restore_account_mismatch",
    );
    let mut list_aud = claims(DEVICE, now);
    list_aud["aud"] = json!(["cortexkit-engram:restore"]);
    for invalid in [
        sign_token("ck-worker+jwt", list_aud),
        sign_token("JWT", claims(DEVICE, now)),
        token(now - 900_000),
    ] {
        refusal(
            proof(
                get().bearer_auth(invalid),
                &recovery_key(),
                account.head,
                JTI,
            ),
            401,
            "invalid_restore_token",
        );
    }
    check(list(&h, account.head, now).send().unwrap(), 200);

    let r = token(now);
    let valid_hex = hex(&ROOT);
    let registration = format!("session-index/{valid_hex}/{valid_hex}/finalize");
    let deny = |request: RequestBuilder| {
        let response = check(request.bearer_auth(&r).send().unwrap(), 403);
        assert_eq!(response_json(response)["code"], "restore_token_forbidden");
    };
    for path in [
        "health".into(),
        ".well-known/jwks.json".into(),
        format!("o/{valid_hex}"),
    ] {
        deny(http().get(format!("{}/{path}", h.base_url())));
    }
    for path in [
        "state",
        "roster",
        "generations",
        "sync-challenge",
        "restore-preview/authorize-object",
        "restore-preview/chain",
    ] {
        deny(http().get(url(&h, path)));
    }
    for path in [
        "lifecycle",
        "chain",
        "roster",
        "publish",
        "restore",
        "session",
        "sync",
        "auth",
        "test-usage",
        "test-retain-row",
        "test-v3",
        "restore-preview/backups",
        &registration,
    ] {
        deny(http().post(url(&h, path)));
    }
    deny(http().put(format!("{}/o/{valid_hex}", h.base_url())));
    deny(http().put(format!("{}/wrapper/{}", h.base_url(), hex(&LOCATOR))));
    deny(http().put(url(&h, "device-name")));
    deny(http().delete(url(&h, "purge")));
    check(
        http()
            .head(url(&h, "restore-preview/backups"))
            .bearer_auth(r)
            .send()
            .unwrap(),
        403,
    );
}

fn chain(h: &WorkerHarness, now: u64) -> RequestBuilder {
    chain_with(h, now, token(now))
}

fn chain_with(h: &WorkerHarness, now: u64, bearer: String) -> RequestBuilder {
    http()
        .get(url(h, "chain"))
        .bearer_auth(bearer)
        .header(CLOCK, now)
}

#[test]
fn restore_preview_chain_reads_the_same_history_without_recovery_proof() {
    let Some(h) = start(true, false, false) else {
        return;
    };
    let now = now_ms();
    refusal(chain(&h, now), 404, "no_backup");
    let account = enroll(&h);
    let legacy = check(
        http()
            .get(url(&h, "chain"))
            .bearer_auth(account.client.account_jwt())
            .send()
            .unwrap(),
        200,
    );
    let read = check(chain(&h, now).send().unwrap(), 200);
    private(&read);
    assert_eq!(read.bytes().unwrap(), legacy.bytes().unwrap());
    refusal(
        chain_with(&h, now, token(now - 900_000)),
        401,
        "invalid_restore_token",
    );
    let mut claims = claims(DEVICE, now);
    claims["account"] = json!(ulid::encode([0x99; 16]));
    refusal(
        chain_with(&h, now, sign_token("ck-worker+jwt", claims)),
        403,
        "restore_account_mismatch",
    );
}

fn object_fixture(id: [u8; 16], object_type: ObjectType) -> runtime::R2Fixture {
    stored_object(id, object_type, b"encrypted sample")
}

fn stored_object(id: [u8; 16], object_type: ObjectType, contents: &[u8]) -> runtime::R2Fixture {
    let bytes = envelope::seal(
        &[7; 32],
        &ObjectContext {
            account_id: ID,
            keyset_id: [0x45; 16],
            key_epoch: 0,
            object_type,
            object_id: id,
            encoding: Encoding::Raw,
        },
        &[8; 24],
        contents,
    )
    .unwrap();
    runtime::R2Fixture {
        key: format!("{}/{}", hex(&ID), hex(&id)),
        bytes,
    }
}

fn object(h: &WorkerHarness, id: [u8; 16], head: [u8; 32], now: u64) -> RequestBuilder {
    proof(
        http()
            .get(url(h, &format!("restore-preview/object/{}", hex(&id))))
            .bearer_auth(token(now))
            .header(CLOCK, now),
        &recovery_key(),
        head,
        JTI,
    )
}

#[test]
fn restore_preview_object_reads_metadata_and_small_payloads_without_ranges_or_pins() {
    let types = [
        ObjectType::Manifest,
        ObjectType::IndexPiece,
        ObjectType::Slab,
        ObjectType::Chunk,
        ObjectType::PageMap,
        ObjectType::HeaderArchive,
    ];
    let ids = [ROOT, [1; 16], [2; 16], [3; 16], [4; 16], [5; 16]];
    let header_len = engram_core::fmt::OBJECT_HEADER_LEN;
    let mut fixtures: Vec<_> = ids
        .into_iter()
        .zip(types)
        .map(|(id, kind)| {
            if matches!(kind, ObjectType::Slab | ObjectType::Chunk) {
                let fixture = stored_object(id, kind, &[0; 8_100]);
                assert_eq!(fixture.bytes.len(), header_len + 8_192);
                fixture
            } else {
                object_fixture(id, kind)
            }
        })
        .collect();
    // A header that names an allowed type, before more or fewer bytes than it says.
    let (longer, shorter) = ([6; 16], [7; 16]);
    fixtures.extend([longer, shorter].map(|id| object_fixture(id, ObjectType::Manifest)));
    let last = fixtures.len() - 1;
    fixtures[last - 1].bytes.push(0);
    fixtures[last].bytes.pop();
    let oversized = [[8; 16], [9; 16]];
    for (id, kind) in oversized
        .into_iter()
        .zip([ObjectType::Slab, ObjectType::Chunk])
    {
        let mut fixture = stored_object(id, kind, &[0; 8_100]);
        // The edge checks the clear header and stored length, not decryption.
        fixture.bytes[header_len - 8..header_len].copy_from_slice(&8_193u64.to_le_bytes());
        fixture.bytes.push(0);
        fixtures.push(fixture);
    }
    let Some(h) = start_with_objects(true, false, false, &fixtures) else {
        return;
    };
    let account = enroll(&h);
    let now = now_ms();
    for (id, fixture) in ids.into_iter().zip(&fixtures).take(4) {
        let response = check(
            object(&h, id, account.head, now)
                .header("range", "bytes=0-9")
                .header("x-engram-restore-pin", hex(&ROOT))
                .send()
                .unwrap(),
            200,
        );
        private(&response);
        assert!(response.headers().get("content-range").is_none());
        assert!(response
            .headers()
            .get("x-engram-test-meter-scheduled")
            .is_none());
        assert_eq!(
            response
                .headers()
                .get("x-engram-test-edge-r2-class-b")
                .unwrap(),
            "1"
        );
        assert_eq!(response.bytes().unwrap().as_ref(), fixture.bytes);
    }
    let missing = check(object(&h, [0; 16], account.head, now).send().unwrap(), 404)
        .bytes()
        .unwrap();
    assert_eq!(missing.as_ref(), br#"{"code":"not_found"}"#);
    for (id, kind) in ids.into_iter().zip(types).skip(4) {
        let response = check(object(&h, id, account.head, now).send().unwrap(), 404);
        private(&response);
        assert_eq!(response.bytes().unwrap(), missing, "{kind:?}");
    }
    for id in [longer, shorter].into_iter().chain(oversized) {
        let response = check(object(&h, id, account.head, now).send().unwrap(), 404);
        assert_eq!(response.bytes().unwrap(), missing);
    }
}

#[test]
fn restore_preview_proof_is_for_current_key_head_and_this_jti() {
    let Some(h) = start(true, false, false) else {
        return;
    };
    let account = enroll(&h);
    let now = now_ms();
    let next_recovery = SigningKey::from_bytes(&[0x51; 32]);
    let next_locator = [0x52; 32];
    let mut wire = vec![0x53; 96];
    wire[..4].copy_from_slice(b"ENGW");
    let uploaded = account
        .client
        .put_device_wrapper(ID, &account.roster_key, &next_locator, &wire, 1)
        .unwrap();
    assert_eq!(uploaded.status, 200, "{}", uploaded.text());
    let rotated = sign_record(
        account.head,
        1,
        &account.roster_key,
        RecordBody::KeyRotate {
            new_key_epoch: 1,
            new_wrapper_locator: next_locator,
            new_wrapper_ct_hash: *blake3::hash(&wire).as_bytes(),
            new_recovery_authority_pubkey: next_recovery.verifying_key().to_bytes(),
            bmk_commitment: [0x54; 32],
            ts: 2,
        },
    );
    let head = record_hash(&rotated);
    let reply = account
        .client
        .post_v2(
            ID,
            "roster",
            &json!({
                "operation":"control_head_cas", "expected_head":account.head, "new_head":head,
                "seq":1, "record":record_to_bytes(&rotated), "devices":[account.roster_device],
            }),
            V2Credential::WorkerToken,
        )
        .unwrap();
    assert_eq!(reply.status, 200, "{}", reply.text());
    let get = || {
        http()
            .get(url(&h, "restore-preview/backups"))
            .bearer_auth(token(now))
            .header(CLOCK, now)
    };
    refusal(
        proof(get(), &recovery_key(), head, JTI),
        403,
        "restore_proof_invalid",
    );
    refusal(
        proof(get(), &next_recovery, account.head, JTI),
        409,
        "control_head_mismatch",
    );
    refusal(
        proof(get(), &next_recovery, head, [0x15; 16]),
        403,
        "restore_proof_invalid",
    );
    check(proof(get(), &next_recovery, head, JTI).send().unwrap(), 200);
}

#[test]
fn restore_preview_failed_device_does_not_spend_another_devices_budget() {
    let Some(h) = start(true, false, false) else {
        return;
    };
    let account = enroll(&h);
    let client = http();
    let now = now_ms();
    let get = |device| {
        client
            .get(url(&h, "restore-preview/backups"))
            .bearer_auth(sign_token("ck-worker+jwt", claims(device, now)))
            .header(CLOCK, now)
            .header("cf-connecting-ip", "192.0.2.22")
    };
    for _ in 0..300 {
        refusal(
            proof(get(DEVICE), &recovery_key(), account.head, [8; 16]),
            403,
            "restore_proof_invalid",
        );
    }
    assert_eq!(
        refusal(
            proof(get(DEVICE), &recovery_key(), account.head, JTI),
            429,
            "restore_rate_limited"
        )["retry_after_ms"],
        60_000 - now % 60_000
    );
    check(
        proof(get([0x71; 16]), &recovery_key(), account.head, JTI)
            .send()
            .unwrap(),
        200,
    );
}

#[test]
fn restore_preview_pages_newest_restorable_backups_and_sealed_names() {
    let Some(mut h) = start(true, false, false) else {
        return;
    };
    let account = enroll(&h);
    let now = now_ms();
    h.with_worker_stopped(|dir| {
        let (db, _) = runtime::open_account_do(dir, ID)?;
        db.execute_batch(&format!(
            "CREATE TABLE IF NOT EXISTS v3_device_names (device BLOB PRIMARY KEY,epoch INTEGER NOT NULL,sealed BLOB NOT NULL,updated_at INTEGER NOT NULL);
             INSERT INTO v3_device_names VALUES(x'{device}',2,x'abcdef',{now});
             INSERT OR IGNORE INTO v3_floors(device) VALUES(x'{device}');
             WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<101)
             INSERT INTO v3_generations(device,rank,manifest_id,published_at,head_hash,state,quarantined_at,object_count,payload,size_bytes)
             SELECT x'{device}',i,x'{manifest}',{now},x'{commit}',i%2,{now},8,x'',4096 FROM n;
             INSERT INTO v3_generations(device,rank,manifest_id,published_at,head_hash,state,quarantined_at,object_count,payload)
             VALUES(x'{device}',102,x'{manifest}',{now},x'{commit}',2,NULL,0,x''),
             (x'{device}',103,x'{manifest}',{now},x'{commit}',3,NULL,0,x''),
             (x'{device}',104,x'{manifest}',{now},x'{commit}',1,0,0,x''),
              (x'{device}',105,x'{manifest}',0,NULL,0,NULL,0,x'');
              UPDATE v3_generations SET manifest_id=x'{older}' WHERE rank=1;",
             device=hex(&account.roster_device), manifest=hex(&ROOT), commit=hex(&[0xaa;32]), older=hex(&[0x91;16]),
        )).map_err(|error| error.to_string())
    }).unwrap();
    let response = check(list(&h, account.head, now).send().unwrap(), 200);
    private(&response);
    let computers = response_json(response);
    assert_eq!(computers["backups"].as_array().unwrap().len(), 1);
    assert_eq!(computers["backups"][0]["rank"], 101);
    assert_eq!(computers["next_cursor"], Value::Null);
    let device = hex(&account.roster_device);
    let first = response_json(check(
        list(&h, account.head, now)
            .query(&[("device", &device)])
            .send()
            .unwrap(),
        200,
    ));
    let page = first["backups"].as_array().unwrap();
    assert_eq!(
        page.iter()
            .map(|row| row["rank"].as_u64().unwrap())
            .collect::<Vec<_>>(),
        (6..=101).rev().collect::<Vec<_>>()
    );
    assert_eq!(page[0]["commit_hash"], hex(&[0xaa; 32]));
    assert_eq!(page[0]["state"], "quarantined");
    assert_eq!(page[0]["restorable_until"], now + 172_800_000);
    assert_eq!(page[1]["state"], "retained");
    assert!(page[1].get("restorable_until").is_none());
    assert_eq!(page[1]["size_bytes"], 4096);
    assert_eq!(
        first["device_names"],
        json!([{"device": hex(&account.roster_device), "epoch":2, "sealed":"abcdef"}])
    );
    assert_eq!(first["has_two_control_slots"], true);
    let cursor = first["next_cursor"].as_str().unwrap();
    let second = response_json(check(
        list(&h, account.head, now)
            .query(&[("device", device.as_str()), ("cursor", cursor)])
            .send()
            .unwrap(),
        200,
    ));
    assert_eq!(second["backups"].as_array().unwrap().len(), 5);
    assert_eq!(second["backups"][4]["rank"], 1);
    assert_eq!(second["next_cursor"], Value::Null);
    let older = hex(&[0x91; 16]);
    let hash = hex(&[0xaa; 32]);
    let exact = || {
        list(&h, account.head, now).query(&[
            ("device", &device),
            ("manifest_id", &older),
            ("commit_hash", &hash),
        ])
    };
    refusal(exact().query(&[("cursor", cursor)]), 400, "invalid_cursor");
    let scanning = response_json(check(exact().send().unwrap(), 200));
    assert_eq!(scanning["backups"], json!([]));
    let matching = response_json(check(
        exact()
            .query(&[("cursor", scanning["next_cursor"].as_str().unwrap())])
            .send()
            .unwrap(),
        200,
    ));
    assert_eq!(matching["backups"], json!([second["backups"][4]]));
    assert_eq!(matching["next_cursor"], Value::Null);
}

fn lifecycle(account: &Account, act: LifecycleAct) -> [u8; 32] {
    let record = sign_record(
        account.head,
        1,
        &account.roster_key,
        RecordBody::Lifecycle(act),
    );
    let response = account
        .client
        .post_v2(
            ID,
            "lifecycle",
            &json!({"operation":"signed_act","record":record_to_bytes(&record)}),
            V2Credential::AccountJwt,
        )
        .unwrap();
    assert_eq!(response.status, 200, "{}", response.text());
    record_hash(&record)
}

#[test]
fn restore_preview_objects_recheck_erase_order_purge_and_wipe_between_reads() {
    for stop in [
        None,
        Some(LifecycleAct::PurgeRequest),
        Some(LifecycleAct::BackupWipe),
    ] {
        let fixtures = [object_fixture(ROOT, ObjectType::Manifest)];
        let Some(h) = start_with_objects(true, false, stop.is_none(), &fixtures) else {
            return;
        };
        let account = enroll(&h);
        let pause = account
            .client
            .post_v2(
                ID,
                "test-v3",
                &json!({"operation":"manual_alarms","paused":true}),
                V2Credential::AccountJwt,
            )
            .unwrap();
        assert_eq!(pause.status, 200, "{}", pause.text());
        let now = now_ms();
        check(object(&h, ROOT, account.head, now).send().unwrap(), 200);
        check(list(&h, account.head, now).send().unwrap(), 200);
        check(chain(&h, now).send().unwrap(), 200);
        let (head, code) = if let Some(act) = stop {
            // Sign the new head: a mere stale-head refusal doesn't prove the
            // object path asked about purge and wipe.
            (lifecycle(&account, act), "restore_unavailable")
        } else {
            check(http().post(format!("{}/__account-erase-test/erase", h.base_url())).with_json(&json!({
                "account_id":ulid::encode(ID), "deletion_id":ulid::encode([0x71;16]), "started_at_ms":now,
            })).send().unwrap(), 200);
            (account.head, "account_deleted")
        };
        refusal(object(&h, ROOT, head, now), 403, code);
        refusal(list(&h, head, now), 403, code);
        refusal(chain(&h, now), 403, code);
    }
}

fn reset(account: &Account) -> Value {
    let recovery = recovery_key();
    let recovered = SigningKey::from_bytes(&[0x72; 32]);
    let record = sign_record(
        account.head,
        1,
        &recovery,
        RecordBody::RecoveryReset {
            new_device_pubkey: recovered.verifying_key().to_bytes(),
            device_pseudonym: [0x73; 16],
            recovery_authority_pubkey: recovery.verifying_key().to_bytes(),
            wrapper_epoch: 0,
            ts: 2,
        },
    );
    json!({"record":record_to_bytes(&record)})
}

fn stub(account: &Account, op: &str, data: Value) -> Value {
    let mut body = data;
    body["account"] = json!(ulid::encode(ID));
    let response = account
        .client
        .post_v2(
            ID,
            "test-usage",
            &json!({"op":"stub","path":format!("/__stub/{op}"),"body":body}),
            V2Credential::AccountJwt,
        )
        .unwrap();
    assert_eq!(response.status, 200, "{}", response.text());
    response.json().unwrap()
}

fn get_head(account: &Account) -> String {
    let response = account.client.state(ID).unwrap();
    assert_eq!(response.status, 200, "{}", response.text());
    response.json().unwrap()["control_head"]
        .as_str()
        .unwrap()
        .to_owned()
}

#[test]
fn restore_preview_client_internal_marker_is_stripped_on_legacy_recovery() {
    let Some(h) = start(true, false, false) else {
        return;
    };
    let account = enroll(&h);
    let now = now_ms();
    let forged = format!(
        "{}:{}:{}:{}",
        hex(&ID),
        hex(&DEVICE),
        hex(&JTI),
        now / 1000 + 900
    );
    let response = check(
        http()
            .post(url(&h, "recovery"))
            .bearer_auth(account.client.account_jwt())
            .header("x-engram-internal-restore-token", forged)
            .header("x-engram-internal-restore-source", "192.0.2.72")
            .with_json(&reset(&account))
            .send()
            .unwrap(),
        200,
    );
    private(&response);
    assert_eq!(response_json(response), json!({"applied":true}));
    assert_eq!(
        stub(&account, "received", json!({}))["computerChecks"],
        json!([])
    );
}

#[test]
fn restore_preview_computer_counts_is_fail_closed_and_legacy_switch_cannot_be_forged() {
    let fixture = runtime::R2Fixture {
        key: format!("{}/wrapper/{}", hex(&ID), hex(&LOCATOR)),
        bytes: b"sealed copy".to_vec(),
    };
    let Some(mut h) = start_with_objects(true, true, false, &[fixture]) else {
        return;
    };
    let account = enroll(&h);
    let now = now_ms();
    let wrapper = format!("{}/wrapper/{}", h.base_url(), hex(&LOCATOR));
    let reset = reset(&account);
    let base = url(&h, "recovery");
    let recover = || {
        http()
            .post(&base)
            .bearer_auth(token(now))
            .header(CLOCK, now)
            .with_json(&reset)
    };
    let forged = format!(
        "{}:{}:{}:{}",
        hex(&ID),
        hex(&DEVICE),
        hex(&JTI),
        now / 1000 + 900
    );
    refusal(
        http()
            .post(&base)
            .bearer_auth(account.client.account_jwt())
            .header("x-engram-internal-restore-token", &forged)
            .with_json(&reset),
        403,
        "restore_token_required",
    );
    refusal(
        http()
            .get(&wrapper)
            .bearer_auth(account.client.account_jwt())
            .header("x-engram-internal-restore-token", forged),
        403,
        "restore_token_required",
    );
    let copy = check(
        http()
            .get(wrapper)
            .bearer_auth(token(now))
            .header(CLOCK, now)
            .send()
            .unwrap(),
        200,
    );
    private(&copy);
    assert_eq!(copy.text().unwrap(), "sealed copy");
    check(
        http()
            .get(url(&h, "chain"))
            .bearer_auth(account.client.account_jwt())
            .send()
            .unwrap(),
        200,
    );

    let device_ulid = ulid::encode(DEVICE);
    let removed = (403, "recovery_key_not_current");
    let deleting = (403, "account_deletion_pending");
    let unknown = (503, "account_service_unavailable");
    for (index, (rule, (status, code))) in [
        (
            json!({"reply":{"ok":false,"status":400,"code":"bad_request"}}),
            unknown,
        ),
        (
            json!({"reply":{"ok":true,"counts":false,"deletion_asked":false}}),
            removed,
        ),
        (
            json!({"reply":{"ok":true,"counts":true,"deletion_asked":true}}),
            deleting,
        ),
        (json!({"reply":{"ok":true,"counts":true}}), unknown),
        (
            json!({"reply":{"ok":true,"counts":"true","deletion_asked":false}}),
            unknown,
        ),
        (json!({"reply":null}), unknown),
        (json!({"throw":true}), unknown),
        (
            json!({"delay":6000,"reply":{"ok":true,"counts":true,"deletion_asked":false}}),
            unknown,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let mut rule = rule;
        rule["keyId"] = json!(device_ulid);
        stub(&account, "rules", json!({"computerCounts":rule}));
        refusal(recover(), status, code);
        assert_eq!(get_head(&account), hex(&account.head));
        let received = stub(&account, "received", json!({}));
        assert_eq!(
            received["computerChecks"],
            json!(vec![device_ulid.clone(); index + 1])
        );
    }

    mark(&h, "usage-ingest-without-computer-counts");
    h.restart().unwrap();
    refusal(recover(), 503, "account_service_unavailable");
    assert_eq!(get_head(&account), hex(&account.head));
    std::fs::remove_file(h.persist_dir().join("usage-ingest-without-computer-counts")).unwrap();
    h.restart().unwrap();
    stub(
        &account,
        "rules",
        json!({"computerCounts":{"keyId":device_ulid,"reply":{"ok":true,"counts":true,"deletion_asked":false}}}),
    );
    let response = check(recover().send().unwrap(), 200);
    private(&response);
    assert_eq!(response_json(response), json!({"applied":true}));
    assert_ne!(get_head(&account), hex(&account.head));
    assert_eq!(
        stub(&account, "received", json!({}))["computerChecks"],
        json!([device_ulid])
    );
}

#[test]
fn restore_preview_recovery_refuses_an_account_that_ends_while_the_service_answers() {
    for purge in [true, false] {
        let Some(h) = start(true, false, !purge) else {
            return;
        };
        let account = enroll(&h);
        let now = now_ms();
        // A purge moves the head as well, so the code shows which check refused.
        let code = if purge {
            "restore_unavailable"
        } else {
            "account_deleted"
        };
        let pending = http()
            .post(url(&h, "recovery"))
            .bearer_auth(token(now))
            .header(CLOCK, now)
            .with_json(&reset(&account));
        let key_id = ulid::encode(DEVICE);
        stub(
            &account,
            "rules",
            json!({"computerCounts":{"keyId":key_id,"delay":1500,"reply":{"ok":true,"counts":true,"deletion_asked":false}}}),
        );
        let request = std::thread::spawn(move || refusal(pending, 403, code));
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while stub(&account, "received", json!({}))["computerChecks"] != json!([key_id]) {
            assert!(std::time::Instant::now() < deadline, "RPC was not called");
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        if purge {
            lifecycle(&account, LifecycleAct::PurgeRequest);
        } else {
            check(
                http()
                    .post(format!("{}/__account-erase-test/erase", h.base_url()))
                    .with_json(&json!({
                        "account_id":ulid::encode(ID),
                        "deletion_id":ulid::encode([0x72; 16]),
                        "started_at_ms":now,
                    }))
                    .send()
                    .unwrap(),
                200,
            );
        }
        request.join().unwrap();
    }
}

#[test]
fn restore_preview_recovery_rechecks_head_after_account_service_answer() {
    let Some(h) = start(true, false, false) else {
        return;
    };
    let account = enroll(&h);
    let now = now_ms();
    let pending = http()
        .post(url(&h, "recovery"))
        .bearer_auth(token(now))
        .header(CLOCK, now)
        .with_json(&reset(&account));
    let key_id = ulid::encode(DEVICE);
    stub(
        &account,
        "rules",
        json!({"computerCounts":{"keyId":key_id,"delay":1500,"reply":{"ok":true,"counts":true,"deletion_asked":false}}}),
    );
    let request = std::thread::spawn(move || refusal(pending, 409, "control_head_mismatch"));
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while stub(&account, "received", json!({}))["computerChecks"] != json!([key_id]) {
        assert!(std::time::Instant::now() < deadline, "RPC was not called");
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let head = lifecycle(
        &account,
        LifecycleAct::RetentionPolicySet {
            keep_generations: 3,
            keep_days: None,
        },
    );
    request.join().unwrap();
    assert_eq!(get_head(&account), hex(&head));
}
