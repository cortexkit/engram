//! Session transport recovery against a real local Worker.

use super::*;
use ed25519_dalek::SigningKey;
use engram_worker_harness::{
    proxy::{ProxyFault, RecordingProxy},
    runtime_or_skip, V2Credential, WorkerHarness,
};
use serde_json::{json, Value};
use std::sync::Mutex;
use std::time::Duration;

static SERIAL: Mutex<()> = Mutex::new(());

type Fixture = (
    WorkerHarness,
    RecordingProxy,
    CloudTarget,
    [u8; 16],
    [u8; 16],
);

fn fixture() -> Option<Fixture> {
    let worker = WorkerHarness::start(runtime_or_skip()?, &[]).unwrap();
    let account = [0x81; 16];
    let device = SigningKey::from_bytes(&[0x82; 32]);
    let holder = engram_core::cloud::sync::device_pseudonym(&device.verifying_key().to_bytes());
    let record = engram_core::control::sign_record(
        [0; 32],
        0,
        &device,
        engram_core::control::RecordBody::Genesis {
            account_id: account,
            keyset_id: [0x83; 16],
            device_pseudonym: holder,
            // New-key admission refuses a recovery key that is not a valid
            // Ed25519 point, so the fixture uses a real key's public half.
            recovery_authority_pubkey: SigningKey::from_bytes(&[0x84; 32])
                .verifying_key()
                .to_bytes(),
            bmk_commitment: [0x85; 32],
            wrapper_locator: [0x86; 32],
            ts: 1,
        },
    );
    let head = engram_core::control::record_hash(&record);
    let client = worker.client_for_account(account).unwrap();
    let reply = client
        .post_v2(
            account,
            "lifecycle",
            &json!({
                "operation": "genesis_create", "account_generation": 1,
                "quota_bytes": 1_000_000, "control_head": head,
                "control_record": engram_core::control::record_to_bytes(&record), "device": holder,
            }),
            V2Credential::AccountJwt,
        )
        .unwrap();
    assert_eq!(reply.status, 200, "{}", reply.text());
    // These tests cover per-session leases on the v2 routes until those routes are removed.
    let legacy=client.post_v2(account,"test-v3",&json!({"operation":"sweep_fixture","data":{"action":"sql","sql":"UPDATE v2_registers SET v3_ready=0 WHERE id=1"}}),V2Credential::AccountJwt).unwrap();
    assert_eq!(legacy.status, 200, "{}", legacy.text());
    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let target = CloudTarget::new(proxy.url(), client.account_jwt().to_owned(), None);
    let creds = MintCreds {
        device_seed: [0x82; 32].into(),
        account_id: account,
        control_head: head,
        account_generation: 1,
        device_pseudonym: holder,
    };
    *target.mint_creds.lock().unwrap() = Some(creds.clone());
    target.mint_worker_token_attempts(&creds, false).unwrap();
    assert!(!target.session_is_v3(account).unwrap());
    proxy.take_requests();
    Some((worker, proxy, target, account, holder))
}

fn fault_once(proxy: &RecordingProxy, operation: &'static str, fault: ProxyFault) {
    let mut used = false;
    proxy.set_fault(Some(Box::new(move |request| {
        if !used
            && request
                .json_body
                .as_ref()
                .is_some_and(|body| body["operation"] == operation)
        {
            used = true;
            Some(fault)
        } else {
            None
        }
    })));
}

fn acquire(target: &CloudTarget, account: [u8; 16], holder: [u8; 16]) -> Value {
    // Leave TTL headroom for the immediate renewal/force-acquire fixtures;
    // extending a full-minute lease immediately would exceed the server bound.
    let status = target.session_status(account, [0x93; 16]).unwrap();
    target
        .session_request(
            account,
            &json!({
                "operation": "lease_acquire", "session_ref": vec![0x93u8; 16],
                "acquire_id": vec![0x94u8; 16], "holder": holder,
                "expires_at": status["nowDoMs"].as_u64().unwrap() + 50_000, "force": false,
            }),
        )
        .unwrap()
}

fn renew_body(status: &Value, holder: [u8; 16]) -> Value {
    json!({"operation": "lease_renew", "session_ref": vec![0x93u8; 16],
        "holder": holder, "term": status["term"],
        "expires_at": status["expiryDoMs"].as_u64().unwrap() + 1_000})
}

#[test]
fn lease_adapter_uses_the_mutation_reply_without_redundant_reads() {
    use crate::session::lease_driver::{CloudLeaseTransport, LeaseTransport};
    let _serial = SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some((_worker, proxy, target, account, holder)) = fixture() else {
        return;
    };
    let mut transport = CloudLeaseTransport {
        target,
        account_id: account,
        holder,
        session_ref: [0x93; 16],
    };
    proxy.take_requests();
    let acquired = transport.acquire([0x93; 16], [0x94; 16], false).unwrap();
    let requests = proxy.take_requests();
    assert_eq!(
        requests.len(),
        2,
        "one lifetime read and one mutation suffice"
    );
    transport.renew([0x93; 16], acquired.term).unwrap();
    assert_eq!(proxy.take_requests().len(), 2);
}

#[test]
fn lease_delayed_read_survives_six_seconds_and_dropped_read_retries() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let Some((_worker, proxy, target, account, _holder)) = fixture() else {
        return;
    };
    fault_once(
        &proxy,
        "lease_read",
        ProxyFault::DelayResponse(Duration::from_secs(6)),
    );
    assert!(target.session_status(account, [0x93; 16]).is_ok());
    proxy.take_requests();
    fault_once(&proxy, "lease_read", ProxyFault::DropResponse);
    assert!(target.session_status(account, [0x93; 16]).is_ok());
    assert_eq!(proxy.take_requests().len(), 2);
}

#[test]
fn lease_landed_renew_response_loss_reads_back_without_duplicate() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let Some((_worker, proxy, target, account, holder)) = fixture() else {
        return;
    };
    let status = acquire(&target, account, holder);
    let body = renew_body(&status, holder);
    proxy.take_requests();
    fault_once(&proxy, "lease_renew", ProxyFault::DropResponse);
    let renewed = target.session_request(account, &body).unwrap();
    assert_eq!(renewed["expiryDoMs"], body["expires_at"]);
    assert_eq!(renewed["term"], status["term"]);
    let requests = proxy.take_requests();
    let operations: Vec<_> = requests
        .iter()
        .map(|r| r.json_body.as_ref().unwrap()["operation"].as_str().unwrap())
        .collect();
    assert_eq!(operations, ["lease_read", "lease_renew", "lease_read"]);
}

#[test]
fn lease_unlanded_renew_request_loss_reads_back_then_resends_once() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let Some((_worker, proxy, target, account, holder)) = fixture() else {
        return;
    };
    let status = acquire(&target, account, holder);
    let body = renew_body(&status, holder);
    proxy.take_requests();
    fault_once(&proxy, "lease_renew", ProxyFault::DropRequest);
    let renewed = target.session_request(account, &body).unwrap();
    assert_eq!(renewed["expiryDoMs"], body["expires_at"]);
    let requests = proxy.take_requests();
    let mutations: Vec<_> = requests
        .iter()
        .filter(|r| {
            r.json_body
                .as_ref()
                .is_some_and(|b| b["operation"] == "lease_renew")
        })
        .collect();
    assert_eq!(mutations.len(), 2);
    assert_eq!(mutations[0].fault, Some(ProxyFault::DropRequest));
    assert_eq!(mutations[1].fault, None);
    assert_eq!(mutations[0].json_body, mutations[1].json_body);
    assert_eq!(
        requests[2].json_body.as_ref().unwrap()["operation"],
        "lease_read"
    );
}

#[test]
fn lease_409_is_terminal_even_when_readback_would_match() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let Some((_worker, proxy, target, account, holder)) = fixture() else {
        return;
    };
    let status = acquire(&target, account, holder);
    let mut body = renew_body(&status, holder);
    body["expires_at"] = status["expiryDoMs"].clone();
    proxy.take_requests();
    assert!(
        matches!(target.session_request(account, &body), Err(CloudError::Rejected(409, detail)) if detail.contains("lease_expiry_not_advanced"))
    );
    let requests = proxy.take_requests();
    assert_eq!(
        requests.len(),
        2,
        "no readback or resend after an answered refusal"
    );
}

#[test]
fn lease_readback_does_not_resend_force_acquire_over_a_changed_term() {
    let before = json!({"term": 1, "holder": hex(&[1; 16]), "currentAcquireId": hex(&[2; 16]), "expiryDoMs": 100, "nowDoMs": 1, "unexpired": true});
    let mut after = before.clone();
    after["term"] = json!(2);
    let mut body = json!({"operation": "lease_acquire", "holder": vec![3u8; 16], "acquire_id": vec![4u8; 16], "expires_at": 200, "force": true});
    assert!(lease_mutation_landing(&body, &before, &after).is_err());
    assert!(lease_mutation_landing(&body, &before, &before).is_err());
    body["force"] = json!(false);
    assert_eq!(
        lease_mutation_landing(&body, &before, &before).unwrap(),
        Landing::NotLanded
    );
}

#[test]
fn lease_force_acquire_and_release_response_loss_keep_the_fencing_term() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let Some((_worker, proxy, target, account, holder)) = fixture() else {
        return;
    };
    let status = acquire(&target, account, holder);
    let body = json!({"operation": "lease_acquire", "session_ref": vec![0x93u8; 16],
        "holder": holder, "acquire_id": vec![0x95u8; 16], "force": true,
        "expires_at": status["expiryDoMs"].as_u64().unwrap() + 1_000});
    proxy.take_requests();
    fault_once(&proxy, "lease_acquire", ProxyFault::DropResponse);
    let taken = target.session_request(account, &body).unwrap();
    assert_eq!(
        taken["term"].as_u64(),
        Some(status["term"].as_u64().unwrap() + 1)
    );
    assert_eq!(
        proxy
            .take_requests()
            .iter()
            .filter(|r| r
                .json_body
                .as_ref()
                .is_some_and(|b| b["operation"] == "lease_acquire"))
            .count(),
        1
    );
    let release = json!({"operation": "lease_release", "session_ref": vec![0x93u8; 16], "holder": holder, "term": taken["term"]});
    fault_once(&proxy, "lease_release", ProxyFault::DropResponse);
    let released = target.session_request(account, &release).unwrap();
    assert_eq!(released["term"], taken["term"]);
    assert!(released["holder"].is_null());
    assert_eq!(
        proxy
            .take_requests()
            .iter()
            .filter(|r| r
                .json_body
                .as_ref()
                .is_some_and(|b| b["operation"] == "lease_release"))
            .count(),
        1
    );
}

#[test]
fn lease_unlanded_mutation_stops_after_one_resend() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let Some((_worker, proxy, target, account, holder)) = fixture() else {
        return;
    };
    let status = acquire(&target, account, holder);
    proxy.take_requests();
    proxy.set_fault(Some(Box::new(|r| {
        r.json_body
            .as_ref()
            .filter(|b| b["operation"] == "lease_renew")
            .map(|_| ProxyFault::DropRequest)
    })));
    assert!(target
        .session_request(account, &renew_body(&status, holder))
        .is_err());
    let requests = proxy.take_requests();
    assert_eq!(
        requests
            .iter()
            .filter(|r| r
                .json_body
                .as_ref()
                .is_some_and(|b| b["operation"] == "lease_renew"))
            .count(),
        2
    );
    assert_eq!(
        requests.len(),
        5,
        "each dropped request gets an authoritative readback"
    );
}
