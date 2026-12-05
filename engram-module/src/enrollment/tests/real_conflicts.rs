use super::wrapper_signed::enrolled_worker;
use crate::test_support::{ceremony_test_state, kdf};
use crate::*;
use engram_worker_harness::proxy::RecordingProxy;

pub(super) fn append_quota_change(worker_url: &str, ks: &keystore::Keystore) {
    let target = cloud::CloudTarget::new(worker_url.into(), String::new(), None);
    target.ensure_worker_token(ks).unwrap();
    let signer = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed);
    target
        .quota_adjust(ks.account_id, &signer, 2_000_000)
        .unwrap();
}

#[test]
fn displaced_join_approval_can_restart_immediately_real_worker() {
    let _slot = kdf();
    let account = [0xBD; 16];
    let Some((worker, approver_path, approver, _)) = enrolled_worker(account) else {
        return;
    };
    let (joiner_path, joiner) = ceremony_test_state();
    let request = joiner
        .enroll_request(&json!({"accountId": hex16(&account)}))
        .unwrap();
    let challenge_params = json!({"requestBlob": request["requestBlob"]});
    let first = approver.enroll_challenge(&challenge_params).unwrap();

    let proxy = RecordingProxy::start(worker.base_url()).unwrap();
    let worker_url = worker.base_url();
    let original = approver.enrollment().unwrap();
    let mut raced = false;
    proxy.set_refusal(Some(Box::new(move |r| {
        if !raced && r.method == "POST" && r.path.ends_with("/roster") {
            raced = true;
            append_quota_change(&worker_url, &original);
        }
        false
    })));
    let error = approver.enroll_approve(&json!({"confirm": true, "challengeId": first["challengeId"], "workerUrl": proxy.url()})).unwrap_err();
    assert!(
        proxy
            .take_requests()
            .iter()
            .any(|r| r.method == "POST" && r.path.ends_with("/roster")),
        "{error:?}"
    );
    let displaced = decode_fixed_blob(&first, "challengeId").unwrap();
    assert!(
        approver
            .store
            .as_ref()
            .unwrap()
            .enrollment_intent(displaced)
            .unwrap()
            .is_none(),
        "verified displacement must retire the original intent immediately"
    );
    {
        let guard = crate::keystore::ceremony::lock();
        let ceremonies = guard.open(approver.keystore.as_ref().unwrap()).unwrap();
        assert!(
            ceremonies.responder(displaced).is_err(),
            "displaced responder secret remains"
        );
    }
    let fresh = approver.enroll_challenge(&challenge_params).unwrap();
    assert_ne!(
        fresh["challengeId"], first["challengeId"],
        "displaced add must not keep the old challenge"
    );
    let sas = joiner
        .enroll_complete(&json!({"challengeBlob": fresh["challengeBlob"]}))
        .unwrap();
    assert_eq!(sas["sas"], fresh["sas"]);
    let approval = approver.enroll_approve(&json!({"confirm": true, "challengeId": fresh["challengeId"], "workerUrl": worker.base_url()})).unwrap();
    let complete = joiner.enroll_complete(&json!({"challengeBlob": fresh["challengeBlob"], "approveBlob": approval["approveBlob"], "workerUrl": worker.base_url()})).unwrap();
    assert_eq!(complete["enrolled"], true);
    drop((joiner, approver));
    std::fs::remove_dir_all(joiner_path).unwrap();
    std::fs::remove_dir_all(approver_path).unwrap();
}
