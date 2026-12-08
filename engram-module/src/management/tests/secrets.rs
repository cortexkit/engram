use crate::*;

/// The recovery code arrives in a management request body. Decoding wipes the
/// body and keeps the code only in zeroizing storage; the handler still reads
/// it from params while it runs, and params no longer hold it afterwards.
#[test]
fn a_recovery_request_keeps_its_code_only_in_zeroizing_storage() {
    let code = "abcd-efgh-ijkl-mnop";
    for (method, params) in [
        (
            RECOVER_OP,
            json!({"accountId": "11".repeat(16), "recoveryCode": code}),
        ),
        (RECOVERY_CONFIRM_OP, json!({"code": code})),
        (
            RECOVERY_CONFIRM_OP,
            json!({"code": code, "recoveryCode": code}),
        ),
    ] {
        let mut body = serde_json::to_vec(&json!({"method": method, "params": params})).unwrap();
        let (mut request, mut secrets) = crate::management::decode_request(&mut body).unwrap();
        assert!(body.is_empty(), "{method}: the raw body was not wiped");
        assert!(
            !request.params.to_string().contains(code),
            "{method}: params still hold the code: {}",
            request.params
        );
        let seen = secrets.lend(&mut request.params, |params| {
            params["code"]
                .as_str()
                .or_else(|| params["recoveryCode"].as_str())
                .map(str::to_owned)
        });
        assert_eq!(
            seen.as_deref(),
            Some(code),
            "{method}: the handler saw no code"
        );
        assert!(
            !request.params.to_string().contains(code),
            "{method}: lending left the code in params"
        );
    }

    let mut other = serde_json::to_vec(&json!({"method": BACKUP_STATUS_OP, "params": {
        "recoveryCode": "not a secret here"
    }}))
    .unwrap();
    let (request, _) = crate::management::decode_request(&mut other).unwrap();
    assert!(!other.is_empty());
    assert_eq!(request.params["recoveryCode"], "not a secret here");
}

#[test]
fn a_recovery_request_keeps_its_derived_key_and_jwt_out_of_params_and_debug() {
    let derived_key = "k".repeat(43);
    let jwt = "secret-account-jwt";
    let mut body = serde_json::to_vec(&json!({"method": RECOVER_OP, "params": {
        "derivedKey": derived_key, "accountJwt": jwt,
    }}))
    .unwrap();
    let (mut request, mut secrets) = crate::management::decode_request(&mut body).unwrap();
    assert!(body.is_empty());
    for (field, secret) in [("derivedKey", derived_key.as_str()), ("accountJwt", jwt)] {
        assert!(request.params[field].is_null());
        assert!(!format!("{request:?}").contains(secret));
    }
    secrets.lend(&mut request.params, |params| {
        assert_eq!(params["derivedKey"], derived_key);
        assert_eq!(params["accountJwt"], jwt);
    });
    assert!(request.params["derivedKey"].is_null());
    assert!(request.params["accountJwt"].is_null());
}

/// A reply that returns a recovery code is written straight to the
/// connection and its framed body is wiped once written; other replies are
/// written as before.
#[tokio::test]
async fn a_reply_with_a_recovery_code_is_wiped_after_it_is_written() {
    let code = "qrst-uvwx-yz23-4567";
    let (tx, mut rx) = tokio::sync::mpsc::channel(4);
    for (corr, result) in [
        (41, json!({"recoveryCode": code, "keyEpoch": 2})),
        (42, json!({"keyEpoch": 2})),
    ] {
        send_route_result(&tx, PROTOCOL_VERSION, 9, 1, corr, Ok(result))
            .await
            .unwrap();
    }
    let mut secret = rx.recv().await.unwrap();
    let mut plain = rx.recv().await.unwrap();
    let mut writer = tokio::io::BufWriter::new(Vec::new());
    crate::write_one(&mut writer, &mut secret).await.unwrap();
    crate::write_one(&mut writer, &mut plain).await.unwrap();
    tokio::io::AsyncWriteExt::flush(&mut writer).await.unwrap();
    let written = String::from_utf8_lossy(writer.get_ref()).into_owned();
    assert!(written.contains(code), "the reply was not sent");
    assert!(
        secret.body.is_empty(),
        "the code reply's body was not wiped"
    );
    assert!(!plain.body.is_empty(), "an ordinary reply was wiped");
}

/// The code taken out of a decoded `recovery_confirm` is lent back to the
/// approval check and the handler, so the confirmation still succeeds.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_decoded_recovery_confirmation_still_reaches_its_handler() {
    let _kdf = crate::test_support::kdf();
    let (path, state) = crate::test_support::ceremony_test_state();
    let enrolled = state.enroll_legacy(&json!({"localOnly": true})).unwrap();
    let state = Arc::new(state);
    let mut body = serde_json::to_vec(&json!({"method": RECOVERY_CONFIRM_OP, "params": {
        "recoveryCode": enrolled["recoveryCode"]
    }}))
    .unwrap();
    let (mut request, mut secrets) = crate::management::decode_request(&mut body).unwrap();
    let approval = secrets
        .lend(&mut request.params, |params| {
            crate::approval::prepare_call(&state, RECOVERY_CONFIRM_OP, params)
        })
        .unwrap();
    crate::management::run_management_op(
        Arc::clone(&state),
        request.method,
        request.params,
        approval,
        secrets,
    )
    .await
    .unwrap();
    assert!(state.enrollment().unwrap().genesis_recovery_confirmed);
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}
