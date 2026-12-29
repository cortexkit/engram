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

/// Recovery codes and sealed join answers keep their original response bytes
/// on the wire, then the framed body is wiped. Plain replies are not wiped.
#[tokio::test]
async fn a_reply_with_a_recovery_code_is_wiped_after_it_is_written() {
    let code = "qrst-uvwx-yz23-4567";
    let blob = "fixture-sealed-join-answer";
    let (tx, mut rx) = tokio::sync::mpsc::channel(4);
    let mut writer = tokio::io::BufWriter::new(Vec::new());
    for (corr, result, wipe) in [
        (41, json!({"recoveryCode": code, "keyEpoch": 2}), true),
        (42, json!({"approveBlob": blob, "approved": true}), true),
        (43, json!({"keyEpoch": 2}), false),
    ] {
        let expected = serde_json::to_vec(&json!({"result":result})).unwrap();
        send_route_result(&tx, PROTOCOL_VERSION, 9, 1, corr, Ok(result))
            .await
            .unwrap();
        let mut frame = rx.recv().await.unwrap();
        assert_eq!(
            (frame.header.ty, frame.header.corr),
            (FrameType::Response, corr)
        );
        assert_eq!(frame.body, expected);
        crate::write_one(&mut writer, &mut frame).await.unwrap();
        assert_eq!(frame.body.is_empty(), wipe, "reply {corr}");
    }
    tokio::io::AsyncWriteExt::flush(&mut writer).await.unwrap();
    let written = String::from_utf8_lossy(writer.get_ref());
    assert!(written.contains(code), "the recovery code was not sent");
    assert!(
        written.contains(blob),
        "the sealed join answer was not sent"
    );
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
        false,
    )
    .await
    .unwrap();
    assert!(state.enrollment().unwrap().genesis_recovery_confirmed);
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}
