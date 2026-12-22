use crate::*;

#[test]
fn cloud_enrollment_requires_per_call_account_jwt_unless_local_only() {
    let _kdf_slot = crate::test_support::kdf();
    let (path, state) = crate::test_support::ceremony_test_state();
    let config_path = config::default_path().unwrap();
    std::fs::create_dir_all(config_path.parent().unwrap()).unwrap();
    std::fs::write(
        &config_path,
        json!({"workerUrl": "https://worker.example", "jwtPath": config_path.parent()}).to_string(),
    )
    .unwrap();
    settings::config_files(&state.settings, &config_path);
    std::fs::remove_file(config_path).unwrap();
    let error = state
        .enroll(&json!({"localOnly": false, "quotaBytes": 1024}))
        .expect_err("cloud enrollment must require a fresh accountJwt parameter");
    assert_eq!(error.0, "account_jwt_required");
    assert!(state.enrollment().is_none());
    crate::test_support::enroll_local_only(&state);
    assert!(state.enrollment().is_some());
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

/// The enrollment adopts the CortexKit account identity: the JWT sub is
/// the source of the crypto account id, in both prod (ULID) and dev
/// fixture (hex) encodings, and garbage fails closed.
#[test]
fn account_identity_is_adopted_from_jwt_sub() {
    let _kdf_slot = crate::test_support::kdf();
    let payload = |sub: &str| {
        let body = serde_json::json!({ "sub": sub }).to_string();
        format!("h.{}.s", engram_core::jwt::b64url_encode(body.as_bytes()))
    };
    // Prod shape: a production-format ULID decodes to 16 raw bytes
    // and round-trips through the encoder.
    let ulid = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
    let adopted = account_id_from_jwt_sub(&payload(ulid)).unwrap();
    assert_eq!(engram_core::ulid::encode(adopted), ulid);
    // Dev fixture shape: 32-char hex round-trips.
    let adopted = account_id_from_jwt_sub(&payload(&"ab".repeat(16))).unwrap();
    assert_eq!(adopted, [0xAB; 16]);
    // A malformed sub (the account JWT fixture's fake, which is 27
    // chars and contains excluded letters) is refused.
    assert!(account_id_from_jwt_sub(&payload("01SAMPLEACCOUNTID0000000000")).is_err());
    assert!(account_id_from_jwt_sub("not-a-jwt").is_err());
}
const VAULT_RECOVERY_KEY: &[u8] = include_bytes!("recovery-derived-key-v1/success.json");

#[test]
fn legacy_state_local_genesis_keeps_a_recovery_copy_without_confirmation() {
    use crate::enrollment::recovery_seal::with_test_reply;
    use crate::test_support::{ceremony_test_state, kdf};
    use engram_core::wrapper::{
        open_wrapper, parse_wrapper_frame, WRAPPER_FORMAT_V1, WRAPPER_FORMAT_V2,
    };

    let _slot = kdf();
    for (vault_reply, format) in [
        (VAULT_RECOVERY_KEY, WRAPPER_FORMAT_V2),
        (
            include_bytes!("recovery-derived-key-v1/no_recovery_key.json").as_slice(),
            WRAPPER_FORMAT_V1,
        ),
    ] {
        let (path, state) = ceremony_test_state();
        let reply =
            with_test_reply(vault_reply, || state.enroll(&json!({"localOnly": true}))).unwrap();
        assert_eq!(reply["complete"], true);
        assert_eq!(reply["cloud"], "local_only");
        assert!(reply.get("recoveryConfirmationRequired").is_none());
        let ks = state.enrollment().unwrap();
        assert!(!ks.is_cloud_enrollment());
        assert_eq!(
            parse_wrapper_frame(&ks.wrapper_wire).unwrap().format,
            format
        );
        if format == WRAPPER_FORMAT_V1 {
            let code = reply["recoveryCode"].as_str().unwrap();
            assert!(open_wrapper(code, &ks.account_id, &ks.keyset_id, &ks.wrapper_wire).is_ok());
            state.refresh_health_cache();
            assert!(state.health_report().1.contains("Create your recovery key"));
        } else {
            assert!(reply.get("recoveryCode").is_none());
        }
        assert!(state
            .store
            .as_ref()
            .unwrap()
            .pending_recovery_confirm()
            .unwrap()
            .is_none());
        drop(state);
        std::fs::remove_dir_all(path).unwrap();
    }
}

#[test]
fn vault_recovery_seal_cloud_genesis_has_no_code() {
    use crate::enrollment::recovery_seal::with_test_reply;
    use crate::test_support::ceremony_test_state;
    use engram_core::wrapper::{open_wrapper_v2, parse_wrapper_frame, WRAPPER_FORMAT_V2};
    use zeroize::Zeroizing;

    let (path, state) = ceremony_test_state();
    let claims = engram_core::jwt::b64url_encode(br#"{"sub":"11111111111111111111111111111111"}"#);
    let reply = with_test_reply(VAULT_RECOVERY_KEY, || {
        state.enroll(&json!({"accountJwt": format!("h.{claims}.s"), "quotaBytes": 1024}))
    })
    .unwrap();
    assert_eq!(reply["complete"], true);
    assert!(reply.get("recoveryCode").is_none());
    assert!(reply.get("recoveryConfirmationRequired").is_none());
    let ks = state.enrollment().unwrap();
    let frame = parse_wrapper_frame(&ks.wrapper_wire).unwrap();
    assert_eq!(frame.format, WRAPPER_FORMAT_V2);
    let key = Zeroizing::new(
        engram_core::jwt::b64url_decode("lu2Ps5UzJvPPp2UoAKu7dtzxdzSeG49qDcFr4DkIt7Y")
            .unwrap()
            .try_into()
            .unwrap(),
    );
    let (epoch, plaintext) =
        open_wrapper_v2(&key, &ks.account_id, &ks.keyset_id, &ks.wrapper_wire).unwrap();
    assert_eq!(epoch, 0);
    let payload = engram_core::account::parse_wrapper_payload(&plaintext).unwrap();
    assert_eq!(payload.bmks, ks.bmks);
    assert_eq!(payload.genesis_hash, ks.control_head);
    assert!(ks.genesis_recovery_confirmed);
    assert!(state
        .store
        .as_ref()
        .unwrap()
        .pending_recovery_confirm()
        .unwrap()
        .is_none());
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn vault_recovery_seal_missing_key_refuses_cloud_genesis_without_installing() {
    use crate::test_support::ceremony_test_state;

    let (path, state) = ceremony_test_state();
    let claims = engram_core::jwt::b64url_encode(br#"{"sub":"11111111111111111111111111111111"}"#);
    let params = json!({"accountJwt": format!("h.{claims}.s"), "quotaBytes": 1024});
    assert_eq!(state.enroll(&params).unwrap_err().0, "recovery_key_missing");
    assert!(state.enrollment().is_none());
    let store = state.store.as_ref().unwrap();
    assert!(store.pending_recovery_confirm().unwrap().is_none());
    assert!(store.recovery_code_set_at([0x11; 16]).unwrap().is_none());
    drop(state);
    std::fs::remove_dir_all(path).unwrap();
}
