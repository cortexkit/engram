use ed25519_dalek::{Signer, SigningKey};
use engram_core::{jwt, restore_preview as preview, ulid, wire_hex};
use serde_json::{json, Value};

#[test]
fn restore_preview_verifies_the_account_service_test_token() {
    let vector: Value = serde_json::from_str(include_str!(
        "vectors/restore-preview-account-test-key-v1.json"
    ))
    .unwrap();
    let keys = jwt::parse_jwks(&vector["jwks"].to_string()).unwrap();
    let token = vector["restore_jwt"].as_str().unwrap();
    let now = vector["clock_ms"].as_u64().unwrap() / 1000;
    let claims = preview::verify_token(token, &keys, now).unwrap();
    assert_eq!(ulid::encode(claims.account), "00000000000000000000000001");
    assert_eq!(ulid::encode(claims.device), "00000000000000000000000011");
    assert_eq!(ulid::encode(claims.jti), "01MAEFN7M0S8WV11WB3Y755V18");
    assert_eq!(claims.expires_at_unix_s, now + 900);
    assert_eq!(
        preview::verify_token(token, &keys, now + 900),
        Err(preview::TokenError::Expired)
    );
}

#[test]
fn restore_preview_requires_the_exact_credential_profile() {
    let signing_key = SigningKey::from_bytes(&[11; 32]);
    let jwks = [jwt::JwksKey {
        kid: "test".into(),
        key: signing_key.verifying_key(),
    }];
    let claims = json!({
        "account": ulid::encode([1; 16]), "device": ulid::encode([2; 16]),
        "jti": ulid::encode([3; 16]), "iat": 100, "exp": 1000,
        "aud": "cortexkit-engram:restore",
    });
    let verify = |typ: &str, body: &str| {
        let header = json!({"alg":"EdDSA","kid":"test","typ":typ}).to_string();
        let message = format!(
            "{}.{}",
            jwt::b64url_encode(header.as_bytes()),
            jwt::b64url_encode(body.as_bytes())
        );
        let token = format!(
            "{message}.{}",
            jwt::b64url_encode(&signing_key.sign(message.as_bytes()).to_bytes())
        );
        preview::verify_token(&token, &jwks, 100)
    };
    assert!(verify("ck-worker+jwt", &claims.to_string()).is_ok());
    assert_eq!(
        verify("JWT", &claims.to_string()),
        Err(preview::TokenError::WrongType)
    );
    let changed = |key: &str, value: Value| {
        let mut changed = claims.clone();
        changed[key] = value;
        verify("ck-worker+jwt", &changed.to_string())
    };
    assert_eq!(
        changed("aud", json!(["cortexkit-engram:restore"])),
        Err(preview::TokenError::WrongAudience)
    );
    assert_eq!(
        changed("iss", json!("account")),
        Err(preview::TokenError::Malformed)
    );
    assert_eq!(
        changed(
            "device",
            json!(ulid::encode([0xff; 16]).to_ascii_lowercase())
        ),
        Err(preview::TokenError::Malformed)
    );
    assert_eq!(
        changed("exp", json!(1001)),
        Err(preview::TokenError::ExcessiveLifetime)
    );
    assert_eq!(
        changed("iat", json!(101)),
        Err(preview::TokenError::FutureIssued)
    );
    assert_eq!(
        verify(
            "ck-worker+jwt",
            &format!("{{\"iat\":100,{}", &claims.to_string()[1..])
        ),
        Err(preview::TokenError::Malformed)
    );
}

#[test]
fn restore_preview_proof_matches_independent_vector_and_binds_every_input() {
    let vector: Value =
        serde_json::from_str(include_str!("vectors/restore-preview-proof-v1.json")).unwrap();
    let at = |field: &str| vector[field].as_str().unwrap();
    let account = wire_hex::decode(at("account")).unwrap();
    let head = wire_hex::decode(at("head")).unwrap();
    let jti = wire_hex::decode(at("jti")).unwrap();
    let signature = wire_hex::decode(at("signature")).unwrap();
    let key = wire_hex::decode(at("recovery_public_test_key")).unwrap();
    assert_eq!(
        preview::signing_message(account, head, jti),
        wire_hex::decode(at("message")).unwrap()
    );
    assert!(preview::verify_proof(key, account, head, jti, signature));
    assert!(!preview::verify_proof(key, [0; 16], head, jti, signature));
    assert!(!preview::verify_proof(
        key, account, [0; 32], jti, signature
    ));
    assert!(!preview::verify_proof(
        key, account, head, [0; 16], signature
    ));
    let older_key = SigningKey::from_bytes(&[12; 32]).verifying_key().to_bytes();
    assert!(!preview::verify_proof(
        older_key, account, head, jti, signature
    ));
}
