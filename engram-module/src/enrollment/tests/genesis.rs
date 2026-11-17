use crate::*;

/// The enrollment adopts the CKCRED account identity: the JWT sub is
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
    // A malformed sub (the CKCRED sample fixture's fake, which is 27
    // chars and contains excluded letters) is refused.
    assert!(account_id_from_jwt_sub(&payload("01SAMPLEACCOUNTID0000000000")).is_err());
    assert!(account_id_from_jwt_sub("not-a-jwt").is_err());
}
