//! CKCRED account-JWT contract fixture (vendored from cortexkit-account
//! commit 9007592, workers/account/test/fixtures/account-jwt-sample.json):
//! proves our verifier against REAL Ed25519 key material and the REAL
//! production claim shape (jwt.ts issueAccountJwt) before the live
//! endpoint exists. Cutover to prod is then a config swap: same key and
//! claim shape, different kid + URL.
//!
//! The fixture's `wrong_aud` sample carries the LINK-token audience
//! (cortexkit-account:link), so passing this matrix proves the verifier
//! pins `aud`, not just the signature.

use engram_core::jwt::{
    parse_jwks, verify_jwt, JwtError, ACCOUNT_JWT_MAX_LIFETIME_SECS, ATTESTATION_MAX_LIFETIME_SECS,
};

const ISS: &str = "https://account.cortexkit.io";
const AUD: &str = "cortexkit-fed";
/// Fixture `valid`/`expired` tokens: iat=0, valid exp=4102444800 (2100),
/// expired exp=1000. A "now" of 2_000_000_000 (2033) sits between them.
const NOW_UNIX: u64 = 2_000_000_000;

/// The lifetime ceiling these vendored samples are verified under, and
/// it is NOT the production one.
///
/// The samples are hand-minted vectors carrying `iat=0` with an expiry
/// in 2100 — a ~130-year window that no issuer would ever mint. Their
/// subject is the CLAIM SHAPE and the KEY MATERIAL, so verifying them
/// under a ceiling wide enough to admit that synthetic window keeps
/// each test about the property it names.
///
/// Reading the production ceiling into these tests would make every one
/// of them fail for the same uninformative reason and prove nothing
/// about audience pinning or signature verification. The production
/// ceiling is asserted directly instead, in
/// `production_ceilings_refuse_the_synthetic_fixture_windows`.
const FIXTURE_LIFETIME_CEILING: u64 = u64::MAX;

fn fixture() -> (Vec<engram_core::jwt::JwksKey>, serde_json::Value) {
    let raw = include_str!("fixtures/account-jwt-sample.json");
    let v: serde_json::Value = serde_json::from_str(raw).expect("fixture parses");
    let jwks = parse_jwks(&v["jwks"].to_string()).expect("fixture jwks parses");
    let samples = v["account_jwt_samples"].clone();
    (jwks, samples)
}

#[test]
fn valid_sample_verifies_with_expected_sub() {
    let (jwks, samples) = fixture();
    let claims = verify_jwt(
        samples["valid"].as_str().unwrap(),
        &jwks,
        ISS,
        AUD,
        NOW_UNIX,
        FIXTURE_LIFETIME_CEILING,
    )
    .expect("CKCRED's valid sample must verify");
    assert_eq!(claims.sub, "01SAMPLEACCOUNTID0000000000");
    // The ent claim is absent by design (unbuilt entitlement plane):
    // sub-presence gating is the contract until it ships.
    assert!(claims.ent.is_empty());
}

#[test]
fn expired_sample_rejects_on_expiry() {
    let (jwks, samples) = fixture();
    let err = verify_jwt(
        samples["expired"].as_str().unwrap(),
        &jwks,
        ISS,
        AUD,
        NOW_UNIX,
        FIXTURE_LIFETIME_CEILING,
    )
    .expect_err("expired sample must reject");
    assert_eq!(err, JwtError::Expired);
}

#[test]
fn wrong_aud_sample_rejects_on_audience() {
    let (jwks, samples) = fixture();
    let err = verify_jwt(
        samples["wrong_aud"].as_str().unwrap(),
        &jwks,
        ISS,
        AUD,
        NOW_UNIX,
        FIXTURE_LIFETIME_CEILING,
    )
    .expect_err("link-token audience must reject");
    assert_eq!(err, JwtError::WrongAudience);
}

/// Negative control: flip one signature byte of the valid sample — the
/// rejection must be SIGNATURE verification, proving the fixture's key
/// material is real (a claims-only checker would still accept it).
#[test]
fn tampered_signature_rejects_on_signature() {
    let (jwks, samples) = fixture();
    let token = samples["valid"].as_str().unwrap();
    let (head, sig) = token.rsplit_once('.').unwrap();
    let mut sig_bytes: Vec<u8> = sig.bytes().collect();
    // Flip within base64url alphabet: swap the first char between two
    // valid symbols so decoding still succeeds and only the SIGNATURE
    // differs.
    sig_bytes[0] = if sig_bytes[0] == b'A' { b'B' } else { b'A' };
    let tampered = format!("{head}.{}", String::from_utf8(sig_bytes).unwrap());
    let err = verify_jwt(
        &tampered,
        &jwks,
        ISS,
        AUD,
        NOW_UNIX,
        FIXTURE_LIFETIME_CEILING,
    )
    .expect_err("tampered signature must reject");
    assert_eq!(err, JwtError::BadSignature);
}

/// Pins the gap between these fixtures and production, so it is a
/// recorded fact rather than something a later reader has to rediscover
/// by wondering why the tests above pass a ceiling of their own.
///
/// Under the real ceilings every sample here is refused for its minted
/// window alone. That is a property of the VECTORS, not of the
/// verifier: they were written before any lifetime bound existed, so
/// their `iat=0` was free. Re-minting them with realistic windows would
/// let the tests above adopt the production ceilings and delete
/// `FIXTURE_LIFETIME_CEILING` entirely.
#[test]
fn production_ceilings_refuse_the_synthetic_fixture_windows() {
    let (jwks, samples) = fixture();
    assert_eq!(
        verify_jwt(
            samples["valid"].as_str().unwrap(),
            &jwks,
            ISS,
            AUD,
            NOW_UNIX,
            ACCOUNT_JWT_MAX_LIFETIME_SECS,
        ),
        Err(JwtError::ExcessiveLifetime),
        "the ~130-year sample window is far outside the account ceiling"
    );
}

/// The LIVE prod JWKS (snapshot fetched 2026-07-16 from
/// https://account.cortexkit.io/.well-known/jwks.json, first prod
/// deploy) must parse through the same code path the Worker uses:
/// one Ed25519 key, kid acct-2026-07-15. Real prod-SIGNED tokens
/// don't exist until CKCRED's phase 2 (login methods); this pins the
/// trust-root SHAPE so a JWKS format drift fails here, not at the
/// 3am cutover.
#[test]
fn live_prod_jwks_snapshot_parses() {
    let raw = include_str!("fixtures/live-prod-jwks-snapshot.json");
    let keys = parse_jwks(raw).expect("live prod JWKS must parse");
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].kid, "acct-2026-07-15");
}

// ---- engram-enable attestation contract (§2A.5a bootstrap authz) ----
// CKCRED fixture engram-attestation-sample.json (cortexkit-account
// 2888826). Proves the Worker's attestation gate against real key
// material + the real claim shape before any live step-up ceremony.

use engram_core::jwt::{verify_attestation, Attestation};

fn attest_fixture() -> (Vec<engram_core::jwt::JwksKey>, serde_json::Value) {
    let raw = include_str!("fixtures/engram-attestation-sample.json");
    let v: serde_json::Value = serde_json::from_str(raw).expect("fixture parses");
    let jwks = parse_jwks(&v["jwks"].to_string()).expect("jwks parses");
    (jwks, v["attestation_samples"].clone())
}

#[test]
fn valid_attestation_verifies_with_decoded_tuple() {
    let (jwks, samples) = attest_fixture();
    let att = verify_attestation(
        samples["valid"].as_str().unwrap(),
        &jwks,
        ISS,
        NOW_UNIX,
        FIXTURE_LIFETIME_CEILING,
    )
    .expect("valid engram-enable attestation must verify");
    assert_eq!(
        att,
        Attestation {
            sub: "01SAMPLEACCOUNTID0000000000".into(),
            // Documented tuple: 32 bytes of 0x01 / 0x02 / 0x03.
            wrapper_locator: [0x01; 32],
            wrapper_ct_hash: [0x02; 32],
            genesis_hash: [0x03; 32],
        },
        "tuple must decode to the documented raw bytes"
    );
}

#[test]
fn expired_attestation_rejects() {
    let (jwks, samples) = attest_fixture();
    let err = verify_attestation(
        samples["expired"].as_str().unwrap(),
        &jwks,
        ISS,
        NOW_UNIX,
        FIXTURE_LIFETIME_CEILING,
    )
    .expect_err("expired attestation must reject");
    assert_eq!(err, JwtError::Expired);
}

/// THE SQUAT ATTACK IN FIXTURE FORM: a resting account JWT
/// (aud=cortexkit-fed) presented as an engram-enable attestation MUST
/// reject on audience — this is exactly the A2 stolen-JWT genesis-squat
/// the bootstrap gate closes.
#[test]
fn resting_account_jwt_rejected_as_attestation() {
    let (jwks, samples) = attest_fixture();
    let err = verify_attestation(
        samples["resting_account_jwt"].as_str().unwrap(),
        &jwks,
        ISS,
        NOW_UNIX,
        FIXTURE_LIFETIME_CEILING,
    )
    .expect_err("a resting account JWT must never authorize genesis");
    assert_eq!(err, JwtError::WrongAudience);
}

/// The squat attack must still be refused ON AUDIENCE under the real
/// production ceiling.
///
/// This exists because the lifetime check nearly hid the test above.
/// The fixture's synthetic ~130-year window is over every real ceiling,
/// so with the checks ordered lifetime-first that test began refusing
/// on lifetime and passing for the wrong reason — the audience pin it
/// was written to prove would have gone unexercised while the suite
/// stayed green. Audience is now checked before the time window, and
/// this arm pins that ordering at the ceiling production actually uses.
#[test]
fn the_squat_attack_is_refused_on_audience_under_the_real_ceiling() {
    let (jwks, samples) = attest_fixture();
    let err = verify_attestation(
        samples["resting_account_jwt"].as_str().unwrap(),
        &jwks,
        ISS,
        NOW_UNIX,
        ATTESTATION_MAX_LIFETIME_SECS,
    )
    .expect_err("a resting account JWT must never authorize genesis");
    assert_eq!(
        err,
        JwtError::WrongAudience,
        "the audience pin must decide this, not the lifetime ceiling"
    );
}
