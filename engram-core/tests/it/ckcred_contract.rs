//! CKCRED account-JWT and engram-enable attestation contract fixtures,
//! vendored from cortexkit-account:
//! - commit 3282b414 (`workers/account/test/fixtures/`) for the original
//!   account-JWT and engram-enable samples;
//! - commit f56471b for the two-key overlap samples.
//!
//! Together they prove our verifier against REAL Ed25519 key material
//! and the REAL production claim shape.
//!
//! TWO THINGS ABOUT THESE FIXTURES DECIDE HOW EVERY TEST BELOW IS
//! WRITTEN, and both were bought by a defect.
//!
//! FIRST, THEY CARRY THE PRODUCTION MINTED WINDOWS: 900 seconds for an
//! account JWT, 300 for an attestation. The previous corpus carried
//! `iat=0` with an expiry in 2100 — a ~130-year window no issuer would
//! ever mint — which was free before any lifetime bound existed and
//! became a problem the moment one did. Every test here therefore runs
//! under the REAL production ceiling; there is no fixture-specific
//! ceiling to widen, and no way for a later reader to wonder why one
//! exists.
//!
//! SECOND, TIME COMES FROM THE FIXTURE, NOT THE WALL CLOCK. Each family
//! ships `verification_times` with the instants its samples are meant
//! to be judged at. The `expired` sample is now the SAME production
//! window checked past its expiry rather than an ancient token, so
//! "expired" tests expiry rather than antiquity — and a test that
//! floated on wall-clock time would silently change meaning as the
//! machine's clock advanced past the fixture's epoch.

use engram_core::jwt::{
    b64url_encode, parse_jwks, verify_attestation, verify_jwt, Attestation, JwksKey, JwtError,
    ACCOUNT_JWT_MAX_LIFETIME_SECS, ATTESTATION_MAX_LIFETIME_SECS,
};

const ISS: &str = "https://account.cortexkit.io";
const AUD: &str = "cortexkit-fed";

/// One fixture family: its keys, its samples, and the instants its
/// samples are meant to be judged at.
struct Fixture {
    jwks: Vec<JwksKey>,
    samples: serde_json::Value,
    valid_at: u64,
    expired_at: u64,
}

fn load(raw: &str, samples_key: &str) -> Fixture {
    let v: serde_json::Value = serde_json::from_str(raw).expect("fixture parses");
    let times = &v["verification_times"];
    Fixture {
        jwks: parse_jwks(&v["jwks"].to_string()).expect("fixture jwks parses"),
        samples: v[samples_key].clone(),
        // Required, not defaulted: a fixture without them cannot be
        // judged at a defined instant, and silently substituting the
        // wall clock is how these tests would stop meaning anything.
        valid_at: times["valid_unix_s"]
            .as_u64()
            .expect("fixture must pin its valid instant"),
        expired_at: times["expired_unix_s"]
            .as_u64()
            .expect("fixture must pin its expired instant"),
    }
}

fn account() -> Fixture {
    load(
        include_str!("../fixtures/account-jwt-sample.json"),
        "account_jwt_samples",
    )
}

fn attestation() -> Fixture {
    load(
        include_str!("../fixtures/engram-attestation-sample.json"),
        "attestation_samples",
    )
}

#[test]
fn two_key_overlap_account_profile_rows_match_ckcred_contract() {
    const ACCEPT: &str = "accept at valid_unix_s against jwks";
    const UNKNOWN_KID: &str = "refetch JWKS once, then reject";
    const MATERIAL_MISMATCH: &str = "reject on signature";
    const WRONG_ALG: &str = "reject: header claims ES256 over a valid EdDSA signature";
    const RETIRED: &str = "accept against jwks; REJECT against post_retirement_jwks";
    const EPOCH_PUSH: &str = "accept at valid_unix_s; reject at epoch_push_expired_beyond_skew_unix_s (a verifier with clock tolerance correctly ACCEPTS at the tight epoch_push_expired_unix_s)";

    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("../fixtures/two-key-overlap-samples.json"))
            .expect("two-key overlap fixture parses");
    let samples = fixture["samples"]
        .as_object()
        .expect("overlap samples must be an object");
    let profiles = fixture["sample_profiles"]
        .as_object()
        .expect("sample_profiles must be an object");
    let outcomes = fixture["expected_outcomes"]
        .as_object()
        .expect("expected_outcomes must be an object");

    let sample_names: std::collections::BTreeSet<_> = samples.keys().collect();
    let profile_names: std::collections::BTreeSet<_> = profiles.keys().collect();
    let outcome_names: std::collections::BTreeSet<_> = outcomes.keys().collect();
    assert_eq!(
        sample_names, profile_names,
        "every sample must declare a profile; extra profiles cannot hide missing samples"
    );
    assert_eq!(
        sample_names, outcome_names,
        "every sample must be table-driven by an expected outcome"
    );

    let jwks = parse_jwks(&fixture["jwks"].to_string()).expect("overlap JWKS parses");
    // Treatment control: NEW is deliberately first. Verifying both ACCEPT
    // rows below therefore catches consumers that use keys[0] instead of kid.
    assert_eq!(jwks[0].kid, "test-key-2");
    assert_eq!(jwks[1].kid, "test-key-1");

    let duplicate = &fixture["duplicate_kid_jwks"];
    let duplicate_keys = duplicate["keys"]
        .as_array()
        .expect("duplicate-kid JWKS must carry keys");
    assert_ne!(
        duplicate_keys[0]["x"], duplicate_keys[1]["x"],
        "the repeated kid must name genuinely different key material"
    );
    assert_eq!(
        parse_jwks(&duplicate.to_string()).map(|keys| keys.len()),
        Err(JwtError::DuplicateKid),
        "the valid two-key control parses above, but repeating its kid must reject"
    );

    let post_retirement_jwks = parse_jwks(&fixture["post_retirement_jwks"].to_string())
        .expect("post-retirement JWKS parses");
    let times = &fixture["verification_times"];
    let valid_at = times["valid_unix_s"]
        .as_u64()
        .expect("fixture must pin valid_unix_s");
    let account_expired_at = times["account_expired_unix_s"]
        .as_u64()
        .expect("fixture must pin account_expired_unix_s");
    let account_expired_beyond_skew_at = times["account_expired_beyond_skew_unix_s"]
        .as_u64()
        .expect("fixture must pin account_expired_beyond_skew_unix_s");
    let max_conforming_skew = times["max_conforming_skew_s"]
        .as_u64()
        .expect("fixture must declare max_conforming_skew_s");
    assert_eq!(
        account_expired_beyond_skew_at - account_expired_at,
        max_conforming_skew,
        "the normative expiry arm must be beyond the fixture's conforming skew"
    );

    let verify = |token: &str, keys: &[JwksKey], now| {
        verify_jwt(token, keys, ISS, AUD, now, ACCOUNT_JWT_MAX_LIFETIME_SECS)
    };
    let mut not_applicable = std::collections::BTreeSet::new();

    for (name, expected) in outcomes {
        let token = samples[name]
            .as_str()
            .unwrap_or_else(|| panic!("sample {name} must be a compact JWT string"));
        let profile = profiles[name]
            .as_str()
            .unwrap_or_else(|| panic!("sample {name} must name a string profile"));
        let expected = expected
            .as_str()
            .unwrap_or_else(|| panic!("sample {name} must name a string outcome"));

        match profile {
            "account" => match expected {
                ACCEPT => {
                    verify(token, &jwks, valid_at)
                        .unwrap_or_else(|error| panic!("{name} must accept: {error:?}"));
                    // Engram permits no clock skew, so the fixture's first
                    // post-expiry instant rejects. The later check is required
                    // by the producer contract because it lies beyond the
                    // maximum conforming clock-skew window.
                    assert_eq!(
                        verify(token, &jwks, account_expired_at),
                        Err(JwtError::Expired),
                        "{name} must reject at Engram's zero-skew expiry"
                    );
                    assert_eq!(
                        verify(token, &jwks, account_expired_beyond_skew_at),
                        Err(JwtError::Expired),
                        "{name} must reject beyond every conforming skew"
                    );
                }
                UNKNOWN_KID => {
                    // This core test receives a fixed key slice and cannot
                    // observe fetches. It proves the UnknownKid trigger; the
                    // worker auth seam separately asserts [cached, forced]
                    // loads, because rejection alone cannot prove a refetch.
                    assert_eq!(
                        verify(token, &jwks, valid_at),
                        Err(JwtError::UnknownKid),
                        "{name} must trigger the worker's forced-refetch path"
                    );
                }
                MATERIAL_MISMATCH => assert_eq!(
                    verify(token, &jwks, valid_at),
                    Err(JwtError::BadSignature),
                    "{name} must reject on signature, not merely fail"
                ),
                WRONG_ALG => assert_eq!(
                    verify(token, &jwks, valid_at),
                    Err(JwtError::BadAlg),
                    "{name} must reject the relabelled algorithm before key lookup"
                ),
                RETIRED => {
                    verify(token, &jwks, valid_at).unwrap_or_else(|error| {
                        panic!("{name} must accept during overlap: {error:?}")
                    });
                    assert_eq!(
                        verify(token, &post_retirement_jwks, valid_at),
                        Err(JwtError::UnknownKid),
                        "{name} bytes must reject once their key is retired"
                    );
                    let new_token = samples["new_key_valid"]
                        .as_str()
                        .expect("new_key_valid control must be present");
                    verify(new_token, &post_retirement_jwks, valid_at).unwrap_or_else(|error| {
                        panic!("post-retirement control must still accept the new key: {error:?}")
                    });
                }
                other => panic!("unrecognised account outcome for {name}: {other}"),
            },
            "epoch_push" => {
                if expected != EPOCH_PUSH {
                    panic!("unrecognised epoch_push outcome for {name}: {expected}");
                }
                eprintln!(
                    "{name}: NOT-APPLICABLE to engram (epoch_push has no sub and belongs to a different consumer profile)"
                );
                not_applicable.insert(name.as_str());
            }
            other => panic!("unknown sample profile for {name}: {other}"),
        }
    }

    assert_eq!(
        not_applicable,
        std::collections::BTreeSet::from(["epoch_push_new_key", "epoch_push_old_key"]),
        "only the two declared epoch_push rows may be NOT-APPLICABLE"
    );
}

#[test]
fn valid_sample_verifies_with_expected_sub() {
    let f = account();
    let claims = verify_jwt(
        f.samples["valid"].as_str().unwrap(),
        &f.jwks,
        ISS,
        AUD,
        f.valid_at,
        ACCOUNT_JWT_MAX_LIFETIME_SECS,
    )
    .expect("CKCRED's valid sample must verify under the production ceiling");
    assert_eq!(claims.sub, "01SAMPLEACCOUNTID0000000000");
    // The ent claim is absent by design (unbuilt entitlement plane):
    // sub-presence gating is the contract until it ships.
    assert!(claims.ent.is_empty());
}

#[test]
fn expired_sample_rejects_on_expiry() {
    let f = account();
    let err = verify_jwt(
        f.samples["expired"].as_str().unwrap(),
        &f.jwks,
        ISS,
        AUD,
        f.expired_at,
        ACCOUNT_JWT_MAX_LIFETIME_SECS,
    )
    .expect_err("expired sample must reject");
    assert_eq!(err, JwtError::Expired);
}

#[test]
fn wrong_aud_sample_rejects_on_audience() {
    let f = account();
    let err = verify_jwt(
        f.samples["wrong_aud"].as_str().unwrap(),
        &f.jwks,
        ISS,
        AUD,
        f.valid_at,
        ACCOUNT_JWT_MAX_LIFETIME_SECS,
    )
    .expect_err("link-token audience must reject");
    assert_eq!(err, JwtError::WrongAudience);
}

/// Negative control: flip one signature byte of the valid sample — the
/// rejection must be SIGNATURE verification, proving the fixture's key
/// material is real (a claims-only checker would still accept it).
#[test]
fn tampered_signature_rejects_on_signature() {
    let f = account();
    let token = f.samples["valid"].as_str().unwrap();
    let (head, sig) = token.rsplit_once('.').unwrap();
    let mut sig_bytes: Vec<u8> = sig.bytes().collect();
    // Flip within base64url alphabet: swap the first char between two
    // valid symbols so decoding still succeeds and only the SIGNATURE
    // differs.
    sig_bytes[0] = if sig_bytes[0] == b'A' { b'B' } else { b'A' };
    let tampered = format!("{head}.{}", String::from_utf8(sig_bytes).unwrap());
    let err = verify_jwt(
        &tampered,
        &f.jwks,
        ISS,
        AUD,
        f.valid_at,
        ACCOUNT_JWT_MAX_LIFETIME_SECS,
    )
    .expect_err("tampered signature must reject");
    assert_eq!(err, JwtError::BadSignature);
}

/// Mint a token whose minted window is exactly `lifetime`, together
/// with a JWKS THE VERIFIER TRUSTS, so the over-ceiling arms below can
/// exist at all.
///
/// CKCRED's fixtures carry only the exact production windows, because
/// they are the issuer's real output — there is no 901-second sample to
/// vendor and asking for one would mean asking them to mint something
/// production never produces. So the ACCEPTED side is proved with THEIR
/// key material and the REFUSED side with ours: together the pair pins
/// the boundary, and neither arm alone would.
///
/// RETURNING THE JWKS ALONGSIDE THE TOKEN IS THE LOAD-BEARING PART. A
/// token signed by a key the verifier does not hold would be refused on
/// unknown-kid or bad-signature and NEVER REACH THE LIFETIME CHECK, so
/// the over-ceiling arm would pass with the ceiling code deleted — an
/// arm that looks like a boundary proof and tests key lookup instead.
/// The signing key's public half goes into the returned JWKS precisely
/// so the ONLY thing separating the accepted arm from the refused one
/// is the one second, and `verifies_but_for_its_lifetime` below asserts
/// that rather than assuming it.
fn minted(kid: &str, aud: &str, iat: u64, lifetime: u64) -> (String, Vec<JwksKey>) {
    let key = ed25519_dalek::SigningKey::from_bytes(&[0x5A; 32]);
    let header = format!(r#"{{"alg":"EdDSA","kid":"{kid}","typ":"JWT"}}"#);
    let payload = format!(
        r#"{{"iss":"{ISS}","aud":"{aud}","sub":"01SAMPLEACCOUNTID0000000000","iat":{iat},"exp":{}}}"#,
        iat + lifetime
    );
    let signing_input = format!(
        "{}.{}",
        b64url_encode(header.as_bytes()),
        b64url_encode(payload.as_bytes())
    );
    use ed25519_dalek::Signer;
    let sig = key.sign(signing_input.as_bytes());
    let jwks = format!(
        r#"{{"keys":[{{"kty":"OKP","crv":"Ed25519","alg":"EdDSA","use":"sig","kid":"{kid}","x":"{}"}}]}}"#,
        b64url_encode(&key.verifying_key().to_bytes())
    );
    (
        format!("{signing_input}.{}", b64url_encode(&sig.to_bytes())),
        parse_jwks(&jwks).expect("minted jwks parses"),
    )
}

/// THE CEILING IS PINNED FROM BOTH SIDES, and one side alone would be
/// worthless.
///
/// The accepted arm uses CKCRED's real 900-second sample: it proves the
/// verifier admits exactly what production issues. On its own that
/// passes equally under a verifier with NO ceiling at all.
///
/// The refused arm mints 901 seconds — one second over — and requires
/// `ExcessiveLifetime`. On its own that says nothing about whether the
/// real window still fits.
///
/// Together they fix the boundary at exactly 900, which is the point:
/// the zero-margin policy is deliberate, so an issuance change and a
/// verifier change must not be able to drift apart silently. If
/// CKCRED's issuance ever moves to 901, the accepted arm fails here
/// before it fails in production.
#[test]
fn the_account_ceiling_admits_the_production_window_and_refuses_one_second_more() {
    let f = account();
    assert_eq!(
        f.samples["valid"]
            .as_str()
            .map(minted_lifetime)
            .expect("valid sample present"),
        ACCOUNT_JWT_MAX_LIFETIME_SECS,
        "the fixture must carry exactly the production window, or the arms below \
         are testing a window production does not issue"
    );
    assert!(
        verify_jwt(
            f.samples["valid"].as_str().unwrap(),
            &f.jwks,
            ISS,
            AUD,
            f.valid_at,
            ACCOUNT_JWT_MAX_LIFETIME_SECS,
        )
        .is_ok(),
        "the production window must be admitted"
    );

    let (over, jwks) = minted("over-ceiling", AUD, 1_700_000_000, 901);
    // PRECONDITION: everything except the window is already good, so the
    // refusal below can only be about the one second. Without this, a
    // mistake in the minting would refuse for its own reason and the arm
    // would pass with the ceiling check deleted.
    assert!(
        verify_jwt(&over, &jwks, ISS, AUD, 1_700_000_001, u64::MAX).is_ok(),
        "the over-ceiling token must be cryptographically valid, or its \
         refusal below proves nothing about the ceiling"
    );
    assert_eq!(
        verify_jwt(
            &over,
            &jwks,
            ISS,
            AUD,
            1_700_000_001,
            ACCOUNT_JWT_MAX_LIFETIME_SECS
        ),
        Err(JwtError::ExcessiveLifetime),
        "one second over the account ceiling must be refused"
    );
}

/// Same both-sided pin for attestations, whose ceiling is 300s.
#[test]
fn the_attestation_ceiling_admits_the_production_window_and_refuses_one_second_more() {
    let f = attestation();
    assert_eq!(
        f.samples["valid"]
            .as_str()
            .map(minted_lifetime)
            .expect("valid sample present"),
        ATTESTATION_MAX_LIFETIME_SECS,
        "the fixture must carry exactly the production attestation window"
    );
    assert!(
        verify_attestation(
            f.samples["valid"].as_str().unwrap(),
            &f.jwks,
            ISS,
            f.valid_at,
            ATTESTATION_MAX_LIFETIME_SECS,
        )
        .is_ok(),
        "the production attestation window must be admitted"
    );

    let (over, jwks) = minted(
        "over-ceiling",
        "cortexkit-account:engram-enable",
        1_700_000_000,
        301,
    );
    // Same precondition as the account arm: the refusal must be about
    // the second, not about key material the verifier never trusted.
    // (Attestation decoding needs the binding tuple, so a full Ok is not
    // available here — what matters is that it does not fail on the
    // signature or the kid.)
    assert!(
        !matches!(
            verify_attestation(&over, &jwks, ISS, 1_700_000_001, u64::MAX),
            Err(JwtError::BadSignature) | Err(JwtError::UnknownKid)
        ),
        "the over-ceiling attestation must be cryptographically valid, or its \
         refusal below proves nothing about the ceiling"
    );
    assert_eq!(
        verify_attestation(
            &over,
            &jwks,
            ISS,
            1_700_000_001,
            ATTESTATION_MAX_LIFETIME_SECS
        ),
        Err(JwtError::ExcessiveLifetime),
        "one second over the attestation ceiling must be refused"
    );
}

/// `exp - iat` straight off the wire, so the assertions above compare
/// against what the fixture ACTUALLY carries rather than what its note
/// claims. A regenerated corpus that drifts is then a failure here.
fn minted_lifetime(token: &str) -> u64 {
    let payload = token.split('.').nth(1).expect("token has a payload");
    let mut padded = payload.replace('-', "+").replace('_', "/");
    while !padded.len().is_multiple_of(4) {
        padded.push('=');
    }
    let bytes = base64_decode(&padded);
    let claims: serde_json::Value = serde_json::from_slice(&bytes).expect("payload is JSON");
    claims["exp"].as_u64().expect("exp") - claims["iat"].as_u64().expect("iat")
}

fn base64_decode(s: &str) -> Vec<u8> {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::new();
    let mut buf = 0u32;
    let mut bits = 0u32;
    for byte in s.bytes().filter(|b| *b != b'=') {
        let value = TABLE
            .iter()
            .position(|c| *c == byte)
            .expect("base64 alphabet") as u32;
        buf = (buf << 6) | value;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
        }
    }
    out
}

/// The LIVE prod JWKS (snapshot fetched 2026-07-16 from
/// https://account.cortexkit.io/.well-known/jwks.json, first prod
/// deploy) must parse through the same code path the Worker uses:
/// one Ed25519 key, kid acct-2026-07-15. This pins the trust-root SHAPE
/// so a JWKS format drift fails here, not at a cutover.
#[test]
fn live_prod_jwks_snapshot_parses() {
    let raw = include_str!("../fixtures/live-prod-jwks-snapshot.json");
    let keys = parse_jwks(raw).expect("live prod JWKS must parse");
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].kid, "acct-2026-07-15");
}

// ---- engram-enable attestation contract (§2A.5a bootstrap authz) ----

#[test]
fn valid_attestation_verifies_with_decoded_tuple() {
    let f = attestation();
    let att = verify_attestation(
        f.samples["valid"].as_str().unwrap(),
        &f.jwks,
        ISS,
        f.valid_at,
        ATTESTATION_MAX_LIFETIME_SECS,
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
    let f = attestation();
    let err = verify_attestation(
        f.samples["expired"].as_str().unwrap(),
        &f.jwks,
        ISS,
        f.expired_at,
        ATTESTATION_MAX_LIFETIME_SECS,
    )
    .expect_err("expired attestation must reject");
    assert_eq!(err, JwtError::Expired);
}

/// THE SQUAT ATTACK IN FIXTURE FORM: a resting account JWT
/// (aud=cortexkit-fed) presented as an engram-enable attestation MUST
/// reject on audience — this is exactly the A2 stolen-JWT genesis-squat
/// the bootstrap gate closes.
///
/// IT MUST REJECT ON AUDIENCE AND NOT ON ANYTHING ELSE, which is why
/// the assertion names the error rather than merely requiring failure.
/// Under the previous corpus this test began passing for the WRONG
/// REASON: the sample's synthetic ~130-year window was over every real
/// ceiling, so with lifetime checked first it refused on lifetime and
/// the audience pin it exists to prove went unexercised while the suite
/// stayed green. Identity is now checked before time, and the resting
/// sample carries a legitimate 900-second window, so audience is the
/// only thing left that can decide it.
#[test]
fn resting_account_jwt_rejected_as_attestation_on_audience() {
    let f = attestation();
    assert_eq!(
        f.samples["resting_account_jwt"]
            .as_str()
            .map(minted_lifetime)
            .expect("resting sample present"),
        ACCOUNT_JWT_MAX_LIFETIME_SECS,
        "the resting sample must carry a LEGITIMATE account window, or it could \
         be refused for its lifetime and prove nothing about audience"
    );
    let err = verify_attestation(
        f.samples["resting_account_jwt"].as_str().unwrap(),
        &f.jwks,
        ISS,
        f.valid_at,
        ATTESTATION_MAX_LIFETIME_SECS,
    )
    .expect_err("a resting account JWT must never authorize genesis");
    assert_eq!(
        err,
        JwtError::WrongAudience,
        "the audience pin must decide this, not the lifetime ceiling"
    );
}
