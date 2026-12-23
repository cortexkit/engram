//! cortexkit-account JWT verification (the identity contract the
//! engram Worker consumes): compact JWS, EdDSA (Ed25519) only, keys
//! from the account service's published JWKS (kid-matched, two-key
//! rotation overlap).
//!
//! The JWT `sub` identifies the CortexKit account. A JWT is not proof of an
//! enrolled device's approval; destructive actions also check the device's
//! signature on the operation.
//!
//! No external JWT crate: the format is three base64url segments and
//! one Ed25519 verify — a dependency would be more surface than the
//! ~hundred lines it saves (and the alg-confusion class disappears by
//! construction: anything but EdDSA is rejected at parse).

use ed25519_dalek::{Signature, VerifyingKey};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JwtError {
    Malformed,
    /// Header alg is not EdDSA — rejected before any key lookup.
    BadAlg,
    UnknownKid,
    /// Two JWKS entries share a `kid`, so the key a token names is
    /// ambiguous. A trust root that cannot answer "which key is this"
    /// with exactly one key is corrupt, and picking either one silently
    /// decides a security question by array order.
    DuplicateKid,
    BadSignature,
    Expired,
    /// The token is not valid yet: `nbf` names a moment still ahead.
    NotYetValid,
    /// `iat` is in the future. Under a zero-skew policy an issuance time
    /// we have not reached yet is as unacceptable as an expiry we have
    /// passed — both are windows the issuer has not opened.
    FutureIssued,
    /// `exp - iat` exceeds the ceiling this credential profile is minted
    /// under. Bounds the window a leaked token stays useful for, and it
    /// is measured on the MINTED lifetime rather than the remaining one:
    /// remaining lifetime shrinks as a token ages, so a cap on it would
    /// silently admit an over-long token once it was old enough.
    ExcessiveLifetime,

    WrongIssuer,
    WrongAudience,
    /// No sub claim — no account identity, nothing to gate on.
    NoSubject,
    /// An attestation's purpose/tuple claim is missing, malformed, or
    /// not 32 bytes (the bootstrap tuple claims must each be 32 bytes).
    BadBinding,
}

/// One JWKS key as published: OKP/Ed25519 with a key id.
#[derive(Debug, Clone)]
pub struct JwksKey {
    pub kid: String,
    pub key: VerifyingKey,
}

/// Parse the JWKS JSON (`{"keys":[{kty,crv,kid,x},...]}`). Unknown
/// kty/crv entries are SKIPPED (rotation may introduce key types we
/// don't consume), but a well-formed OKP/Ed25519 entry that fails to
/// decode is an error — a corrupt trust root must be loud.
///
/// A repeated `kid` is refused rather than resolved. Lookup is by `kid`
/// alone, so two entries sharing one would make the effective key a
/// function of array order: whoever appears first wins, silently, and a
/// rotation that appends a new key under an old id would keep verifying
/// against the retired one with nothing to show for it.
pub fn parse_jwks(json: &str) -> Result<Vec<JwksKey>, JwtError> {
    let v: serde_json::Value = serde_json::from_str(json).map_err(|_| JwtError::Malformed)?;
    let keys = v["keys"].as_array().ok_or(JwtError::Malformed)?;
    let mut out = Vec::new();
    for k in keys {
        if k["kty"] != "OKP" || k["crv"] != "Ed25519" {
            continue;
        }
        let kid = k["kid"].as_str().ok_or(JwtError::Malformed)?.to_string();
        let x = k["x"].as_str().ok_or(JwtError::Malformed)?;
        let bytes: [u8; 32] = b64url_decode(x)
            .ok_or(JwtError::Malformed)?
            .try_into()
            .map_err(|_| JwtError::Malformed)?;
        let key = VerifyingKey::from_bytes(&bytes).map_err(|_| JwtError::Malformed)?;
        if out.iter().any(|existing: &JwksKey| existing.kid == kid) {
            return Err(JwtError::DuplicateKid);
        }
        out.push(JwksKey { kid, key });
    }
    Ok(out)
}

/// Verified claims the caller gates on.
#[derive(Debug, PartialEq, Eq)]
pub struct Claims {
    pub sub: String,
    /// Entitlement strings (absent today; the future `ent` check reads
    /// this — parsed now so the verifier needs no change later).
    pub ent: Vec<String>,
}

/// A verified engram-enable step-up attestation. The bootstrap
/// tuple is decoded to raw bytes so callers compare against the values
/// their op carries (locator, BLAKE3(wrapper), genesis hash) directly —
/// no base64 re-encoding on the hot path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attestation {
    pub sub: String,
    pub expires_at_unix_s: u64,
    pub wrapper_locator: [u8; 32],
    pub wrapper_ct_hash: [u8; 32],
    pub genesis_hash: [u8; 32],
}

/// The audience + purpose that scope an engram-enable attestation. A
/// resting account JWT (aud=cortexkit-fed) can never satisfy these.
pub const ENGRAM_ENABLE_AUD: &str = "cortexkit-account:engram-enable";
pub const ENGRAM_ENABLE_PURPOSE: &str = "engram-enable";

/// Verify an engram-enable attestation (bootstrap authorization):
/// full JWT verification (EdDSA, kid, exp, iss) with the audience pinned
/// to ENGRAM_ENABLE_AUD, `purpose` = ENGRAM_ENABLE_PURPOSE, and the
/// three bootstrap-tuple claims present and 32 bytes each. Returns the
/// decoded tuple; the caller enforces tuple equality against the op it
/// authorizes (that binding is what stops a stolen resting JWT).
pub fn verify_attestation(
    token: &str,
    jwks: &[JwksKey],
    expected_iss: &str,
    now_unix: u64,
    max_lifetime_secs: u64,
) -> Result<Attestation, JwtError> {
    // Signature + iss + aud + time window are exactly verify_jwt's
    // checks with the engram-enable audience; reuse it, then read the
    // extra claims.
    //
    // The ceiling is a parameter here for the same reason it is one on
    // verify_jwt: it is issuance policy, and policy belongs at the call
    // site where it can be read. Production passes
    // ATTESTATION_MAX_LIFETIME_SECS from exactly one place.
    let (claims, body) = verify_jwt_payload(
        token,
        jwks,
        expected_iss,
        ENGRAM_ENABLE_AUD,
        now_unix,
        max_lifetime_secs,
    )?;
    if body["purpose"].as_str() != Some(ENGRAM_ENABLE_PURPOSE) {
        return Err(JwtError::BadBinding);
    }
    let tuple32 = |field: &str| -> Result<[u8; 32], JwtError> {
        let s = body[field].as_str().ok_or(JwtError::BadBinding)?;
        let raw = b64url_decode(s).ok_or(JwtError::BadBinding)?;
        raw.try_into().map_err(|_| JwtError::BadBinding)
    };
    Ok(Attestation {
        sub: claims.sub,
        expires_at_unix_s: body["exp"].as_u64().ok_or(JwtError::Malformed)?,
        wrapper_locator: tuple32("wrapper_locator")?,
        wrapper_ct_hash: tuple32("wrapper_ct_hash")?,
        genesis_hash: tuple32("genesis_hash")?,
    })
}

/// Longest minted lifetime (`exp - iat`) an account JWT may carry.
/// The account service issues these at 900s; the ceiling is that
/// issuance policy, not a guess made here.
pub const ACCOUNT_JWT_MAX_LIFETIME_SECS: u64 = 900;

/// Longest minted lifetime an engram-enable attestation may carry. It
/// authorizes account genesis, so it is deliberately tighter than the
/// ordinary account credential.
pub const ATTESTATION_MAX_LIFETIME_SECS: u64 = 300;

// The ordering of the two ceilings is a design constraint, not an
// accident of the numbers: genesis authorization must be shorter-lived
// than an ordinary account credential. Enforced at compile time, where
// a relation between two constants belongs — as a runtime assertion it
// could only ever return one verdict while looking like a check.
const _: () = assert!(ATTESTATION_MAX_LIFETIME_SECS < ACCOUNT_JWT_MAX_LIFETIME_SECS);

/// Verify a compact JWT: EdDSA only, kid-matched key, `iat`/`exp` both
/// present and sane, minted lifetime within `max_lifetime_secs`, time
/// window open, iss/aud pinned, sub required.
///
/// `max_lifetime_secs` bounds `exp - iat`, so it caps the window a
/// leaked token of this profile stays useful for. It is a parameter
/// rather than a constant because the ceiling differs per credential
/// class, and a single shared value would have to be the loosest one.
///
/// Time checks carry NO skew allowance in any direction. Accepting a
/// token past its expiry extends it unilaterally; accepting one before
/// `nbf`, or minted at an `iat` we have not reached, honours a window
/// the issuer has not opened. All three edges belong to the issuer, so
/// there is no tolerance constant to tune.
pub fn verify_jwt(
    token: &str,
    jwks: &[JwksKey],
    expected_iss: &str,
    expected_aud: &str,
    now_unix: u64,
    max_lifetime_secs: u64,
) -> Result<Claims, JwtError> {
    verify_jwt_payload(
        token,
        jwks,
        expected_iss,
        expected_aud,
        now_unix,
        max_lifetime_secs,
    )
    .map(|(claims, _)| claims)
}

fn verify_jwt_payload(
    token: &str,
    jwks: &[JwksKey],
    expected_iss: &str,
    expected_aud: &str,
    now_unix: u64,
    max_lifetime_secs: u64,
) -> Result<(Claims, serde_json::Value), JwtError> {
    let mut parts = token.split('.');
    let (h, p, s) = match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some(h), Some(p), Some(s), None) => (h, p, s),
        _ => return Err(JwtError::Malformed),
    };
    let header: serde_json::Value =
        serde_json::from_slice(&b64url_decode(h).ok_or(JwtError::Malformed)?)
            .map_err(|_| JwtError::Malformed)?;
    if header["alg"] != "EdDSA" {
        return Err(JwtError::BadAlg);
    }
    // No JOSE critical extensions are implemented; treating them as ignorable
    // would authenticate bytes under semantics the issuer did not specify.
    if header
        .get("crit")
        .is_some_and(|crit| !crit.as_array().is_some_and(|list| list.is_empty()))
    {
        return Err(JwtError::Malformed);
    }
    let kid = header["kid"].as_str().ok_or(JwtError::Malformed)?;
    let key = jwks
        .iter()
        .find(|k| k.kid == kid)
        .map(|k| &k.key)
        .ok_or(JwtError::UnknownKid)?;

    let sig_bytes = b64url_decode(s).ok_or(JwtError::Malformed)?;
    let sig = Signature::from_slice(&sig_bytes).map_err(|_| JwtError::Malformed)?;
    let signed = format!("{h}.{p}");
    key.verify_strict(signed.as_bytes(), &sig)
        .map_err(|_| JwtError::BadSignature)?;

    // Claims are read ONLY after the signature verifies.
    let claims: serde_json::Value =
        serde_json::from_slice(&b64url_decode(p).ok_or(JwtError::Malformed)?)
            .map_err(|_| JwtError::Malformed)?;
    // ISSUER AND AUDIENCE FIRST, then the time window. "Is this token
    // addressed to me at all" is a different question from "is its
    // window sane", and answering it first keeps each refusal about its
    // own defect: a credential minted for another audience is refused
    // for the audience, whatever its lifetime happens to be. The order
    // is not a disclosure decision — every one of these refusals reaches
    // the caller as the same opaque 401.
    if claims["iss"].as_str() != Some(expected_iss) {
        return Err(JwtError::WrongIssuer);
    }
    if claims["aud"].as_str() != Some(expected_aud)
        && !claims["aud"].as_array().is_some_and(|audiences| {
            audiences.iter().all(|aud| aud.is_string())
                && audiences
                    .iter()
                    .any(|aud| aud.as_str() == Some(expected_aud))
        })
    {
        return Err(JwtError::WrongAudience);
    }
    let exp = claims["exp"].as_u64().ok_or(JwtError::Malformed)?;
    if now_unix >= exp {
        return Err(JwtError::Expired);
    }
    // `iat` is REQUIRED, not merely honoured when present. The lifetime
    // ceiling is computed from it, so a token that omits it would
    // otherwise buy itself an unbounded window by leaving out one claim.
    let iat = claims["iat"].as_u64().ok_or(JwtError::Malformed)?;
    if exp <= iat {
        return Err(JwtError::Malformed);
    }
    if iat > now_unix {
        return Err(JwtError::FutureIssued);
    }
    if exp - iat > max_lifetime_secs {
        return Err(JwtError::ExcessiveLifetime);
    }
    // A PRESENT `nbf` must be a number. Ignoring an unparseable one
    // would let a malformed claim silently disable the check it names,
    // which is the failure mode where a safety field reads as satisfied
    // precisely because it could not be read.
    if !claims["nbf"].is_null() {
        let nbf = claims["nbf"].as_u64().ok_or(JwtError::Malformed)?;
        if now_unix < nbf {
            return Err(JwtError::NotYetValid);
        }
    }
    let sub = claims["sub"].as_str().ok_or(JwtError::NoSubject)?;
    if sub.is_empty() {
        return Err(JwtError::NoSubject);
    }
    let ent = claims["ent"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|e| e.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    Ok((
        Claims {
            sub: sub.to_string(),
            ent,
        },
        claims,
    ))
}

/// Base64url (RFC 4648 §5, no padding) decode.
pub fn b64url_decode(s: &str) -> Option<Vec<u8>> {
    let val = |c: u8| -> Option<u32> {
        Some(match c {
            b'A'..=b'Z' => (c - b'A') as u32,
            b'a'..=b'z' => (c - b'a' + 26) as u32,
            b'0'..=b'9' => (c - b'0' + 52) as u32,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        })
    };
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    for chunk in bytes.chunks(4) {
        let mut acc: u32 = 0;
        for (i, &c) in chunk.iter().enumerate() {
            acc |= val(c)? << (18 - 6 * i);
        }
        match chunk.len() {
            4 => {
                out.push((acc >> 16) as u8);
                out.push((acc >> 8) as u8);
                out.push(acc as u8);
            }
            3 => {
                if acc & 0xff != 0 {
                    return None;
                }
                out.push((acc >> 16) as u8);
                out.push((acc >> 8) as u8);
            }
            2 => {
                if acc & 0xffff != 0 {
                    return None;
                }
                out.push((acc >> 16) as u8);
            }
            _ => return None, // length ≡ 1 (mod 4) is invalid
        }
    }
    Some(out)
}

/// Base64url encode (test fixtures + Worker-side JWKS serving).
pub fn b64url_encode(data: &[u8]) -> String {
    const ALPHA: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let mut acc: u32 = 0;
        for (i, &b) in chunk.iter().enumerate() {
            acc |= (b as u32) << (16 - 8 * i);
        }
        let n = (chunk.len() * 8).div_ceil(6);
        for i in 0..n {
            out.push(ALPHA[((acc >> (18 - 6 * i)) & 0x3F) as usize] as char);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn security_regression_jwt_critical_extension_rejects() {
        use ed25519_dalek::{Signer, SigningKey};
        let key = SigningKey::from_bytes(&[7; 32]);
        let h = b64url_encode(br#"{"alg":"EdDSA","kid":"key","crit":["unknown"],"unknown":true}"#);
        let p = b64url_encode(br#"{"iss":"issuer","aud":"aud","sub":"account","iat":1,"exp":10}"#);
        let signed = format!("{h}.{p}");
        let token = format!(
            "{signed}.{}",
            b64url_encode(&key.sign(signed.as_bytes()).to_bytes())
        );
        assert_eq!(
            verify_jwt(
                &token,
                &[JwksKey {
                    kid: "key".into(),
                    key: key.verifying_key()
                }],
                "issuer",
                "aud",
                2,
                900
            ),
            Err(JwtError::Malformed)
        );
    }

    #[test]
    fn security_regression_weak_jwt_signature_rejects() {
        let mut public = [0; 32];
        public[0] = 1;
        let mut sig = [0; 64];
        sig[0] = 1;
        let token = format!(
            "{}.{}.{}",
            b64url_encode(br#"{"alg":"EdDSA","kid":"weak"}"#),
            b64url_encode(br#"{"iss":"issuer","aud":"aud","sub":"account","iat":1,"exp":10}"#),
            b64url_encode(&sig)
        );
        assert_eq!(
            verify_jwt(
                &token,
                &[JwksKey {
                    kid: "weak".into(),
                    key: VerifyingKey::from_bytes(&public).unwrap()
                }],
                "issuer",
                "aud",
                2,
                900
            ),
            Err(JwtError::BadSignature)
        );
    }
    use ed25519_dalek::{Signer, SigningKey};

    /// A static signed fixture in the account service's format: one JWKS
    /// with two keys (rotation overlap), tokens signed under each.
    fn fixture() -> (Vec<JwksKey>, SigningKey, SigningKey) {
        let k1 = SigningKey::from_bytes(&[0x21; 32]);
        let k2 = SigningKey::from_bytes(&[0x22; 32]);
        let jwks = format!(
            r#"{{"keys":[
                {{"kty":"OKP","crv":"Ed25519","kid":"2026-07-a","x":"{}"}},
                {{"kty":"OKP","crv":"Ed25519","kid":"2026-07-b","x":"{}"}},
                {{"kty":"RSA","kid":"legacy","n":"xx","e":"AQAB"}}
            ]}}"#,
            b64url_encode(&k1.verifying_key().to_bytes()),
            b64url_encode(&k2.verifying_key().to_bytes()),
        );
        (parse_jwks(&jwks).unwrap(), k1, k2)
    }

    fn token(key: &SigningKey, kid: &str, claims: serde_json::Value) -> String {
        let h = b64url_encode(
            serde_json::to_string(&serde_json::json!({"alg":"EdDSA","kid":kid}))
                .unwrap()
                .as_bytes(),
        );
        let p = b64url_encode(serde_json::to_string(&claims).unwrap().as_bytes());
        let signed = format!("{h}.{p}");
        let sig = key.sign(signed.as_bytes());
        format!("{signed}.{}", b64url_encode(&sig.to_bytes()))
    }

    /// `now` for the matrix below. Claims are minted around it so the
    /// token is live: issued 100s ago, expiring 100s ahead.
    const NOW: u64 = 1_900_000_000;

    fn good_claims() -> serde_json::Value {
        serde_json::json!({
            "sub": "01J0ACCOUNTULID",
            "iss": "https://account.cortexkit.io",
            "aud": "cortexkit",
            "iat": NOW - 100,
            "exp": NOW + 100,
        })
    }

    #[test]
    fn valid_tokens_under_both_rotation_keys() {
        let (jwks, k1, k2) = fixture();
        for (key, kid) in [(&k1, "2026-07-a"), (&k2, "2026-07-b")] {
            let t = token(key, kid, good_claims());
            let claims = verify_jwt(
                &t,
                &jwks,
                "https://account.cortexkit.io",
                "cortexkit",
                NOW,
                ACCOUNT_JWT_MAX_LIFETIME_SECS,
            )
            .unwrap();
            assert_eq!(claims.sub, "01J0ACCOUNTULID");
            assert!(claims.ent.is_empty());
        }
        // Unknown key types in the JWKS were skipped, both Ed25519
        // keys parsed.
        assert_eq!(jwks.len(), 2);
    }

    #[test]
    fn ent_claims_parse_when_present() {
        let (jwks, k1, _) = fixture();
        let mut c = good_claims();
        c["ent"] = serde_json::json!(["engram.backup"]);
        let t = token(&k1, "2026-07-a", c);
        let claims = verify_jwt(
            &t,
            &jwks,
            "https://account.cortexkit.io",
            "cortexkit",
            NOW,
            ACCOUNT_JWT_MAX_LIFETIME_SECS,
        )
        .unwrap();
        assert_eq!(claims.ent, vec!["engram.backup"]);
    }

    /// A repeated `kid` makes the effective key a function of array
    /// order, which is a security question answered by accident. Both
    /// arms run against ONE fixture so the only variable is the repeat:
    /// the control proves the same document parses when the ids differ,
    /// so the refusal cannot be passing because the fixture is broken
    /// for some unrelated reason.
    #[test]
    fn a_repeated_kid_is_refused_rather_than_resolved_by_order() {
        let k1 = SigningKey::from_bytes(&[0x11; 32]);
        let k2 = SigningKey::from_bytes(&[0x22; 32]);
        let jwks = |kid_a: &str, kid_b: &str| {
            format!(
                r#"{{"keys":[
                    {{"kty":"OKP","crv":"Ed25519","kid":"{kid_a}","x":"{}"}},
                    {{"kty":"OKP","crv":"Ed25519","kid":"{kid_b}","x":"{}"}}
                ]}}"#,
                b64url_encode(&k1.verifying_key().to_bytes()),
                b64url_encode(&k2.verifying_key().to_bytes()),
            )
        };

        // Control: distinct ids, same two keys, same shape.
        assert_eq!(
            parse_jwks(&jwks("acct-a", "acct-b")).map(|keys| keys.len()),
            Ok(2),
        );

        // Treatment: the id repeats, so "which key is acct-a" has two
        // answers and the document is refused whole.
        assert_eq!(
            parse_jwks(&jwks("acct-a", "acct-a")).map(|keys| keys.len()),
            Err(JwtError::DuplicateKid),
        );
    }

    #[test]
    fn rejection_matrix() {
        let (jwks, k1, _) = fixture();
        let iss = "https://account.cortexkit.io";
        let aud = "cortexkit";
        let now = NOW;

        // alg confusion: HS256/none rejected at parse.
        for alg in ["HS256", "none", "RS256"] {
            let h = b64url_encode(format!(r#"{{"alg":"{alg}","kid":"2026-07-a"}}"#).as_bytes());
            let p = b64url_encode(serde_json::to_string(&good_claims()).unwrap().as_bytes());
            let t = format!("{h}.{p}.AAAA");
            assert_eq!(
                verify_jwt(&t, &jwks, iss, aud, now, ACCOUNT_JWT_MAX_LIFETIME_SECS),
                Err(JwtError::BadAlg),
                "{alg}"
            );
        }

        // Unknown kid.
        let t = token(&k1, "2026-06-retired", good_claims());
        assert_eq!(
            verify_jwt(&t, &jwks, iss, aud, now, ACCOUNT_JWT_MAX_LIFETIME_SECS),
            Err(JwtError::UnknownKid)
        );

        // Signature from a key not in the JWKS (kid spoofed).
        let outsider = SigningKey::from_bytes(&[0x66; 32]);
        let t = token(&outsider, "2026-07-a", good_claims());
        assert_eq!(
            verify_jwt(&t, &jwks, iss, aud, now, ACCOUNT_JWT_MAX_LIFETIME_SECS),
            Err(JwtError::BadSignature)
        );

        // Expired.
        let t = token(&k1, "2026-07-a", good_claims());
        assert_eq!(
            verify_jwt(
                &t,
                &jwks,
                iss,
                aud,
                NOW + 101,
                ACCOUNT_JWT_MAX_LIFETIME_SECS
            ),
            Err(JwtError::Expired)
        );

        // Wrong issuer / audience.
        let mut c = good_claims();
        c["iss"] = serde_json::json!("https://evil.example");
        let t = token(&k1, "2026-07-a", c);
        assert_eq!(
            verify_jwt(&t, &jwks, iss, aud, now, ACCOUNT_JWT_MAX_LIFETIME_SECS),
            Err(JwtError::WrongIssuer)
        );
        let mut c = good_claims();
        c["aud"] = serde_json::json!("other");
        let t = token(&k1, "2026-07-a", c);
        assert_eq!(
            verify_jwt(&t, &jwks, iss, aud, now, ACCOUNT_JWT_MAX_LIFETIME_SECS),
            Err(JwtError::WrongAudience)
        );

        // Missing sub.
        let mut c = good_claims();
        c.as_object_mut().unwrap().remove("sub");
        let t = token(&k1, "2026-07-a", c);
        assert_eq!(
            verify_jwt(&t, &jwks, iss, aud, now, ACCOUNT_JWT_MAX_LIFETIME_SECS),
            Err(JwtError::NoSubject)
        );

        // Tampered payload.
        let t = token(&k1, "2026-07-a", good_claims());
        let mut parts: Vec<&str> = t.split('.').collect();
        let mut c = good_claims();
        c["sub"] = serde_json::json!("01J0OTHERACCOUNT");
        let forged = b64url_encode(serde_json::to_string(&c).unwrap().as_bytes());
        parts[1] = &forged;
        let t2 = parts.join(".");
        assert_eq!(
            verify_jwt(&t2, &jwks, iss, aud, now, ACCOUNT_JWT_MAX_LIFETIME_SECS),
            Err(JwtError::BadSignature)
        );
    }

    /// The minted-lifetime ceiling, at its exact boundary in both
    /// directions and for both credential profiles.
    ///
    /// The ceiling is measured on `exp - iat`, NOT on remaining
    /// lifetime, and these arms are what pin that: an over-long token is
    /// refused at the moment it is issued and stays refused as it ages.
    /// A remaining-lifetime cap would admit this same token once enough
    /// of its window had elapsed — turning "minted too long" into "wait
    /// a while and try again".
    #[test]
    fn a_minted_lifetime_over_the_profile_ceiling_is_refused() {
        let (jwks, k1, _) = fixture();
        let iss = "https://account.cortexkit.io";

        let minted = |iat: u64, exp: u64, aud: &str| {
            let mut claims = good_claims();
            claims["iat"] = serde_json::json!(iat);
            claims["exp"] = serde_json::json!(exp);
            claims["aud"] = serde_json::json!(aud);
            token(&k1, "2026-07-a", claims)
        };

        for (profile, ceiling, aud) in [
            ("account jwt", ACCOUNT_JWT_MAX_LIFETIME_SECS, "cortexkit"),
            (
                "engram-enable attestation",
                ATTESTATION_MAX_LIFETIME_SECS,
                ENGRAM_ENABLE_AUD,
            ),
        ] {
            // Exactly at the ceiling: admitted. Without this arm the
            // refusal below could be satisfied by a check that refuses
            // everything, which is the cheapest way to pass a negative.
            let at = minted(NOW - 1, NOW - 1 + ceiling, aud);
            assert!(
                verify_jwt(&at, &jwks, iss, aud, NOW, ceiling).is_ok(),
                "{profile}: a token minted at exactly the ceiling must verify"
            );

            // One second over: refused, and refused for the lifetime
            // rather than for expiry — the token is still well inside
            // its window at `NOW`.
            let over = minted(NOW - 1, NOW - 1 + ceiling + 1, aud);
            assert_eq!(
                verify_jwt(&over, &jwks, iss, aud, NOW, ceiling),
                Err(JwtError::ExcessiveLifetime),
                "{profile}: one second over the ceiling must refuse"
            );

            // The same over-long token, aged until its REMAINING
            // lifetime is comfortably under the ceiling. Still refused:
            // this is the arm a remaining-lifetime cap would fail.
            let aged = NOW - 1 + ceiling;
            assert_eq!(
                verify_jwt(&over, &jwks, iss, aud, aged, ceiling),
                Err(JwtError::ExcessiveLifetime),
                "{profile}: aging an over-long token must not rescue it"
            );
        }
    }

    /// Zero skew has a consequence beyond expiry: a token whose validity
    /// window has not opened is as unusable as one that has closed, and
    /// a time claim that cannot be READ must refuse rather than be
    /// skipped. A malformed `nbf` that is ignored reads as satisfied
    /// precisely because it could not be parsed.
    #[test]
    fn unreadable_or_unopened_time_claims_refuse() {
        let (jwks, k1, _) = fixture();
        let iss = "https://account.cortexkit.io";
        let aud = "cortexkit";
        let signed = |claims: serde_json::Value| token(&k1, "2026-07-a", claims);
        let verify =
            |t: &str, now: u64| verify_jwt(t, &jwks, iss, aud, now, ACCOUNT_JWT_MAX_LIFETIME_SECS);

        // Control: the same claims with a well-formed, already-open
        // `nbf` verify, so every refusal below is about its own defect.
        let mut claims = good_claims();
        claims["nbf"] = serde_json::json!(NOW - 50);
        assert!(verify(&signed(claims), NOW).is_ok(), "an open nbf verifies");

        // `nbf` still ahead.
        let mut claims = good_claims();
        claims["nbf"] = serde_json::json!(NOW + 1);
        assert_eq!(
            verify(&signed(claims), NOW),
            Err(JwtError::NotYetValid),
            "a window that has not opened must refuse"
        );

        // `nbf` present but unreadable, in each shape a real encoder
        // might produce.
        for malformed in [
            serde_json::json!("1900000000"),
            serde_json::json!(-1),
            serde_json::json!(1.5),
            serde_json::json!({}),
        ] {
            let mut claims = good_claims();
            claims["nbf"] = malformed.clone();
            assert_eq!(
                verify(&signed(claims), NOW),
                Err(JwtError::Malformed),
                "an unreadable nbf ({malformed}) must refuse, never be skipped"
            );
        }

        // Issued in the future.
        let mut claims = good_claims();
        claims["iat"] = serde_json::json!(NOW + 1);
        claims["exp"] = serde_json::json!(NOW + 100);
        assert_eq!(
            verify(&signed(claims), NOW),
            Err(JwtError::FutureIssued),
            "an issuance time we have not reached must refuse"
        );

        // `iat` absent entirely. Required, because the lifetime ceiling
        // is computed from it: omitting it would otherwise buy an
        // unbounded window by leaving out a claim.
        let mut claims = good_claims();
        claims.as_object_mut().unwrap().remove("iat");
        assert_eq!(
            verify(&signed(claims), NOW),
            Err(JwtError::Malformed),
            "a token with no iat has no measurable lifetime"
        );

        // Zero-width window, already past: refused as expired, which is
        // checked first, so this arm never reaches the window-shape check.
        let mut claims = good_claims();
        claims["iat"] = serde_json::json!(NOW - 1);
        claims["exp"] = serde_json::json!(NOW - 1);
        assert_eq!(
            verify(&signed(claims), NOW),
            Err(JwtError::Expired),
            "a zero-width window is closed"
        );

        // Inverted window that has not expired: `exp` is still ahead, so
        // the expiry check passes and the window-shape check decides. The
        // issuance time is ahead too, so without that check the token
        // would be refused for FutureIssued instead.
        let mut claims = good_claims();
        claims["iat"] = serde_json::json!(NOW + 10);
        claims["exp"] = serde_json::json!(NOW + 5);
        assert_eq!(
            verify(&signed(claims), NOW),
            Err(JwtError::Malformed),
            "a window that closes before it opens is malformed"
        );
    }

    #[test]
    fn b64url_roundtrip() {
        for len in 0..40 {
            let data: Vec<u8> = (0..len as u8).collect();
            assert_eq!(b64url_decode(&b64url_encode(&data)).unwrap(), data);
        }
        assert!(b64url_decode("a").is_none(), "len 1 mod 4 invalid");
        assert!(b64url_decode("ab=d").is_none(), "padding chars invalid");
    }
}

#[cfg(test)]
mod canonical_tests {
    use super::*;
    #[test]
    fn base64url_rejects_nonzero_unused_bits() {
        assert_eq!(b64url_decode("AA"), Some(vec![0]));
        assert_eq!(b64url_decode("AAA"), Some(vec![0, 0]));
        assert_eq!(b64url_decode("AB"), None);
        assert_eq!(b64url_decode("AAB"), None);
    }
}
