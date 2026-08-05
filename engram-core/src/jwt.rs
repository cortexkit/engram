//! cortexkit-account JWT verification (the identity contract the
//! engram Worker consumes): compact JWS, EdDSA (Ed25519) only, keys
//! from the account service's published JWKS (kid-matched, two-key
//! rotation overlap).
//!
//! This is the READ/entitlement gate only — mutations ride §2A signed
//! requests, never JWTs. Per the CKCRED build-ahead contract the gate
//! is `sub` presence (a valid account identity); the `ent` claims
//! array joins as a one-line check when the account service ships
//! entitlements.
//!
//! No external JWT crate: the format is three base64url segments and
//! one Ed25519 verify — a dependency would be more surface than the
//! ~hundred lines it saves (and the alg-confusion class disappears by
//! construction: anything but EdDSA is rejected at parse).

use ed25519_dalek::{Signature, Verifier, VerifyingKey};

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
    /// The token is not valid yet (`nbf` in the future).
    NotYetValid,

    WrongIssuer,
    WrongAudience,
    /// No sub claim — no account identity, nothing to gate on.
    NoSubject,
    /// An attestation's purpose/tuple claim is missing, malformed, or
    /// not 32 bytes (§2A.5a bootstrap tuple).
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

/// A verified engram-enable step-up attestation (§2A.5a). The bootstrap
/// tuple is decoded to raw bytes so callers compare against the values
/// their op carries (locator, BLAKE3(wrapper), genesis hash) directly —
/// no base64 re-encoding on the hot path.
#[derive(Debug, PartialEq, Eq)]
pub struct Attestation {
    pub sub: String,
    pub wrapper_locator: [u8; 32],
    pub wrapper_ct_hash: [u8; 32],
    pub genesis_hash: [u8; 32],
}

/// The audience + purpose that scope an engram-enable attestation. A
/// resting account JWT (aud=cortexkit-fed) can never satisfy these.
pub const ENGRAM_ENABLE_AUD: &str = "cortexkit-account:engram-enable";
pub const ENGRAM_ENABLE_PURPOSE: &str = "engram-enable";

/// Verify an engram-enable attestation (§2A.5a bootstrap authorization):
/// full JWT verification (EdDSA, kid, exp, iss) with the audience pinned
/// to ENGRAM_ENABLE_AUD, `purpose` = ENGRAM_ENABLE_PURPOSE, and the
/// three bootstrap-tuple claims present and 32 bytes each. Returns the
/// decoded tuple; the caller enforces tuple EQUALITY against the op it
/// authorizes (that binding is what stops a stolen resting JWT).
pub fn verify_attestation(
    token: &str,
    jwks: &[JwksKey],
    expected_iss: &str,
    now_unix: u64,
) -> Result<Attestation, JwtError> {
    // Signature + exp + iss + aud are exactly verify_jwt's checks with
    // the engram-enable audience; reuse it, then read the extra claims.
    let claims = verify_jwt(token, jwks, expected_iss, ENGRAM_ENABLE_AUD, now_unix)?;
    // Re-parse the payload for purpose + tuple (verify_jwt already
    // proved the signature, so re-decoding is safe).
    let payload = token.split('.').nth(1).ok_or(JwtError::Malformed)?;
    let body: serde_json::Value =
        serde_json::from_slice(&b64url_decode(payload).ok_or(JwtError::Malformed)?)
            .map_err(|_| JwtError::Malformed)?;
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
        wrapper_locator: tuple32("wrapper_locator")?,
        wrapper_ct_hash: tuple32("wrapper_ct_hash")?,
        genesis_hash: tuple32("genesis_hash")?,
    })
}

/// Verify a compact JWT: EdDSA only, kid-matched key, exp against
/// `now_unix`, iss/aud pinned, sub required.
pub fn verify_jwt(
    token: &str,
    jwks: &[JwksKey],
    expected_iss: &str,
    expected_aud: &str,
    now_unix: u64,
) -> Result<Claims, JwtError> {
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
    let kid = header["kid"].as_str().ok_or(JwtError::Malformed)?;
    let key = jwks
        .iter()
        .find(|k| k.kid == kid)
        .map(|k| &k.key)
        .ok_or(JwtError::UnknownKid)?;

    let sig_bytes = b64url_decode(s).ok_or(JwtError::Malformed)?;
    let sig = Signature::from_slice(&sig_bytes).map_err(|_| JwtError::Malformed)?;
    let signed = format!("{h}.{p}");
    key.verify(signed.as_bytes(), &sig)
        .map_err(|_| JwtError::BadSignature)?;

    // Claims are read ONLY after the signature verifies.
    let claims: serde_json::Value =
        serde_json::from_slice(&b64url_decode(p).ok_or(JwtError::Malformed)?)
            .map_err(|_| JwtError::Malformed)?;
    let exp = claims["exp"].as_u64().ok_or(JwtError::Expired)?;
    if now_unix >= exp {
        return Err(JwtError::Expired);
    }
    // No skew allowance in either direction. Accepting a token past its
    // expiry extends it unilaterally, and accepting one before it starts
    // honours a validity window the issuer has not opened yet; both edges
    // belong to the issuer, so there is no tolerance constant to tune.
    //
    // NOTE: there is deliberately NO cap on remaining lifetime here. A
    // relying party that honours any expiry has delegated its own
    // compromise window to the issuer, so a bound is worth having — but
    // its value is an issuance-policy decision, not ours to pick, and
    // guessing one risks refusing a legitimately longer-lived class such
    // as the engram-enable attestation.
    if let Some(nbf) = claims["nbf"].as_u64() {
        if now_unix < nbf {
            return Err(JwtError::NotYetValid);
        }
    }
    if claims["iss"].as_str() != Some(expected_iss) {
        return Err(JwtError::WrongIssuer);
    }
    if claims["aud"].as_str() != Some(expected_aud) {
        return Err(JwtError::WrongAudience);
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
    Ok(Claims {
        sub: sub.to_string(),
        ent,
    })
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
                out.push((acc >> 16) as u8);
                out.push((acc >> 8) as u8);
            }
            2 => out.push((acc >> 16) as u8),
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
    use ed25519_dalek::{Signer, SigningKey};

    /// A static signed fixture, the shape CKCRED publishes: one JWKS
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

    fn good_claims() -> serde_json::Value {
        serde_json::json!({
            "sub": "01J0ACCOUNTULID",
            "iss": "https://account.cortexkit.io",
            "aud": "cortexkit",
            "exp": 2_000_000_000u64,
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
                1_900_000_000,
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
            1_900_000_000,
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
        let now = 1_900_000_000;

        // alg confusion: HS256/none rejected at parse.
        for alg in ["HS256", "none", "RS256"] {
            let h = b64url_encode(format!(r#"{{"alg":"{alg}","kid":"2026-07-a"}}"#).as_bytes());
            let p = b64url_encode(serde_json::to_string(&good_claims()).unwrap().as_bytes());
            let t = format!("{h}.{p}.AAAA");
            assert_eq!(
                verify_jwt(&t, &jwks, iss, aud, now),
                Err(JwtError::BadAlg),
                "{alg}"
            );
        }

        // Unknown kid.
        let t = token(&k1, "2026-06-retired", good_claims());
        assert_eq!(
            verify_jwt(&t, &jwks, iss, aud, now),
            Err(JwtError::UnknownKid)
        );

        // Signature from a key not in the JWKS (kid spoofed).
        let outsider = SigningKey::from_bytes(&[0x66; 32]);
        let t = token(&outsider, "2026-07-a", good_claims());
        assert_eq!(
            verify_jwt(&t, &jwks, iss, aud, now),
            Err(JwtError::BadSignature)
        );

        // Expired.
        let t = token(&k1, "2026-07-a", good_claims());
        assert_eq!(
            verify_jwt(&t, &jwks, iss, aud, 2_000_000_001),
            Err(JwtError::Expired)
        );

        // Wrong issuer / audience.
        let mut c = good_claims();
        c["iss"] = serde_json::json!("https://evil.example");
        let t = token(&k1, "2026-07-a", c);
        assert_eq!(
            verify_jwt(&t, &jwks, iss, aud, now),
            Err(JwtError::WrongIssuer)
        );
        let mut c = good_claims();
        c["aud"] = serde_json::json!("other");
        let t = token(&k1, "2026-07-a", c);
        assert_eq!(
            verify_jwt(&t, &jwks, iss, aud, now),
            Err(JwtError::WrongAudience)
        );

        // Missing sub.
        let mut c = good_claims();
        c.as_object_mut().unwrap().remove("sub");
        let t = token(&k1, "2026-07-a", c);
        assert_eq!(
            verify_jwt(&t, &jwks, iss, aud, now),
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
            verify_jwt(&t2, &jwks, iss, aud, now),
            Err(JwtError::BadSignature)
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
