//! Worker-edge authentication: cortexkit-account JWT (the read/
//! transport gate). Mutations are authorized by §2A signed requests in
//! the DO — a JWT alone can never mutate (REQ-2A-1).
//!
//! JWKS source: the `ACCOUNT_JWKS` env var (inline JSON — the static
//! fixture posture while account.cortexkit.io is pre-prod) or, when
//! `ACCOUNT_JWKS_URL` is set, a fetch with cache. The verification
//! itself is engram-core's (the same Rust the clients run).

use engram_core::jwt::{
    parse_jwks, verify_attestation, verify_jwt, Attestation, Claims, JwksKey,
};
use worker::*;

const EXPECTED_ISS: &str = "https://account.cortexkit.io";

/// Header carrying the engram-enable step-up attestation (§2A.5a) on
/// the two bootstrap operations (wrapper PUT, GENESIS_CREATE).
pub const ATTESTATION_HEADER: &str = "x-engram-enable-attestation";

/// Whether bootstrap-attestation enforcement is active. Flipped ON at
/// the prod cutover via the ENGRAM_ENFORCE_ATTESTATION env var (same
/// gate as the JWKS swap) — OFF in the pre-prod fixture posture so the
/// module's own genesis path works before the enable-ceremony UX ships.
/// Accept any conventional truthy spelling so the deploy value and the
/// runbook cannot silently disagree (a "1" that reads as off would leave the
/// genesis squatting gate open — the exact failure this flag exists to
/// prevent).
pub fn is_truthy(value: &str) -> bool {
    let value = value.trim().to_ascii_lowercase();
    value == "true" || value == "1" || value == "on" || value == "yes"
}

pub fn attestation_enforced(env: &Env) -> bool {
    env.var("ENGRAM_ENFORCE_ATTESTATION")
        .map(|v| is_truthy(&v.to_string()))
        .unwrap_or(false)
}

/// Verify an engram-enable attestation from the request header against
/// the same JWKS as account JWTs. Returns the decoded bootstrap tuple
/// (Ok(Some)) when a valid one is present, Ok(None) when the header is
/// absent, or Err(response) when a present attestation is invalid
/// (never silently ignored — a bad attestation is a hard 401).
pub async fn verify_request_attestation(
    req: &Request,
    env: &Env,
) -> std::result::Result<Option<Attestation>, Result<Response>> {
    let Some(token) = req.headers().get(ATTESTATION_HEADER).ok().flatten() else {
        return Ok(None);
    };
    let jwks = match load_jwks(env).await {
        Ok(j) => j,
        Err(why) => {
            console_error!("JWKS unavailable: {why}");
            return Err(Response::error("identity backend unavailable", 503));
        }
    };
    let now = Date::now().as_millis() / 1000;
    match verify_attestation(&token, &jwks, EXPECTED_ISS, now) {
        Ok(att) => Ok(Some(att)),
        Err(_) => Err(Response::error("invalid engram-enable attestation", 401)),
    }
}
// The audience production jwt.ts issues (CKCRED contract fixture
// account-jwt-sample.json proved the real value; "cortexkit" was our
// pre-contract guess and would have rejected every real token).
const EXPECTED_AUD: &str = "cortexkit-fed";

async fn load_jwks(env: &Env) -> std::result::Result<Vec<JwksKey>, String> {
    // Inline JWKS (fixture/dev posture) takes precedence. Checked in
    // both binding classes: `wrangler secret put` lands in secrets,
    // a wrangler.toml [vars] entry lands in vars.
    if let Ok(inline) = env.secret("ACCOUNT_JWKS") {
        return parse_jwks(&inline.to_string()).map_err(|e| format!("inline JWKS: {e:?}"));
    }
    if let Ok(inline) = env.var("ACCOUNT_JWKS") {
        return parse_jwks(&inline.to_string()).map_err(|e| format!("inline JWKS: {e:?}"));
    }
    if let Ok(url) = env.var("ACCOUNT_JWKS_URL") {
        let mut resp = Fetch::Url(
            url.to_string()
                .parse()
                .map_err(|e| format!("JWKS url: {e}"))?,
        )
        .send()
        .await
        .map_err(|e| format!("JWKS fetch: {e}"))?;
        let body = resp.text().await.map_err(|e| format!("JWKS body: {e}"))?;
        return parse_jwks(&body).map_err(|e| format!("fetched JWKS: {e:?}"));
    }
    Err("no ACCOUNT_JWKS / ACCOUNT_JWKS_URL configured".into())
}

/// Canonical account addressing: a prod JWT's `sub` is CKCRED's account
/// ULID (26-char Crockford); every DO name, R2 prefix, and module URL
/// uses the decoded bytes as 32 lowercase hex chars. This is the ONE
/// place the two encodings meet — everything downstream of the edge
/// speaks hex only. The 32-hex-char form is also accepted directly
/// because the rollback posture (re-minted fixture JWKS) issues hex
/// subs; the two encodings are disjoint by length and charset.
pub fn account_hex_from_sub(sub: &str) -> Option<String> {
    if sub.len() == 32 && sub.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Some(sub.to_ascii_lowercase());
    }
    let bytes = engram_core::ulid::decode(sub)?;
    Some(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

/// Verify the Bearer token; on failure returns the ready error
/// Response (so call sites stay one-line).
pub async fn verify_request_jwt(
    req: &Request,
    env: &Env,
) -> std::result::Result<Claims, Result<Response>> {
    let header = req
        .headers()
        .get("authorization")
        .ok()
        .flatten()
        .unwrap_or_default();
    let Some(token) = header.strip_prefix("Bearer ") else {
        return Err(Response::error("missing bearer token", 401));
    };
    let jwks = match load_jwks(env).await {
        Ok(j) => j,
        Err(why) => {
            // A missing/corrupt trust root is a server misconfiguration:
            // fail closed with 503, never bypass.
            console_error!("JWKS unavailable: {why}");
            return Err(Response::error("identity backend unavailable", 503));
        }
    };
    let now = Date::now().as_millis() / 1000;
    match verify_jwt(token, &jwks, EXPECTED_ISS, EXPECTED_AUD, now) {
        Ok(claims) => Ok(claims),
        Err(_) => Err(Response::error("invalid token", 401)),
    }
}

#[cfg(test)]
mod tests {
    use super::is_truthy;

    #[test]
    fn enforcement_flag_accepts_every_conventional_spelling() {
        for on in ["1", "true", "TRUE", "on", "Yes", " 1 "] {
            assert!(is_truthy(on), "{on:?} must enable enforcement");
        }
        for off in ["0", "false", "off", "no", ""] {
            assert!(!is_truthy(off), "{off:?} must not enable enforcement");
        }
    }
}
