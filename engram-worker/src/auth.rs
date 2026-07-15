//! Worker-edge authentication: cortexkit-account JWT (the read/
//! transport gate). Mutations are authorized by §2A signed requests in
//! the DO — a JWT alone can never mutate (REQ-2A-1).
//!
//! JWKS source: the `ACCOUNT_JWKS` env var (inline JSON — the static
//! fixture posture while account.cortexkit.io is pre-prod) or, when
//! `ACCOUNT_JWKS_URL` is set, a fetch with cache. The verification
//! itself is engram-core's (the same Rust the clients run).

use engram_core::jwt::{parse_jwks, verify_jwt, Claims, JwksKey};
use worker::*;

const EXPECTED_ISS: &str = "https://account.cortexkit.io";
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
