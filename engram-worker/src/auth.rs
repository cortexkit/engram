//! Worker-edge authentication profiles.
//!
//! Account JWTs remain the bootstrap/interactive credential.  Enrolled devices
//! use a separate, short-lived engram worker token; the header type is parsed
//! before choosing a verifier so neither profile can fall through to the
//! other verifier.

use engram_core::jwt::{parse_jwks, verify_attestation, verify_jwt, Attestation, Claims, JwksKey};
use engram_core::worker_token::{verify as verify_worker_token, WorkerTokenClaims};
use worker::*;

const EXPECTED_ISS: &str = "https://account.cortexkit.io";
const EXPECTED_AUD: &str = "cortexkit-fed";
pub const ATTESTATION_HEADER: &str = "x-engram-enable-attestation";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialProfile {
    AccountJwt,
    WorkerToken,
}

#[derive(Debug, Clone)]
pub struct AuthenticatedRequest {
    pub sub: String,
    pub profile: CredentialProfile,
    #[allow(dead_code)]
    pub worker: Option<WorkerTokenClaims>,
}

impl AuthenticatedRequest {
    pub fn is_worker_token(&self) -> bool {
        self.profile == CredentialProfile::WorkerToken
    }
}

pub fn is_truthy(value: &str) -> bool {
    let value = value.trim().to_ascii_lowercase();
    value == "true" || value == "1" || value == "on" || value == "yes"
}

pub fn attestation_enforced(env: &Env) -> bool {
    env.var("ENGRAM_ENFORCE_ATTESTATION")
        .map(|v| is_truthy(&v.to_string()))
        .unwrap_or(false)
}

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

/// Decode the optional signing seed before an account DO transaction starts.
pub fn worker_token_seed(env: &Env) -> Option<[u8; 32]> {
    let value = env.secret("WORKER_TOKEN_SEED").ok()?.to_string();
    decode_hex::<32>(&value)
}

pub fn worker_token_keys(env: &Env) -> std::result::Result<Vec<JwksKey>, String> {
    let seed = worker_token_seed(env).ok_or_else(|| "WORKER_TOKEN_SEED unavailable".to_string())?;
    let signing = ed25519_dalek::SigningKey::from_bytes(&seed);
    let mut keys = vec![JwksKey {
        kid: worker_kid(&signing.verifying_key()),
        key: signing.verifying_key(),
    }];
    let extras = env
        .var("WORKER_TOKEN_PUBKEYS_EXTRA")
        .map(|value| value.to_string())
        .unwrap_or_default();
    for value in extras
        .split(',')
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        let bytes =
            decode_hex::<32>(value).ok_or_else(|| "invalid extra worker pubkey".to_string())?;
        let key = ed25519_dalek::VerifyingKey::from_bytes(&bytes)
            .map_err(|_| "invalid extra worker pubkey".to_string())?;
        let kid = worker_kid(&key);
        if !keys.iter().any(|candidate| candidate.kid == kid) {
            keys.push(JwksKey { kid, key });
        }
    }
    Ok(keys)
}

pub fn worker_kid(key: &ed25519_dalek::VerifyingKey) -> String {
    format!(
        "ewt-{}",
        blake3::hash(&key.to_bytes()).as_bytes()[..4]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    )
}

fn decode_hex<const N: usize>(value: &str) -> Option<[u8; N]> {
    let value = value.trim();
    if value.len() != N * 2 {
        return None;
    }
    let mut out = [0u8; N];
    for (index, pair) in value.as_bytes().chunks_exact(2).enumerate() {
        let high = (pair[0] as char).to_digit(16)?;
        let low = (pair[1] as char).to_digit(16)?;
        out[index] = ((high << 4) | low) as u8;
    }
    Some(out)
}

async fn load_jwks(env: &Env) -> std::result::Result<Vec<JwksKey>, String> {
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

pub fn account_hex_from_sub(sub: &str) -> Option<String> {
    if sub.len() == 32 && sub.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Some(sub.to_ascii_lowercase());
    }
    let bytes = engram_core::ulid::decode(sub)?;
    Some(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

fn bearer_token(req: &Request) -> std::result::Result<String, Result<Response>> {
    let header = req
        .headers()
        .get("authorization")
        .ok()
        .flatten()
        .unwrap_or_default();
    header
        .strip_prefix("Bearer ")
        .map(str::to_string)
        .ok_or_else(|| Response::error("missing bearer token", 401))
}

/// Verify the bearer token, selecting the worker-token profile solely from
/// the signed JWS header's `typ` value.
pub async fn verify_request_jwt(
    req: &Request,
    env: &Env,
) -> std::result::Result<AuthenticatedRequest, Result<Response>> {
    let token = bearer_token(req)?;
    let header = token
        .split('.')
        .next()
        .and_then(engram_core::jwt::b64url_decode);
    let header: serde_json::Value = match header
        .as_deref()
        .and_then(|bytes| serde_json::from_slice(bytes).ok())
    {
        Some(header) => header,
        None => return Err(Response::error("invalid token", 401)),
    };
    // Closed two-profile envelope: the worker typ selects the worker
    // verifier; an absent typ or the RFC 7519 default selects the CKCRED
    // account verifier; every OTHER typ — including a present non-string
    // typ — is terminal here (no fallthrough to a verifier that never
    // reads typ).
    let typ = match &header["typ"] {
        serde_json::Value::Null => "",
        serde_json::Value::String(value) => value.as_str(),
        _ => return Err(Response::error("invalid token", 401)),
    };
    if !typ.is_empty()
        && typ != engram_core::worker_token::WORKER_TOKEN_TYP
        && !typ.eq_ignore_ascii_case("jwt")
    {
        return Err(Response::error("invalid token", 401));
    }
    if typ == engram_core::worker_token::WORKER_TOKEN_TYP {
        let keys = match worker_token_keys(env) {
            Ok(keys) => keys,
            Err(why) => {
                console_error!("worker token keys unavailable: {why}");
                return Err(Response::error("identity backend unavailable", 503));
            }
        };
        let claims = verify_worker_token(&keys, &token, Date::now().as_millis())
            .map_err(|_| Response::error("invalid token", 401))?;
        return Ok(AuthenticatedRequest {
            sub: claims.sub.clone(),
            profile: CredentialProfile::WorkerToken,
            worker: Some(claims),
        });
    }
    let jwks = match load_jwks(env).await {
        Ok(j) => j,
        Err(why) => {
            console_error!("JWKS unavailable: {why}");
            return Err(Response::error("identity backend unavailable", 503));
        }
    };
    match verify_jwt(
        &token,
        &jwks,
        EXPECTED_ISS,
        EXPECTED_AUD,
        Date::now().as_millis() / 1000,
    ) {
        Ok(Claims { sub, .. }) => Ok(AuthenticatedRequest {
            sub,
            profile: CredentialProfile::AccountJwt,
            worker: None,
        }),
        Err(_) => Err(Response::error("invalid token", 401)),
    }
}

pub fn jwks_json(env: &Env) -> std::result::Result<String, String> {
    let keys = worker_token_keys(env)?;
    let keys = keys
        .iter()
        .map(|key| {
            serde_json::json!({
                "kty": "OKP",
                "crv": "Ed25519",
                "kid": key.kid,
                "use": "sig",
                "x": engram_core::jwt::b64url_encode(&key.key.to_bytes()),
            })
        })
        .collect::<Vec<_>>();
    serde_json::to_string(&serde_json::json!({"keys": keys}))
        .map_err(|e| format!("JWKS encoding failed: {e}"))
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
