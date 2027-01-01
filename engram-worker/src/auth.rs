//! Worker-edge authentication profiles.
//!
//! Account JWTs remain the bootstrap/interactive credential.  Enrolled devices
//! use a separate, short-lived engram worker token; the header type is parsed
//! before choosing a verifier so neither profile can fall through to the
//! other verifier.

use engram_core::jwt::{
    parse_jwks, verify_attestation, verify_jwt, Attestation, Claims, JwksKey, JwtError,
    ACCOUNT_JWT_MAX_LIFETIME_SECS, ATTESTATION_MAX_LIFETIME_SECS,
};
use engram_core::worker_token::{verify as verify_worker_token, WorkerTokenClaims};
use worker::*;

const EXPECTED_ISS: &str = "https://account.cortexkit.io";
const EXPECTED_AUD: &str = "cortexkit-fed";
pub const ATTESTATION_HEADER: &str = "x-engram-enable-attestation";
/// Internal only: the edge sets this after authenticating the attestation as
/// the sole credential. The account object rechecks expiry during its write transaction.
pub(crate) const ENABLE_DEADLINE_HEADER: &str = "x-engram-enable-deadline";
pub(crate) const ENABLE_FORBIDDEN: &str = "engram_enable_attestation_forbidden";
pub(crate) const ENABLE_EXPIRED: &str = "engram_enable_attestation_expired";
// Before backup exists a person may choose a ceiling from 1 to 50 GB. An
// enrolled device must sign a later increase instead of reusing the permission.
pub(crate) const ENABLE_QUOTA_BYTES: std::ops::RangeInclusive<u64> = 1_000_000_000..=50_000_000_000;
pub(crate) const QUOTA_OUT_OF_RANGE: &str = "quota_out_of_range";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialProfile {
    AccountJwt,
    WorkerToken,
    EnableAttestation,
}

#[derive(Debug, Clone)]
pub struct AuthenticatedRequest {
    pub sub: String,
    pub profile: CredentialProfile,
    pub worker: Option<WorkerTokenClaims>,
    pub attestation: Option<Attestation>,
}

pub(crate) fn enable_expired(deadline: Option<u64>) -> bool {
    deadline.is_some_and(|exp| Date::now().as_millis() / 1000 >= exp)
}

pub(crate) fn enable_deadline(req: &Request) -> Result<Option<u64>> {
    req.headers()
        .get(ENABLE_DEADLINE_HEADER)?
        .map(|value| {
            value
                .parse()
                .map_err(|_| Error::RustError("invalid internal enable deadline".into()))
        })
        .transpose()
}

pub(crate) async fn verify_enable_only(
    req: &Request,
    env: &Env,
) -> std::result::Result<Option<AuthenticatedRequest>, Result<Response>> {
    // Authorization, even if malformed, must never fall back to another profile.
    if req.headers().has("authorization").map_err(Err)? {
        return Ok(None);
    }
    Ok(verify_request_attestation(req, env)
        .await?
        .map(|attestation| AuthenticatedRequest {
            sub: attestation.sub.clone(),
            profile: CredentialProfile::EnableAttestation,
            worker: None,
            attestation: Some(attestation),
        }))
}

/// Whether the first record and the first recovery copy of an account need the
/// vault's attestation. Only the exact value `0`, which tests set, turns that
/// off. A setting that is missing or misspelled after a release must not.
pub fn attestation_enforced(env: &Env) -> bool {
    let setting = env.var("ENGRAM_ENFORCE_ATTESTATION").ok();
    enforced_by(setting.map(|value| value.to_string()).as_deref())
}

fn enforced_by(setting: Option<&str>) -> bool {
    setting != Some("0")
}

pub async fn verify_request_attestation(
    req: &Request,
    env: &Env,
) -> std::result::Result<Option<Attestation>, Result<Response>> {
    let Some(token) = req.headers().get(ATTESTATION_HEADER).ok().flatten() else {
        return Ok(None);
    };
    let now = Date::now().as_millis() / 1000;
    match verify_with_rotation_retry(env, |jwks| {
        verify_attestation(
            &token,
            jwks,
            EXPECTED_ISS,
            now,
            ATTESTATION_MAX_LIFETIME_SECS,
        )
    })
    .await
    {
        Ok(att) => Ok(Some(att)),
        Err(VerifyFailure::TrustRootUnavailable(why)) => {
            console_error!("JWKS unavailable: {why}");
            Err(Response::error("identity backend unavailable", 503))
        }
        Err(VerifyFailure::Rejected(why)) => {
            // Logged, never returned: the caller learns only that the
            // attestation was refused, while the Worker log records which
            // check refused it.
            console_error!("attestation rejected: {why:?}");
            Err(Response::error("invalid engram-enable attestation", 401))
        }
    }
}

/// Why a credential did not verify: the trust root could not be loaded
/// (the caller may be blameless, so 503), or the token itself was
/// refused against a trust root we did read (401).
///
/// The distinction is what makes the tail-only reason worth logging:
/// it separates a malformed or expired credential from a trust-root or
/// configuration fault, which have different owners and different
/// remedies, without disclosing either to the caller.
enum VerifyFailure {
    TrustRootUnavailable(String),
    Rejected(JwtError),
}

/// Verify against the cached trust root, and on an unknown `kid` retry
/// ONCE against a forced refetch, subject to an isolate-wide one-minute budget.
///
/// A rotation publishes a new key immediately, but the JWKS is served
/// with a five-minute cache TTL, so between those two moments every
/// token signed by the new key names a `kid` the cached document does
/// not contain. Without the retry that window is a hard outage for
/// every account credential, and it opens on a schedule the issuer
/// controls and we do not observe.
///
/// The retry is deliberately narrow. `UnknownKid` is the ONLY error
/// that can be explained by a stale document — a bad signature, a wrong
/// audience, or an expired token would fail identically against a fresh
/// one, so retrying those would let any attacker force an origin fetch
/// per request. One retry, one cause.
async fn verify_with_rotation_retry<T, F>(
    env: &Env,
    verify: F,
) -> std::result::Result<T, VerifyFailure>
where
    F: Fn(&[JwksKey]) -> std::result::Result<T, JwtError>,
{
    rotation_retry(
        |force_refresh| load_jwks(env, force_refresh),
        verify,
        || JWKS_REFRESH_GATE.allow(Date::now().as_millis()),
    )
    .await
}

/// The retry rule itself, separated from how the trust root is fetched
/// so it can be driven on the host: `load` is called with `false` first
/// and, only on `UnknownKid`, once more with `true`.
async fn rotation_retry<T, F, L, Fut>(
    load: L,
    verify: F,
    allow_refresh: impl Fn() -> bool,
) -> std::result::Result<T, VerifyFailure>
where
    F: Fn(&[JwksKey]) -> std::result::Result<T, JwtError>,
    L: Fn(bool) -> Fut,
    Fut: std::future::Future<Output = std::result::Result<Vec<JwksKey>, String>>,
{
    let jwks = load(false)
        .await
        .map_err(VerifyFailure::TrustRootUnavailable)?;
    match verify(&jwks) {
        Ok(value) => Ok(value),
        Err(JwtError::UnknownKid) if allow_refresh() => {
            let jwks = load(true)
                .await
                .map_err(VerifyFailure::TrustRootUnavailable)?;
            verify(&jwks).map_err(VerifyFailure::Rejected)
        }
        Err(other) => Err(VerifyFailure::Rejected(other)),
    }
}

/// Decode the optional signing seed before an account DO transaction starts.
pub fn worker_token_seed(env: &Env) -> Option<[u8; 32]> {
    let value = env.secret("WORKER_TOKEN_SEED").ok()?.to_string();
    crate::decode_hex::<32>(value.trim())
}

pub fn worker_token_keys(env: &Env) -> std::result::Result<Vec<JwksKey>, String> {
    let seed = worker_token_seed(env).ok_or_else(|| "WORKER_TOKEN_SEED unavailable".to_string())?;
    let extras = env
        .var("WORKER_TOKEN_PUBKEYS_EXTRA")
        .map(|v| v.to_string())
        .unwrap_or_default();
    let fingerprint = format!("{}:{extras}", blake3::hash(&seed));
    if let Ok(cache) = WORKER_KEYS.lock() {
        if let Some((key, keys)) = cache.as_ref().filter(|(key, _)| key == &fingerprint) {
            let _ = key;
            return Ok(keys.clone());
        }
    }
    let signing = ed25519_dalek::SigningKey::from_bytes(&seed);
    let mut keys = vec![JwksKey {
        kid: worker_kid(&signing.verifying_key()),
        key: signing.verifying_key(),
    }];
    for value in extras
        .split(',')
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        let bytes = crate::decode_hex::<32>(value)
            .ok_or_else(|| "invalid extra worker pubkey".to_string())?;
        let key = ed25519_dalek::VerifyingKey::from_bytes(&bytes)
            .map_err(|_| "invalid extra worker pubkey".to_string())?;
        let kid = worker_kid(&key);
        if !keys.iter().any(|candidate| candidate.kid == kid) {
            keys.push(JwksKey { kid, key });
        }
    }
    if let Ok(mut cache) = WORKER_KEYS.lock() {
        *cache = Some((fingerprint, keys.clone()));
    }
    Ok(keys)
}

static WORKER_KEYS: std::sync::Mutex<Option<(String, Vec<JwksKey>)>> = std::sync::Mutex::new(None);
static ACCOUNT_KEYS: std::sync::Mutex<Option<(String, u64, Vec<JwksKey>)>> =
    std::sync::Mutex::new(None);

pub fn worker_kid(key: &ed25519_dalek::VerifyingKey) -> String {
    format!(
        "ewt-{}",
        blake3::hash(&key.to_bytes()).as_bytes()[..4]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    )
}

/// Fetch and parse the account trust root.
///
/// The URL is the only source. An inline `ACCOUNT_JWKS` secret used to
/// take precedence over it, which meant a leftover dev value pinned the
/// trust root permanently: rotations at the issuer would be published
/// and never seen, with nothing in the config to show which source was
/// live. There is no inline path now, so that state is unreachable
/// rather than merely discouraged.
///
/// `force_refresh` bypasses the edge cache. The JWKS is served with a
/// five-minute TTL, so without it a freshly rotated key stays invisible
/// for up to that long and every token signed by it is refused.
async fn load_jwks(env: &Env, force_refresh: bool) -> std::result::Result<Vec<JwksKey>, String> {
    let url = env
        .var("ACCOUNT_JWKS_URL")
        .map_err(|_| "no ACCOUNT_JWKS_URL configured".to_string())?;
    let url: Url = url
        .to_string()
        .parse()
        .map_err(|e| format!("JWKS url: {e}"))?;
    let now = Date::now().as_millis();
    // Bound cache lifetime and key it by URL so deployment trust-root changes
    // and explicit rotation retries cannot reuse a previous issuer's keys.
    if !force_refresh {
        if let Ok(cache) = ACCOUNT_KEYS.lock() {
            if let Some((_, _, keys)) = cache
                .as_ref()
                .filter(|(source, expiry, _)| source == url.as_str() && now < *expiry)
            {
                return Ok(keys.clone());
            }
        }
    }
    let source = url.to_string();
    let request = if force_refresh {
        let mut init = RequestInit::new();
        // cacheTtl 0 expires the entry immediately, so this request goes
        // to the origin instead of being answered from the edge.
        init.with_cf_properties(CfProperties {
            cache_ttl: Some(0),
            ..CfProperties::default()
        });
        Fetch::Request(
            Request::new_with_init(url.as_str(), &init)
                .map_err(|e| format!("JWKS request: {e}"))?,
        )
    } else {
        Fetch::Url(url)
    };
    let mut resp = request
        .send()
        .await
        .map_err(|e| format!("JWKS fetch: {e}"))?;
    if resp.status_code() != 200 {
        return Err(format!("JWKS HTTP {}", resp.status_code()));
    }
    let body = resp.text().await.map_err(|e| format!("JWKS body: {e}"))?;
    let keys = parse_jwks(&body).map_err(|e| format!("fetched JWKS: {e:?}"))?;
    if let Ok(mut cache) = ACCOUNT_KEYS.lock() {
        *cache = Some((source, now.saturating_add(300_000), keys.clone()));
    }
    Ok(keys)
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
    // verifier; an absent typ or the RFC 7519 default selects the account
    // service verifier. Every other typ — including a present non-string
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
            attestation: None,
        });
    }
    let now = Date::now().as_millis() / 1000;
    match verify_with_rotation_retry(env, |jwks| {
        verify_jwt(
            &token,
            jwks,
            EXPECTED_ISS,
            EXPECTED_AUD,
            now,
            ACCOUNT_JWT_MAX_LIFETIME_SECS,
        )
    })
    .await
    {
        Ok(Claims { sub, .. }) => Ok(AuthenticatedRequest {
            sub,
            profile: CredentialProfile::AccountJwt,
            worker: None,
            attestation: None,
        }),
        Err(VerifyFailure::TrustRootUnavailable(why)) => {
            console_error!("JWKS unavailable: {why}");
            Err(Response::error("identity backend unavailable", 503))
        }
        Err(VerifyFailure::Rejected(why)) => {
            console_error!("account jwt rejected: {why:?}");
            Err(Response::error("invalid token", 401))
        }
    }
}

pub(crate) fn restore_bearer(req: &Request) -> Option<String> {
    bearer_token(req).ok()
}

pub(crate) async fn verify_restore_bearer(
    token: Option<&str>,
    env: &Env,
    now_unix_s: u64,
) -> std::result::Result<engram_core::restore_preview::RestoreToken, Result<Response>> {
    use engram_core::restore_preview;

    match verify_account_service_token(token, env, now_unix_s, restore_preview::verify_token).await
    {
        Ok(claims) => Ok(claims),
        Err(VerifyFailure::Rejected(_)) => Err(crate::typed_error(401, "invalid_restore_token")),
        Err(VerifyFailure::TrustRootUnavailable(why)) => {
            console_error!("restore token JWKS unavailable: {why}");
            Err(crate::typed_error(503, "identity_backend_unavailable"))
        }
    }
}

pub(crate) async fn verify_backup_account_token(
    token: &str,
    env: &Env,
    now_unix_s: u64,
) -> Option<engram_core::restore_preview::RestoreToken> {
    verify_account_service_token(
        Some(token),
        env,
        now_unix_s,
        engram_core::restore_preview::verify_backup_token,
    )
    .await
    .ok()
}

async fn verify_account_service_token(
    token: Option<&str>,
    env: &Env,
    now_unix_s: u64,
    verify: impl Fn(
        &str,
        &[JwksKey],
        u64,
    ) -> std::result::Result<
        engram_core::restore_preview::RestoreToken,
        engram_core::restore_preview::TokenError,
    >,
) -> std::result::Result<engram_core::restore_preview::RestoreToken, VerifyFailure> {
    use engram_core::restore_preview::{self, TokenError};

    let token = token
        .filter(|token| restore_preview::has_restore_type(token))
        .ok_or(VerifyFailure::Rejected(JwtError::Malformed))?;
    verify_with_rotation_retry(env, |jwks| {
        verify(token, jwks, now_unix_s).map_err(|why| match why {
            TokenError::UnknownKid => JwtError::UnknownKid,
            _ => JwtError::Malformed,
        })
    })
    .await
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
    use super::{enforced_by, rotation_retry, VerifyFailure};
    use engram_core::jwt::{JwksKey, JwtError};
    use std::cell::RefCell;

    use futures_executor::block_on;

    fn key(kid: &str, seed: u8) -> JwksKey {
        JwksKey {
            kid: kid.to_string(),
            key: ed25519_dalek::SigningKey::from_bytes(&[seed; 32]).verifying_key(),
        }
    }

    /// Records every `force_refresh` value the retry asked for, so a test
    /// can assert BOTH that a refetch happened AND that it was forced. An
    /// unforced second fetch would be answered from the same five-minute
    /// edge cache and would change nothing, while looking identical in a
    /// test that only counted fetches.
    #[derive(Default)]
    struct Loads(RefCell<Vec<bool>>);

    /// The rotation window this exists for: the issuer has published a new
    /// key, the cached document predates it, and every token signed by
    /// that key names a `kid` the cache does not contain. Verification has
    /// to survive that window without operator action.
    #[test]
    fn an_unknown_kid_is_retried_once_against_a_forced_refetch() {
        let loads = Loads::default();
        let stale = vec![key("acct-old", 1)];
        let fresh = vec![key("acct-old", 1), key("acct-new", 2)];

        let result = block_on(rotation_retry(
            |force| {
                loads.0.borrow_mut().push(force);
                let jwks = if force { fresh.clone() } else { stale.clone() };
                std::future::ready(Ok(jwks))
            },
            |jwks| {
                jwks.iter()
                    .find(|candidate| candidate.kid == "acct-new")
                    .map(|candidate| candidate.kid.clone())
                    .ok_or(JwtError::UnknownKid)
            },
            || true,
        ));

        assert_eq!(result.ok(), Some("acct-new".to_string()));
        assert_eq!(
            *loads.0.borrow(),
            vec![false, true],
            "the cached document is tried first, then exactly one FORCED refetch"
        );
    }

    /// The bounding arm, and the reason the retry is narrow: only an
    /// unknown `kid` can be explained by a stale document. A bad signature
    /// or a wrong audience fails identically against a fresh one, so
    /// retrying those would let any caller drive an origin fetch per
    /// request just by presenting garbage.
    #[test]
    fn a_rejection_a_refetch_cannot_fix_is_not_retried() {
        for refused in [
            JwtError::BadSignature,
            JwtError::Expired,
            JwtError::WrongAudience,
            JwtError::WrongIssuer,
            JwtError::DuplicateKid,
        ] {
            let loads = Loads::default();
            let result: std::result::Result<(), VerifyFailure> = block_on(rotation_retry(
                |force| {
                    loads.0.borrow_mut().push(force);
                    std::future::ready(Ok(vec![key("acct-old", 1)]))
                },
                |_| Err(refused.clone()),
                || true,
            ));

            assert!(matches!(result, Err(VerifyFailure::Rejected(_))));
            assert_eq!(
                *loads.0.borrow(),
                vec![false],
                "{refused:?} must not trigger a refetch"
            );
        }
    }

    #[test]
    fn only_an_exact_zero_turns_the_attestation_off() {
        assert!(!enforced_by(Some("0")));
        for on in [
            None,
            Some("1"),
            Some(""),
            Some("false"),
            Some("off"),
            Some(" 0"),
            Some("00"),
        ] {
            assert!(enforced_by(on), "{on:?}");
        }
    }
}

struct RefreshGate(std::sync::Mutex<Option<u64>>);
static JWKS_REFRESH_GATE: RefreshGate = RefreshGate(std::sync::Mutex::new(None));
impl RefreshGate {
    fn allow(&self, now: u64) -> bool {
        let Ok(mut last) = self.0.lock() else {
            return false;
        };
        if last.is_some_and(|previous| now < previous.saturating_add(60_000)) {
            return false;
        }
        // Reserve the refresh before awaiting the origin: simultaneous unknown
        // key ids share one refresh budget, including failed origin requests.
        *last = Some(now);
        true
    }
}

#[cfg(test)]
mod refresh_tests {
    use super::*;
    #[test]
    fn repeated_unknown_kids_cannot_force_unbounded_origin_fetches() {
        let gate = RefreshGate(std::sync::Mutex::new(None));
        let loads = std::cell::RefCell::new(Vec::new());
        for now in [1000, 1001, 61_000] {
            let result: std::result::Result<(), VerifyFailure> =
                futures_executor::block_on(rotation_retry(
                    |force| {
                        loads.borrow_mut().push(force);
                        std::future::ready(Ok(Vec::new()))
                    },
                    |_| Err(JwtError::UnknownKid),
                    || gate.allow(now),
                ));
            assert!(matches!(
                result,
                Err(VerifyFailure::Rejected(JwtError::UnknownKid))
            ));
        }
        assert_eq!(*loads.borrow(), vec![false, true, false, false, true]);
    }
}
