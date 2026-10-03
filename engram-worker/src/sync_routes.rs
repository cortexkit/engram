use super::*;
use engram_core::cloud::sync::{
    device_pseudonym, issue_challenge, verify_and_seal, SyncRequest, SyncStateView,
};
use rows_sql::{AccountRows, Effect, RateKey};
use std::collections::BTreeSet;

const DEVICE_KEY_HEADER: &str = "x-engram-device-key";
const SYNC_SOURCE_HEADER: &str = "x-engram-sync-source";
const CHALLENGE_LIMIT_PER_MINUTE: u32 = 30;
const POST_LIMIT_PER_MINUTE: u32 = 60;

pub async fn dispatch<B: rows_sql::SqlBackend + 'static>(
    req: &mut Request,
    rows: &rows_sql::SqlRows<B>,
    account_do: &EngramAccountDo,
) -> Option<Result<Response>> {
    let path = req.path();
    let is_sync_route = path.ends_with("/sync-rate")
        || path.ends_with("/sync-challenge")
        || path.ends_with("/sync");
    if is_sync_route {
        if let Err(error) = rows.prepare_publish_schema() {
            return Some(Response::error(
                format!("sync storage unavailable: {error}"),
                500,
            ));
        }
    }
    if req.method() == Method::Post && path.ends_with("/sync-rate") {
        return Some(rate_charge(req, rows, account_do).await);
    }
    if req.method() == Method::Get && path.ends_with("/sync-challenge") {
        return Some(challenge(req, account_do));
    }
    if req.method() != Method::Post || !path.ends_with("/sync") {
        return None;
    }
    Some(sync(req, rows, account_do).await)
}

async fn rate_charge<B: rows_sql::SqlBackend + 'static>(
    req: &Request,
    rows: &rows_sql::SqlRows<B>,
    account_do: &EngramAccountDo,
) -> Result<Response> {
    let source = req
        .headers()
        .get(SYNC_SOURCE_HEADER)?
        .unwrap_or_else(|| "unknown".into());
    let class = req
        .headers()
        .get("x-engram-sync-rate-class")?
        .unwrap_or_else(|| "post".into());
    let limit = if class == "challenge" {
        CHALLENGE_LIMIT_PER_MINUTE
    } else {
        POST_LIMIT_PER_MINUTE
    };
    let now = Date::now().as_millis();
    let window_start = now.saturating_sub(60_000);
    let key = RateKey {
        key: format!("sync:{class}:{source}"),
    };
    match rows.rate_counter(&key, window_start) {
        Ok(count) if count >= limit => typed_error(429, "sync_rate_limited"),
        Ok(_) => match apply_effects(
            rows,
            account_do,
            vec![Effect::RecordRate {
                key,
                timestamp: now,
            }],
        )
        .await
        {
            Ok(()) => Response::from_json(&serde_json::json!({"charged":true})),
            Err(error) => Response::error(error.to_string(), 500),
        },
        Err(error) => Response::error(error.to_string(), 500),
    }
}

fn challenge(req: &Request, account_do: &EngramAccountDo) -> Result<Response> {
    let Some(device_public) = req
        .headers()
        .get(DEVICE_KEY_HEADER)?
        .and_then(|value| decode_hex::<32>(&value))
    else {
        return typed_error(400, "device_key_required");
    };
    let account = account_from_path(&req.path())?;
    let now = Date::now().as_millis();
    let mut random = [0u8; 16];
    if getrandom::getrandom(&mut random).is_err() {
        return typed_error(500, "challenge_entropy_unavailable");
    }
    let do_key = sync_key(account_do);
    Response::from_json(&issue_challenge(
        &do_key,
        account,
        device_public,
        now,
        random,
    ))
}

async fn sync<B: rows_sql::SqlBackend + 'static>(
    req: &mut Request,
    rows: &rows_sql::SqlRows<B>,
    account_do: &EngramAccountDo,
) -> Result<Response> {
    let request = match req.json::<SyncRequest>().await {
        Ok(request) => request,
        Err(_) => return typed_error(400, "malformed_sync_request"),
    };
    let account = account_from_path(&req.path())?;
    if request.account != account {
        return typed_error(403, "account_mismatch");
    }
    let nonce_hash = blake3::hash(&request.challenge.tag);
    let mut nonce = [0u8; 24];
    nonce.copy_from_slice(&nonce_hash.as_bytes()[..24]);
    match rows.nonce_seen(&nonce) {
        Ok(true) => return typed_error(409, "challenge_consumed"),
        Ok(false) => {}
        Err(error) => return Response::error(error.to_string(), 500),
    }
    // Enrollment is decided here, by the key's chain binding. The shared
    // verifier below still expresses membership as "the key's derived
    // pseudonym is in this set", so it is handed a set holding exactly that
    // value once the binding lookup has admitted the key. It carries this
    // decision and nothing else: the derivation grants nothing by itself.
    let roster = match rows.resolve_bound_device(&request.device_public) {
        Ok(Some(_)) => BTreeSet::from([device_pseudonym(&request.device_public)]),
        Ok(None) => return typed_error(403, "device_not_enrolled"),
        Err(error) => return Response::error(error.to_string(), 500),
    };
    let account_generation = match rows.registers() {
        Ok(registers) => registers.account_generation,
        Err(error) => return Response::error(error.to_string(), 500),
    };
    let current_head = match rows.control_head() {
        Ok(head) => head,
        Err(error) => return Response::error(error.to_string(), 500),
    };
    let do_key = sync_key(account_do);
    let mut server_secret = [0u8; 32];
    if getrandom::getrandom(&mut server_secret).is_err() {
        return typed_error(500, "response_entropy_unavailable");
    }
    let sealed = match verify_and_seal(
        &do_key,
        &roster,
        &request,
        Date::now().as_millis(),
        &SyncStateView {
            account_generation,
            current_head,
            chain_tail: vec![current_head.to_vec()],
        },
        server_secret,
    ) {
        Ok(sealed) => sealed,
        Err(_) => return typed_error(403, "sync_verification_failed"),
    };
    if let Err(error) = apply_effects(
        rows,
        account_do,
        vec![Effect::RecordNonce {
            nonce,
            seen_at: Date::now().as_millis(),
        }],
    )
    .await
    {
        return Response::error(error.to_string(), 500);
    }
    Response::from_json(&sealed)
}

fn sync_key(account_do: &EngramAccountDo) -> [u8; 32] {
    account_do
        .env
        .secret("WORKER_TOKEN_SEED")
        .ok()
        .map(|secret| *blake3::hash(secret.to_string().as_bytes()).as_bytes())
        .unwrap_or_else(|| *blake3::hash(b"engram-sync-development-key").as_bytes())
}

fn account_from_path(path: &str) -> Result<[u8; 16]> {
    path.trim_matches('/')
        .split('/')
        .nth(1)
        .and_then(decode_hex::<16>)
        .ok_or_else(|| Error::RustError("invalid account id".into()))
}

fn decode_hex<const N: usize>(value: &str) -> Option<[u8; N]> {
    if value.len() != N * 2 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let mut bytes = [0u8; N];
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16).ok()?;
    }
    Some(bytes)
}

fn typed_error(status: u16, code: &str) -> Result<Response> {
    Ok(Response::from_json(&serde_json::json!({"code":code}))?.with_status(status))
}

#[cfg(test)]
mod tests {
    #[test]
    fn non_ascii_device_key_is_refused_without_a_panic() {
        let value = format!("a{}a", "é".repeat(31));
        assert_eq!(value.len(), 64);
        assert_eq!(super::decode_hex::<32>(&value), None);
    }
}
