use super::*;
use crate::{decode_hex, typed_error};
use engram_core::cloud::sync::{
    device_pseudonym, issue_challenge, verify_and_seal, SyncRequest, SyncStateView,
};
use rows_sql::AccountRows;
use std::collections::BTreeSet;

const DEVICE_KEY_HEADER: &str = "x-engram-device-key";
const POST_LIMIT_PER_MINUTE: u32 = 60;

/// Take one verified sync from the account's per-minute budget.
///
/// Only a `POST /sync` whose signature verified reaches this, so only a
/// holder of an enrolled device's private key can spend the budget. Challenge
/// issuance deliberately takes none: a challenge is stateless, and naming an
/// enrolled public key proves nothing because public keys are readable from
/// the control chain. A per-account challenge budget let anyone who knew one
/// public key keep every device of the account from syncing. The edge's
/// per-source limiter bounds challenge traffic instead.
fn take_budget(window: &std::cell::Cell<(u64, u32)>, now: u64) -> bool {
    let (start, posts) = window.get();
    let (start, posts) = if now.saturating_sub(start) >= 60_000 {
        (now, 0)
    } else {
        (start, posts)
    };
    if posts >= POST_LIMIT_PER_MINUTE {
        return false;
    }
    window.set((start, posts + 1));
    true
}

pub async fn dispatch<B: rows_sql::SqlBackend + 'static>(
    req: &mut Request,
    rows: &rows_sql::SqlRows<B>,
    account_do: &EngramAccountDo,
) -> Option<Result<Response>> {
    let path = req.path();
    if !path.ends_with("/sync-challenge") && !path.ends_with("/sync") {
        return None;
    }
    let challenge = req.method() == Method::Get && path.ends_with("/sync-challenge");
    // Sync stays open while a purge is in progress: it only reads, and the
    // device that requested the purge must learn the control head its own
    // request appended before it can resume the sweep. Once the wipe removes
    // the roster, sync refuses through enrollment like any other caller.
    if challenge {
        return Some(challenge_reply(req, rows, account_do));
    }
    if req.method() != Method::Post {
        return None;
    }
    Some(sync(req, rows, account_do).await)
}

fn challenge_reply<B: rows_sql::SqlBackend>(
    req: &Request,
    rows: &rows_sql::SqlRows<B>,
    account_do: &EngramAccountDo,
) -> Result<Response> {
    let Some(device_public) = req
        .headers()
        .get(DEVICE_KEY_HEADER)?
        .and_then(|value| decode_hex::<32>(&value))
    else {
        return typed_error(400, "device_key_required");
    };
    match rows.resolve_bound_device(&device_public) {
        Ok(Some(_)) => {}
        Ok(None) => return typed_error(403, "device_not_enrolled"),
        Err(error) => return crate::internal_error("sync", &error),
    }
    let account = account_from_path(&req.path())?;
    let now = Date::now().as_millis();
    let mut random = [0u8; 16];
    if getrandom::getrandom(&mut random).is_err() {
        return typed_error(500, "challenge_entropy_unavailable");
    }
    let Some(do_key) = sync_key(account_do) else {
        return typed_error(503, "sync_key_unavailable");
    };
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
        Err(error) => return crate::internal_error("sync", &error),
    }
    // Enrollment is decided here, by the key's chain binding. The shared
    // verifier below still expresses membership as "the key's derived
    // pseudonym is in this set", so it is handed a set holding exactly that
    // value once the binding lookup has admitted the key. It carries this
    // decision and nothing else: the derivation grants nothing by itself.
    let roster = match rows.resolve_bound_device(&request.device_public) {
        Ok(Some(_)) => BTreeSet::from([device_pseudonym(&request.device_public)]),
        Ok(None) => return typed_error(403, "device_not_enrolled"),
        Err(error) => return crate::internal_error("sync", &error),
    };
    let account_generation = match rows.registers() {
        Ok(registers) => registers.account_generation,
        Err(error) => return crate::internal_error("sync", &error),
    };
    let current_head = match rows.control_head() {
        Ok(head) => head,
        Err(error) => return crate::internal_error("sync", &error),
    };
    let Some(do_key) = sync_key(account_do) else {
        return typed_error(503, "sync_key_unavailable");
    };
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
    // Invalid signatures never take a slot from the account's real devices.
    // Verification includes current roster membership and challenge binding.
    if !take_budget(&account_do.sync_window, Date::now().as_millis()) {
        return typed_error(429, "sync_rate_limited");
    }
    if let Err(error) =
        record_nonce_during_wipe(rows, account_do, nonce, Date::now().as_millis()).await
    {
        return crate::internal_error("sync", &error);
    }
    Response::from_json(&sealed)
}

fn sync_key(account_do: &EngramAccountDo) -> Option<[u8; 32]> {
    crate::auth::worker_token_seed(&account_do.env)
        .map(|seed| blake3::derive_key("engram/v2/sync-challenge-key", &seed))
}

fn account_from_path(path: &str) -> Result<[u8; 16]> {
    path.trim_matches('/')
        .split('/')
        .nth(1)
        .and_then(decode_hex::<16>)
        .ok_or_else(|| Error::RustError("invalid account id".into()))
}

#[cfg(test)]
mod tests {
    #[test]
    fn verified_sync_budget_is_bounded_and_resets_each_minute() {
        let window = std::cell::Cell::new((60_000, 0));
        for _ in 0..60 {
            assert!(super::take_budget(&window, 60_001));
        }
        assert!(!super::take_budget(&window, 60_001));
        assert_eq!(window.get(), (60_000, 60));
        assert!(super::take_budget(&window, 120_000));
        assert_eq!(window.get(), (120_000, 1));
    }
    #[test]
    fn non_ascii_device_key_is_refused_without_a_panic() {
        let value = format!("a{}a", "é".repeat(31));
        assert_eq!(value.len(), 64);
        assert_eq!(super::decode_hex::<32>(&value), None);
    }
}
