use super::*;
use crate::{decode_hex, typed_error};
use engram_core::cloud::sync::{
    device_pseudonym, issue_challenge, verify_and_seal, SyncRequest, SyncStateView,
};
use rows_sql::{AccountRows, Effect};
use std::collections::BTreeSet;

const DEVICE_KEY_HEADER: &str = "x-engram-device-key";
const CHALLENGE_LIMIT_PER_MINUTE: u32 = 30;
const POST_LIMIT_PER_MINUTE: u32 = 60;

fn take_budget(window: &std::cell::Cell<(u64, u32, u32)>, now: u64, challenge: bool) -> bool {
    let (start, mut challenges, mut posts) = window.get();
    let start = if now.saturating_sub(start) >= 60_000 {
        challenges = 0;
        posts = 0;
        now
    } else {
        start
    };
    let count = if challenge {
        &mut challenges
    } else {
        &mut posts
    };
    let limit = if challenge {
        CHALLENGE_LIMIT_PER_MINUTE
    } else {
        POST_LIMIT_PER_MINUTE
    };
    if *count >= limit {
        return false;
    }
    *count += 1;
    window.set((start, challenges, posts));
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
    // A public account id alone must not consume enrolled devices' capacity
    // to discover the current head. Only an enrolled key enters this budget.
    if !take_budget(&account_do.sync_window, Date::now().as_millis(), true) {
        return typed_error(429, "sync_rate_limited");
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
    if !take_budget(&account_do.sync_window, Date::now().as_millis(), false) {
        return typed_error(429, "sync_rate_limited");
    }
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
    fn verified_sync_budgets_are_separate_and_reset_together() {
        let window = std::cell::Cell::new((60_000, 0, 0));
        for _ in 0..30 {
            assert!(super::take_budget(&window, 60_001, true));
        }
        assert!(!super::take_budget(&window, 60_001, true));
        for _ in 0..60 {
            assert!(super::take_budget(&window, 60_001, false));
        }
        assert!(!super::take_budget(&window, 60_001, false));
        assert_eq!(window.get(), (60_000, 30, 60));
        assert!(super::take_budget(&window, 120_000, false));
        assert_eq!(window.get(), (120_000, 0, 1));
        assert!(super::take_budget(&window, 120_000, true));
    }
    #[test]
    fn non_ascii_device_key_is_refused_without_a_panic() {
        let value = format!("a{}a", "é".repeat(31));
        assert_eq!(value.len(), 64);
        assert_eq!(super::decode_hex::<32>(&value), None);
    }
}
