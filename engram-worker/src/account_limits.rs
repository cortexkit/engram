use worker::Env;

pub(crate) const ACCOUNT_LIMIT_BYTES: u64 = 100_000_000_000;
pub(crate) const QUOTA_ABOVE_ACCOUNT_LIMIT: &str = "quota_above_account_limit";

pub(crate) fn limit_allowed(current: u64, requested: u64, account_limit: u64) -> bool {
    requested <= current || requested <= account_limit
}

// Set deployment overrides to at least 50 GB so a new account can choose any
// quota offered by backup setup. Setup does not interpret the account-limit refusal.
pub(crate) fn account_limit(env: &Env, account_id: [u8; 16]) -> u64 {
    let list = env
        .var("ENGRAM_ACCOUNT_LIMITS")
        .map(|value| value.to_string())
        .unwrap_or_default();
    listed_limit(&list, &crate::metering::account_ulid(account_id))
}

fn listed_limit(list: &str, account_id: &str) -> u64 {
    list.split_whitespace()
        .filter_map(|entry| {
            let (id, bytes) = entry.split_once(':')?;
            if id != account_id || !bytes.bytes().all(|byte| byte.is_ascii_digit()) {
                return None;
            }
            bytes.parse::<u64>().ok()
        })
        .min()
        .unwrap_or(ACCOUNT_LIMIT_BYTES)
}

pub(crate) fn refusal_detail(account_limit: u64, requested: u64) -> serde_json::Value {
    serde_json::json!({
        "code": QUOTA_ABOVE_ACCOUNT_LIMIT,
        "detail": {"maxQuotaBytes": account_limit, "quotaBytes": requested},
    })
}
