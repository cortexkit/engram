use super::{cloud, connect_vault, vault as preview_vault, Failure, Refusal};
use crate::{
    backup_enable::{account, vault},
    EngramState,
};
use engram_core::control::{ControlRecord, RecordBody};
use serde_json::{json, Map};
use std::{sync::Arc, time::Duration};
use tokio::time::Instant;

const ELIGIBILITY_LIMIT: Duration = Duration::from_secs(5);
const HISTORY_LIMIT: Duration = Duration::from_secs(5);

pub(super) async fn answer(
    state: &EngramState,
    account: Option<[u8; 16]>,
    deadline: Instant,
) -> Refusal {
    let runtime = &state.restore_preview;
    let until = deadline.min(Instant::now() + ELIGIBILITY_LIMIT);
    let eligibility = tokio::select! {
        biased;
        () = runtime.stopped.cancelled() => None,
        () = tokio::time::sleep_until(until) => None,
        result = eligibility(state, account) => result,
    };
    let mut refusal = Failure::NeedsKey(account).refusal();
    let mut backup = Map::new();
    match eligibility.as_ref().map(|answer| answer.refusal.as_ref()) {
        Some(None) => return Failure::NoBackup.refusal(),
        Some(Some(account::EarlyRefusal::BackupExists)) => {
            if let Some(first) = eligibility.and_then(|answer| answer.first_computer) {
                if let Some(name) = first.name.filter(|name| {
                    !name.is_empty()
                        && name.chars().count() <= 64
                        && !name.chars().any(char::is_control)
                }) {
                    backup.insert("startedBy".into(), json!(name));
                }
                if let Some(since) = first.since_ms {
                    backup.insert("sinceMs".into(), json!(since));
                }
            }
        }
        // The account service names only what stops a new backup. An account that
        // isn't invited or has no credit can have one all the same.
        _ => {
            let until = deadline.min(Instant::now() + HISTORY_LIMIT);
            let started = tokio::select! {
                biased;
                () = runtime.stopped.cancelled() => None,
                () = tokio::time::sleep_until(until) => None,
                result = started_at(state, account, until) => result,
            };
            match started {
                Some(Ok(since_ms)) => backup.insert("sinceMs".into(), json!(since_ms)),
                Some(Err(())) => return Failure::NoBackup.refusal(),
                None => return refusal,
            };
        }
    }
    refusal.detail = Some(json!({"backup": backup}));
    refusal
}

/// Ask the backup service itself since when the account has a backup. `Err` means
/// that it has none, and `None` that nobody knows.
async fn started_at(
    state: &EngramState,
    expected: Option<[u8; 16]>,
    deadline: Instant,
) -> Option<Result<u64, ()>> {
    let vault = connect_vault(state).await.ok()?;
    let token = preview_vault::token(&vault).await;
    vault.close().await;
    let token = token.ok()?;
    let account = token.account;
    if expected.is_some_and(|id| id != account) || !matches_enrollment(state, account) {
        return None;
    }
    let gateway = cloud::Gateway::new(
        state.cloud_address()?,
        Arc::new(token),
        deadline,
        state.restore_preview.stopped.clone(),
    )
    .ok()?;
    let answer = gateway.chain(0).await;
    if !matches_enrollment(state, account) {
        return None;
    }
    match answer {
        Err(Failure::NoBackup) => Some(Err(())),
        Err(_) => None,
        Ok(records) => started_ms(&records, account).map(Ok),
    }
}

/// The history counts its times in microseconds.
pub(super) fn started_ms(records: &[ControlRecord], account: [u8; 16]) -> Option<u64> {
    match records.first()?.body {
        RecordBody::Genesis { account_id, ts, .. } if account_id == account => Some(ts / 1_000),
        _ => None,
    }
}

async fn eligibility(
    state: &EngramState,
    expected: Option<[u8; 16]>,
) -> Option<account::Eligibility> {
    let token = read_token(state).await?;
    // On a fresh computer the vault's account is the only account selected.
    // On an enrolled one, never replace an answer using a different account.
    if expected.is_some_and(|id| id != token.account_id)
        || !matches_enrollment(state, token.account_id)
    {
        return None;
    }
    #[cfg(test)]
    let base = state.restore_preview.account_url.clone()?;
    #[cfg(not(test))]
    let base = account::process_address();
    let client = account::Client::new(base).ok()?;
    let answer = client.eligibility(&token).await.ok()?;
    matches_enrollment(state, token.account_id).then_some(answer)
}

fn matches_enrollment(state: &EngramState, account: [u8; 16]) -> bool {
    state.reporting_enrollment(false).is_ok_and(|enrollment| {
        enrollment.is_none_or(|enrollment| {
            !enrollment.state.cloud_account || enrollment.state.account_id == account
        })
    })
}

async fn read_token(state: &EngramState) -> Option<vault::AccountToken> {
    let runtime = &state.restore_preview;
    #[cfg(test)]
    if let Some(recorded) = &runtime.recorded_vault {
        return recorded.read_account_token().await;
    }
    vault::account_token(
        &state.connection_file_path,
        vault::Audience::Read,
        state.process_started_at,
        &runtime.stopped,
    )
    .await
    .ok()
}
