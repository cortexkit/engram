use super::{Failure, Refusal};
use crate::{
    backup_enable::{account, vault},
    EngramState,
};
use serde_json::{json, Map};
use std::time::Duration;
use tokio::time::Instant;

const ELIGIBILITY_LIMIT: Duration = Duration::from_secs(5);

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
    if let Some(eligibility) = eligibility {
        match eligibility.refusal {
            None => return Failure::NoBackup.refusal(),
            Some(account::EarlyRefusal::BackupExists) => {
                let mut backup = Map::new();
                if let Some(first) = eligibility.first_computer {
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
                refusal.detail = Some(json!({"backup":backup}));
            }
            Some(account::EarlyRefusal::NotInvited | account::EarlyRefusal::OutOfCredit) => (),
        }
    }
    refusal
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
