use super::{rows_sql, EngramAccountDo};
use crate::computer_counts::{AccountService, Standing};
use engram_core::restore_preview::RestoreToken;
use futures_util::future::{select, Either};
use std::time::Duration;
use worker::{Env, Response, Result};

pub(super) struct MintedAuth {
    pub token: String,
    pub device: [u8; 16],
    pub signer: [u8; 32],
    pub generation: u32,
    pub saved_key: Option<[u8; 16]>,
    pub now_unix_s: u64,
}

#[derive(Debug, PartialEq, Eq)]
enum Question {
    None,
    OtherAccount,
    Check { key: [u8; 16], changed: bool },
}

fn question(account: [u8; 16], saved: Option<[u8; 16]>, token: Option<RestoreToken>) -> Question {
    match token {
        Some(token) if token.account != account => Question::OtherAccount,
        Some(token) => Question::Check {
            key: token.device,
            changed: saved != Some(token.device),
        },
        None => saved.map_or(Question::None, |key| Question::Check {
            key,
            changed: false,
        }),
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    Allow,
    Save,
    Refuse,
}

fn verdict(standing: Standing, changed: bool) -> Verdict {
    match standing {
        Standing::Removed | Standing::DeletionAsked { counts: false } => Verdict::Refuse,
        Standing::Unknown => Verdict::Allow,
        Standing::Counts | Standing::DeletionAsked { counts: true } if changed => Verdict::Save,
        Standing::Counts | Standing::DeletionAsked { counts: true } => Verdict::Allow,
    }
}

async fn verify(header: &str, env: &Env, now_unix_s: u64) -> Option<RestoreToken> {
    // Fetching the account service's signing keys must not hold up the mint indefinitely.
    match select(
        Box::pin(crate::auth::verify_backup_account_token(
            header, env, now_unix_s,
        )),
        Box::pin(worker::Delay::from(Duration::from_secs(2))),
    )
    .await
    {
        Either::Left((token, _)) => token,
        Either::Right(_) => None,
    }
}

pub(super) async fn admit<B: rows_sql::SqlBackend + 'static>(
    account_do: &EngramAccountDo,
    rows: &rows_sql::SqlRows<B>,
    account: [u8; 16],
    mint: MintedAuth,
    header: Option<&str>,
) -> Result<Response> {
    // The signed mint consumed its nonce before any account request. Hold the
    // bearer here so a replay cannot ask again and a refusal never releases it.
    let token = match header {
        Some(header) => {
            let token = verify(header, &account_do.env, mint.now_unix_s).await;
            if token.is_none() {
                worker::console_warn!("computer account check: token not accepted");
            }
            token
        }
        None => None,
    };
    match question(account, mint.saved_key, token) {
        Question::None => {}
        Question::OtherAccount => {
            worker::console_log!("computer account check: refused, token of another account");
            return crate::typed_error(403, "computer_left_account");
        }
        Question::Check { key, changed } => {
            let standing = AccountService(&account_do.env)
                .backup_standing(account, key)
                .await;
            // Counting these lines shows how often the account service is asked
            // and doesn't answer. They name no account and no computer.
            worker::console_log!("computer account check: {standing:?}");
            match verdict(standing, changed) {
                Verdict::Allow => {}
                Verdict::Refuse => return crate::typed_error(403, "computer_left_account"),
                Verdict::Save => {
                    let MintedAuth {
                        device,
                        signer,
                        generation,
                        saved_key,
                        ..
                    } = mint;
                    // The computer counts, and its next start brings the key
                    // again. A failed save must not stop its backup.
                    if let Err(error) = account_do
                        .in_wipe_admitted_transaction(rows, move |page| {
                            page.save_backup_account_key(device, signer, generation, saved_key, key)
                        })
                        .await
                    {
                        worker::console_error!("saving a backup computer's account key: {error}");
                    }
                }
            }
        }
    }
    Response::from_json(&serde_json::json!({"token": mint.token}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_verified_token_takes_precedence_over_the_saved_key() {
        let account = [1; 16];
        let saved = [2; 16];
        let token = RestoreToken {
            account,
            device: [3; 16],
            jti: [4; 16],
            expires_at_unix_s: 10,
        };
        assert_eq!(question(account, None, None), Question::None);
        assert_eq!(
            question(account, Some(saved), None),
            Question::Check {
                key: saved,
                changed: false
            }
        );
        assert_eq!(
            question(account, Some(saved), Some(token.clone())),
            Question::Check {
                key: token.device,
                changed: true
            }
        );
        assert_eq!(
            question(account, Some(token.device), Some(token.clone())),
            Question::Check {
                key: token.device,
                changed: false
            }
        );
        assert_eq!(
            question([0; 16], Some(saved), Some(token)),
            Question::OtherAccount
        );
    }

    #[test]
    fn a_negative_answer_refuses_and_only_a_positive_answer_can_save() {
        for (standing, unchanged, changed) in [
            (Standing::Counts, Verdict::Allow, Verdict::Save),
            (Standing::Unknown, Verdict::Allow, Verdict::Allow),
            (Standing::Removed, Verdict::Refuse, Verdict::Refuse),
            (
                Standing::DeletionAsked { counts: false },
                Verdict::Refuse,
                Verdict::Refuse,
            ),
            (
                Standing::DeletionAsked { counts: true },
                Verdict::Allow,
                Verdict::Save,
            ),
        ] {
            assert_eq!(verdict(standing, false), unchanged);
            assert_eq!(verdict(standing, true), changed);
        }
    }
}
