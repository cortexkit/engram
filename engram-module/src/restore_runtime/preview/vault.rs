use super::{Backup, Failure, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use engram_core::restore_preview::TOKEN_AUD;
use engram_store::LogLimit;
use serde::Deserialize;
use serde_json::{json, Value};
use std::{path::Path, sync::Arc, time::Duration};
use subc_client_rs::{CallError, CallOptions, SubcConsumer};
use subc_protocol::{BindIdentity, RouteTarget};
use zeroize::Zeroizing;

const PURPOSE: &str = "engram/recovery-copy/v1";
const VAULT_CALL: Duration = Duration::from_secs(8);

#[derive(Clone, Copy)]
pub(super) enum For<'a> {
    List,
    Backup(&'a Backup),
    Try(&'a str),
    Run {
        run: &'a str,
        account: &'a str,
        backup: &'a Backup,
    },
}

impl For<'_> {
    fn request(self) -> Value {
        let mut params = json!({"purpose": PURPOSE});
        match self {
            Self::List => (),
            Self::Backup(backup) => params["backup"] = json!(backup),
            Self::Try(id) => params["try"] = json!(id),
            Self::Run { run, .. } => params["run"] = json!(run),
        }
        json!({"method": "recovery.restore_key", "params": params})
    }
}

pub(super) struct Key {
    pub(super) bytes: Zeroizing<[u8; 32]>,
    pub(super) id: [u8; 16],
    pub(super) account: [u8; 16],
}

pub(super) struct Token {
    pub(super) jwt: Zeroizing<String>,
    pub(super) account: [u8; 16],
    pub(super) jti: [u8; 16],
}

pub(super) enum Vault {
    Live(Arc<SubcConsumer>),
    #[cfg(test)]
    Recorded(Arc<super::tests::RecordedVault>),
}

impl Vault {
    pub(super) async fn close(&self) {
        match self {
            Self::Live(consumer) => {
                consumer.close().await;
            }
            #[cfg(test)]
            Self::Recorded(_) => (),
        }
    }
}

pub(super) async fn connect(path: &Path) -> Result<Vault> {
    tokio::time::timeout(VAULT_CALL, crate::hub_keys::connect_claimed(path))
        .await
        .map_err(|_| no_answer("timed out while connecting to CortexKit"))?
        .map(Vault::Live)
        .map_err(|_| no_answer("no connection to CortexKit"))
}

async fn call(vault: &Vault, request: Value) -> Result<Zeroizing<Vec<u8>>> {
    #[cfg(not(test))]
    let Vault::Live(consumer) = vault;
    #[cfg(test)]
    let consumer = match vault {
        Vault::Live(consumer) => consumer,
        Vault::Recorded(recorded) => return recorded.answer(request).map(Zeroizing::new),
    };
    consumer
        .call(
            RouteTarget::ManagementSurface {
                module_id: "claustrum".into(),
            },
            BindIdentity::new("engram-restore-preview", "claustrum"),
            request.to_string().into_bytes(),
            CallOptions {
                timeout: VAULT_CALL,
                ..Default::default()
            },
        )
        .await
        .map(Zeroizing::new)
        .map_err(|error| match error {
            CallError::Module(error) => refusal(
                &error.code,
                error
                    .detail
                    .as_ref()
                    .and_then(|v| v["retry_after_ms"].as_u64()),
            ),
            error => no_answer(&error.to_string()),
        })
}

pub(super) async fn key(vault: &Vault, selection: For<'_>) -> Result<Key> {
    let reply = call(vault, selection.request()).await?;
    decode_key(&reply, selection)
}

pub(super) async fn token(vault: &Vault) -> Result<Token> {
    let reply = call(
        vault,
        json!({"method": "credential.account_token", "params": {"audience": TOKEN_AUD}}),
    )
    .await?;
    decode_token(&reply)
}

#[derive(Deserialize)]
struct Envelope<T> {
    result: T,
}

#[derive(Deserialize)]
struct Refusal<'a> {
    code: &'a str,
    retry_after_ms: Option<u64>,
}

#[derive(Deserialize)]
struct KeyReply<'a> {
    #[serde(borrow)]
    error: Option<Refusal<'a>>,
    key_b64url: Option<&'a str>,
    recovery_key_id: Option<&'a str>,
    account_id: Option<&'a str>,
    run: Option<&'a str>,
    backup: Option<Backup>,
}

fn decode_key(reply: &[u8], selection: For<'_>) -> Result<Key> {
    let wire = serde_json::from_slice::<Envelope<KeyReply<'_>>>(reply)
        .map_err(|error| {
            if matches!(selection, For::Run { .. }) && error.is_data() {
                Failure::PlanChanged
            } else {
                Failure::Unreachable
            }
        })?
        .result;
    if let Some(error) = wire.error {
        let error = refusal(error.code, error.retry_after_ms);
        return Err(match wire.account_id.and_then(engram_core::ulid::decode) {
            Some(account) => error.for_account(account),
            None => error,
        });
    }
    if let For::Run {
        run,
        account,
        backup,
    } = selection
    {
        if wire.run != Some(run)
            || wire.account_id != Some(account)
            || wire.backup.as_ref() != Some(backup)
        {
            return Err(Failure::PlanChanged);
        }
    }
    let key = wire.key_b64url.ok_or(Failure::Unreachable)?;
    let mut scratch = Zeroizing::new([0; 33]);
    let len = URL_SAFE_NO_PAD
        .decode_slice(key, scratch.as_mut())
        .map_err(|_| Failure::Unreachable)?;
    if len != 32 {
        return Err(Failure::Unreachable);
    }
    let mut bytes = Zeroizing::new([0; 32]);
    bytes.copy_from_slice(&scratch[..32]);
    Ok(Key {
        bytes,
        id: wire
            .recovery_key_id
            .and_then(super::hex_id)
            .ok_or(Failure::Unreachable)?,
        account: wire
            .account_id
            .and_then(engram_core::ulid::decode)
            .ok_or(Failure::Unreachable)?,
    })
}

#[derive(Deserialize)]
struct TokenReply<'a> {
    #[serde(borrow)]
    error: Option<Refusal<'a>>,
    jwt: Option<&'a str>,
    audience: Option<&'a str>,
    account: Option<&'a str>,
}

fn decode_token(reply: &[u8]) -> Result<Token> {
    let wire = serde_json::from_slice::<Envelope<TokenReply<'_>>>(reply)
        .map_err(|_| Failure::Unreachable)?
        .result;
    if let Some(error) = wire.error {
        return Err(refusal(error.code, error.retry_after_ms));
    }
    let jwt = wire
        .jwt
        .filter(|jwt| engram_core::restore_preview::has_restore_type(jwt))
        .ok_or(Failure::Unreachable)?;
    if wire.audience != Some(TOKEN_AUD) {
        return Err(Failure::Unreachable);
    }
    let account = wire
        .account
        .and_then(engram_core::ulid::decode)
        .ok_or(Failure::Unreachable)?;
    // The token supplies the ID to sign. This local parse doesn't authenticate
    // it; the Worker verifies the complete token before accepting the proof.
    let claims = jwt
        .split('.')
        .nth(1)
        .and_then(engram_core::jwt::b64url_decode)
        .map(Zeroizing::new)
        .ok_or(Failure::Unreachable)?;
    #[derive(Deserialize)]
    struct Claims<'a> {
        jti: &'a str,
        account: &'a str,
    }
    let claims: Claims<'_> = serde_json::from_slice(&claims).map_err(|_| Failure::Unreachable)?;
    if engram_core::ulid::decode(claims.account) != Some(account) {
        return Err(Failure::Unreachable);
    }
    let jti = engram_core::ulid::decode(claims.jti).ok_or(Failure::Unreachable)?;
    Ok(Token {
        jwt: Zeroizing::new(jwt.to_owned()),
        account,
        jti,
    })
}

fn refusal(code: &str, retry_after_ms: Option<u64>) -> Failure {
    match code {
        "needs_recovery_key" => Failure::NeedsKey(None),
        "plan_changed" => Failure::PlanChanged,
        "restore_run_not_active" => Failure::RunNotActive,
        "account_login_required" | "not_signed_in" => Failure::SignIn,
        "machine_waiting" | "joining" | "waiting_for_join" => Failure::Waiting,
        "machine_revoked" | "computer_removed" => Failure::Removed,
        "account_deleted" => Failure::Deleted,
        "account_deletion_pending" | "account_deletion_requested" => Failure::DeletionPending,
        "not_found" | "unknown_method" => Failure::OldVault,
        "rate_limited" | "account_rate_limited" => Failure::RateLimited(retry_after_ms),
        code => {
            static LIMIT: LogLimit = LogLimit::new();
            if LIMIT.allow() {
                tracing::warn!(
                    code,
                    "the vault refused what a restore preview needs; it counts as unreachable"
                );
            }
            Failure::Unreachable
        }
    }
}

fn no_answer(error: &str) -> Failure {
    static LIMIT: LogLimit = LogLimit::new();
    if LIMIT.allow() {
        tracing::warn!(error, "the vault did not answer a restore preview");
    }
    Failure::Unreachable
}
