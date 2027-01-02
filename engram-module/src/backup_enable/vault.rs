//! Account-token requests identify the daemon as Engram, never as the app that asked for setup.

use std::{path::Path, time::Duration};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use subc_client_rs::{CallError, CallOptions, SubcConsumer};
use subc_protocol::{BindIdentity, RouteTarget};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use zeroize::Zeroizing;

const VAULT: &str = "claustrum";

/// How long to wait for the vault's answer. Its question can first have to wait
/// for another one that is open on this computer.
const ANSWER_WITHIN: Duration = Duration::from_secs(290);
/// How long the question stays open once the person sees it.
pub(super) const QUESTION_OPEN_FOR: Duration = Duration::from_secs(120);
/// A vault without this refuses a request that names the asking route.
const ASKED_OVER_CAPABILITY: &str = "backup-enable-asked-over/v1";
const READ_TIMEOUT: Duration = Duration::from_secs(10);
const REGISTRATION_GRACE: Duration = Duration::from_secs(60);

#[derive(Clone, Copy)]
pub(crate) enum Audience {
    Read,
    Enable,
}

impl Audience {
    fn as_str(self) -> &'static str {
        match self {
            Self::Read => "cortexkit-account:backup-read",
            Self::Enable => "cortexkit-account:backup-enable",
        }
    }
}

/// The open route over which a program in a terminal asked for the setup. The
/// daemon shows the vault's question in that terminal. It decides nothing else:
/// who may ask and who may answer is judged without it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct AskedOver {
    pub(crate) route_channel: u16,
    pub(crate) route_epoch: u32,
}

pub(crate) struct AccountToken {
    pub(super) jwt: Zeroizing<String>,
    pub(super) received_at: Instant,
    pub(crate) account_id: [u8; 16],
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Error {
    ConnectUnavailable,
    Unavailable,
    Cancelled,
    TimedOut,
    Registering,
    UpdateRequired,
    Refused {
        code: String,
        reason: Option<String>,
        retry_after_ms: Option<u64>,
    },
}

pub(crate) async fn account_token(
    path: &Path,
    audience: Audience,
    started_at: Instant,
    cancel: &CancellationToken,
) -> Result<AccountToken, Error> {
    account_token_with_open(path, audience, None, started_at, cancel, || {}).await
}

pub(super) async fn account_token_with_open(
    path: &Path,
    audience: Audience,
    asked_over: Option<AskedOver>,
    started_at: Instant,
    cancel: &CancellationToken,
    on_open: impl FnOnce(),
) -> Result<AccountToken, Error> {
    let consumer = tokio::select! {
        biased;
        () = cancel.cancelled() => return Err(Error::Cancelled),
        connected = crate::hub_keys::connect_claimed(path) => connected.map_err(|_| Error::ConnectUnavailable)?,
    };
    on_open();
    let result = read_token(&consumer, audience, asked_over, started_at, cancel).await;
    // This consumer owns only the token route. Closing it also withdraws the
    // question if no reply has arrived, without touching other vault calls.
    consumer.close().await;
    result
}

async fn read_token(
    consumer: &SubcConsumer,
    audience: Audience,
    asked_over: Option<AskedOver>,
    started_at: Instant,
    cancel: &CancellationToken,
) -> Result<AccountToken, Error> {
    let asked_over = match asked_over {
        Some(_) if !reads_asked_over(consumer, cancel).await => None,
        route => route,
    };
    let timeout = match audience {
        Audience::Read => READ_TIMEOUT,
        Audience::Enable => ANSWER_WITHIN,
    };
    let call = consumer.call(
        RouteTarget::ManagementSurface {
            module_id: VAULT.into(),
        },
        BindIdentity::new("engram-backup-enable", VAULT),
        request_body(audience, asked_over),
        // The local timer owns the deadline so it can also close the route.
        CallOptions {
            timeout: timeout + Duration::from_secs(1),
            ..Default::default()
        },
    );
    tokio::select! {
        biased;
        () = cancel.cancelled() => Err(Error::Cancelled),
        () = tokio::time::sleep(timeout) => match audience {
            Audience::Read => Err(Error::Unavailable),
            Audience::Enable => Err(Error::TimedOut),
        },
        reply = call => match reply {
            Ok(body) => decode(&Zeroizing::new(body), audience, started_at.elapsed()),
            Err(CallError::Module(error)) => Err(refusal(&error.code, error.detail.as_ref(), started_at.elapsed())),
            Err(_) => Err(Error::Unavailable),
        }
    }
}

async fn reads_asked_over(consumer: &SubcConsumer, cancel: &CancellationToken) -> bool {
    let asked = crate::hub_keys::advertises(consumer, VAULT, ASKED_OVER_CAPABILITY);
    tokio::select! {
        biased;
        () = cancel.cancelled() => false,
        answer = tokio::time::timeout(READ_TIMEOUT, asked) => matches!(answer, Ok(Ok(true))),
    }
}

fn request_body(audience: Audience, asked_over: Option<AskedOver>) -> Vec<u8> {
    let mut params = json!({"audience": audience.as_str()});
    if let Some(asked_over) = asked_over {
        params["asked_over"] = json!(asked_over);
    }
    json!({"method": "credential.account_token", "params": params})
        .to_string()
        .into_bytes()
}

#[derive(Deserialize)]
struct Reply<'a> {
    #[serde(borrow)]
    result: ReplyResult<'a>,
}

#[derive(Deserialize)]
#[serde(untagged)]
#[serde(bound(deserialize = "'de: 'a"))]
enum ReplyResult<'a> {
    Refused { error: Refusal<'a> },
    Token(WireToken<'a>),
}

#[derive(Deserialize)]
struct Refusal<'a> {
    code: &'a str,
    #[serde(flatten)]
    details: Value,
}

#[derive(Deserialize)]
struct WireToken<'a> {
    jwt: &'a str,
    #[serde(rename = "expires_at_ms")]
    _expires_at_ms: u64,
    audience: &'a str,
    account: &'a str,
}

fn decode(body: &[u8], audience: Audience, since_start: Duration) -> Result<AccountToken, Error> {
    let reply: Reply<'_> = serde_json::from_slice(body).map_err(|_| Error::Unavailable)?;
    match reply.result {
        ReplyResult::Refused { error } => {
            Err(refusal(error.code, Some(&error.details), since_start))
        }
        ReplyResult::Token(wire) if wire.audience == audience.as_str() && !wire.jwt.is_empty() => {
            let account_id = engram_core::ulid::decode(wire.account).ok_or(Error::Unavailable)?;
            Ok(AccountToken {
                jwt: Zeroizing::new(wire.jwt.to_owned()),
                received_at: Instant::now(),
                account_id,
            })
        }
        ReplyResult::Token(_) => Err(Error::Unavailable),
    }
}

fn refusal(code: &str, detail: Option<&Value>, since_start: Duration) -> Error {
    match code {
        "cancelled" => Error::Cancelled,
        "not_found" if since_start < REGISTRATION_GRACE => Error::Registering,
        "not_found" | "unknown_method" => Error::UpdateRequired,
        code => Error::Refused {
            code: code.to_owned(),
            reason: detail
                .and_then(|v| v.get("reason"))
                .and_then(Value::as_str)
                .map(str::to_owned),
            retry_after_ms: detail
                .and_then(|v| v.get("retry_after_ms"))
                .and_then(Value::as_u64),
        },
    }
}

#[cfg(test)]
pub(crate) fn test_token() -> AccountToken {
    AccountToken {
        jwt: Zeroizing::new("fixture.read.token".into()),
        received_at: Instant::now(),
        account_id: [2; 16],
    }
}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors;
