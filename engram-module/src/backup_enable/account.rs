//! Account-service reads and the exchange for permission to write one first record and recovery copy.

use std::time::Duration;

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::vault::AccountToken;
use crate::https::LocalFault;

const ACCOUNT_URL: &str = "https://account.cortexkit.io";
const ENABLE_PATH: &str = "/v1/machine/backup-enable";
const CREDIT_PATH: &str = "/v1/machine/credit";

pub(crate) fn process_address() -> String {
    #[cfg(debug_assertions)]
    if let Ok(value) = std::env::var("ENGRAM_DEV_ACCOUNT_URL") {
        return value.trim_end_matches('/').to_owned();
    }
    ACCOUNT_URL.to_owned()
}

pub(crate) struct Client {
    http: reqwest::Client,
    base: String,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Error {
    Unavailable,
    /// The account service can't be reached because of this computer's proxy or
    /// clock.
    Proxy(LocalFault),
    InvalidReply,
    Refused {
        status: u16,
        code: String,
        retry_after_s: Option<u64>,
    },
}

#[derive(Deserialize)]
struct Refusal {
    error: String,
    retry_after_s: Option<u64>,
}

#[derive(Deserialize)]
pub(crate) struct Eligibility {
    #[serde(deserialize_with = "required_option")]
    pub(crate) refusal: Option<EarlyRefusal>,
    #[serde(deserialize_with = "required_option")]
    pub(crate) first_computer: Option<FirstComputer>,
}

fn required_option<'de, T: Deserialize<'de>, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    Option::deserialize(deserializer)
}

#[derive(Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum EarlyRefusal {
    OutOfCredit,
    BackupExists,
    NotInvited,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct FirstComputer {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) name: Option<String>,
    #[serde(
        rename(serialize = "sinceMs", deserialize = "at_ms"),
        skip_serializing_if = "Option::is_none"
    )]
    pub(crate) since_ms: Option<u64>,
    #[serde(
        default,
        deserialize_with = "crate::backup_join::ports::optional_fingerprint",
        skip_serializing_if = "Option::is_none"
    )]
    pub(super) fingerprint: Option<String>,
}

#[derive(Deserialize)]
pub(super) struct Credit {
    credit: CreditState,
    balance: Balance,
    prices: Prices,
}

#[derive(Deserialize)]
struct CreditState {
    mode: String,
}

#[derive(Deserialize)]
struct Balance {
    balance_nano: String,
}

#[derive(Deserialize)]
struct Prices {
    engram: EngramPrices,
}

#[derive(Deserialize)]
struct EngramPrices {
    r2_storage_byte_hours: Vec<StoragePrice>,
}

#[derive(Deserialize)]
struct StoragePrice {
    from: String,
    nano_usd: String,
    per: String,
    markup_percent: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Offer {
    currency: &'static str,
    storage_per_gb_month_nanos: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    credit_nanos: Option<String>,
}

impl Credit {
    pub(super) fn offer(&self, now_ms: u64) -> Option<Offer> {
        let row = self.prices.engram.r2_storage_byte_hours.first()?;
        let from = chrono::DateTime::parse_from_rfc3339(&row.from).ok()?;
        if from.timestamp_millis() > i64::try_from(now_ms).ok()? {
            return None;
        }
        let qty = 730_000_000_000_u128;
        let nano_usd = unsigned(&row.nano_usd)?;
        let per = unsigned(&row.per)?;
        let markup = 100 + u128::from(row.markup_percent);
        let price = qty
            .checked_mul(nano_usd)?
            .checked_mul(markup)?
            .checked_div(per.checked_mul(100)?)?;
        let credit_nanos = if self.credit.mode == "prepaid" {
            let balance = &self.balance.balance_nano;
            let digits = balance.strip_prefix('-').unwrap_or(balance);
            if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            Some(balance.clone())
        } else {
            None
        };
        Some(Offer {
            currency: "USD",
            storage_per_gb_month_nanos: price.to_string(),
            credit_nanos,
        })
    }
}

fn unsigned(value: &str) -> Option<u128> {
    value
        .bytes()
        .all(|b| b.is_ascii_digit())
        .then(|| value.parse().ok())
        .flatten()
}

#[derive(Serialize)]
pub(super) struct FirstWrite {
    pub(super) wrapper_locator: String,
    pub(super) wrapper_ct_hash: String,
    pub(super) genesis_hash: String,
}

pub(super) struct Attestation {
    pub(super) jwt: Zeroizing<String>,
    pub(super) expires_at_ms: u64,
    pub(super) received_at: tokio::time::Instant,
}

#[derive(Deserialize)]
struct EnableReply<'a> {
    attestation: &'a str,
    expires_at_ms: u64,
}

impl Client {
    pub(crate) fn new(base: String) -> Result<Self, Error> {
        let http = crate::https::client_builder()
            .connect_timeout(Duration::from_secs(20))
            .timeout(Duration::from_secs(20))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|_| Error::Unavailable)?;
        Ok(Self { http, base })
    }

    pub(crate) async fn eligibility(&self, token: &AccountToken) -> Result<Eligibility, Error> {
        self.get(ENABLE_PATH, token).await
    }

    pub(super) async fn credit(&self, token: &AccountToken) -> Result<Credit, Error> {
        self.get(CREDIT_PATH, token).await
    }

    async fn get<T: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        token: &AccountToken,
    ) -> Result<T, Error> {
        let body = send(
            self.http
                .get(format!("{}{path}", self.base))
                .bearer_auth(token.jwt.as_str()),
        )
        .await?;
        serde_json::from_slice(&body).map_err(|_| Error::InvalidReply)
    }

    pub(super) async fn enable(
        &self,
        token: &AccountToken,
        first: &FirstWrite,
    ) -> Result<Attestation, Error> {
        let body = send(
            self.http
                .post(format!("{}{ENABLE_PATH}", self.base))
                .bearer_auth(token.jwt.as_str())
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(serde_json::to_vec(first).map_err(|_| Error::InvalidReply)?),
        )
        .await?;
        let reply: EnableReply<'_> =
            serde_json::from_slice(&body).map_err(|_| Error::InvalidReply)?;
        if reply.attestation.is_empty() {
            return Err(Error::InvalidReply);
        }
        Ok(Attestation {
            jwt: Zeroizing::new(reply.attestation.to_owned()),
            expires_at_ms: reply.expires_at_ms,
            received_at: tokio::time::Instant::now(),
        })
    }
}

async fn send(request: reqwest::RequestBuilder) -> Result<Zeroizing<Vec<u8>>, Error> {
    let response = request.send().await.map_err(|error| {
        LocalFault::of(&error).map_or(Error::Unavailable, |fault| {
            fault.log(error.url());
            Error::Proxy(fault)
        })
    })?;
    let status = response.status();
    let retry_after_header = response
        .headers()
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse().ok());
    let mut body = Zeroizing::new(Vec::new());
    let mut response = response;
    while let Some(chunk) = response.chunk().await.map_err(|_| Error::Unavailable)? {
        if body.len() + chunk.len() > 256 * 1024 {
            return Err(Error::InvalidReply);
        }
        body.extend_from_slice(&chunk);
    }
    if status != reqwest::StatusCode::OK {
        let refusal: Refusal = serde_json::from_slice(&body).map_err(|_| Error::InvalidReply)?;
        return Err(Error::Refused {
            status: status.as_u16(),
            code: refusal.error,
            retry_after_s: retry_after_header.or(refusal.retry_after_s),
        });
    }
    Ok(body)
}

#[cfg(test)]
mod proxy_tests;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors;

#[cfg(test)]
pub(super) fn recorded_offer() -> Offer {
    let vectors: serde_json::Value = serde_json::from_slice(include_bytes!(
        "../../tests/fixtures/account-backup-enable-v1/samples.json"
    ))
    .unwrap();
    let body = vectors["cases"]["machine_credit"]["reply"]["body"]
        .as_str()
        .unwrap();
    serde_json::from_str::<Credit>(body)
        .unwrap()
        .offer(vectors["clock_ms"].as_u64().unwrap())
        .unwrap()
}
