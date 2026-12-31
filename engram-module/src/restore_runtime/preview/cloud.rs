use super::{vault, Failure, Result};
use engram_core::control::{record_from_bytes, ControlRecord};
use engram_core::restore_preview::{HEAD_HEADER, SIGNATURE_HEADER};
use reqwest::{
    header::{HeaderMap, HeaderValue},
    Client, Response, StatusCode,
};
use serde::Deserialize;
use std::{sync::Arc, time::Duration};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

const CHAIN_RECORD_LIMIT: usize = 4096;
const CHAIN_PAGE_BYTES: usize = 16 * (1024 * 1024 + 4);
const WRAPPER_LIMIT: usize = 512 * 1024;
const BACKUPS_LIMIT: usize = 512 * 1024;

#[derive(Clone)]
pub(super) struct Gateway {
    client: Client,
    base: String,
    account: String,
    token: Arc<vault::Token>,
    deadline: Instant,
    cancel: CancellationToken,
}

#[derive(Clone)]
pub(super) struct Proof {
    pub(super) head: String,
    pub(super) signature: String,
}

impl Gateway {
    pub(super) fn new(
        base: String,
        token: Arc<vault::Token>,
        deadline: Instant,
        cancel: CancellationToken,
    ) -> Result<Self> {
        let client = crate::https::client_builder()
            .connect_timeout(Duration::from_secs(5))
            // A redirect must never forward a bearer or recovery proof.
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|_| Failure::Unreachable)?;
        Ok(Self {
            client,
            base,
            account: crate::hex16(&token.account),
            token,
            deadline,
            cancel,
        })
    }

    async fn get(
        &self,
        path: &str,
        query: &[(&str, &str)],
        proof: Option<&Proof>,
    ) -> Result<Response> {
        let mut request = self
            .client
            .get(format!("{}{path}", self.base))
            .query(query)
            .bearer_auth(self.token.jwt.as_str())
            .timeout(self.deadline.saturating_duration_since(Instant::now()));
        if let Some(proof) = proof {
            let mut signature =
                HeaderValue::from_str(&proof.signature).map_err(|_| Failure::Unreachable)?;
            signature.set_sensitive(true);
            request = request
                .header(HEAD_HEADER, &proof.head)
                .header(SIGNATURE_HEADER, signature);
        }
        tokio::select! {
            biased;
            () = self.cancel.cancelled() => Err(Failure::Unreachable),
            () = tokio::time::sleep_until(self.deadline) => Err(Failure::Unreachable),
            response = request.send() => response.map_err(|_| Failure::Unreachable),
        }
    }

    async fn body(&self, mut response: Response, cap: usize) -> Result<Vec<u8>> {
        if response
            .content_length()
            .is_some_and(|len| len > cap as u64)
        {
            return Err(Failure::Unreachable);
        }
        let read = async {
            let mut out = Vec::new();
            while let Some(chunk) = response.chunk().await.map_err(|_| Failure::Unreachable)? {
                if chunk.len() > cap - out.len() {
                    return Err(Failure::Unreachable);
                }
                out.extend_from_slice(&chunk);
            }
            Ok(out)
        };
        tokio::select! {
            biased;
            () = self.cancel.cancelled() => Err(Failure::Unreachable),
            () = tokio::time::sleep_until(self.deadline) => Err(Failure::Unreachable),
            body = read => body,
        }
    }

    async fn refusal(&self, response: Response, missing: Failure) -> Failure {
        #[derive(Deserialize)]
        struct Refusal {
            code: String,
            retry_after_ms: Option<u64>,
        }
        let status = response.status();
        let body = self.body(response, 4096).await.ok();
        let error = body
            .as_deref()
            .and_then(|bytes| serde_json::from_slice::<Refusal>(bytes).ok());
        let code = error.as_ref().map(|error| error.code.as_str());
        match (status, code) {
            (StatusCode::NOT_FOUND, Some("no_backup")) => Failure::NoBackup,
            (StatusCode::NOT_FOUND, None) if missing == Failure::BackupUnavailable => {
                Failure::OldCloud
            }
            (StatusCode::NOT_FOUND, _) => missing,
            (StatusCode::UNAUTHORIZED, _) => Failure::Token,
            (StatusCode::CONFLICT, Some("control_head_mismatch")) => Failure::Head,
            (StatusCode::BAD_REQUEST, Some("invalid_cursor")) => Failure::Invalid,
            (StatusCode::FORBIDDEN, Some("account_deleted")) => Failure::Deleted,
            (StatusCode::FORBIDDEN, Some("account_deletion_pending")) => Failure::DeletionPending,
            (StatusCode::FORBIDDEN, Some("recovery_key_not_current")) => Failure::Removed,
            (StatusCode::TOO_MANY_REQUESTS, _) => {
                Failure::RateLimited(error.and_then(|e| e.retry_after_ms))
            }
            // The probe asks without a proof and is refused this way.
            (StatusCode::FORBIDDEN, _) => Failure::Unreachable,
            _ => {
                static LIMIT: engram_store::LogLimit = engram_store::LogLimit::new();
                if LIMIT.allow() {
                    tracing::warn!(
                        status = status.as_u16(),
                        code = code.unwrap_or("none"),
                        "the cloud refused a restore preview; it counts as unreachable"
                    );
                }
                Failure::Unreachable
            }
        }
    }

    pub(super) async fn probe(&self) -> Result<()> {
        let path = format!("/a/{}/restore-preview/backups", self.account);
        let response = self.get(&path, &[], None).await?;
        // A healthy new endpoint sees the valid token but no proof. It can
        // also refuse a missing or changing backup account; the chain read
        // distinguishes those two conditions.
        if response.status() == StatusCode::FORBIDDEN {
            return match self.refusal(response, Failure::OldCloud).await {
                Failure::Unreachable => Ok(()),
                failure => Err(failure),
            };
        }
        Err(self.refusal(response, Failure::OldCloud).await)
    }

    pub(super) async fn chain(&self, from: u64) -> Result<Vec<ControlRecord>> {
        let path = format!("/a/{}/chain", self.account);
        let from = from.to_string();
        let mut cursor: Option<String> = None;
        let mut records = Vec::new();
        loop {
            let mut query = vec![("from", from.as_str())];
            if let Some(cursor) = &cursor {
                query.push(("cursor", cursor));
            }
            let response = self.get(&path, &query, None).await?;
            if response.status() != StatusCode::OK {
                return Err(self.refusal(response, Failure::OldCloud).await);
            }
            let next = header(response.headers(), "x-engram-next-cursor")?;
            let bytes = self.body(response, CHAIN_PAGE_BYTES).await?;
            if next.is_some() && (next == cursor || bytes.is_empty()) {
                return Err(Failure::Unreachable);
            }
            append_records(&mut records, &bytes)?;
            cursor = next;
            if cursor.is_none() {
                return Ok(records);
            }
        }
    }

    pub(super) async fn wrapper(&self, locator: [u8; 32]) -> Result<Vec<u8>> {
        let response = self
            .get(&format!("/wrapper/{}", crate::hex32(&locator)), &[], None)
            .await?;
        if response.status() != StatusCode::OK {
            return Err(self.refusal(response, Failure::Unreachable).await);
        }
        self.body(response, WRAPPER_LIMIT).await
    }

    pub(super) async fn backups<T: serde::de::DeserializeOwned>(
        &self,
        query: &[(&str, &str)],
        proof: &Proof,
    ) -> Result<T> {
        let response = self
            .get(
                &format!("/a/{}/restore-preview/backups", self.account),
                query,
                Some(proof),
            )
            .await?;
        if response.status() != StatusCode::OK {
            return Err(self.refusal(response, Failure::OldCloud).await);
        }
        serde_json::from_slice(&self.body(response, BACKUPS_LIMIT).await?)
            .map_err(|_| Failure::Unreachable)
    }

    pub(super) async fn object(
        &self,
        id: [u8; 16],
        proof: &Proof,
        cap: u64,
    ) -> Result<(Vec<u8>, Option<String>)> {
        let path = format!(
            "/a/{}/restore-preview/object/{}",
            self.account,
            crate::hex16(&id)
        );
        let response = self.get(&path, &[], Some(proof)).await?;
        if response.status() != StatusCode::OK {
            return Err(self.refusal(response, Failure::BackupUnavailable).await);
        }
        let source = response
            .headers()
            .get(engram_core::backup_source::HEADER_NAME)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        let wire = self.body(response, cap as usize).await?;
        Ok((wire, source))
    }
}

fn header(headers: &HeaderMap, name: &str) -> Result<Option<String>> {
    headers
        .get(name)
        .map(|value| {
            value
                .to_str()
                .map(str::to_owned)
                .map_err(|_| Failure::Unreachable)
        })
        .transpose()
}

fn append_records(records: &mut Vec<ControlRecord>, mut bytes: &[u8]) -> Result<()> {
    while !bytes.is_empty() {
        let (len, rest) = bytes.split_at_checked(4).ok_or(Failure::Unreachable)?;
        let len = u32::from_le_bytes(len.try_into().map_err(|_| Failure::Unreachable)?) as usize;
        let (wire, remaining) = rest.split_at_checked(len).ok_or(Failure::Unreachable)?;
        if len > 1024 * 1024 || records.len() >= CHAIN_RECORD_LIMIT {
            return Err(Failure::Unreachable);
        }
        records.push(record_from_bytes(wire).ok_or(Failure::Unreachable)?);
        bytes = remaining;
    }
    Ok(())
}
