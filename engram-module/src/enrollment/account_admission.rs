//! The account token that identifies this computer to the backup service.

use std::{net::IpAddr, path::Path, time::Duration};

use super::account_removal::Identity;
use crate::{cloud::CloudError, EngramState};
use reqwest::header::HeaderValue;
use serde::Deserialize;
use serde_json::json;
use std::sync::Arc;
use subc_client_rs::{CallError, CallOptions};
use subc_protocol::{BindIdentity, RouteTarget};
use zeroize::Zeroizing;

#[cfg(test)]
pub(crate) mod tests;

pub(crate) const AUDIENCE: &str = "cortexkit-engram:backup";
pub(crate) const HEADER: &str = "x-engram-account-token";
pub(crate) const REFUSAL: &str = "computer_left_account";
const VAULT_DEADLINE: Duration = Duration::from_secs(3);

pub(crate) fn trusted_address(address: &str) -> bool {
    address == crate::cloud_address::CLOUD_URL
        || cfg!(debug_assertions)
            && reqwest::Url::parse(address).is_ok_and(|url| {
                matches!(url.scheme(), "http" | "https")
                    && url.path() == "/"
                    && url.query().is_none()
                    && url.fragment().is_none()
                    && url.username().is_empty()
                    && url.password().is_none()
                    && url
                        .host_str()
                        .and_then(|host| host.trim_matches(['[', ']']).parse::<IpAddr>().ok())
                        .is_some_and(|ip| ip.is_loopback())
            })
}

pub(crate) enum Read {
    Token(HeaderValue),
    None,
    TryLater,
}

pub(crate) fn read(path: &Path, account: [u8; 16]) -> Read {
    if path.as_os_str().is_empty() {
        return Read::None;
    }
    crate::owner_call::block_on_bounded(VAULT_DEADLINE, read_from_vault(path, account))
        .unwrap_or(Read::TryLater)
}

async fn read_from_vault(path: &Path, account: [u8; 16]) -> Read {
    let reply_by = tokio::time::Instant::now() + VAULT_DEADLINE - Duration::from_millis(100);
    let Ok(vault) = crate::hub_keys::connect_claimed(path).await else {
        return Read::TryLater;
    };
    let reply = tokio::time::timeout_at(
        reply_by,
        vault.call(
            RouteTarget::ManagementSurface {
                module_id: "claustrum".into(),
            },
            BindIdentity::new("engram-backup-admission", "claustrum"),
            json!({"method": "credential.account_token", "params": {"audience": AUDIENCE}})
                .to_string()
                .into_bytes(),
            CallOptions {
                timeout: VAULT_DEADLINE,
                ..Default::default()
            },
        ),
    )
    .await;
    let result = match reply {
        Ok(Ok(body)) => decode(&Zeroizing::new(body), account),
        Ok(Err(CallError::Module(error))) => refused(&error.code),
        _ => Read::TryLater,
    };
    // Close the route after a slow reply as well as a fast one; the outer
    // deadline still covers a vault that does not answer the close.
    vault.close().await;
    result
}

fn refused(code: &str) -> Read {
    match code {
        "not_found" | "unknown_method" => Read::None,
        _ => Read::TryLater,
    }
}

fn decode(body: &[u8], account: [u8; 16]) -> Read {
    #[derive(Deserialize)]
    struct Envelope<'a> {
        #[serde(borrow)]
        result: Reply<'a>,
    }
    #[derive(Deserialize)]
    struct Reply<'a> {
        #[serde(borrow)]
        error: Option<Refusal<'a>>,
        jwt: Option<&'a str>,
        audience: Option<&'a str>,
        account: Option<&'a str>,
    }
    #[derive(Deserialize)]
    struct Refusal<'a> {
        code: &'a str,
    }
    let Ok(envelope) = serde_json::from_slice::<Envelope<'_>>(body) else {
        return Read::TryLater;
    };
    let reply = envelope.result;
    if let Some(error) = reply.error {
        return refused(error.code);
    }
    let (Some(jwt), Some(vault_account)) =
        (reply.jwt, reply.account.and_then(engram_core::ulid::decode))
    else {
        return Read::TryLater;
    };
    if vault_account != account {
        return Read::None;
    }
    if reply.audience != Some(AUDIENCE) || !engram_core::restore_preview::has_restore_type(jwt) {
        return Read::TryLater;
    }
    // The local check prevents sending a different account's token. The backup
    // service, not this parse, verifies the token's signature and membership.
    let Some(claims) = jwt
        .split('.')
        .nth(1)
        .and_then(engram_core::jwt::b64url_decode)
        .map(Zeroizing::new)
    else {
        return Read::TryLater;
    };
    #[derive(Deserialize)]
    struct Claims<'a> {
        account: &'a str,
        aud: &'a str,
    }
    let Ok(claims) = serde_json::from_slice::<Claims<'_>>(&claims) else {
        return Read::TryLater;
    };
    if engram_core::ulid::decode(claims.account) != Some(account) || claims.aud != AUDIENCE {
        return Read::TryLater;
    }
    let Ok(mut header) = HeaderValue::from_str(jwt) else {
        return Read::TryLater;
    };
    header.set_sensitive(true);
    Read::Token(header)
}

/// A backup with uploads stopped won't make its own sign-ins. Keep the retry
/// independent of open pages, the upload schedule, and lease renewal.
pub(crate) async fn run(state: Arc<EngramState>) {
    let mut changes = state.membership.subscribe();
    let mut prior = None;
    loop {
        changes.borrow_and_update();
        let next = state.membership.admission_retry();
        let refused = next.map(|(identity, _)| identity);
        if refused != prior {
            let affected = refused.or(prior);
            prior = refused;
            let state = Arc::clone(&state);
            let _ = tokio::task::spawn_blocking(move || {
                if state.account_to_check() == affected {
                    state.backup_account_updated(state.backup_account_problem());
                }
            })
            .await;
        }
        let Some((identity, at)) = next else {
            if changes.changed().await.is_err() {
                return;
            }
            continue;
        };
        tokio::select! {
            biased;
            changed = changes.changed() => if changed.is_err() { return },
            () = tokio::time::sleep_until(at) => {
                let state = Arc::clone(&state);
                let _ = tokio::task::spawn_blocking(move || {
                    if state.account_to_check() != Some(identity) {
                        state.membership.note_admission(identity, true);
                    } else {
                        let _ = state.ask_backup_admission(identity, true);
                        // The local keys or the address might be unavailable.
                        state.membership.begin_admission_probe(identity, true);
                    }
                }).await;
            }
        }
    }
}

impl EngramState {
    pub(super) fn ask_backup_admission(
        &self,
        identity: Identity,
        scheduled: bool,
    ) -> Result<(), CloudError> {
        if self.account_to_check() != Some(identity) {
            return Err(CloudError::SteppedAside);
        }
        let ks = self
            .keystore
            .as_ref()
            .and_then(|file| file.load().ok().flatten())
            .filter(|ks| {
                (ks.account_id, ks.keyset_id, ks.device_pseudonym) == identity && !ks.cloud_purged
            })
            .ok_or(CloudError::SteppedAside)?;
        let target = self
            .backup_worker(&serde_json::Value::Null)
            .ok_or(CloudError::SteppedAside)?;
        target.probe_backup_account(&ks, scheduled)
    }
}
