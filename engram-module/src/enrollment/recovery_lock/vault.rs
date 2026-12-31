use super::{Id, LockState, Refusal};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::time::Duration;
use subc_client_rs::{CallError, CallOptions};
use subc_protocol::{BindIdentity, RouteTarget};

const MODULE: &str = "claustrum";
const CAPABILITY: &str = "recovery-lock/v1";
pub(super) const METHOD: &str = "recovery.lock_sync";
const PURPOSE: &str = "engram/recovery-lock/v1";
const ENTRY_MAX: usize = 8_192;
const REQUEST_MAX: usize = 512 * 1_024 - 8 * 1_024;
const TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Entry {
    body_b64url: String,
    signature_b64url: String,
    // The member is required, even when its value is null.
    #[serde(deserialize_with = "Deserialize::deserialize")]
    previous_signature_b64url: Option<String>,
}

impl Entry {
    fn valid_outer(&self) -> bool {
        [
            Some(&self.body_b64url),
            Some(&self.signature_b64url),
            self.previous_signature_b64url.as_ref(),
        ]
        .into_iter()
        .flatten()
        .all(|text| URL_SAFE_NO_PAD.decode(text).is_ok())
    }

    pub(super) fn from_history(raw: &[u8]) -> (Self, bool) {
        if let Ok(entry) = serde_json::from_slice::<Self>(raw) {
            if entry.valid_outer() {
                return (entry, false);
            }
        }
        // Keep the entry in its original position. The raw bytes cannot form
        // an entry in the request, but the vault can judge them as a bad body.
        (
            Self {
                body_b64url: URL_SAFE_NO_PAD.encode(raw),
                signature_b64url: String::new(),
                previous_signature_b64url: None,
            },
            true,
        )
    }

    pub(super) fn compact_add(value: &serde_json::Value) -> Result<Vec<u8>, Refusal> {
        let entry = Self::deserialize(value).map_err(|_| Refusal::InvalidReply)?;
        if !entry.valid_outer() {
            return Err(Refusal::InvalidReply);
        }
        let bytes = serde_json::to_vec(&entry).map_err(|_| Refusal::InvalidReply)?;
        (bytes.len() <= ENTRY_MAX)
            .then_some(bytes)
            .ok_or(Refusal::InvalidReply)
    }
}

#[derive(Serialize)]
struct Params<'a> {
    purpose: &'static str,
    account_id: String,
    copy_recovery_key_id: Option<String>,
    entries: &'a [Entry],
    can_add: bool,
}

pub(super) fn request(account: Id, copy: Option<Id>, entries: &[Entry], can_add: bool) -> Vec<u8> {
    #[derive(Serialize)]
    struct Request<'a> {
        method: &'static str,
        params: Params<'a>,
    }
    let mut request = Request {
        method: METHOD,
        params: Params {
            purpose: PURPOSE,
            account_id: engram_core::ulid::encode(account),
            copy_recovery_key_id: copy.as_ref().map(crate::hex16),
            entries,
            can_add,
        },
    };
    loop {
        let body = serde_json::to_vec(&request).expect("fixed recovery lock request fields");
        if body.len() <= REQUEST_MAX {
            return body;
        }
        // Entries dropped for size must be a prefix, in order to preserve
        // the most recent part of the vault's view of the history.
        request.params.entries = &request.params.entries[1..];
    }
}

#[derive(Deserialize)]
pub(super) struct Answer {
    pub(super) state: LockState,
    pub(super) opens_with: Vec<String>,
    pub(super) add: Option<serde_json::Value>,
}

pub(super) fn decode(body: &[u8]) -> Result<Answer, Refusal> {
    let value: serde_json::Value =
        serde_json::from_slice(body).map_err(|_| Refusal::InvalidReply)?;
    if let Some(code) = value["result"]["error"]["code"].as_str() {
        return Err(Refusal::from_code(code));
    }
    serde_json::from_value(value["result"].clone()).map_err(|_| Refusal::InvalidReply)
}

pub(super) fn call(path: &Path, body: Vec<u8>) -> Result<Answer, Refusal> {
    let path = path.to_owned();
    crate::keystore::vault::run(async move {
        let consumer = crate::hub_keys::connect_claimed(&path)
            .await
            .map_err(|_| Refusal::Unavailable)?;
        let result = async {
            let catalog = tokio::time::timeout(TIMEOUT, consumer.catalog_list())
                .await
                .map_err(|_| Refusal::Unavailable)?
                .map_err(|_| Refusal::Unavailable)?;
            if !catalog.modules.iter().any(|entry| {
                entry.module_id == MODULE
                    && entry
                        .capabilities
                        .as_ref()
                        .is_some_and(|caps| caps.provides.iter().any(|cap| cap == CAPABILITY))
            }) {
                return Err(Refusal::Unsupported);
            }
            match consumer
                .call(
                    RouteTarget::ManagementSurface {
                        module_id: MODULE.into(),
                    },
                    BindIdentity::new("engram-recovery-lock", MODULE),
                    body,
                    CallOptions {
                        timeout: TIMEOUT,
                        ..Default::default()
                    },
                )
                .await
            {
                Ok(reply) => decode(&reply),
                Err(CallError::Module(error)) => Err(Refusal::from_code(&error.code)),
                Err(_) => Err(Refusal::Unavailable),
            }
        }
        .await;
        consumer.close().await;
        result
    })
    .map_err(|_| Refusal::Unavailable)?
}
