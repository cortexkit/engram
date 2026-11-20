//! Move-key requests over engram's claim-bound daemon consumer.

use std::{path::Path, sync::Arc, time::Duration};

use base64::{engine::general_purpose::STANDARD, Engine};
use cortexkit_claustrum_client::CredentialErrorClass;
use engram_core::{
    hub_cut::{CutIdentity, SealedKey},
    wire_hex,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use subc_client_rs::{CallError, CallOptions, SubcConsumer};
use subc_protocol::{BindIdentity, RouteTarget};
use zeroize::Zeroizing;

const PEER_KEYS_READ: &str = "callosum.peer_keys_read";
const CREDENTIAL_OPEN: &str = "credential.open";
const DEADLINE: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct KeyFailure {
    pub(crate) code: &'static str,
    pub(crate) detail: Option<Value>,
}

impl KeyFailure {
    const UNAVAILABLE: Self = Self {
        code: "unavailable",
        detail: None,
    };
    const RECEIVER_KEY_UNAVAILABLE: Self = Self {
        code: "receiver_key_unavailable",
        detail: None,
    };
    const VERIFY_FAILED: Self = Self {
        code: "verify_failed",
        detail: None,
    };

    fn vault(class: CredentialErrorClass, code: &str) -> Self {
        use CredentialErrorClass::*;
        let failure = match class {
            CredentialAbsent => Self::RECEIVER_KEY_UNAVAILABLE,
            Permanent => Self::VERIFY_FAILED,
            Transient | Transport | AuthRequired | InvalidResponse | ContextOverflow
            | Unauthorized | Unavailable | Unclassified => Self::UNAVAILABLE,
        };
        Self {
            detail: Some(json!({"vaultCode": code})),
            ..failure
        }
    }
}

/// Connects in the same way as the module-secret vault: the SDK obtains a
/// self claim from engram's registration stream, not from the caller's route.
pub(crate) async fn connect_claimed(path: &Path) -> Result<Arc<SubcConsumer>, KeyFailure> {
    if !crate::outgoing::serving() {
        return Err(KeyFailure::UNAVAILABLE);
    }
    tokio::time::timeout(DEADLINE, SubcConsumer::connect(path, Default::default()))
        .await
        .map_err(|_| KeyFailure::UNAVAILABLE)?
        .map(Arc::new)
        .map_err(|_| KeyFailure::UNAVAILABLE)
}

async fn call(
    consumer: &SubcConsumer,
    module_id: &str,
    body: Vec<u8>,
) -> Result<Vec<u8>, CallError> {
    consumer
        .call(
            RouteTarget::ManagementSurface {
                module_id: module_id.to_owned(),
            },
            BindIdentity::new("engram-hub-cuts", module_id),
            body,
            CallOptions {
                timeout: DEADLINE,
                ..Default::default()
            },
        )
        .await
}

fn peer_request() -> Value {
    json!({"method": PEER_KEYS_READ, "params": {}})
}

pub(crate) async fn receiver_key(
    consumer: &SubcConsumer,
    receiver: [u8; 16],
) -> Result<[u8; 32], KeyFailure> {
    let reply = call(
        consumer,
        "callosum",
        peer_request().to_string().into_bytes(),
    )
    .await;
    decode_peer_reply(reply, receiver)
}

fn decode_peer_reply(
    reply: Result<Vec<u8>, CallError>,
    receiver: [u8; 16],
) -> Result<[u8; 32], KeyFailure> {
    let body = reply.map_err(|_| KeyFailure::UNAVAILABLE)?;
    let reply: Value = serde_json::from_slice(&body).map_err(|_| KeyFailure::UNAVAILABLE)?;
    let key = select_peer_key(
        reply.get("result").ok_or(KeyFailure::UNAVAILABLE)?,
        receiver,
    )?;
    wire_hex::decode(key).ok_or(KeyFailure::UNAVAILABLE)
}

fn select_peer_key(result: &Value, receiver: [u8; 16]) -> Result<&str, KeyFailure> {
    let peers = result
        .get("peers")
        .and_then(Value::as_array)
        .ok_or(KeyFailure::UNAVAILABLE)?;
    let peer = peers
        .iter()
        .find(|peer| {
            peer.get("machine_id")
                .and_then(Value::as_str)
                .and_then(wire_hex::decode)
                == Some(receiver)
        })
        .ok_or(KeyFailure::RECEIVER_KEY_UNAVAILABLE)?;
    peer.pointer("/key_record/keys/bus_seal_x25519")
        .and_then(|key| key.get("pub"))
        .map_or(Err(KeyFailure::RECEIVER_KEY_UNAVAILABLE), |key| {
            key.as_str().ok_or(KeyFailure::UNAVAILABLE)
        })
}

#[derive(Serialize)]
struct Request<T> {
    method: &'static str,
    params: T,
}

pub(crate) async fn open_key(
    consumer: &SubcConsumer,
    sealed: &SealedKey,
    identity: &CutIdentity,
) -> Result<Zeroizing<[u8; 32]>, KeyFailure> {
    let request = Request {
        method: CREDENTIAL_OPEN,
        params: sealed.credential_open_request(identity),
    };
    let body = serde_json::to_vec(&request).map_err(|_| KeyFailure::UNAVAILABLE)?;
    let reply = match call(consumer, "claustrum", body).await {
        Ok(reply) => Zeroizing::new(reply),
        Err(CallError::Module(error)) => {
            let class = error
                .detail
                .as_ref()
                .and_then(|detail| detail.get("class"))
                .and_then(Value::as_str);
            return Err(KeyFailure::vault(wire_class(class), &error.code));
        }
        Err(_) => return Err(KeyFailure::UNAVAILABLE),
    };
    decode_open_reply(&reply)
}

#[derive(Deserialize)]
struct OpenReply<'a> {
    #[serde(borrow)]
    result: OpenResult<'a>,
}

#[derive(Deserialize)]
struct OpenResult<'a> {
    #[serde(borrow)]
    error: Option<VaultRefusal<'a>>,
    plaintext_b64: Option<&'a str>,
    key_id: Option<&'a str>,
}

#[derive(Deserialize)]
struct VaultRefusal<'a> {
    code: &'a str,
    class: Option<&'a str>,
}

fn decode_open_reply(body: &[u8]) -> Result<Zeroizing<[u8; 32]>, KeyFailure> {
    let reply: OpenReply<'_> = serde_json::from_slice(body).map_err(|_| KeyFailure::UNAVAILABLE)?;
    if let Some(refusal) = reply.result.error {
        return Err(KeyFailure::vault(wire_class(refusal.class), refusal.code));
    }
    let encoded = reply.result.plaintext_b64.ok_or(KeyFailure::UNAVAILABLE)?;
    reply
        .result
        .key_id
        .filter(|id| !id.is_empty())
        .ok_or(KeyFailure::UNAVAILABLE)?;
    // Decode into a scrubbed buffer; a plaintext of any other length is not a content key.
    // The decoder's estimate for a padded 32-byte value is 33 bytes.
    if encoded.len() != 44 {
        return Err(KeyFailure::VERIFY_FAILED);
    }
    let mut plaintext = Zeroizing::new([0u8; 33]);
    let len = STANDARD
        .decode_slice(encoded, plaintext.as_mut())
        .map_err(|_| KeyFailure::UNAVAILABLE)?;
    if len != 32 {
        return Err(KeyFailure::VERIFY_FAILED);
    }
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&plaintext[..32]);
    Ok(key)
}

fn wire_class(class: Option<&str>) -> CredentialErrorClass {
    use CredentialErrorClass::*;
    match class {
        Some("transient") => Transient,
        Some("transport") => Transport,
        Some("auth_required") => AuthRequired,
        Some("invalid_response") => InvalidResponse,
        Some("context_overflow") => ContextOverflow,
        Some("unauthorized") => Unauthorized,
        Some("credential_absent") => CredentialAbsent,
        Some("permanent") => Permanent,
        Some("unavailable") => Unavailable,
        _ => Unclassified,
    }
}

#[cfg(test)]
mod tests;
