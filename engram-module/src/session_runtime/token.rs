use crate::*;

/// Read the authenticated fence epoch from the session's current cloud token.
pub(crate) fn read_session_fence_epoch(
    target: &cloud::CloudTarget,
    ks: &keystore::Keystore,
    session_ref: [u8; 16],
    caller: ObjectReadCaller,
) -> Result<u64, String> {
    Ok(read_session_token_fields(target, ks, session_ref, caller)?.0)
}

pub(crate) fn read_current_session_token(
    target: &cloud::CloudTarget,
    ks: &keystore::Keystore,
    session_ref: [u8; 16],
    caller: ObjectReadCaller,
) -> Result<
    Option<(
        engram_core::cloud::token::TokenBlob,
        engram_core::cloud::token::SignedToken,
    )>,
    String,
> {
    read_current_session_token_cached(target, ks, session_ref, None, caller)
}

pub(crate) fn read_current_session_token_cached(
    target: &cloud::CloudTarget,
    ks: &keystore::Keystore,
    session_ref: [u8; 16],
    cache: Option<&session::read_cache::ReadCache>,
    caller: ObjectReadCaller,
) -> Result<
    Option<(
        engram_core::cloud::token::TokenBlob,
        engram_core::cloud::token::SignedToken,
    )>,
    String,
> {
    read_current_session_token_classified(target, ks, session_ref, cache, caller)
        .map_err(TokenReadError::into_message)
}

/// Why the current session token could not be read and verified.
#[derive(Debug)]
pub(crate) enum TokenReadError {
    /// A cloud request or the local read cache failed, or the token's key
    /// epoch has not reached this keystore yet. A later attempt can succeed.
    Unavailable(String),
    /// The cloud names a head whose object is no longer present.
    Gone(String),
    /// The cloud names a head that is missing, malformed, or fails
    /// authentication against this account and roster.
    Untrusted(String),
}

impl TokenReadError {
    pub(crate) fn into_message(self) -> String {
        match self {
            Self::Unavailable(message) | Self::Gone(message) | Self::Untrusted(message) => message,
        }
    }
}

pub(crate) fn read_current_session_token_classified(
    target: &cloud::CloudTarget,
    ks: &keystore::Keystore,
    session_ref: [u8; 16],
    cache: Option<&session::read_cache::ReadCache>,
    caller: ObjectReadCaller,
) -> Result<
    Option<(
        engram_core::cloud::token::TokenBlob,
        engram_core::cloud::token::SignedToken,
    )>,
    TokenReadError,
> {
    Ok(read_verified_session_head(target, ks, session_ref, None, cache, caller)?.token)
}

type SessionToken = (
    engram_core::cloud::token::TokenBlob,
    engram_core::cloud::token::SignedToken,
);

pub(crate) struct VerifiedSessionHead {
    pub(crate) status: serde_json::Value,
    pub(crate) token: Option<SessionToken>,
}

impl VerifiedSessionHead {
    pub(crate) fn matches_publication_base(&self, base: &Self) -> bool {
        [
            "currentObjectId",
            "currentBlobB3",
            "currentHeaderHash",
            "term",
            "holder",
            "released",
        ]
        .into_iter()
        .all(|field| self.status[field] == base.status[field])
    }
}

pub(crate) fn read_verified_session_head(
    target: &cloud::CloudTarget,
    ks: &keystore::Keystore,
    session_ref: [u8; 16],
    store: Option<&engram_store::EngramStore>,
    cache: Option<&session::read_cache::ReadCache>,
    caller: ObjectReadCaller,
) -> Result<VerifiedSessionHead, TokenReadError> {
    use TokenReadError::{Gone, Unavailable, Untrusted};
    let writer_cache = session::read_cache::writer_cache();
    let cache = cache.or(writer_cache.as_ref());
    let (blob, was_cached, status) = if let Some(cache) = cache {
        let value = target
            .session_status(ks.account_id, session_ref)
            .map_err(|error| Unavailable(format!("session token read failed: {error:?}")))?;
        let Some(object_id) = value["currentObjectId"].as_str().and_then(hex_to_16) else {
            return Ok(VerifiedSessionHead {
                status: value,
                token: None,
            });
        };
        let cached = cache.get(object_id).map_err(Unavailable)?;
        let was_cached = cached.is_some();
        if was_cached {
            target.object_read_metrics().cache_hit(caller);
        }
        let wire =
            match cached.or_else(|| target.uploaded_session_metadata(ks.account_id, object_id)) {
                Some(wire) => wire,
                None => target
                    .get_object(&object_id, caller)
                    .map_err(|error| Unavailable(format!("session token read failed: {error:?}")))?
                    .ok_or_else(|| Gone("session token head object is absent".into()))?,
            };
        (
            engram_core::cloud::token::TokenBlob::from_wire(object_id, wire)
                .map_err(|error| Untrusted(format!("current token is malformed: {error:?}")))?,
            was_cached,
            value,
        )
    } else {
        let value = target
            .session_token(ks.account_id, session_ref, caller)
            .map_err(|error| Unavailable(format!("session token read failed: {error:?}")))?;
        let Some(encoded) = value["current"].as_str() else {
            return Ok(VerifiedSessionHead {
                status: value,
                token: None,
            });
        };
        let bytes = cloud::hex_decode_public(encoded)
            .ok_or_else(|| Untrusted("current token blob is not valid hex".into()))?;
        (
            engram_core::cloud::token::TokenBlob::decode(&bytes)
                .map_err(|error| Untrusted(format!("current token is malformed: {error:?}")))?,
            false,
            value,
        )
    };
    let header = engram_core::envelope::parse_header(&blob.wire)
        .map_err(|_| Untrusted("current token envelope header is malformed".into()))?;
    // A key rotated on another device reaches this keystore by sync, so a
    // missing epoch is not evidence against the token.
    let bmk = ks
        .bmk_for_epoch(header.key_epoch)
        .ok_or_else(|| Unavailable("current token key epoch is unavailable".into()))?;
    let context = engram_core::envelope::ObjectContext {
        account_id: ks.account_id,
        keyset_id: ks.keyset_id,
        object_id: blob.object_id,
        object_type: header.object_type,
        key_epoch: header.key_epoch,
        encoding: header.encoding,
    };
    let token = blob.open(&bmk, &context).map_err(|error| {
        Untrusted(format!(
            "current token authenticated open failed: {error:?}"
        ))
    })?;
    if token.body.session_ref != session_ref
        || token.body.account_id != ks.account_id
        || header.object_type != engram_core::envelope::ObjectType::Token
    {
        return Err(Untrusted(
            "current token names a different session or account, or has the wrong envelope type"
                .into(),
        ));
    }
    if !ks.roster_devices.iter().any(|(key, holder)| {
        *holder == token.body.holder
            && ed25519_dalek::VerifyingKey::from_bytes(key).is_ok_and(|key| token.verify(&key))
    }) {
        return Err(Untrusted(
            "current token holder signature is invalid".into(),
        ));
    }
    let receipt = store
        .and_then(|store| store.session_history_receipt(session_ref).ok().flatten())
        .filter(|receipt| receipt.device == ks.device_pseudonym);
    let head_seq = status["tokenSeq"].as_u64();
    if !receipt
        .as_ref()
        .is_some_and(|receipt| receipt_matches_token(receipt, &status, &blob, &token))
    {
        // Reading the ancestry fetches archive objects as well as checking
        // signatures, and its errors do not say which failed. Takeover
        // verification already retries this same check on failure, so it is
        // retryable here too; the token bytes are still checked against the
        // signed head below.
        let ancestry_caller = match caller {
            ObjectReadCaller::WriterHead
            | ObjectReadCaller::WriterCompactionHead
            | ObjectReadCaller::WriterPublishRecheck => ObjectReadCaller::WriterAncestry,
            _ => caller,
        };
        let anchor = receipt
            .filter(|receipt| head_seq.is_some_and(|seq| receipt.token_seq < seq))
            .map(|receipt| (receipt.token_seq, receipt.header_hash));
        let head = verified_session_head_header(
            target,
            ks,
            session_ref,
            &status,
            anchor,
            cache,
            ancestry_caller,
        )
        .map_err(Unavailable)?
        .ok_or_else(|| Untrusted("signed token header missing".into()))?;
        verify_v3_token_bytes(&blob, &token, &head).map_err(Untrusted)?;
    }
    if !was_cached {
        if let Some(cache) = cache {
            cache.put(blob.object_id, &blob.wire).map_err(Unavailable)?;
        }
    }
    Ok(VerifiedSessionHead {
        status,
        token: Some((blob, token)),
    })
}

fn receipt_matches_token(
    receipt: &engram_store::SessionHistoryReceipt,
    status: &serde_json::Value,
    blob: &engram_core::cloud::token::TokenBlob,
    token: &engram_core::cloud::token::SignedToken,
) -> bool {
    // The header hash alone does not bind this read to the token bytes.
    status["tokenSeq"].as_u64() == Some(receipt.token_seq)
        && token.body.token_seq == receipt.token_seq
        && token.body.holder == receipt.device
        && token.body.last_seq == receipt.covered_seq
        && blob.object_id == receipt.token_id
        && blob.object_b3() == receipt.token_hash
        && status["currentObjectId"].as_str().and_then(hex_to_16) == Some(receipt.token_id)
        && status["currentBlobB3"].as_str().and_then(hex_to_32) == Some(receipt.token_hash)
        && status["currentHeaderHash"].as_str().and_then(hex_to_32) == Some(receipt.header_hash)
        && status["closureDigest"].as_str().and_then(hex_to_16) == Some(receipt.closure_digest)
}

pub(crate) fn verified_planned_token_hash(
    ks: &keystore::Keystore,
    blob: &engram_core::cloud::token::TokenBlob,
    head: &engram_core::cloud::token::AncestryHeader,
) -> Result<[u8; 32], String> {
    let header = engram_core::envelope::parse_header(&blob.wire)
        .map_err(|e| format!("planned token envelope: {e:?}"))?;
    let token = blob
        .open(
            &ks.bmk_for_epoch(header.key_epoch)
                .ok_or("planned token key unavailable")?,
            &engram_core::envelope::ObjectContext {
                account_id: ks.account_id,
                keyset_id: ks.keyset_id,
                object_id: blob.object_id,
                object_type: engram_core::envelope::ObjectType::Token,
                key_epoch: header.key_epoch,
                encoding: header.encoding,
            },
        )
        .map_err(|e| format!("planned token open: {e:?}"))?;
    verify_v3_token_bytes(blob, &token, head)?;
    if !ks.roster_devices.iter().any(|(key, holder)| {
        *holder == token.body.holder
            && ed25519_dalek::VerifyingKey::from_bytes(key).is_ok_and(|key| token.verify(&key))
    }) {
        return Err("planned token holder signature is invalid".into());
    }
    token
        .body
        .plaintext_hash()
        .map_err(|e| format!("planned token hash: {e:?}"))
}

pub(crate) fn verify_v3_token_bytes(
    blob: &engram_core::cloud::token::TokenBlob,
    token: &engram_core::cloud::token::SignedToken,
    head: &engram_core::cloud::token::AncestryHeader,
) -> Result<(), String> {
    if head.token_blob_b3 != blob.object_b3()
        || head.body
            != token
                .body
                .header_body_with_predecessor_hash(head.body.predecessor_header_hash)
                .map_err(|e| format!("{e:?}"))?
    {
        return Err("cloud token bytes do not match the signed header".into());
    }
    Ok(())
}

pub(crate) fn read_session_token_fields(
    target: &cloud::CloudTarget,
    ks: &keystore::Keystore,
    session_ref: [u8; 16],
    caller: ObjectReadCaller,
) -> Result<(u64, u64), String> {
    let (_, token) = read_current_session_token(target, ks, session_ref, caller)?
        .ok_or_else(|| "session has no current token".to_string())?;
    Ok((token.body.fence_epoch, token.body.last_seq))
}

pub(crate) fn read_session_coverage(
    store: &engram_store::EngramStore,
    target: &cloud::CloudTarget,
    ks: &keystore::Keystore,
    session_ref: [u8; 16],
) -> Result<u64, String> {
    let (_, token) = read_verified_session_head(
        target,
        ks,
        session_ref,
        Some(store),
        None,
        ObjectReadCaller::LeaseVerify,
    )
    .map_err(TokenReadError::into_message)?
    .token
    .ok_or_else(|| "session has no current token".to_string())?;
    Ok(token.body.last_seq)
}
