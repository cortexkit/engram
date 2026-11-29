//! Object-store access for Hub cuts. Jobs own durable upload and delete state.

#[cfg(test)]
pub(crate) mod memory;
pub(crate) mod nats;
#[cfg(test)]
pub(crate) mod tests;

use std::pin::Pin;

use async_trait::async_trait;
use engram_core::hub_cut::FRAME_WIRE_LEN;
use futures_util::Stream;
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum HubError {
    #[error("hub_unavailable")]
    Unavailable,
    #[error("hub_not_granted")]
    NotGranted,
    #[error("cut_store_full")]
    StorageRefused,
    #[error("hub_message_too_large")]
    MessageTooLarge,
    #[error("not_found")]
    NotFound,
    #[error("verify_failed")]
    VerifyFailed,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct ChunkToken(String);

impl ChunkToken {
    pub(crate) fn parse(value: &str) -> Result<Self, HubError> {
        if value.len() != 22 || !value.bytes().all(|byte| byte.is_ascii_alphanumeric()) {
            return Err(HubError::VerifyFailed);
        }
        Ok(Self(value.to_owned()))
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

/// A write capability. Unlike a token parsed for cleanup, this can only be
/// created by the writer once its recording callback has succeeded.
pub(crate) struct RecordedToken(ChunkToken);

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ObjectMeta {
    pub(crate) token: ChunkToken,
    pub(crate) chunks: u64,
    pub(crate) size: u64,
    pub(crate) sha256: [u8; 32],
}

pub(crate) type ObjectChunks = Pin<Box<dyn Stream<Item = Result<Vec<u8>, HubError>> + Send>>;

pub(crate) struct HubObject {
    /// Metadata from the version being streamed, not a second lookup by name.
    pub(crate) meta: ObjectMeta,
    pub(crate) chunks: ObjectChunks,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct StreamInfo {
    pub(crate) bytes_used: u64,
    pub(crate) max_bytes: i64,
}

#[async_trait]
pub(crate) trait HubObjects: Send + Sync {
    async fn publish_chunk(&self, token: &RecordedToken, bytes: Vec<u8>) -> Result<(), HubError>;
    async fn publish_meta(
        &self,
        name: &str,
        token: &RecordedToken,
        meta: &ObjectMeta,
    ) -> Result<(), HubError>;
    async fn get(&self, name: &str) -> Result<HubObject, HubError>;
    async fn info(&self, name: &str) -> Result<ObjectMeta, HubError>;
    /// Tombstone the name and purge its recorded chunks. A retry against a
    /// tombstone finishes the purge before returning `NotFound`. Chunks can
    /// also exist without metadata, so cleanup must still call `purge_chunks`
    /// on `NotFound`.
    async fn delete(&self, name: &str, token: &ChunkToken) -> Result<(), HubError>;
    async fn purge_chunks(&self, token: &ChunkToken) -> Result<(), HubError>;
    async fn purge_meta(&self, name: &str) -> Result<(), HubError>;
    async fn stream_info(&self) -> Result<StreamInfo, HubError>;
}

/// Writes one object in order, keeping at most one frame in flight. Dropping
/// the writer or losing a publish ack leaves the token available for cleanup.
pub(crate) struct ObjectWriter<'a> {
    hub: &'a dyn HubObjects,
    name: String,
    token: RecordedToken,
    size: u64,
    chunks: u64,
    sha256: Sha256,
    failed: bool,
}

impl<'a> ObjectWriter<'a> {
    /// `record` must durably save the name and token in the upload job before
    /// returning success. A refusal (including an abort) creates no writer.
    pub(crate) fn begin<E>(
        hub: &'a dyn HubObjects,
        name: String,
        record: impl FnOnce(&str, &ChunkToken) -> Result<(), E>,
    ) -> Result<Self, E> {
        let token = ChunkToken(nuid::next().to_string());
        record(&name, &token)?;
        Ok(Self {
            hub,
            name,
            token: RecordedToken(token),
            size: 0,
            chunks: 0,
            sha256: Sha256::new(),
            failed: false,
        })
    }

    pub(crate) async fn write_chunk(&mut self, bytes: Vec<u8>) -> Result<(), HubError> {
        if self.failed || bytes.is_empty() || bytes.len() > FRAME_WIRE_LEN {
            return Err(HubError::VerifyFailed);
        }
        self.failed = true;
        self.size += bytes.len() as u64;
        self.chunks += 1;
        self.sha256.update(&bytes);
        self.hub.publish_chunk(&self.token, bytes).await?;
        self.failed = false;
        Ok(())
    }

    pub(crate) async fn finish(self) -> Result<ObjectMeta, HubError> {
        if self.failed || self.chunks == 0 {
            return Err(HubError::VerifyFailed);
        }
        let meta = ObjectMeta {
            token: self.token.0.clone(),
            chunks: self.chunks,
            size: self.size,
            sha256: self.sha256.finalize().into(),
        };
        self.hub
            .publish_meta(&self.name, &self.token, &meta)
            .await?;
        Ok(meta)
    }
}
