//! Files of a move in the stream that computers share on the hub. The jobs own
//! the durable upload and release state.
//!
//! A file's subject names its sender and its receiver. Only the sender writes
//! it, and only the hub removes it, when one of the two releases it.

#[cfg(test)]
pub(crate) mod memory;
pub(crate) mod nats;
#[cfg(test)]
pub(crate) mod tests;

use std::{fmt, pin::Pin, time::Duration};

use async_trait::async_trait;
use cortexkit_bus_naming::federation::{BoxId, HubFile};
use engram_core::{
    hub_cut::{object_id, CutIdentity, ObjectIndex, SealedKey, FRAME_WIRE_LEN},
    wire_hex,
};
use futures_util::{future::BoxFuture, stream::FuturesOrdered, Stream, StreamExt};
use sha2::{Digest, Sha256};

/// How long one release request waits for the hub's answer.
pub(crate) const RELEASE_DEADLINE: Duration = Duration::from_secs(10);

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

/// One file on the hub. Displayed as `<sender>.<receiver>.<id>`, which ends
/// its subjects and names it in the local database.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct ObjectRef {
    sender: [u8; 16],
    receiver: [u8; 16],
    id: String,
}

impl ObjectRef {
    /// Both computers compute the same name: the id comes from the sealed key,
    /// which the receiver gets with the takeover.
    pub(crate) fn new(identity: &CutIdentity, key: &SealedKey, index: ObjectIndex) -> Self {
        Self {
            sender: identity.author_box,
            receiver: identity.receiver_box,
            id: object_id(&identity.cut_id, key, index),
        }
    }

    pub(crate) fn parse(name: &str) -> Option<Self> {
        let mut parts = name.split('.');
        let (sender, receiver, id) = (parts.next()?, parts.next()?, parts.next()?);
        let valid_id = id.len() == 22
            && id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'));
        if !valid_id || parts.next().is_some() {
            return None;
        }
        Some(Self {
            sender: wire_hex::decode(sender)?,
            receiver: wire_hex::decode(receiver)?,
            id: id.to_owned(),
        })
    }

    /// The name that every module on the hub builds the same way. It gives the
    /// subjects of the chunks, the description and the release.
    fn hub_file(&self) -> HubFile {
        HubFile::new(
            machine_id(&self.sender),
            machine_id(&self.receiver),
            &self.id,
        )
        .expect("an object id has 22 characters that a file id may have")
    }
}

fn machine_id(id: &[u8; 16]) -> BoxId {
    BoxId::parse(&crate::hex16(id)).expect("16 bytes in lowercase hex are a machine id")
}

impl fmt::Display for ObjectRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}.{}.{}",
            crate::hex16(&self.sender),
            crate::hex16(&self.receiver),
            self.id
        )
    }
}

/// A write capability. Unlike a name parsed for a release, this can only be
/// created by the writer once its recording callback has succeeded.
pub(crate) struct RecordedObject(ObjectRef);

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ObjectMeta {
    pub(crate) chunks: u64,
    pub(crate) size: u64,
    pub(crate) sha256: [u8; 32],
}

pub(crate) type ObjectChunks = Pin<Box<dyn Stream<Item = Result<Vec<u8>, HubError>> + Send>>;
pub(crate) type ChunkAck = BoxFuture<'static, Result<u64, HubError>>;
pub(crate) const MAX_PENDING_CHUNKS: usize = 8;

pub(crate) struct HubObject {
    pub(crate) meta: ObjectMeta,
    pub(crate) chunks: ObjectChunks,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct StreamInfo {
    pub(crate) bytes_used: u64,
    pub(crate) max_bytes: i64,
}

/// The hub's final answer to a release request.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ReleaseAnswer {
    /// The file is gone, now or since an earlier release.
    Released,
    /// The hub doesn't accept this request. Asking again can't change that.
    Invalid(String),
}

#[async_trait]
pub(crate) trait HubObjects: Send + Sync {
    /// Dispatch in caller order and return the separate acknowledgement.
    async fn queue_chunk(
        &self,
        object: &RecordedObject,
        bytes: Vec<u8>,
    ) -> Result<ChunkAck, HubError>;
    /// Publish the object's description, after all of its chunks.
    async fn publish_meta(
        &self,
        object: &RecordedObject,
        meta: &ObjectMeta,
    ) -> Result<(), HubError>;
    async fn get(&self, object: &ObjectRef) -> Result<HubObject, HubError>;
    async fn info(&self, object: &ObjectRef) -> Result<ObjectMeta, HubError>;
    /// Ask the hub to remove the object, complete or not. An error says
    /// nothing about the object: ask again later.
    async fn release(&self, object: &ObjectRef) -> Result<ReleaseAnswer, HubError>;
    async fn stream_info(&self) -> Result<StreamInfo, HubError>;
}

pub(crate) struct ImportObject {
    pub(crate) wire_len: u64,
    pub(crate) frame_count: u64,
    /// The file on the hub that the receiver releases later. A local archive
    /// has none.
    pub(crate) hub_object: Option<ObjectRef>,
    pub(crate) chunks: ObjectChunks,
}

/// Reads the wire frames of a single manifest or stream object.
#[async_trait]
pub(crate) trait ImportObjectSource: Send + Sync {
    async fn get(&self, index: ObjectIndex) -> Result<ImportObject, HubError>;
}

pub(crate) struct HubImportSource<'a> {
    pub(crate) hub: &'a dyn HubObjects,
    pub(crate) identity: CutIdentity,
    pub(crate) key: &'a SealedKey,
}

#[async_trait]
impl ImportObjectSource for HubImportSource<'_> {
    async fn get(&self, index: ObjectIndex) -> Result<ImportObject, HubError> {
        let object = ObjectRef::new(&self.identity, self.key, index);
        let HubObject { meta, chunks } = self.hub.get(&object).await?;
        Ok(ImportObject {
            wire_len: meta.size,
            frame_count: meta.chunks,
            hub_object: Some(object),
            chunks,
        })
    }
}

/// Writes one object in order, with a bounded acknowledgement window. Dropping
/// the writer or losing a publish ack leaves the recorded name for a release.
pub(crate) struct ObjectWriter<'a> {
    hub: &'a dyn HubObjects,
    object: RecordedObject,
    size: u64,
    chunks: u64,
    sha256: Sha256,
    pending: FuturesOrdered<ChunkAck>,
    failed: bool,
}

impl<'a> ObjectWriter<'a> {
    /// `record` must durably save the object in the upload job before
    /// returning success. A refusal (including an abort) creates no writer.
    pub(crate) fn begin<E>(
        hub: &'a dyn HubObjects,
        object: ObjectRef,
        record: impl FnOnce(&ObjectRef) -> Result<(), E>,
    ) -> Result<Self, E> {
        record(&object)?;
        Ok(Self {
            hub,
            object: RecordedObject(object),
            size: 0,
            chunks: 0,
            sha256: Sha256::new(),
            pending: FuturesOrdered::new(),
            failed: false,
        })
    }

    pub(crate) async fn queue_chunk(&mut self, bytes: Vec<u8>) -> Result<(), HubError> {
        if self.failed || bytes.is_empty() || bytes.len() > FRAME_WIRE_LEN || self.window_full() {
            return Err(HubError::VerifyFailed);
        }
        self.failed = true;
        self.size += bytes.len() as u64;
        self.chunks += 1;
        self.sha256.update(&bytes);
        self.pending
            .push_back(self.hub.queue_chunk(&self.object, bytes).await?);
        self.failed = false;
        Ok(())
    }

    pub(crate) fn window_full(&self) -> bool {
        self.pending.len() >= MAX_PENDING_CHUNKS
    }

    pub(crate) async fn acknowledge_next(&mut self) -> Option<Result<u64, HubError>> {
        let ack = self.pending.next().await?;
        self.failed |= ack.is_err();
        Some(ack)
    }

    #[cfg(test)]
    pub(crate) async fn write_chunk(&mut self, bytes: Vec<u8>) -> Result<(), HubError> {
        self.queue_chunk(bytes).await?;
        self.acknowledge_next()
            .await
            .expect("chunk queued")
            .map(|_| ())
    }

    pub(crate) async fn finish(self) -> Result<ObjectMeta, HubError> {
        if self.failed || self.chunks == 0 || !self.pending.is_empty() {
            return Err(HubError::VerifyFailed);
        }
        let meta = ObjectMeta {
            chunks: self.chunks,
            size: self.size,
            sha256: self.sha256.finalize().into(),
        };
        self.hub.publish_meta(&self.object, &meta).await?;
        Ok(meta)
    }
}
