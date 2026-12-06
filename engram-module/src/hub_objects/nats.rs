#[cfg(test)]
use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    Mutex,
};
use std::{error::Error as _, sync::Arc, time::Duration};

use async_nats::{
    header::{HeaderMap, NATS_ROLLUP},
    jetstream::{
        self,
        context::{PublishError, PublishErrorKind},
        object_store::{InfoError, InfoErrorKind, ObjectInfo, ObjectOptions},
        stream::LastRawMessageError,
        ErrorCode,
    },
};
use base64::{engine::general_purpose::URL_SAFE, Engine};
use cortexkit_bus_client::{BusClientOptions, HubClient};
use cortexkit_bus_naming::federation::{CUTS_BUCKET, CUTS_STREAM};
use futures_util::stream;
use subc_client_rs::SubcConsumer;
#[cfg(test)]
use tokio::sync::oneshot;

use super::*;

const MAX_OBJECT_BYTES: u64 = 4 * 1024 * 1024 * 1024;
// Stock ObjectStore defaults to 128 KiB chunks; Engram writes 512 KiB frames.
const MAX_CHUNKS: u64 = MAX_OBJECT_BYTES / (128 * 1024);
const READ_DEADLINE: Duration = Duration::from_secs(10);
/// Ack deadline for one chunk publish. Up to `MAX_PENDING_CHUNKS` chunks wait
/// for acks at once, and each ack's timer starts when the upload first polls
/// it, which is when the window fills. The last ack therefore waits for the
/// whole window to cross the link: 8 chunks x 512 KiB = 4 MiB = 33,554,432
/// bits, and 33,554,432 bits / 60 s is about 0.56 Mbit/s. JetStream's default
/// of 5 s would fail every upload on a link slower than about 6.7 Mbit/s.
const CHUNK_ACK_TIMEOUT: Duration = Duration::from_secs(60);
// Recheck the deadline above if the window or frame size changes.
const _: () = assert!(MAX_PENDING_CHUNKS * FRAME_WIRE_LEN == 4 * 1024 * 1024);

#[cfg(test)]
type PausedChunk = (ChunkToken, oneshot::Sender<()>);

#[cfg(test)]
#[derive(Default)]
pub(crate) struct AckProbe {
    in_flight: AtomicUsize,
    peak: AtomicUsize,
}

#[cfg(test)]
impl AckProbe {
    pub(crate) fn peak(&self) -> usize {
        self.peak.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
struct DelayedAck(Arc<AckProbe>);

#[cfg(test)]
impl Drop for DelayedAck {
    fn drop(&mut self) {
        self.0.in_flight.fetch_sub(1, Ordering::Relaxed);
    }
}

pub(crate) struct NatsHubObjects {
    connection: Connection,
    chunk_ack_timeout: Duration,
    #[cfg(test)]
    fail_after_tombstone: AtomicBool,
    #[cfg(test)]
    pause_chunk: Mutex<Option<oneshot::Sender<PausedChunk>>>,
    #[cfg(test)]
    ack_probe: Mutex<Option<Arc<AckProbe>>>,
}

enum Connection {
    Hub(Box<HubClient>),
    #[cfg(test)]
    Direct(async_nats::Client),
}

pub(crate) fn bus_client_options() -> Result<BusClientOptions, cortexkit_bus_client::Error> {
    let mut options = BusClientOptions::new("engram")?;
    // Engram already retries hub connections when moving sessions between
    // computers. Don't let the NATS client add a minute to each attempt.
    options.startup_grace = Duration::ZERO;
    Ok(options)
}

impl NatsHubObjects {
    pub(crate) async fn connect(consumer: Arc<SubcConsumer>) -> Result<Self, HubError> {
        let options = bus_client_options().map_err(map_connection)?;
        let hub = HubClient::connect(consumer, options)
            .await
            .map_err(map_connection)?;
        Ok(Self {
            connection: Connection::Hub(Box::new(hub)),
            chunk_ack_timeout: CHUNK_ACK_TIMEOUT,
            #[cfg(test)]
            fail_after_tombstone: AtomicBool::new(false),
            #[cfg(test)]
            pause_chunk: Mutex::new(None),
            #[cfg(test)]
            ack_probe: Mutex::new(None),
        })
    }

    #[cfg(test)]
    pub(crate) fn direct(client: async_nats::Client) -> Self {
        Self {
            connection: Connection::Direct(client),
            chunk_ack_timeout: CHUNK_ACK_TIMEOUT,
            fail_after_tombstone: AtomicBool::new(false),
            pause_chunk: Mutex::new(None),
            ack_probe: Mutex::new(None),
        }
    }

    /// A dead connection fails queued chunk acks only at their deadline.
    /// Tests about cleanup after a lost link use a short one to stay fast.
    #[cfg(test)]
    pub(crate) fn with_chunk_ack_timeout(mut self, timeout: Duration) -> Self {
        self.chunk_ack_timeout = timeout;
        self
    }

    #[cfg(test)]
    pub(crate) fn delay_chunk_acks(&self) -> Arc<AckProbe> {
        let probe = Arc::new(AckProbe::default());
        assert!(self
            .ack_probe
            .lock()
            .unwrap()
            .replace(probe.clone())
            .is_none());
        probe
    }

    #[cfg(test)]
    fn chunk_dispatched(&self) -> Option<DelayedAck> {
        let probe = self.ack_probe.lock().unwrap().clone()?;
        let active = probe.in_flight.fetch_add(1, Ordering::Relaxed) + 1;
        probe.peak.fetch_max(active, Ordering::Relaxed);
        Some(DelayedAck(probe))
    }

    #[cfg(test)]
    pub(crate) fn pause_after_chunk_ack(&self) -> oneshot::Receiver<PausedChunk> {
        let (tx, rx) = oneshot::channel();
        assert!(self.pause_chunk.lock().unwrap().replace(tx).is_none());
        rx
    }

    #[cfg(test)]
    pub(crate) fn fail_next_delete_after_tombstone(&self) {
        self.fail_after_tombstone.store(true, Ordering::Relaxed);
    }

    fn snapshot(&self) -> Result<(async_nats::Client, jetstream::Context), HubError> {
        // Both the deliver inbox and JetStream context must use the same
        // credential generation, even when the hub rotates credentials.
        let js = match &self.connection {
            Connection::Hub(hub) => hub.jetstream().map_err(map_connection)?,
            #[cfg(test)]
            Connection::Direct(client) => jetstream::with_domain(client.clone(), "hub"),
        };
        Ok((js.client(), js))
    }
}

fn map_connection(error: cortexkit_bus_client::Error) -> HubError {
    match error {
        cortexkit_bus_client::Error::HubNotGranted => HubError::NotGranted,
        _ => HubError::Unavailable,
    }
}

fn map_publish(error: PublishError) -> HubError {
    let code = error
        .source()
        .and_then(|source| source.downcast_ref::<jetstream::Error>())
        .map(jetstream::Error::error_code);
    match code {
        Some(ErrorCode::STREAM_MESSAGE_EXCEEDS_MAXIMUM) => HubError::MessageTooLarge,
        Some(
            ErrorCode::STREAM_STORE_FAILED
            | ErrorCode::STORAGE_RESOURCES_EXCEEDED
            | ErrorCode::MEMORY_RESOURCES_EXCEEDED
            | ErrorCode::ACCOUNT_RESOURCES_EXCEEDED
            | ErrorCode::INSUFFICIENT_RESOURCES
            | ErrorCode::STREAM_SEALED
            | ErrorCode::STREAM_MAX_STREAM_BYTES_EXCEEDED,
        ) => HubError::StorageRefused,
        _ if error.kind() == PublishErrorKind::MaxPayloadExceeded => HubError::MessageTooLarge,
        _ => HubError::Unavailable,
    }
}

fn map_info(error: InfoError) -> HubError {
    match error.kind() {
        InfoErrorKind::NotFound => HubError::NotFound,
        InfoErrorKind::InvalidName => HubError::VerifyFailed,
        // ObjectStore::info wraps failed requests in LastRawMessageError,
        // and only uses a plain error message for invalid JSON metadata.
        InfoErrorKind::Other
            if error
                .source()
                .is_some_and(|source| !source.is::<LastRawMessageError>()) =>
        {
            HubError::VerifyFailed
        }
        _ => HubError::Unavailable,
    }
}

fn chunk_subject(token: &ChunkToken) -> String {
    format!("$O.{CUTS_BUCKET}.C.{}", token.as_str())
}

fn meta_subject(name: &str) -> String {
    format!("$O.{CUTS_BUCKET}.M.{}", URL_SAFE.encode(name))
}

fn check_meta(name: &str, info: ObjectInfo) -> Result<ObjectMeta, HubError> {
    if info.name != name
        || info.bucket != CUTS_BUCKET
        || info.options.is_some_and(|options| options.link.is_some())
    {
        return Err(HubError::VerifyFailed);
    }
    if info.deleted {
        return Err(HubError::NotFound);
    }
    let token = ChunkToken::parse(&info.nuid)?;
    let (size, chunks) = (info.size as u64, info.chunks as u64);
    if size > MAX_OBJECT_BYTES
        || chunks > MAX_CHUNKS
        || chunks > size
        || size > chunks * FRAME_WIRE_LEN as u64
    {
        return Err(HubError::VerifyFailed);
    }
    let digest = info
        .digest
        .as_deref()
        .and_then(|digest| digest.strip_prefix("SHA-256="))
        .and_then(|encoded| URL_SAFE.decode(encoded).ok())
        .and_then(|digest| <[u8; 32]>::try_from(digest).ok())
        .ok_or(HubError::VerifyFailed)?;
    Ok(ObjectMeta {
        token,
        size,
        chunks,
        sha256: digest,
    })
}

async fn raw_info(js: &jetstream::Context, name: &str) -> Result<ObjectInfo, HubError> {
    js.get_object_store(CUTS_BUCKET)
        .await
        .map_err(|_| HubError::Unavailable)?
        .info(name)
        .await
        .map_err(map_info)
}

async fn publish_info(js: &jetstream::Context, info: ObjectInfo) -> Result<(), HubError> {
    let payload = serde_json::to_vec(&info).map_err(|_| HubError::VerifyFailed)?;
    let mut headers = HeaderMap::new();
    headers.insert(NATS_ROLLUP, "sub");
    js.publish_with_headers(meta_subject(&info.name), headers, payload.into())
        .await
        .map_err(map_publish)?
        .await
        .map_err(map_publish)?;
    Ok(())
}

fn wire_meta(name: &str, token: &ChunkToken, meta: Option<&ObjectMeta>) -> ObjectInfo {
    ObjectInfo {
        name: name.to_owned(),
        description: None,
        metadata: Default::default(),
        headers: None,
        options: Some(ObjectOptions {
            link: None,
            max_chunk_size: Some(FRAME_WIRE_LEN),
        }),
        bucket: CUTS_BUCKET.to_owned(),
        nuid: token.as_str().to_owned(),
        size: meta.map_or(0, |meta| meta.size as usize),
        chunks: meta.map_or(0, |meta| meta.chunks as usize),
        modified: None,
        digest: meta.map(|meta| format!("SHA-256={}", URL_SAFE.encode(meta.sha256))),
        deleted: meta.is_none(),
    }
}

async fn purge_subject(js: &jetstream::Context, subject: String) -> Result<(), HubError> {
    let result = js
        .get_stream_no_info(CUTS_STREAM)
        .await
        .map_err(|_| HubError::Unavailable)?
        .purge()
        .filter(subject)
        .await
        .map_err(|error| {
            match error
                .source()
                .and_then(|source| source.downcast_ref::<jetstream::Error>())
                .map(jetstream::Error::error_code)
            {
                Some(ErrorCode::STREAM_NOT_FOUND | ErrorCode::NO_MESSAGE_FOUND) => {
                    HubError::NotFound
                }
                _ => HubError::Unavailable,
            }
        })?;
    if result.success {
        Ok(())
    } else {
        Err(HubError::Unavailable)
    }
}

#[async_trait]
impl HubObjects for NatsHubObjects {
    async fn queue_chunk(
        &self,
        token: &RecordedToken,
        bytes: Vec<u8>,
    ) -> Result<ChunkAck, HubError> {
        let (_, mut js) = self.snapshot()?;
        // A separate context: only chunk publishes wait behind the window.
        js.set_timeout(self.chunk_ack_timeout);
        let len = bytes.len() as u64;
        let ack = js
            .publish(chunk_subject(&token.0), bytes.into())
            .await
            .map_err(map_publish)?;
        #[cfg(test)]
        let probe = self.chunk_dispatched();
        let ack: ChunkAck = Box::pin(async move {
            #[cfg(test)]
            if probe.is_some() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            ack.await.map_err(map_publish)?;
            Ok(len)
        });
        #[cfg(test)]
        {
            // These fixtures interrupt dispatch after the first real ack, so
            // later chunks cannot reach the server before the fault is armed.
            let pause = self.pause_chunk.lock().unwrap().take();
            if let Some(pause) = pause {
                let accepted = ack.await?;
                let (resume, wait) = oneshot::channel();
                if pause.send((token.0.clone(), resume)).is_ok() {
                    let _ = wait.await;
                }
                return Ok(Box::pin(std::future::ready(Ok(accepted))));
            }
        }
        Ok(ack)
    }

    async fn publish_meta(
        &self,
        name: &str,
        token: &RecordedToken,
        meta: &ObjectMeta,
    ) -> Result<(), HubError> {
        let (_, js) = self.snapshot()?;
        publish_info(&js, wire_meta(name, &token.0, Some(meta))).await
    }

    async fn info(&self, name: &str) -> Result<ObjectMeta, HubError> {
        let (_, js) = self.snapshot()?;
        check_meta(name, raw_info(&js, name).await?)
    }

    async fn get(&self, name: &str) -> Result<HubObject, HubError> {
        let (client, js) = self.snapshot()?;
        let meta = check_meta(name, raw_info(&js, name).await?)?;
        if meta.chunks == 0 {
            if Sha256::digest([]).as_slice() != meta.sha256 {
                return Err(HubError::VerifyFailed);
            }
            return Ok(HubObject {
                meta,
                chunks: Box::pin(stream::empty()),
            });
        }
        let reader = ChunkReader {
            client,
            subject: chunk_subject(&meta.token),
            next_seq: 1,
            remaining_chunks: meta.chunks,
            remaining_size: meta.size,
            expected_sha256: meta.sha256,
            sha256: Sha256::new(),
        };
        Ok(HubObject {
            meta,
            chunks: Box::pin(stream::try_unfold(reader, ChunkReader::next)),
        })
    }

    async fn delete(&self, name: &str, token: &ChunkToken) -> Result<(), HubError> {
        let (_, js) = self.snapshot()?;
        match raw_info(&js, name).await {
            Ok(info) if info.deleted => {
                // The previous attempt may have stopped after writing the tombstone.
                purge_subject(&js, chunk_subject(token)).await?;
                return Err(HubError::NotFound);
            }
            Ok(_) | Err(HubError::VerifyFailed) => {}
            Err(error) => return Err(error),
        }
        // The name and token come from the delete row, not hub metadata.
        // A malformed token in the old metadata cannot widen the purge.
        publish_info(&js, wire_meta(name, token, None)).await?;
        #[cfg(test)]
        if self.fail_after_tombstone.swap(false, Ordering::Relaxed) {
            return Err(HubError::Unavailable);
        }
        purge_subject(&js, chunk_subject(token)).await
    }

    async fn purge_chunks(&self, token: &ChunkToken) -> Result<(), HubError> {
        let (_, js) = self.snapshot()?;
        purge_subject(&js, chunk_subject(token)).await
    }

    async fn purge_meta(&self, name: &str) -> Result<(), HubError> {
        let (_, js) = self.snapshot()?;
        purge_subject(&js, meta_subject(name)).await
    }

    async fn stream_info(&self) -> Result<StreamInfo, HubError> {
        let (_, js) = self.snapshot()?;
        let stream = js
            .get_stream(CUTS_STREAM)
            .await
            .map_err(|_| HubError::Unavailable)?;
        let info = stream.cached_info();
        Ok(StreamInfo {
            bytes_used: info.state.bytes,
            max_bytes: info.config.max_bytes,
        })
    }
}

struct ChunkReader {
    client: async_nats::Client,
    subject: String,
    next_seq: u64,
    remaining_chunks: u64,
    remaining_size: u64,
    expected_sha256: [u8; 32],
    sha256: Sha256,
}

impl ChunkReader {
    async fn next(mut self) -> Result<Option<(Vec<u8>, Self)>, HubError> {
        // Each direct get requests one chunk; there is no push subscription
        // that can buffer the entire object while the importer is busy.
        let request = serde_json::json!({"seq":self.next_seq,"next_by_subj":self.subject});
        let message = tokio::time::timeout(
            READ_DEADLINE,
            self.client.request(
                format!("$JS.hub.API.DIRECT.GET.{CUTS_STREAM}"),
                request.to_string().into(),
            ),
        )
        .await
        .map_err(|_| HubError::Unavailable)?
        .map_err(|_| HubError::Unavailable)?;
        if let Some(status) = message.status {
            return if status == async_nats::StatusCode::NOT_FOUND {
                if self.remaining_chunks == 0 {
                    Ok(None)
                } else {
                    Err(HubError::VerifyFailed)
                }
            } else {
                Err(HubError::Unavailable)
            };
        }
        let len = message.payload.len();
        let headers = message.headers.as_ref().ok_or(HubError::VerifyFailed)?;
        let seq: u64 = headers
            .get("Nats-Sequence")
            .and_then(|v| v.as_str().parse().ok())
            .ok_or(HubError::VerifyFailed)?;
        if headers.get("Nats-Subject").map(|v| v.as_str()) != Some(self.subject.as_str())
            || seq < self.next_seq
            || self.remaining_chunks == 0
            || len == 0
            || len > FRAME_WIRE_LEN
            || len as u64 > self.remaining_size
        {
            return Err(HubError::VerifyFailed);
        }
        self.next_seq = seq.checked_add(1).ok_or(HubError::VerifyFailed)?;
        self.remaining_size -= len as u64;
        self.remaining_chunks -= 1;
        self.sha256.update(&message.payload);
        if self.remaining_chunks == 0
            && (self.remaining_size != 0
                || self.sha256.clone().finalize().as_slice() != self.expected_sha256)
        {
            return Err(HubError::VerifyFailed);
        }
        Ok(Some((message.payload.to_vec(), self)))
    }
}
