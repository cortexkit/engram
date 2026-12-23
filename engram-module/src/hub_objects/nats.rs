#[cfg(test)]
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Mutex,
};
use std::{error::Error as _, sync::Arc, time::Duration};

use async_nats::jetstream::{
    self,
    context::{PublishError, PublishErrorKind},
    stream::LastRawMessageErrorKind,
    ErrorCode,
};
use cortexkit_bus_client::{BusClientOptions, HubClient};
use cortexkit_bus_naming::federation::{BoxId, CUTS_STREAM};
use futures_util::stream;
use serde::{Deserialize, Serialize};
use subc_client_rs::SubcConsumer;
#[cfg(test)]
use tokio::sync::oneshot;

use super::*;

const MAX_OBJECT_BYTES: u64 = 4 * 1024 * 1024 * 1024;
// Enough for frames of 128 KiB. Engram writes 512 KiB, so readers leave room
// for smaller ones.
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
type PausedChunk = (ObjectRef, oneshot::Sender<()>);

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
    pause_chunk: Mutex<Option<oneshot::Sender<PausedChunk>>>,
    #[cfg(test)]
    ack_probe: Mutex<Option<Arc<AckProbe>>>,
}

enum Connection {
    Hub(Box<HubClient>),
    #[cfg(test)]
    Direct {
        client: async_nats::Client,
        box_id: [u8; 16],
    },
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
            pause_chunk: Mutex::new(None),
            #[cfg(test)]
            ack_probe: Mutex::new(None),
        })
    }

    #[cfg(test)]
    pub(crate) fn direct(client: async_nats::Client, box_id: [u8; 16]) -> Self {
        Self {
            connection: Connection::Direct { client, box_id },
            chunk_ack_timeout: CHUNK_ACK_TIMEOUT,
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

    fn snapshot(&self) -> Result<(async_nats::Client, jetstream::Context), HubError> {
        // Both the deliver inbox and JetStream context must use the same
        // credential generation, even when the hub rotates credentials.
        let js = match &self.connection {
            Connection::Hub(hub) => hub.jetstream().map_err(map_connection)?,
            #[cfg(test)]
            Connection::Direct { client, .. } => jetstream::with_domain(client.clone(), "hub"),
        };
        Ok((js.client(), js))
    }

    /// The machine id the hub knows this computer's login by.
    fn own_id(&self) -> Result<BoxId, HubError> {
        match &self.connection {
            Connection::Hub(hub) => hub.box_id().ok_or(HubError::Unavailable),
            #[cfg(test)]
            Connection::Direct { box_id, .. } => Ok(machine_id(box_id)),
        }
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

/// The message that follows a file's chunks. Readers ignore members they
/// don't know.
#[derive(Serialize, Deserialize)]
struct Description {
    chunks: u64,
    #[serde(with = "wire_hex")]
    sha256: [u8; 32],
    size: u64,
}

pub(super) fn check_description(payload: &[u8]) -> Result<ObjectMeta, HubError> {
    let Description {
        chunks,
        sha256,
        size,
    } = serde_json::from_slice(payload).map_err(|_| HubError::VerifyFailed)?;
    if size > MAX_OBJECT_BYTES
        || chunks > MAX_CHUNKS
        || chunks > size
        || size > chunks * FRAME_WIRE_LEN as u64
    {
        return Err(HubError::VerifyFailed);
    }
    Ok(ObjectMeta {
        chunks,
        size,
        sha256,
    })
}

async fn read_description(
    js: &jetstream::Context,
    object: &ObjectRef,
) -> Result<ObjectMeta, HubError> {
    // The sender may repeat an identical description after a lost answer, so
    // more than one message can stand under this subject. Take the last.
    let message = js
        .get_stream_no_info(CUTS_STREAM)
        .await
        .map_err(|_| HubError::Unavailable)?
        .get_last_raw_message_by_subject(&object.hub_file().description_subject())
        .await
        .map_err(|error| match error.kind() {
            LastRawMessageErrorKind::NoMessageFound => HubError::NotFound,
            _ => HubError::Unavailable,
        })?;
    check_description(&message.payload)
}

pub(super) fn check_release_answer(payload: &[u8]) -> Result<ReleaseAnswer, HubError> {
    #[derive(Deserialize)]
    struct Answer {
        #[serde(default)]
        released: bool,
        error: Option<Refusal>,
    }
    #[derive(Deserialize)]
    struct Refusal {
        code: String,
        #[serde(default)]
        message: String,
    }

    match serde_json::from_slice(payload) {
        Ok(Answer {
            released: true,
            error: None,
        }) => Ok(ReleaseAnswer::Released),
        Ok(Answer {
            released: false,
            error: Some(refusal),
        }) if refusal.code == "invalid_release" => Ok(ReleaseAnswer::Invalid(refusal.message)),
        _ => Err(HubError::Unavailable),
    }
}

#[async_trait]
impl HubObjects for NatsHubObjects {
    async fn queue_chunk(
        &self,
        object: &RecordedObject,
        bytes: Vec<u8>,
    ) -> Result<ChunkAck, HubError> {
        let (_, mut js) = self.snapshot()?;
        // A separate context: only chunk publishes wait behind the window.
        js.set_timeout(self.chunk_ack_timeout);
        let len = bytes.len() as u64;
        let ack = js
            .publish(object.0.hub_file().content_subject(), bytes.into())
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
                if pause.send((object.0.clone(), resume)).is_ok() {
                    let _ = wait.await;
                }
                return Ok(Box::pin(std::future::ready(Ok(accepted))));
            }
        }
        Ok(ack)
    }

    async fn publish_meta(
        &self,
        object: &RecordedObject,
        meta: &ObjectMeta,
    ) -> Result<(), HubError> {
        let (_, js) = self.snapshot()?;
        let description = serde_json::to_vec(&Description {
            chunks: meta.chunks,
            sha256: meta.sha256,
            size: meta.size,
        })
        .map_err(|_| HubError::VerifyFailed)?;
        js.publish(
            object.0.hub_file().description_subject(),
            description.into(),
        )
        .await
        .map_err(map_publish)?
        .await
        .map_err(map_publish)?;
        Ok(())
    }

    async fn info(&self, object: &ObjectRef) -> Result<ObjectMeta, HubError> {
        let (_, js) = self.snapshot()?;
        read_description(&js, object).await
    }

    async fn get(&self, object: &ObjectRef) -> Result<HubObject, HubError> {
        let (client, js) = self.snapshot()?;
        let meta = read_description(&js, object).await?;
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
            subject: object.hub_file().content_subject(),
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

    async fn release(&self, object: &ObjectRef) -> Result<ReleaseAnswer, HubError> {
        let (client, _) = self.snapshot()?;
        let subject = match object.hub_file().release_subject(&self.own_id()?) {
            Ok(subject) => subject,
            // Neither the sender nor the receiver: the hub would refuse it, too.
            Err(error) => return Ok(ReleaseAnswer::Invalid(error.to_string())),
        };
        // The hub's message bus answers this request. Without any listener it
        // fails at once. When the server doesn't permit it, or the answer gets
        // lost, only the deadline ends the wait.
        let request = async_nats::Request::new().timeout(Some(RELEASE_DEADLINE));
        let message = client
            .send_request(subject, request)
            .await
            .map_err(|_| HubError::Unavailable)?;
        check_release_answer(&message.payload)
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
