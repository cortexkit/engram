//! Runs hub uploads, takeovers, lease handoffs and the release of shared files.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{atomic::AtomicU64, Arc, Mutex},
    time::Duration,
};

#[cfg(test)]
use engram_core::cut::CutItem;
use engram_core::{
    cut,
    hub_cut::{
        self, CutIdentity, FrameSealer, Manifest, ManifestItem, Midstate, ObjectIndex,
        FRAME_PLAIN_LEN, FRAME_WIRE_LEN,
    },
    wire_hex,
};
use engram_store::hub_cuts::HubSourceReadError;
use engram_store::{
    CutOutcome, CutRow, CutState, EngramStore, EngramStoreError, HubFrameRange, HubSourceCut,
};
use futures_util::{
    stream::{self, FuturesUnordered},
    Stream, StreamExt,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subc_client_rs::SubcConsumer;
use tokio::sync::{Notify, OnceCell};

use crate::{
    hub_keys,
    hub_objects::{
        nats::NatsHubObjects, HubError, HubObjects, ObjectRef, ObjectWriter, ReleaseAnswer,
    },
    EngramState,
};

const STEP_UNAVAILABLE: &str = "hub_cut_step_unavailable";
const CAPACITY_STEP: &str = "stream capacity";
pub(crate) const MOVE_TOO_LARGE: &str = "hub_move_too_large";
// The provisioned byte cap for the hub's OBJ_cuts object store. Upload also
// checks the live stream config in case its limit is different.
pub(crate) const CUTS_STORE_CAP_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// A finished move can owe one release per moved session.
const MAX_PENDING_RELEASES: usize = 8;
const ACTIVE_POLL: Duration = Duration::from_secs(1);
const IDLE_POLL: Duration = Duration::from_secs(30);
type DoorResult<T> = Result<T, Value>;
type HandoffDefects = BTreeMap<([u8; 16], [u8; 16]), String>;

pub(crate) mod archive;
mod handoff;
pub(crate) mod source;

#[cfg(test)]
pub(crate) use handoff::pass as test_handoff_pass;
pub(crate) mod takeover;
mod upload_retry;

#[derive(Default)]
pub(crate) struct Runtime {
    #[cfg(test)]
    pub(crate) seal_size_limit: Option<u64>,
    // Closing a cut must know whether the uploader can still publish to it.
    // Neither holds this lock while waiting on the network.
    uploading: Mutex<Option<[u8; 16]>>,
    pub(crate) deletes_outstanding: AtomicU64,
    upload_wake: Notify,
    upload_retries: Mutex<upload_retry::UploadRetries>,
    delete_wake: Notify,
    handoff_wake: Notify,
    takeover_wake: Notify,
    importing: takeover::ActiveImport,
    handoff_defects: Mutex<HandoffDefects>,
    handoff_retries: Mutex<handoff::RetrySchedule>,
    archive_writer: archive::Writer,
    /// Files an earlier process left behind are not cleaned up yet.
    archive_cleanup_pending: std::sync::atomic::AtomicBool,
    pub(crate) archive_locks: crate::archive::cleanup::Locks,
    pub(crate) archive_uploads: crate::archive::import::Uploads,
}

impl Runtime {
    pub(crate) fn seal_size_limit(&self) -> u64 {
        #[cfg(test)]
        if let Some(limit) = self.seal_size_limit {
            return limit;
        }
        CUTS_STORE_CAP_BYTES
    }

    pub(crate) fn wake_uploads(&self) {
        self.upload_wake.notify_one();
    }

    /// Someone asked to seal this cut again: attempt its upload without waiting
    /// out the delay an earlier interruption set.
    pub(crate) fn retry_upload_now(&self, id: [u8; 16]) {
        self.upload_retries.lock().unwrap().retry_now(id);
        self.upload_wake.notify_one();
    }

    fn retry_handoff_now(&self, id: [u8; 16]) {
        self.handoff_retries.lock().unwrap().reset_cut(id);
        self.handoff_wake.notify_one();
    }

    pub(crate) fn handoff_defects(&self) -> Vec<String> {
        self.handoff_defects
            .lock()
            .unwrap()
            .values()
            .cloned()
            .collect()
    }
}

pub(crate) fn step_unavailable() -> Value {
    json!({"error":STEP_UNAVAILABLE})
}

fn sealed_key_refusal(error: hub_cut::SealedKeyError) -> Value {
    let mut refusal = crate::session_door::invalid_field("sealedKey");
    if error == hub_cut::SealedKeyError::UnsupportedScheme {
        refusal["message"] = json!(error.to_string());
    }
    refusal
}

fn door_store(error: engram_store::EngramStoreError) -> Value {
    json!({"error":"unavailable","message":error.to_string()})
}

pub(crate) fn own_box_id(state: &EngramState) -> DoorResult<[u8; 16]> {
    let unavailable = || json!({"error":"unavailable"});
    // The door dispatches synchronous methods on Tokio's blocking pool.
    tokio::runtime::Handle::try_current()
        .map_err(|_| unavailable())?
        .block_on(async {
            let consumer = hub_keys::connect_claimed(&state.connection_file_path)
                .await
                .map_err(|_| unavailable())?;
            let options =
                crate::hub_objects::nats::bus_client_options().map_err(|_| unavailable())?;
            let bus = cortexkit_bus_client::BusClient::connect(consumer, options)
                .await
                .map_err(|_| unavailable())?;
            bus.box_id()
                .and_then(|id| wire_hex::decode(id.as_str()))
                .ok_or_else(unavailable)
        })
}

fn source_row(outcome: CutOutcome) -> DoorResult<engram_store::CutRow> {
    match outcome {
        CutOutcome::Row(row) => Ok(row),
        CutOutcome::Refused { code, .. } => Err(json!({"error":code})),
    }
}

pub(crate) fn abort_source(
    state: &EngramState,
    store: &EngramStore,
    id: [u8; 16],
) -> DoorResult<Value> {
    let uploading = state.hub_cuts.uploading.lock().unwrap();
    let row = source_row(
        store
            .abort_hub_source(id, *uploading == Some(id))
            .map_err(door_store)?,
    )?;
    state.hub_cuts.delete_wake.notify_one();
    let outcome = if row.state == CutState::Failed {
        "failed"
    } else {
        "aborted"
    };
    Ok(json!({"outcome":outcome,"reservationDropped":true}))
}

pub(crate) fn handoff_source(
    state: &EngramState,
    store: &EngramStore,
    id: [u8; 16],
) -> DoorResult<Value> {
    // Unreadable keys do not prove there is no enrollment. Still record the
    // current lease term in the transaction that fences off local writes.
    let check_lease = !matches!(state.enrollment_checked(), Ok(None));
    source_row(
        store
            .start_hub_source_handoff(id, check_lease)
            .map_err(door_store)?,
    )?;
    let cut = store
        .hub_source_cut(id)
        .map_err(door_store)?
        .ok_or_else(|| json!({"error":"not_found"}))?;
    let reply = handoff::status(cut.row.handoff_started, &cut.handoff);
    state.hub_cuts.retry_handoff_now(id);
    Ok(reply)
}

pub(crate) fn release_source(
    state: &EngramState,
    store: &EngramStore,
    id: [u8; 16],
) -> DoorResult<Value> {
    let uploading = state.hub_cuts.uploading.lock().unwrap();
    let row = source_row(
        store
            .release_hub_source(id, *uploading == Some(id))
            .map_err(door_store)?,
    )?;
    state.hub_cuts.delete_wake.notify_one();
    state.hub_cuts.handoff_wake.notify_one();
    let outcome = if row.state == CutState::Published {
        "published"
    } else {
        "aborted"
    };
    Ok(json!({"outcome":outcome,"reservationDropped":true}))
}

pub(crate) fn source_status(store: &EngramStore, id: [u8; 16]) -> DoorResult<Value> {
    let cut = store
        .hub_source_cut(id)
        .map_err(door_store)?
        .ok_or_else(|| json!({"error":"not_found"}))?;
    let handoff = handoff::status(cut.row.handoff_started, &cut.handoff);
    if cut.release_outcome.is_some() {
        return Ok(json!({"state":"released","handoff":handoff}));
    }
    let value = match cut.row.state {
        CutState::Pending | CutState::Failed => {
            let mut value = json!({"state":cut.row.state,"handoff":handoff,"upload":{
                "state":cut.upload_state,"objects":cut.objects,"objectCount":cut.object_count,"bytes":cut.bytes
            }});
            if let Some(detail) = &cut.failure_detail {
                value["upload"]["detail"] = json!(detail);
            }
            if let Some(code) = cut.failure_code {
                let mut failure = json!({"code":code});
                let detail = cut.failure_detail.as_deref();
                if let Some(detail) = detail {
                    failure["detail"] = json!(detail);
                }
                crate::cut_ops::add_sentence(&mut failure, &code, detail);
                // Agents and Projects looks for the reason in `upload`, and
                // newer readers in `failure`.
                for (key, member) in failure.as_object().expect("built as an object") {
                    value["upload"][key] = member.clone();
                }
                value["failure"] = failure;
            }
            value
        }
        CutState::Published => {
            let (Some(hash), Some(key)) = (cut.manifest_sha256, cut.sealed_key) else {
                return Err(json!({"error":"unavailable"}));
            };
            hub_cut::SealedKey::from_bytes(&key).map_err(sealed_key_refusal)?;
            json!({"state":"sealed","handoff":handoff,"manifestSha256":crate::hex_bytes(&hash),"sealedKey":crate::hex_bytes(&key),"objectCount":cut.object_count,"bytes":cut.bytes})
        }
        CutState::Aborted => json!({"state":"aborted","handoff":handoff}),
    };
    Ok(value)
}

pub(crate) fn sealed_source(store: &EngramStore, id: [u8; 16]) -> DoorResult<HubSourceCut> {
    // cut.read still reports closed source cuts as not published.
    sealed_source_with_closed_refusal(store, id, "cut_not_published")
}

fn sealed_source_with_closed_refusal(
    store: &EngramStore,
    id: [u8; 16],
    closed_refusal: &str,
) -> DoorResult<HubSourceCut> {
    let cut = store
        .hub_source_cut(id)
        .map_err(door_store)?
        .ok_or_else(|| json!({"error":"not_found"}))?;
    if cut.row.state == CutState::Aborted
        || cut.row.abort_requested
        || cut.release_outcome.is_some()
    {
        return Err(json!({"error":closed_refusal}));
    }
    if cut.row.state != CutState::Published
        || cut.manifest_sha256.is_none()
        || cut.sealed_key.is_none()
    {
        return Err(json!({"error":"cut_not_published"}));
    }
    Ok(cut)
}

pub(crate) fn read_source(
    state: &EngramState,
    store: &EngramStore,
    id: [u8; 16],
    session_ref: [u8; 16],
    stream: &str,
    from: u64,
    limit: usize,
) -> DoorResult<Value> {
    let cut = sealed_source_with_closed_refusal(store, id, "cut_takeover_closed")?;
    let items = cut::decode_items(&cut.row.items).map_err(|_| json!({"error":"unavailable"}))?;
    let item = items
        .iter()
        .find(|item| item.session_ref == session_ref && item.stream == stream)
        .ok_or_else(|| json!({"error":"cut_item_missing"}))?;
    if from > item.end_offset {
        return Err(json!({"error":"offset_out_of_range","streamEnd":item.end_offset}));
    }
    let to = from.saturating_add(limit as u64).min(item.end_offset);
    let range = store
        .verify_hub_source_range(&cut.row, item)
        .map_err(door_store)?
        .ok_or_else(|| json!({"error":"cut_range_not_local"}))?;
    if from < range.floor {
        return Err(json!({"error":"below_floor","floor":range.floor}));
    }
    let bytes = source::Reader::default()
        .frame(
            Some(state),
            store,
            session_ref,
            stream,
            HubFrameRange {
                floor: range.floor,
                chaining: range.chaining,
                tail: &range.tail,
                records: &range.records,
            },
            from..to,
        )
        .map_err(source::door_error)?;
    Ok(
        json!({"bytes":crate::hex_bytes(&bytes),"fromOffset":from,"endOffset":to,"streamEnd":item.end_offset,
         "digest":crate::hex_bytes(&item.digest),"floor":range.floor,
         "midstate":Midstate { chaining: range.chaining, tail: range.tail }}),
    )
}

#[async_trait::async_trait]
trait HubAccess: Sync {
    async fn objects(&self) -> Result<&dyn HubObjects, HubError>;
    async fn receiver_key(&self, receiver: [u8; 16]) -> Result<[u8; 32], hub_keys::PeerKeyError>;

    #[cfg(test)]
    fn fixture_content_key(&self) -> Option<zeroize::Zeroizing<[u8; 32]>> {
        None
    }
}

#[async_trait::async_trait]
trait TakeoverAccess: Sync {
    async fn objects(&self) -> Result<&dyn HubObjects, HubError>;
    async fn open_key(
        &self,
        sealed: &hub_cut::SealedKey,
        identity: &CutIdentity,
    ) -> Result<zeroize::Zeroizing<[u8; 32]>, hub_keys::KeyFailure>;
}

struct LiveHub<'a> {
    state: &'a EngramState,
    consumer: OnceCell<Arc<SubcConsumer>>,
    objects: OnceCell<NatsHubObjects>,
}

impl LiveHub<'_> {
    async fn consumer(&self) -> Result<&Arc<SubcConsumer>, hub_keys::KeyFailure> {
        self.consumer
            .get_or_try_init(|| hub_keys::connect_claimed(&self.state.connection_file_path))
            .await
    }
}

#[async_trait::async_trait]
impl HubAccess for LiveHub<'_> {
    async fn objects(&self) -> Result<&dyn HubObjects, HubError> {
        let hub = self
            .objects
            .get_or_try_init(|| async {
                let consumer = self.consumer().await.map_err(|_| HubError::Unavailable)?;
                NatsHubObjects::connect(Arc::clone(consumer)).await
            })
            .await?;
        Ok(hub)
    }

    async fn receiver_key(&self, receiver: [u8; 16]) -> Result<[u8; 32], hub_keys::PeerKeyError> {
        let consumer = self
            .consumer()
            .await
            .map_err(|_| hub_keys::PeerKeyError::Transport("no daemon connection"))?;
        hub_keys::receiver_key(consumer, receiver).await
    }
}

#[async_trait::async_trait]
impl TakeoverAccess for LiveHub<'_> {
    async fn objects(&self) -> Result<&dyn HubObjects, HubError> {
        HubAccess::objects(self).await
    }

    async fn open_key(
        &self,
        sealed: &hub_cut::SealedKey,
        identity: &CutIdentity,
    ) -> Result<zeroize::Zeroizing<[u8; 32]>, hub_keys::KeyFailure> {
        hub_keys::open_key(self.consumer().await?, sealed, identity).await
    }
}

#[derive(Debug, PartialEq, Eq)]
enum UploadStop {
    Closed,
    Failed {
        code: &'static str,
        step: &'static str,
        cause: String,
    },
    Retry {
        step: &'static str,
        cause: String,
    },
    /// The link to the hub is lost, or the hub doesn't answer.
    HubSilent {
        step: &'static str,
        cause: String,
    },
    /// The hub has no room, but still holds files that this cut has released.
    /// Nothing of this attempt was written.
    WaitsForRoom {
        cause: String,
    },
}

impl UploadStop {
    fn store_full(cause: String) -> Self {
        Self::failed("cut_store_full", CAPACITY_STEP, cause)
    }

    fn failed(code: &'static str, step: &'static str, cause: impl std::fmt::Display) -> Self {
        Self::Failed {
            code,
            step,
            cause: cause.to_string(),
        }
    }

    fn unavailable<E: std::fmt::Display>(step: &'static str) -> impl Fn(E) -> Self {
        move |error| Self::failed("unavailable", step, error)
    }

    fn hub(step: &'static str) -> impl Fn(HubError) -> Self {
        move |error| {
            let code = match error {
                HubError::StorageRefused => "cut_store_full",
                HubError::MessageTooLarge => "hub_message_too_large",
                HubError::NotGranted => "hub_not_granted",
                HubError::Unavailable => {
                    return Self::HubSilent {
                        step,
                        cause: error.to_string(),
                    }
                }
                // An upload reads no file back, so these are faults of this
                // program and would come again.
                HubError::NotFound | HubError::VerifyFailed => "hub_unavailable",
            };
            Self::failed(code, step, error)
        }
    }

    fn peer_key(error: hub_keys::PeerKeyError) -> Self {
        let step = "receiver key";
        match error {
            hub_keys::PeerKeyError::NotReady => Self::Retry {
                step,
                cause: error.to_string(),
            },
            hub_keys::PeerKeyError::Missing => {
                Self::failed("receiver_key_unavailable", step, error)
            }
            _ => Self::failed("unavailable", step, error),
        }
    }
}

impl From<HubSourceReadError> for UploadStop {
    fn from(error: HubSourceReadError) -> Self {
        let step = "source read";
        match error {
            HubSourceReadError::Gone => Self::failed("cut_range_not_local", step, error),
            HubSourceReadError::Lost => Self::failed("cut_history_lost", step, error),
            HubSourceReadError::Removed => {
                Self::failed("cut_history_lost", crate::cut_ops::NOT_IN_BACKUP, error)
            }
            HubSourceReadError::Untrusted => Self::failed("cut_history_untrusted", step, error),
            HubSourceReadError::Mismatch => Self::failed("cut_digest_mismatch", step, error),
            // These messages may contain cloud response bodies; log only the error class.
            HubSourceReadError::Unavailable(_) => Self::Retry {
                step,
                cause: "source history temporarily unavailable".into(),
            },
            HubSourceReadError::Store(error) => Self::unavailable(step)(error),
        }
    }
}

type UploadResult<T> = Result<T, UploadStop>;

fn gate(open: bool) -> UploadResult<()> {
    if open {
        Ok(())
    } else {
        Err(UploadStop::Closed)
    }
}

fn manifest_items(store: &EngramStore, row: &CutRow) -> UploadResult<Vec<ManifestItem>> {
    let step = "manifest read";
    let items = cut::decode_items(&row.items).map_err(UploadStop::unavailable(step))?;
    items
        .iter()
        .enumerate()
        .map(|(index, item)| {
            let range = store
                .verify_hub_source_range(row, item)
                .map_err(UploadStop::unavailable(step))?
                .ok_or_else(|| {
                    UploadStop::failed(
                        gone_code(store, item),
                        step,
                        "frozen range missing from index",
                    )
                })?;
            Ok(manifest_item(range, index, item))
        })
        .collect()
}

/// Why the index has no complete range for a sealed stream any more.
fn gone_code(store: &EngramStore, item: &engram_core::cut::CutItem) -> &'static str {
    match store.session_history_is_lost(item.session_ref, &item.stream) {
        Ok(true) => "cut_history_lost",
        _ => "cut_range_not_local",
    }
}

/// The manifest row for one cut item, from its verified source range.
pub(crate) fn manifest_item(
    range: engram_store::HubSourceRange,
    index: usize,
    item: &engram_core::cut::CutItem,
) -> ManifestItem {
    ManifestItem {
        digest: item.digest,
        end_offset: item.end_offset,
        floor: range.floor,
        index,
        midstate: engram_core::hub_cut::Midstate {
            chaining: range.chaining,
            tail: range.tail,
        },
        plain_length: item.end_offset - range.floor,
        records: range.records,
        seq_head: range.seq_head,
        session_ref: item.session_ref,
        stream: item.stream.clone(),
    }
}

async fn write_object(
    store: &EngramStore,
    hub: &dyn HubObjects,
    id: [u8; 16],
    object: ObjectRef,
    frames: impl Stream<Item = UploadResult<Vec<u8>>> + Send,
) -> UploadResult<()> {
    let journal = UploadStop::unavailable("object journal");
    let write = UploadStop::hub("object write");
    let pending = || gate(store.hub_source_upload_pending(id).map_err(&journal)?);
    let name = object.to_string();
    let mut writer = ObjectWriter::begin(hub, object, |_| {
        gate(
            store
                .record_hub_source_object(id, &name)
                .map_err(&journal)?,
        )
    })?;
    let record_ack = |ack: Result<u64, HubError>| -> UploadResult<()> {
        gate(
            store
                .record_hub_source_chunk(id, &name, ack.map_err(&write)?)
                .map_err(&journal)?,
        )
    };
    futures_util::pin_mut!(frames);
    let mut result = async {
        loop {
            if writer.window_full() {
                record_ack(writer.acknowledge_next().await.expect("full chunk window"))?;
            }
            pending()?;
            let Some(frame) = frames.next().await else {
                break;
            };
            pending()?;
            writer.queue_chunk(frame?).await.map_err(&write)?;
        }
        Ok(())
    }
    .await;
    // Let issued publishes settle before the driver allows the release of this
    // object. An error stops dispatch, but later frames can still land.
    while let Some(ack) = writer.acknowledge_next().await {
        let recorded = record_ack(ack);
        result = result.and(recorded);
    }
    result?;
    pending()?;
    writer.finish().await.map_err(write)?;
    gate(
        store
            .complete_hub_source_object(id, &name)
            .map_err(journal)?,
    )
}

async fn upload(
    store: &EngramStore,
    access: &impl HubAccess,
    source: &HubSourceCut,
    state: Option<&Arc<EngramState>>,
) -> UploadResult<()> {
    let id = source.row.cut_id;
    let identity = CutIdentity {
        author_box: source.row.author,
        cut_id: id,
        receiver_box: source.receiver,
    };
    let manifest = {
        // An index read per item, but on a busy store it may still wait for
        // the writer connection; keep that wait off the async runtime.
        let store = store.clone();
        let row = source.row.clone();
        let items = tokio::task::spawn_blocking(move || manifest_items(&store, &row))
            .await
            .map_err(UploadStop::unavailable("manifest read"))??;
        Manifest::new(identity, items)
    };
    let plaintext = manifest
        .encode()
        .map_err(UploadStop::unavailable("manifest encode"))?;
    // Every length here comes from the record index (`end_offset - floor`)
    // and the manifest encoding, so a cut that cannot fit is refused before
    // any payload is read.
    let estimate = manifest.estimated_store_bytes(plaintext.len() as u64);
    let hub = access
        .objects()
        .await
        .map_err(UploadStop::hub("hub connect"))?;
    let pending = || {
        gate(
            store
                .hub_source_upload_pending(id)
                .map_err(UploadStop::unavailable("upload journal"))?,
        )
    };
    pending()?;
    let info = hub
        .stream_info()
        .await
        .map_err(UploadStop::hub("stream info"))?;
    pending()?;
    if info.max_bytes > 0 {
        let limit = info.max_bytes as u64;
        if estimate > limit {
            return Err(UploadStop::failed(
                MOVE_TOO_LARGE,
                CAPACITY_STEP,
                format!("cut needs {estimate} bytes, capacity is {limit}"),
            ));
        }
        if info.bytes_used.saturating_add(estimate) > limit {
            let cause = format!(
                "cut needs {estimate} bytes, {} of {limit} bytes already used",
                info.bytes_used
            );
            let owes_releases = store
                .hub_source_owes_releases(id)
                .map_err(UploadStop::unavailable("upload journal"))?;
            return Err(if owes_releases {
                UploadStop::WaitsForRoom { cause }
            } else {
                UploadStop::store_full(cause)
            });
        }
    }
    let generate_key = || {
        hub_cut::generate_content_key().map_err(UploadStop::unavailable("content key generation"))
    };
    #[cfg(not(test))]
    let key = generate_key()?;
    #[cfg(test)]
    let key = access.fixture_content_key().map_or_else(generate_key, Ok)?;
    let peer = access
        .receiver_key(source.receiver)
        .await
        .map_err(UploadStop::peer_key)?;
    let sealed = hub_cut::seal_key(&key, &identity, &peer)
        .map_err(|error| UploadStop::failed("receiver_key_unavailable", "key seal", error))?;
    for item in &manifest.items {
        let index = ObjectIndex::Stream(item.index);
        let object = ObjectRef::new(&identity, &sealed, index);
        let sealer = FrameSealer::new(&key, &id, index);
        let count = item.plain_length.div_ceil(FRAME_PLAIN_LEN as u64).max(1);
        let item = Arc::new(item.clone());
        let reader = Arc::new(Mutex::new(source::Reader::default()));
        let frames = stream::unfold((0, sealer), |(frame, mut sealer)| {
            let (store, item, reader) = (store.clone(), Arc::clone(&item), Arc::clone(&reader));
            let state = state.cloned();
            async move {
                if frame == count {
                    return None;
                }
                let from = item.floor + frame * FRAME_PLAIN_LEN as u64;
                let to = item.end_offset.min(from + FRAME_PLAIN_LEN as u64);
                // Fold reads use a blocking HTTP client and may wait on the network.
                let result = tokio::task::spawn_blocking(move || {
                    reader.lock().unwrap().frame(
                        state.as_deref(),
                        &store,
                        item.session_ref,
                        &item.stream,
                        HubFrameRange {
                            floor: item.floor,
                            chaining: item.midstate.chaining,
                            tail: &item.midstate.tail,
                            records: &item.records,
                        },
                        from..to,
                    )
                })
                .await
                .map_err(UploadStop::unavailable("source read"))
                .and_then(|result| result.map_err(Into::into))
                .and_then(|bytes| {
                    sealer
                        .seal_frame(&bytes, frame + 1 == count)
                        .map_err(UploadStop::unavailable("stream frame seal"))
                });
                Some((result, (frame + 1, sealer)))
            }
        });
        write_object(store, hub, id, object, frames).await?;
    }
    let frames = hub_cut::seal_frames(&key, &id, ObjectIndex::Manifest, &plaintext)
        .map(|frame| frame.map_err(UploadStop::unavailable("manifest frame seal")));
    write_object(
        store,
        hub,
        id,
        ObjectRef::new(&identity, &sealed, ObjectIndex::Manifest),
        stream::iter(frames),
    )
    .await?;
    gate(
        store
            .finish_hub_source_upload(id, Sha256::digest(&plaintext).into(), &sealed.to_bytes())
            .map_err(UploadStop::unavailable("upload completion"))?,
    )
}

type DeleteError = Box<dyn std::error::Error + Send + Sync>;

#[cfg(test)]
async fn release_objects(store: &EngramStore, access: &impl HubAccess) -> Result<(), DeleteError> {
    release_objects_observed(store, access, &mut false).await
}

/// Ask the hub to remove every file this computer owes a release for. The
/// first request without a final answer ends the pass once the requests
/// already sent are settled, so a hub that doesn't answer costs one deadline.
async fn release_objects_observed(
    store: &EngramStore,
    access: &impl HubAccess,
    changed: &mut bool,
) -> Result<(), DeleteError> {
    let mut owed = Vec::new();
    for row in store.hub_outstanding_deletes()? {
        if let Some(object) = ObjectRef::parse(&row.name) {
            owed.push((row, object));
        } else {
            // A file that an older version wrote. Its name fits no release
            // request, and the stream's age limit removes it.
            store.complete_hub_outstanding_delete(&row)?;
            *changed = true;
        }
    }
    if owed.is_empty() {
        return Ok(());
    }
    let hub = access.objects().await?;
    let mut owed = owed.into_iter();
    let mut pending = FuturesUnordered::new();
    let mut failure = None;
    loop {
        while failure.is_none() && pending.len() < MAX_PENDING_RELEASES {
            let Some((row, object)) = owed.next() else {
                break;
            };
            pending.push(async move { (row, hub.release(&object).await) });
        }
        let Some((row, answer)) = pending.next().await else {
            break;
        };
        match answer {
            Ok(ReleaseAnswer::Released) => {}
            Ok(ReleaseAnswer::Invalid(message)) => tracing::warn!(
                move_id = %crate::hex16(&row.cut_id),
                code = "invalid_release",
                detail = message,
                "the hub did not accept a request to delete a shared copy of moved sessions; \
                the copy goes away on its own within a week"
            ),
            Err(error) => {
                failure.get_or_insert(error);
                continue;
            }
        }
        store.complete_hub_outstanding_delete(&row)?;
        *changed = true;
    }
    failure.map_or(Ok(()), |error| Err(error.into()))
}

#[derive(Default)]
struct Driver {
    source_state: Option<Arc<EngramState>>,
    // If local storage refused a failure transaction, retry only that
    // transaction. The upload has ended, and the transaction records that
    // together with the releases its files need.
    failures: BTreeMap<[u8; 16], (&'static str, &'static str)>,
    /// The same for a transaction that puts an upload back into the queue:
    /// the step that stopped it, and how long the hub has been silent.
    retrying: BTreeMap<[u8; 16], (&'static str, Duration)>,
    stopped: BTreeSet<[u8; 16]>,
}

impl Driver {
    #[cfg(test)]
    async fn tick(
        &mut self,
        store: &EngramStore,
        access: &impl HubAccess,
    ) -> Result<(), EngramStoreError> {
        if let Err(error) = release_objects(store, access).await {
            tracing::warn!(
                error = %error,
                "could not delete the shared copies of moved sessions yet; trying again"
            );
        }
        self.uploads(store, access, &Runtime::default())
            .await
            .map(|_| ())
    }

    async fn uploads(
        &mut self,
        store: &EngramStore,
        access: &impl HubAccess,
        runtime: &Runtime,
    ) -> Result<bool, EngramStoreError> {
        let retrying_write =
            !self.stopped.is_empty() || !self.failures.is_empty() || !self.retrying.is_empty();
        for id in &self.stopped {
            store.unhold_hub_source_deletes(*id)?;
            runtime.delete_wake.notify_one();
        }
        self.stopped.clear();
        for (id, (code, step)) in &self.failures {
            store.fail_hub_source_upload(*id, code, step)?;
            runtime.delete_wake.notify_one();
        }
        self.failures.clear();
        for (id, (step, silent)) in &self.retrying {
            store.reset_hub_source_upload(*id, step, *silent)?;
            runtime.delete_wake.notify_one();
        }
        self.retrying.clear();
        let mut pending = store.pending_hub_source_cuts()?;
        {
            let mut retries = runtime.upload_retries.lock().unwrap();
            retries.begin_pass(&pending.iter().map(|source| source.row.cut_id).collect());
            pending.retain(|source| retries.due(source.row.cut_id));
        }
        let had_work = retrying_write || !pending.is_empty();
        for source in pending {
            let id = source.row.cut_id;
            {
                let mut live = runtime.uploading.lock().unwrap();
                if !store.hub_source_upload_pending(id)? {
                    continue;
                }
                *live = Some(id);
            }
            let started = tokio::time::Instant::now();
            let mut result = upload(store, access, &source, self.source_state.as_ref()).await;
            // Every other stop comes after an answer from the hub.
            let mut silent = Duration::ZERO;
            if let Err(UploadStop::HubSilent { step, cause }) = result {
                // If the database can't be read, the day starts again rather
                // than ending the move.
                if let Ok(Some(before)) = store.hub_source_silence(id) {
                    let mut retries = runtime.upload_retries.lock().unwrap();
                    silent = retries.hub_silence(id, started, before);
                }
                result = Err(if silent < upload_retry::MAX_HUB_SILENCE {
                    UploadStop::Retry { step, cause }
                } else {
                    UploadStop::failed("hub_unavailable", step, cause)
                });
            }
            if let Err(UploadStop::WaitsForRoom { cause }) = result {
                let waits = runtime.upload_retries.lock().unwrap().defer_full(id);
                result = Err(if waits {
                    log_upload_stop(id, true, CAPACITY_STEP, "cut_store_full", &cause);
                    self.retrying.insert(id, (CAPACITY_STEP, silent));
                    UploadStop::WaitsForRoom { cause }
                } else {
                    UploadStop::store_full(cause)
                });
            }
            match &result {
                Err(UploadStop::Failed { code, step, cause }) => {
                    log_upload_stop(id, false, step, code, cause);
                    self.failures.insert(id, (code, step));
                }
                Err(UploadStop::Retry { step, cause }) => {
                    log_upload_stop(id, true, step, "unavailable", cause);
                    self.retrying.insert(id, (step, silent));
                    runtime.upload_retries.lock().unwrap().defer(id);
                }
                Ok(()) => tracing::info!(
                    move_id = %crate::hex16(&id),
                    "sessions are ready for another computer to receive"
                ),
                _ => {}
            }
            {
                let mut live = runtime.uploading.lock().unwrap();
                *live = None;
                self.stopped.insert(id);
                store.unhold_hub_source_deletes(id)?;
                self.stopped.remove(&id);
                runtime.delete_wake.notify_one();
            }
            match result {
                Err(UploadStop::Failed { code, step, .. }) => {
                    store.fail_hub_source_upload(id, code, step)?;
                    self.failures.remove(&id);
                    runtime.delete_wake.notify_one();
                }
                Err(UploadStop::Retry { step, .. }) => {
                    store.reset_hub_source_upload(id, step, silent)?;
                    self.retrying.remove(&id);
                    runtime.delete_wake.notify_one();
                }
                Err(UploadStop::WaitsForRoom { .. }) => {
                    store.reset_hub_source_upload(id, CAPACITY_STEP, silent)?;
                    self.retrying.remove(&id);
                }
                _ => {}
            }
        }
        Ok(had_work)
    }
}

fn log_upload_stop(id: [u8; 16], retrying: bool, step: &'static str, code: &str, cause: &str) {
    let move_id = crate::hex16(&id);
    let step_code = crate::logging::step_code(step);
    if retrying {
        tracing::warn!(
            move_id = %move_id,
            step_code,
            detail = cause,
            "sending sessions to another computer was interrupted; trying again"
        );
    } else {
        tracing::error!(
            move_id = %move_id,
            code,
            step_code,
            detail = cause,
            "sending sessions to another computer failed"
        );
    }
}

async fn run_uploads(state: &Arc<EngramState>, store: &EngramStore) {
    let mut driver = Driver {
        source_state: Some(Arc::clone(state)),
        ..Driver::default()
    };
    loop {
        let access = LiveHub {
            state,
            consumer: OnceCell::new(),
            objects: OnceCell::new(),
        };
        let had_work = match driver.uploads(store, &access, &state.hub_cuts).await {
            Ok(had_work) => had_work,
            Err(error) => {
                // A database fault lasts, and this loop runs every few seconds.
                static LIMIT: crate::LogLimit = crate::LogLimit::new();
                if LIMIT.allow() {
                    tracing::warn!(
                        error = %error,
                        "sending sessions to another computer waits, because the local \
                        database could not be used"
                    );
                }
                true
            }
        };
        let poll = if had_work { ACTIVE_POLL } else { IDLE_POLL };
        let retry = state.hub_cuts.upload_retries.lock().unwrap().until_next();
        wait_at_most(
            &state.hub_cuts.upload_wake,
            retry.map_or(poll, |retry| retry.min(poll)),
        )
        .await;
    }
}

async fn run_deletes(state: &EngramState, store: &EngramStore) {
    run_delete_passes(&state.hub_cuts.delete_wake, || async {
        state.refresh_hub_cut_delete_count();
        let access = LiveHub {
            state,
            consumer: OnceCell::new(),
            objects: OnceCell::new(),
        };
        let mut changed = false;
        let result = release_objects_observed(store, &access, &mut changed).await;
        if changed {
            state.refresh_hub_cut_delete_count();
        }
        result.map(|()| changed)
    })
    .await;
}

async fn run_delete_passes<F: std::future::Future<Output = Result<bool, DeleteError>>>(
    wake: &Notify,
    mut pass: impl FnMut() -> F,
) {
    const INITIAL: Duration = Duration::from_secs(1);
    const MAX: Duration = Duration::from_secs(5 * 60);
    let mut backoff = INITIAL;
    loop {
        match pass().await {
            Ok(had_work) => {
                backoff = INITIAL;
                wait_for_work(wake, had_work).await;
            }
            Err(error) => {
                tracing::warn!(
                    error = %error,
                    "could not delete the shared copies of moved sessions yet; trying again"
                );
                // New work stays queued; it must not bypass a failed pass's backoff.
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(MAX);
            }
        }
    }
}

async fn wait_for_work(wake: &Notify, had_work: bool) {
    wait_at_most(wake, if had_work { ACTIVE_POLL } else { IDLE_POLL }).await;
}

async fn wait_at_most(wake: &Notify, poll: Duration) {
    tokio::select! {
        () = wake.notified() => {},
        () = tokio::time::sleep(poll) => {},
    }
}

pub(crate) async fn run(state: Arc<EngramState>, data_dir: Option<std::path::PathBuf>) {
    if let Some(store) = &state.store {
        tokio::join!(
            run_uploads(&state, store),
            run_deletes(&state, store),
            handoff::run(Arc::clone(&state)),
            async {
                if let Some(dir) = &data_dir {
                    tokio::join!(takeover::run(&state, store, dir), archive::run(&state, dir));
                }
            },
        );
    }
}

#[cfg(test)]
mod tests;
