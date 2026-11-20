//! Runs the jobs that move an agent's sessions through the hub: sealing,
//! uploading and deleting cut objects. These jobs need no cloud backup
//! account and run separately from the cloud session writer.

use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::Duration,
};

use engram_core::{
    cut::{self, CutItem},
    hub_cut::{
        self, CutIdentity, FrameSealer, Manifest, ManifestItem, Midstate, ObjectIndex,
        FRAME_PLAIN_LEN, FRAME_WIRE_LEN,
    },
    wire_hex,
};
use engram_store::{CutState, EngramStore, HubSourceCut};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subc_client_rs::SubcConsumer;
use tokio::sync::OnceCell;

use crate::{
    hub_keys,
    hub_objects::{nats::NatsHubObjects, ChunkToken, HubError, HubObjects, ObjectWriter},
    EngramState,
};

const STEP_UNAVAILABLE: &str = "hub_cut_step_unavailable";
type DoorResult<T> = Result<T, Value>;

pub(crate) fn step_unavailable() -> Value {
    json!({"error":STEP_UNAVAILABLE})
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
                cortexkit_bus_client::BusClientOptions::new("engram").map_err(|_| unavailable())?;
            let bus = cortexkit_bus_client::BusClient::connect(consumer, options)
                .await
                .map_err(|_| unavailable())?;
            bus.box_id()
                .and_then(|id| wire_hex::decode(id.as_str()))
                .ok_or_else(unavailable)
        })
}

fn handoff(cut: &HubSourceCut) -> Value {
    if let Some((session, code)) = cut
        .handoff
        .iter()
        .find_map(|(session, state)| state.strip_prefix("failed:").map(|code| (session, code)))
    {
        return json!({"state":"failed","sessionRef":session,"code":code});
    }
    let state = if cut.handoff.is_empty() && !cut.row.handoff_started {
        "not_started"
    } else if cut
        .handoff
        .values()
        .any(|state| !matches!(state.as_str(), "released" | "taken_over" | "expiring"))
    {
        "in_progress"
    } else if cut.handoff.values().any(|state| state == "expiring") {
        "expiring"
    } else if cut.handoff.values().any(|state| state == "taken_over") {
        "taken_over"
    } else {
        "released"
    };
    json!({"state":state})
}

pub(crate) fn source_status(store: &EngramStore, id: [u8; 16]) -> DoorResult<Value> {
    let cut = store
        .hub_source_cut(id)
        .map_err(door_store)?
        .ok_or_else(step_unavailable)?;
    let handoff = handoff(&cut);
    if cut.release_outcome.is_some() {
        return Ok(json!({"state":"released","handoff":handoff}));
    }
    let value = match cut.row.state {
        CutState::Pending | CutState::Failed => {
            let mut value = json!({"state":cut.row.state,"handoff":handoff,"upload":{
                "state":cut.upload_state,"objects":cut.objects,"objectCount":cut.object_count,"bytes":cut.bytes
            }});
            if let Some(code) = cut.failure_code {
                value["failure"] = json!({"code":code});
            }
            value
        }
        CutState::Published => {
            let (Some(hash), Some(key)) = (cut.manifest_sha256, cut.sealed_key) else {
                return Err(json!({"error":"unavailable"}));
            };
            json!({"state":"sealed","handoff":handoff,"manifestSha256":crate::hex_bytes(&hash),"sealedKey":crate::hex_bytes(&key),"objectCount":cut.object_count,"bytes":cut.bytes})
        }
        CutState::Aborted => json!({"state":"aborted","handoff":handoff}),
    };
    Ok(value)
}

pub(crate) fn sealed_source(store: &EngramStore, id: [u8; 16]) -> DoorResult<HubSourceCut> {
    let cut = store
        .hub_source_cut(id)
        .map_err(door_store)?
        .ok_or_else(step_unavailable)?;
    if cut.row.state != CutState::Published
        || cut.row.abort_requested
        || cut.release_outcome.is_some()
        || cut.manifest_sha256.is_none()
        || cut.sealed_key.is_none()
    {
        return Err(json!({"error":"cut_not_published"}));
    }
    Ok(cut)
}

pub(crate) fn read_source(
    store: &EngramStore,
    id: [u8; 16],
    session_ref: [u8; 16],
    stream: &str,
    from: u64,
    limit: usize,
) -> DoorResult<Value> {
    let cut = sealed_source(store, id)?;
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
        .read_hub_source_range(&cut.row, item, from..to)
        .map_err(door_store)?
        .ok_or_else(|| json!({"error":"cut_range_not_local"}))?;
    if from < range.floor {
        return Err(json!({"error":"below_floor","floor":range.floor}));
    }
    Ok(
        json!({"bytes":crate::hex_bytes(&range.bytes),"fromOffset":from,"endOffset":to,"streamEnd":item.end_offset,
         "digest":crate::hex_bytes(&item.digest),"floor":range.floor,
         "midstate":Midstate { chaining: range.chaining, tail: range.tail }}),
    )
}

#[async_trait::async_trait]
trait HubAccess: Sync {
    async fn objects(&self) -> Result<&dyn HubObjects, HubError>;
    async fn receiver_key(&self, receiver: [u8; 16]) -> Result<[u8; 32], &'static str>;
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

    async fn receiver_key(&self, receiver: [u8; 16]) -> Result<[u8; 32], &'static str> {
        let consumer = self.consumer().await.map_err(|error| error.code)?;
        hub_keys::receiver_key(consumer, receiver)
            .await
            .map_err(|error| error.code)
    }
}

#[derive(Debug, PartialEq, Eq)]
enum UploadStop {
    Closed,
    Failed(&'static str),
}

impl From<HubError> for UploadStop {
    fn from(error: HubError) -> Self {
        Self::Failed(match error {
            HubError::StorageRefused => "cut_store_full",
            HubError::NotGranted => "hub_not_granted",
            _ => "hub_unavailable",
        })
    }
}

impl From<engram_store::EngramStoreError> for UploadStop {
    fn from(error: engram_store::EngramStoreError) -> Self {
        eprintln!("hub cut upload journal: {error}");
        Self::Failed("unavailable")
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

fn estimate(plain: u64) -> u64 {
    plain
        .div_ceil(FRAME_PLAIN_LEN as u64)
        .max(1)
        .saturating_mul(FRAME_WIRE_LEN as u64 + 128)
        .saturating_add(1024)
}

fn read_manifest(
    store: &EngramStore,
    source: &HubSourceCut,
    identity: CutIdentity,
) -> UploadResult<Manifest> {
    let items =
        cut::decode_items(&source.row.items).map_err(|_| UploadStop::Failed("unavailable"))?;
    let manifest_items = items
        .iter()
        .enumerate()
        .map(|(index, item)| {
            let CutItem {
                digest,
                end_offset,
                session_ref,
                stream,
            } = item;
            let range = store
                .read_hub_source_range(&source.row, item, 0..0)?
                .ok_or(UploadStop::Failed("cut_range_not_local"))?;
            Ok(ManifestItem {
                digest: *digest,
                end_offset: *end_offset,
                floor: range.floor,
                index,
                midstate: Midstate {
                    chaining: range.chaining,
                    tail: range.tail,
                },
                plain_length: end_offset - range.floor,
                records: range.records,
                seq_head: range.seq_head,
                session_ref: *session_ref,
                stream: stream.clone(),
            })
        })
        .collect::<UploadResult<_>>()?;
    Ok(Manifest::new(identity, manifest_items))
}

async fn write_object(
    store: &EngramStore,
    hub: &dyn HubObjects,
    id: [u8; 16],
    name: String,
    frames: impl Iterator<Item = UploadResult<Vec<u8>>>,
) -> UploadResult<()> {
    let mut writer = ObjectWriter::begin(hub, name.clone(), |name, token| {
        gate(store.record_hub_source_token(id, name, token.as_str())?)
    })?;
    for frame in frames {
        let frame = frame?;
        gate(store.hub_source_upload_pending(id)?)?;
        let len = frame.len() as u64;
        writer.write_chunk(frame).await?;
        gate(store.record_hub_source_chunk(id, &name, len)?)?;
    }
    gate(store.hub_source_upload_pending(id)?)?;
    writer.finish().await?;
    gate(store.complete_hub_source_object(id, &name)?)
}

async fn upload(
    store: &EngramStore,
    access: &impl HubAccess,
    source: &HubSourceCut,
) -> UploadResult<()> {
    let id = source.row.cut_id;
    let identity = CutIdentity {
        author_box: source.row.author,
        cut_id: id,
        receiver_box: source.receiver,
    };
    let manifest = read_manifest(store, source, identity)?;
    let plaintext = manifest
        .encode()
        .map_err(|_| UploadStop::Failed("unavailable"))?;
    let estimate = manifest
        .items
        .iter()
        .fold(estimate(plaintext.len() as u64), |sum, item| {
            sum.saturating_add(estimate(item.plain_length))
        });
    let hub = access.objects().await?;
    let info = hub.stream_info().await?;
    if info.max_bytes > 0 && info.bytes_used.saturating_add(estimate) > info.max_bytes as u64 {
        return Err(UploadStop::Failed("cut_store_full"));
    }
    let key = hub_cut::generate_content_key().map_err(|_| UploadStop::Failed("unavailable"))?;
    let peer = access
        .receiver_key(source.receiver)
        .await
        .map_err(UploadStop::Failed)?;
    let sealed = hub_cut::seal_key(&key, &identity, &peer)
        .map_err(|_| UploadStop::Failed("receiver_key_unavailable"))?;
    let prefix = crate::hex16(&id);
    for item in &manifest.items {
        let mut sealer = FrameSealer::new(&key, &id, ObjectIndex::Stream(item.index));
        let count = item.plain_length.div_ceil(FRAME_PLAIN_LEN as u64).max(1);
        let frames = (0..count).map(|frame| {
            let from = item.floor + frame * FRAME_PLAIN_LEN as u64;
            let to = item.end_offset.min(from + FRAME_PLAIN_LEN as u64);
            // Until sealed or closed, reservation-aware pruning keeps these
            // indexed records and the container fence prevents new admits.
            // Reread only the verified sequence boundaries for this frame.
            let bytes = store
                .read_hub_source_frame(
                    item.session_ref,
                    &item.stream,
                    item.floor,
                    &item.records,
                    from..to,
                )?
                .ok_or(UploadStop::Failed("cut_range_not_local"))?;
            sealer
                .seal_frame(&bytes, frame + 1 == count)
                .map_err(|_| UploadStop::Failed("unavailable"))
        });
        write_object(store, hub, id, format!("{prefix}/{}", item.index), frames).await?;
    }
    let frames = hub_cut::seal_frames(&key, &id, ObjectIndex::Manifest, &plaintext)
        .map(|frame| frame.map_err(|_| UploadStop::Failed("unavailable")));
    write_object(store, hub, id, format!("{prefix}/manifest"), frames).await?;
    let sealed_key = wire_hex::decode(&sealed.to_hex()).ok_or(UploadStop::Failed("unavailable"))?;
    gate(store.finish_hub_source_upload(id, Sha256::digest(plaintext).into(), sealed_key)?)
}

async fn delete_objects(store: &EngramStore, access: &impl HubAccess) -> Result<(), UploadStop> {
    let deletes = store.hub_outstanding_deletes()?;
    if deletes.is_empty() {
        return Ok(());
    }
    let hub = access.objects().await?;
    for delete in deletes {
        let token = ChunkToken::parse(&delete.chunk_token)?;
        match hub.delete(&delete.name, &token).await {
            Ok(()) | Err(HubError::NotFound) => {}
            Err(error) => return Err(error.into()),
        }
        // A token can have chunks even if its metadata never landed.
        match hub.purge_chunks(&token).await {
            Ok(()) | Err(HubError::NotFound) => store.complete_hub_outstanding_delete(&delete)?,
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

#[derive(Default)]
struct Driver {
    // If local storage refused a failure transaction, retry only that
    // transaction. Reusing the object names would race with delayed deletes.
    failures: BTreeMap<[u8; 16], &'static str>,
    reported_parked: BTreeSet<[u8; 16]>,
}

impl Driver {
    async fn dispatch(
        store: &EngramStore,
        access: &impl HubAccess,
        source: &HubSourceCut,
    ) -> UploadResult<()> {
        if source
            .handoff
            .values()
            .any(|status| !matches!(status.as_str(), "released" | "taken_over" | "expiring"))
        {
            return Err(UploadStop::Failed(STEP_UNAVAILABLE));
        }
        if source.row.state == CutState::Pending && !source.row.abort_requested {
            upload(store, access, source).await?;
        }
        Ok(())
    }

    async fn tick(&mut self, store: &EngramStore, access: &impl HubAccess) -> UploadResult<()> {
        if let Err(error) = delete_objects(store, access).await {
            eprintln!("hub cut deletes deferred: {error:?}");
        }
        for source in store.hub_source_cuts()? {
            let id = source.row.cut_id;
            let result = match self.failures.get(&id) {
                Some(&code) => Err(UploadStop::Failed(code)),
                None => Self::dispatch(store, access, &source).await,
            };
            match result {
                Err(UploadStop::Failed(STEP_UNAVAILABLE)) => {
                    if self.reported_parked.insert(id) {
                        eprintln!("hub cut {}: {STEP_UNAVAILABLE}", crate::hex16(&id));
                    }
                }
                Err(UploadStop::Failed(code)) => {
                    self.failures.insert(id, code);
                    store.fail_hub_source_upload(id, code)?;
                    self.failures.remove(&id);
                }
                Ok(()) | Err(UploadStop::Closed) => {}
            }
        }
        Ok(())
    }
}

pub(crate) async fn run(state: Arc<EngramState>) {
    let Some(store) = &state.store else {
        return;
    };
    let mut driver = Driver::default();
    loop {
        let access = LiveHub {
            state: &state,
            consumer: OnceCell::new(),
            objects: OnceCell::new(),
        };
        if let Err(error) = driver.tick(store, &access).await {
            eprintln!("hub cut driver: {error:?}");
        }
        state.refresh_hub_cut_delete_count();
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

#[cfg(test)]
mod tests;
