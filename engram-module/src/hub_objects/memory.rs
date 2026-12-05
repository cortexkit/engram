//! In-memory transport with one-shot, explicitly synchronized faults.

use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Mutex},
};

use futures_util::{stream, StreamExt};
use tokio::sync::Notify;

use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Operation {
    Chunk,
    Meta,
    Get,
    Info,
    Tombstone,
    DeletePurge,
    Purge,
    PurgeMeta,
    StreamInfo,
}

#[derive(Default)]
pub(crate) struct Gate {
    entered: Notify,
    release: Notify,
    finished: Notify,
}

impl Gate {
    pub(crate) async fn entered(&self) {
        self.entered.notified().await;
    }
    pub(crate) fn release(&self) {
        self.release.notify_one();
    }
    pub(crate) async fn finished(&self) {
        self.finished.notified().await;
    }
}

pub(crate) enum Fault {
    /// Dispatch waits here; dropping the pending operation prevents its effect.
    Block(Arc<Gate>),
    BlockFail(Arc<Gate>, HubError),
    /// The caller sees a lost reply, but the dispatched effect can still land.
    DelayEffect(Arc<Gate>),
    Fail(HubError),
}

#[derive(Clone)]
enum ReadFault {
    Pause(Arc<Gate>),
    Fail(HubError),
}

#[derive(Default, Clone)]
pub(crate) struct MemoryHubObjects(Arc<Mutex<State>>);

#[derive(Default)]
struct State {
    calls: Vec<Operation>,
    published_names: Vec<String>,
    max_bytes: Option<i64>,
    faults: HashMap<Operation, VecDeque<Fault>>,
    read_faults: HashMap<String, VecDeque<(usize, ReadFault)>>,
    objects: HashMap<String, StoredMeta>,
    chunks: HashMap<ChunkToken, Vec<Vec<u8>>>,
}

enum StoredMeta {
    Live(ObjectMeta),
    Deleted,
    Malformed,
}

impl State {
    fn info(&self, name: &str) -> Result<ObjectMeta, HubError> {
        match self.objects.get(name) {
            Some(StoredMeta::Live(meta)) => Ok(meta.clone()),
            Some(StoredMeta::Malformed) => Err(HubError::VerifyFailed),
            None | Some(StoredMeta::Deleted) => Err(HubError::NotFound),
        }
    }
}

impl MemoryHubObjects {
    pub(crate) fn set_max_bytes(&self, max_bytes: i64) {
        self.0.lock().unwrap().max_bytes = Some(max_bytes);
    }

    pub(crate) fn published_names(&self) -> Vec<String> {
        self.0.lock().unwrap().published_names.clone()
    }

    pub(crate) fn inject(&self, operation: Operation, fault: Fault) {
        self.0
            .lock()
            .unwrap()
            .faults
            .entry(operation)
            .or_default()
            .push_back(fault);
    }

    pub(crate) fn pause_read(&self, name: String, index: usize, gate: Arc<Gate>) {
        self.inject_read(name, index, ReadFault::Pause(gate));
    }

    pub(crate) fn fail_read(&self, name: String, index: usize, error: HubError) {
        self.inject_read(name, index, ReadFault::Fail(error));
    }

    fn inject_read(&self, name: String, index: usize, fault: ReadFault) {
        self.0
            .lock()
            .unwrap()
            .read_faults
            .entry(name)
            .or_default()
            .push_back((index, fault));
    }

    pub(crate) fn set_malformed_meta(&self, name: &str) {
        self.0
            .lock()
            .unwrap()
            .objects
            .insert(name.into(), StoredMeta::Malformed);
    }

    pub(crate) fn calls(&self) -> Vec<Operation> {
        self.0.lock().unwrap().calls.clone()
    }

    pub(crate) fn has_chunks(&self, token: &ChunkToken) -> bool {
        self.0.lock().unwrap().chunks.contains_key(token)
    }

    async fn step<T: Send + 'static>(
        &self,
        operation: Operation,
        effect: impl FnOnce(&mut State) -> Result<T, HubError> + Send + 'static,
    ) -> Result<T, HubError> {
        let fault = {
            let mut state = self.0.lock().unwrap();
            state.calls.push(operation);
            state
                .faults
                .get_mut(&operation)
                .and_then(VecDeque::pop_front)
        };
        match fault {
            None => effect(&mut self.0.lock().unwrap()),
            Some(Fault::Fail(error)) => Err(error),
            Some(Fault::Block(gate)) => {
                gate.entered.notify_one();
                gate.release.notified().await;
                let result = effect(&mut self.0.lock().unwrap());
                gate.finished.notify_one();
                result
            }
            Some(Fault::BlockFail(gate, error)) => {
                gate.entered.notify_one();
                gate.release.notified().await;
                gate.finished.notify_one();
                Err(error)
            }
            Some(Fault::DelayEffect(gate)) => {
                let state = self.0.clone();
                tokio::spawn(async move {
                    gate.entered.notify_one();
                    gate.release.notified().await;
                    let _ = effect(&mut state.lock().unwrap());
                    gate.finished.notify_one();
                });
                Err(HubError::Unavailable)
            }
        }
    }

    async fn purge(&self, operation: Operation, token: &ChunkToken) -> Result<(), HubError> {
        let token = token.clone();
        self.step(operation, move |state| {
            state.chunks.remove(&token);
            Ok(())
        })
        .await
    }
}

#[async_trait]
impl HubObjects for MemoryHubObjects {
    async fn queue_chunk(
        &self,
        token: &RecordedToken,
        bytes: Vec<u8>,
    ) -> Result<ChunkAck, HubError> {
        let token = token.0.clone();
        let len = bytes.len() as u64;
        self.step(Operation::Chunk, move |state| {
            state.chunks.entry(token).or_default().push(bytes);
            Ok(())
        })
        .await?;
        Ok(Box::pin(std::future::ready(Ok(len))))
    }

    async fn publish_meta(
        &self,
        name: &str,
        token: &RecordedToken,
        meta: &ObjectMeta,
    ) -> Result<(), HubError> {
        let (name, token, mut meta) = (name.to_owned(), token.0.clone(), meta.clone());
        meta.token = token;
        self.step(Operation::Meta, move |state| {
            state.published_names.push(name.clone());
            state.objects.insert(name, StoredMeta::Live(meta));
            Ok(())
        })
        .await
    }

    async fn get(&self, name: &str) -> Result<HubObject, HubError> {
        let name = name.to_owned();
        self.step(Operation::Get, move |state| {
            let meta = state.info(&name)?;
            let chunks = state
                .chunks
                .get(&meta.token)
                .ok_or(HubError::VerifyFailed)?
                .clone();
            let mut hash = Sha256::new();
            for chunk in &chunks {
                hash.update(chunk);
            }
            if chunks.len() as u64 != meta.chunks
                || chunks.iter().map(|chunk| chunk.len() as u64).sum::<u64>() != meta.size
                || hash.finalize().as_slice() != meta.sha256
            {
                return Err(HubError::VerifyFailed);
            }
            let fault = state
                .read_faults
                .get_mut(&name)
                .and_then(VecDeque::pop_front);
            Ok(HubObject {
                meta,
                chunks: Box::pin(stream::iter(chunks.into_iter().enumerate()).then(
                    move |(index, bytes)| {
                        let fault = fault
                            .as_ref()
                            .filter(|(at, _)| *at == index)
                            .map(|(_, fault)| fault.clone());
                        async move {
                            match fault {
                                Some(ReadFault::Pause(gate)) => {
                                    gate.entered.notify_one();
                                    gate.release.notified().await;
                                    gate.finished.notify_one();
                                }
                                Some(ReadFault::Fail(error)) => return Err(error),
                                None => {}
                            }
                            Ok(bytes)
                        }
                    },
                )),
            })
        })
        .await
    }

    async fn info(&self, name: &str) -> Result<ObjectMeta, HubError> {
        let name = name.to_owned();
        self.step(Operation::Info, move |state| state.info(&name))
            .await
    }

    async fn delete(&self, name: &str, token: &ChunkToken) -> Result<(), HubError> {
        let name = name.to_owned();
        let already_deleted = self
            .step(Operation::Tombstone, move |state| {
                match state.objects.get_mut(&name) {
                    Some(meta @ (StoredMeta::Live(_) | StoredMeta::Malformed)) => {
                        *meta = StoredMeta::Deleted;
                        Ok(false)
                    }
                    Some(StoredMeta::Deleted) => Ok(true),
                    None => Err(HubError::NotFound),
                }
            })
            .await?;
        self.purge(Operation::DeletePurge, token).await?;
        if already_deleted {
            return Err(HubError::NotFound);
        }
        Ok(())
    }

    async fn purge_chunks(&self, token: &ChunkToken) -> Result<(), HubError> {
        self.purge(Operation::Purge, token).await
    }

    async fn purge_meta(&self, name: &str) -> Result<(), HubError> {
        let name = name.to_owned();
        self.step(Operation::PurgeMeta, move |state| {
            state
                .objects
                .remove(&name)
                .map(|_| ())
                .ok_or(HubError::NotFound)
        })
        .await
    }

    async fn stream_info(&self) -> Result<StreamInfo, HubError> {
        self.step(Operation::StreamInfo, |state| {
            Ok(StreamInfo {
                bytes_used: state
                    .chunks
                    .values()
                    .flatten()
                    .map(|v| v.len() as u64)
                    .sum(),
                max_bytes: state.max_bytes.unwrap_or(-1),
            })
        })
        .await
    }
}
