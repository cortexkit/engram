//! In-memory transport with one-shot, explicitly synchronized faults.

use std::{
    collections::{HashMap, HashSet, VecDeque},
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
    Release,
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
    published: Vec<ObjectRef>,
    max_bytes: Option<i64>,
    /// Whether anything on this hub answers release requests.
    silent_releases: bool,
    refused_releases: HashSet<ObjectRef>,
    faults: HashMap<Operation, VecDeque<Fault>>,
    read_faults: HashMap<ObjectRef, VecDeque<(usize, ReadFault)>>,
    objects: HashMap<ObjectRef, StoredMeta>,
    chunks: HashMap<ObjectRef, Vec<Vec<u8>>>,
}

enum StoredMeta {
    Live(ObjectMeta),
    Malformed,
}

impl State {
    fn info(&self, object: &ObjectRef) -> Result<ObjectMeta, HubError> {
        match self.objects.get(object) {
            Some(StoredMeta::Live(meta)) => Ok(meta.clone()),
            Some(StoredMeta::Malformed) => Err(HubError::VerifyFailed),
            None => Err(HubError::NotFound),
        }
    }
}

impl MemoryHubObjects {
    pub(crate) fn set_max_bytes(&self, max_bytes: i64) {
        self.0.lock().unwrap().max_bytes = Some(max_bytes);
    }

    /// Let release requests run into their deadline, like a hub without a
    /// responder for them.
    pub(crate) fn set_silent_releases(&self, silent: bool) {
        self.0.lock().unwrap().silent_releases = silent;
    }

    /// Answer every release of this object with `invalid_release`.
    pub(crate) fn refuse_release(&self, object: ObjectRef) {
        self.0.lock().unwrap().refused_releases.insert(object);
    }

    pub(crate) fn published(&self) -> Vec<ObjectRef> {
        self.0.lock().unwrap().published.clone()
    }

    pub(crate) fn is_empty(&self) -> bool {
        let state = self.0.lock().unwrap();
        state.objects.is_empty() && state.chunks.is_empty()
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

    pub(crate) fn pause_read(&self, object: ObjectRef, index: usize, gate: Arc<Gate>) {
        self.inject_read(object, index, ReadFault::Pause(gate));
    }

    pub(crate) fn fail_read(&self, object: ObjectRef, index: usize, error: HubError) {
        self.inject_read(object, index, ReadFault::Fail(error));
    }

    fn inject_read(&self, object: ObjectRef, index: usize, fault: ReadFault) {
        self.0
            .lock()
            .unwrap()
            .read_faults
            .entry(object)
            .or_default()
            .push_back((index, fault));
    }

    pub(crate) fn set_malformed_meta(&self, object: ObjectRef) {
        self.0
            .lock()
            .unwrap()
            .objects
            .insert(object, StoredMeta::Malformed);
    }

    pub(crate) fn calls(&self) -> Vec<Operation> {
        self.0.lock().unwrap().calls.clone()
    }

    pub(crate) fn has_chunks(&self, object: &ObjectRef) -> bool {
        self.0.lock().unwrap().chunks.contains_key(object)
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
}

#[async_trait]
impl HubObjects for MemoryHubObjects {
    async fn queue_chunk(
        &self,
        object: &RecordedObject,
        bytes: Vec<u8>,
    ) -> Result<ChunkAck, HubError> {
        let object = object.0.clone();
        let len = bytes.len() as u64;
        self.step(Operation::Chunk, move |state| {
            state.chunks.entry(object).or_default().push(bytes);
            Ok(())
        })
        .await?;
        Ok(Box::pin(std::future::ready(Ok(len))))
    }

    async fn publish_meta(
        &self,
        object: &RecordedObject,
        meta: &ObjectMeta,
    ) -> Result<(), HubError> {
        let (object, meta) = (object.0.clone(), meta.clone());
        self.step(Operation::Meta, move |state| {
            state.published.push(object.clone());
            state.objects.insert(object, StoredMeta::Live(meta));
            Ok(())
        })
        .await
    }

    async fn get(&self, object: &ObjectRef) -> Result<HubObject, HubError> {
        let object = object.clone();
        self.step(Operation::Get, move |state| {
            let meta = state.info(&object)?;
            let chunks = state
                .chunks
                .get(&object)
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
                .get_mut(&object)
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

    async fn info(&self, object: &ObjectRef) -> Result<ObjectMeta, HubError> {
        let object = object.clone();
        self.step(Operation::Info, move |state| state.info(&object))
            .await
    }

    async fn release(&self, object: &ObjectRef) -> Result<ReleaseAnswer, HubError> {
        let object = object.clone();
        let silent = self.0.lock().unwrap().silent_releases;
        let answer = self
            .step(Operation::Release, move |state| {
                if silent {
                    return Err(HubError::Unavailable);
                }
                if state.refused_releases.contains(&object) {
                    return Ok(ReleaseAnswer::Invalid("refused by the test".into()));
                }
                state.objects.remove(&object);
                state.chunks.remove(&object);
                Ok(ReleaseAnswer::Released)
            })
            .await;
        if silent {
            tokio::time::sleep(RELEASE_DEADLINE).await;
        }
        answer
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
