use super::{
    cloud::{Gateway, Proof},
    Opened,
};
use engram_core::{
    commit::{Entry, Item, ItemKind, ObjRef},
    envelope::{self, Encoding, ObjectContext, ObjectType},
    restore::{ChunkSource, FileItemReader, RestoreError},
};
use serde_json::{Map, Value};
use std::{io::Cursor, sync::Arc, time::Duration};
use tokio::{runtime::Handle, time::Instant};

/// The person waits for the list of what the backup holds, not for these hints.
const READ_LIMIT: Duration = Duration::from_secs(10);
const MAX_FILE_BYTES: usize = 1_024;
const MAX_OBJECT_BYTES: u64 = 8_192 + engram_core::fmt::OBJECT_HEADER_LEN as u64;

pub(super) struct Files {
    gateway: Gateway,
    proof: Proof,
    opened: Arc<Opened>,
    items: Vec<(String, Item)>,
}

impl Files {
    pub(super) fn new(gateway: &Gateway, proof: &Proof, opened: Arc<Opened>) -> Self {
        Self {
            gateway: gateway.clone(),
            proof: proof.clone(),
            opened,
            items: Vec::new(),
        }
    }

    pub(super) fn add(&mut self, module: String, entry: Entry) {
        let Ok([item]) = <[Item; 1]>::try_from(entry.items) else {
            return;
        };
        if item.kind == ItemKind::File
            && item.path == "plan-facts.json"
            && item.raw_len <= MAX_FILE_BYTES as u64
        {
            self.items.push((module, item));
        }
    }

    pub(super) async fn read(self, deadline: Instant) -> Map<String, Value> {
        let deadline = deadline.min(Instant::now() + READ_LIMIT);
        let source = Arc::new(Source {
            handle: Handle::current(),
            gateway: self.gateway,
            proof: self.proof,
            opened: self.opened,
        });
        let mut facts = Map::new();
        for (module, item) in self.items {
            if Instant::now() >= deadline {
                break;
            }
            let source = source.clone();
            let read = tokio::task::spawn_blocking(move || read_file(&source, &item));
            // Return the facts already read if the next optional fetch runs out of time.
            let result = tokio::select! {
                biased;
                () = tokio::time::sleep_until(deadline) => break,
                result = read => result,
            };
            if let Ok(Some(value)) = result {
                facts.insert(module, value);
            }
        }
        facts
    }
}

fn read_file(source: &Source, item: &Item) -> Option<Value> {
    let mut buffer = [0; MAX_FILE_BYTES];
    let mut sink = Cursor::new(buffer.as_mut_slice());
    FileItemReader::default()
        .copy(source, item, &mut sink)
        .ok()?;
    let len = sink.position() as usize;
    let object = serde_json::from_slice::<Map<String, Value>>(&buffer[..len]).ok()?;
    Some(Value::Object(object))
}

struct Source {
    handle: Handle,
    gateway: Gateway,
    proof: Proof,
    opened: Arc<Opened>,
}

impl ChunkSource for Source {
    fn fetch(&self, object: &ObjRef, kind: ObjectType) -> Result<Vec<u8>, RestoreError> {
        let unreadable = || RestoreError::ValidationFailed("Unreadable restore plan facts".into());
        if !matches!(kind, ObjectType::Chunk | ObjectType::Slab)
            || object.wire_len > MAX_OBJECT_BYTES
        {
            return Err(unreadable());
        }
        let (wire, _) = self
            .handle
            .block_on(
                self.gateway
                    .object(object.object_id, &self.proof, MAX_OBJECT_BYTES),
            )
            .map_err(|_| unreadable())?;
        if wire.len() as u64 != object.wire_len || *blake3::hash(&wire).as_bytes() != object.wire_b3
        {
            return Err(unreadable());
        }
        let key = self
            .opened
            .bmk(object.key_epoch)
            .ok_or(RestoreError::KeyUnavailable(object.key_epoch))?;
        let context = ObjectContext {
            account_id: self.opened.roster.account_id,
            keyset_id: self.opened.roster.keyset_id,
            object_id: object.object_id,
            object_type: kind,
            key_epoch: object.key_epoch,
            encoding: Encoding::from_u8(object.encoding_id).ok_or_else(unreadable)?,
        };
        envelope::open(key, &context, &wire).map_err(|_| unreadable())
    }
}
