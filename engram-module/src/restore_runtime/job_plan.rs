use super::source::{open_object_wire, requested_generation_device, StagingSource};
use crate::backup_app::jobs::Job;
use engram_core::commit::{DataRef, Entry, ObjRef};
use engram_core::envelope::ObjectType;
use engram_core::restore::{
    fetch_page_map, page_map_tip, ObjectReadError, ObjectReadSource, RestoreError,
};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex};

type Refusal = (String, String);
const MAP_CACHE_BYTES: usize = 64 * 1024 * 1024;

#[cfg(test)]
thread_local! {
    pub(crate) static TEST_MAP_CACHE_BYTES: std::cell::Cell<usize> = const { std::cell::Cell::new(MAP_CACHE_BYTES) };
}

pub(crate) fn validate_job_params(params: &Value, device: [u8; 16]) -> Result<(), Refusal> {
    if super::private_target_requested(params)? {
        return Err((
            "invalid_request".into(),
            "privateTarget requires restore.run".into(),
        ));
    }
    super::damaged::allowed(params, false)?;
    let remote = requested_generation_device(params)?.is_some_and(|id| id != device);
    match params.get("generation") {
        None | Some(Value::Null) if remote => Err((
            "generation_required".into(),
            "Name the generation of the other computer to restore.".into(),
        )),
        None | Some(Value::Null) => Ok(()),
        Some(rank) if rank.as_u64().is_some_and(|n| n > 0 && n <= i64::MAX as u64) => Ok(()),
        _ => Err((
            "invalid_request".into(),
            "generation must be a positive generation number".into(),
        )),
    }
}

pub(crate) struct JobReads {
    pub(super) job: Arc<Job>,
    pieces: Mutex<BTreeMap<[u8; 16], u64>>,
    maps: Mutex<MapCache>,
}

struct MapCache {
    remaining: usize,
    planning: bool,
    wires: HashMap<[u8; 16], Arc<[u8]>>,
}

impl JobReads {
    pub(super) fn new(job: Arc<Job>) -> Self {
        #[cfg(not(test))]
        let remaining = MAP_CACHE_BYTES;
        #[cfg(test)]
        let remaining = TEST_MAP_CACHE_BYTES.get();
        Self {
            job,
            pieces: Mutex::default(),
            maps: Mutex::new(MapCache {
                remaining,
                planning: true,
                wires: HashMap::new(),
            }),
        }
    }

    pub(super) fn boundary(&self, id: &[u8; 16]) -> Result<(), ObjectReadError> {
        self.job
            .restore_boundary()
            .map_err(|(_, detail)| ObjectReadError {
                from: ObjectReadSource::Local,
                object_id: *id,
                detail,
            })
    }

    pub(super) fn piece(&self, id: [u8; 16], bytes: u64) {
        self.pieces.lock().unwrap().insert(id, bytes);
        self.job.satisfied(id);
    }

    pub(super) fn fetch(
        &self,
        source: &StagingSource,
        object: &ObjRef,
        kind: ObjectType,
    ) -> Result<Vec<u8>, RestoreError> {
        let id = object.object_id;
        self.boundary(&id)
            .map_err(RestoreError::ObjectReadUnavailable)?;
        let cached = (kind == ObjectType::PageMap)
            .then(|| self.maps.lock().unwrap().wires.get(&id).cloned())
            .flatten();
        let clear = if let Some(wire) = cached {
            open_object_wire(&source.keystore, object, kind, &wire)?
        } else {
            let wire = source
                .find(&id)
                .map_err(RestoreError::ObjectReadUnavailable)?
                .ok_or(RestoreError::ObjectCorrupt(id))?;
            if wire.len() as u64 != object.wire_len {
                return Err(RestoreError::ObjectCorrupt(id));
            }
            let clear = open_object_wire(&source.keystore, object, kind, &wire)?;
            if kind == ObjectType::PageMap {
                self.maps.lock().unwrap().insert(id, wire);
            }
            clear
        };
        self.job.satisfied(id);
        Ok(clear)
    }

    pub(super) fn plan(
        &self,
        source: &StagingSource,
        entries: &[Entry],
        root: [u8; 16],
        root_bytes: u64,
    ) -> Result<(), Refusal> {
        // The resolver reports every piece named by the root, including
        // pieces we did not fetch for a subset. Count only the selected reads.
        let mut plan = std::mem::take(&mut *self.pieces.lock().unwrap());
        plan.insert(root, root_bytes);
        let mut tips = HashSet::new();
        let mut include = |reference: &ObjRef| {
            plan.insert(reference.object_id, reference.wire_len);
        };
        for item in entries.iter().flat_map(|entry| &entry.items) {
            self.job.restore_boundary()?;
            if let Some(tip) = page_map_tip(item) {
                if tips.insert(tip.object_id) {
                    let map = fetch_page_map(source, tip).map_err(|error| match error {
                        RestoreError::ObjectReadUnavailable(error) => {
                            super::object_read_refusal(&error, "plan")
                        }
                        other => ("restore_failed".into(), format!("plan: {other:?}")),
                    })?;
                    for object in &map.map_objects {
                        include(object);
                    }
                    for slab in map.rows.values().filter_map(|row| row.slab.as_ref()) {
                        include(&slab.to_obj_ref());
                    }
                }
            } else {
                for data in &item.data {
                    include(match data {
                        DataRef::Whole { obj } => obj,
                        DataRef::Slice { slab, .. } => slab,
                    });
                }
            }
        }
        self.maps.lock().unwrap().planning = false;
        self.job.plan(plan);
        Ok(())
    }
}

impl MapCache {
    fn insert(&mut self, id: [u8; 16], wire: Vec<u8>) {
        // Keep only encrypted wires and cap the bytes independently of input.
        // A map outside the budget is read again during normal preparation.
        if self.planning && wire.len() <= self.remaining {
            if let std::collections::hash_map::Entry::Vacant(entry) = self.wires.entry(id) {
                self.remaining -= wire.len();
                entry.insert(wire.into());
            }
        }
    }
}
