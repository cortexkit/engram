use super::source::{open_object_wire, requested_generation_device, StagingSource};
use crate::backup_app::jobs::Job;
use engram_core::commit::{Entry, ObjRef};
use engram_core::envelope::ObjectType;
use engram_core::restore::{ObjectReadError, ObjectReadSource, RestoreError};
use engram_core::restore_inventory::{inventory, Inventory, InventoryError, InventorySelection};
use serde_json::Value;
use std::collections::HashMap;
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
        selected_pieces: &[([u8; 16], u64)],
        root: ([u8; 16], u64),
    ) -> Result<(), Refusal> {
        let failed = |message: &str| ("restore_failed".into(), format!("plan: {message}"));
        let selection = InventorySelection {
            entries,
            selected_pieces,
        };
        let total = match inventory(Ok(selection), root, source, || self.job.restore_boundary()) {
            Ok(Inventory::Complete(total)) => total,
            Ok(Inventory::PageMapUnreadable { failure, .. })
            | Err(InventoryError::InvalidPageMap(failure)) => {
                return Err(match failure.into_restore_error() {
                    Some(RestoreError::ObjectReadUnavailable(error)) => {
                        super::object_read_refusal(&error, "plan")
                    }
                    Some(other) => failed(&format!("{other:?}")),
                    None => failed("page maps are unsupported"),
                });
            }
            Ok(Inventory::PieceUnreadable) => return Err(failed("index piece unreadable")),
            Err(InventoryError::Interrupted(refusal)) => return Err(refusal),
            Err(error) => return Err(failed(&format!("{error:?}"))),
        };
        self.maps.lock().unwrap().planning = false;
        self.job.plan(total.into_transfer_objects());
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backup_app::jobs::{handle, RESTORE_START, RESTORE_STATUS};
    use crate::test_support::{
        capture_and_mark_published, fleet_backup_test_fixture, kdf, pieced_root_for_row,
        run_journal, staging_dir_of, write_fleet_module,
    };
    use engram_core::filetree_pack::PACK_MEMBER_MAX;
    use serde_json::json;
    use std::{collections::BTreeSet, fs, path::PathBuf, time::Duration};
    use subc_protocol::{session::OperatorConfirmReply, Frame, FrameType};

    #[test]
    fn staged_restore_job_matches_ordinary_child_restore_and_counts_exact_wires() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let home = runtime.block_on(check_staged_restore_job());
        // A job can report its terminal status before its blocking task drops
        // the store handles. Join that task before removing files on Windows.
        drop(runtime);
        fs::remove_dir_all(home).unwrap();
    }

    async fn check_staged_restore_job() -> PathBuf {
        let _kdf = kdf();
        let (home, mut state) = fleet_backup_test_fixture();
        write_fleet_module(&home, "alpha", "alpha/state", 0x11);
        write_fleet_module(&home, "beta", "beta/state", 0x22);
        // Force a distinct object instead of sharing the selected file's pack.
        fs::write(
            home.join("alpha/tree/unselected.bin"),
            vec![0x33; PACK_MEMBER_MAX as usize + 1],
        )
        .unwrap();
        let (run, row) = capture_and_mark_published(&state, &json!({"captureOnly": true}));
        let journal = run_journal(&state, &run);
        let root = pieced_root_for_row(&state, &row);
        assert_eq!(root.pieces.len(), 2);
        let staging = staging_dir_of(&state, &row);
        fs::remove_file(staging.join(crate::hex16(&root.pieces[1].object_id))).unwrap();

        let alpha = &journal.entries["alpha/state"];
        let child = alpha.iter().find(|item| item.path == "data.bin").unwrap();
        let excluded = alpha
            .iter()
            .find(|item| item.path == "unselected.bin")
            .unwrap();
        let mut objects = BTreeSet::from([row.manifest_object_id, root.pieces[0].object_id]);
        objects.extend(child.chunks.iter().map(|chunk| chunk.object_id));
        assert!(excluded
            .chunks
            .iter()
            .any(|chunk| !objects.contains(&chunk.object_id)));
        let expected_bytes: u64 = objects
            .iter()
            .map(|id| fs::metadata(staging.join(crate::hex16(id))).unwrap().len())
            .sum();

        let mut params = json!({
            "generation": row.device_seq,
            "targetRoot": home.join("ordinary"),
            "paths": ["alpha/state/data.bin"],
        });
        let ordinary = state.restore_run(&params).unwrap();
        params["requestKey"] = json!("staged-child-inventory");
        params["targetRoot"] = json!(home.join("job"));
        state.operator = crate::operator_confirm::Connection::new(&["operator.confirm".into()]);
        let state = Arc::new(state);
        let (tx, mut rx) = tokio::sync::mpsc::channel::<Frame>(2);
        let flags = crate::control_flags();
        let request = Frame::build(FrameType::Request, flags, 10, 2, 1, Vec::new()).unwrap();
        let confirm = async {
            let prompt = rx.recv().await.unwrap();
            assert_eq!(prompt.header.ty, FrameType::Request);
            let reply = Frame::build(
                FrameType::Response,
                flags,
                0,
                0,
                prompt.header.corr,
                serde_json::to_vec(&OperatorConfirmReply::confirmed()).unwrap(),
            )
            .unwrap();
            assert!(state.operator.reply(&reply));
        };
        let (started, ()) = tokio::time::timeout(Duration::from_secs(8), async {
            tokio::join!(
                handle(&state, &tx, &request, RESTORE_START, params),
                confirm
            )
        })
        .await
        .expect("restore job approval and start");
        let status_params = json!({"jobId": started.unwrap()["jobId"]});
        let terminal = tokio::time::timeout(Duration::from_secs(8), async {
            loop {
                let status = handle(&state, &tx, &request, RESTORE_STATUS, status_params.clone())
                    .await
                    .unwrap();
                if matches!(
                    status["phase"].as_str(),
                    Some("done" | "failed" | "cancelled")
                ) {
                    break status;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("restore job finished");
        assert_eq!(terminal["phase"], "done", "{terminal}");
        assert_eq!(terminal["bytesTotal"], expected_bytes);
        assert_eq!(terminal["bytesDone"], expected_bytes);
        assert_eq!(terminal["objectsTotal"], objects.len());
        assert_eq!(terminal["objectsDone"], objects.len());
        for field in ["generation", "restored", "paths", "origin", "warnings"] {
            assert_eq!(terminal["result"][field], ordinary[field], "{field}");
        }
        for target in ["ordinary", "job"] {
            let restored = home.join(target).join("alpha_state");
            assert_eq!(
                fs::read(restored.join("data.bin")).unwrap(),
                vec![0x11; 96_000]
            );
            assert!(!restored.join("unselected.bin").exists());
        }
        home
    }
}
