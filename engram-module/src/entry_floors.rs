//! Read and release cloud floors for entries absent from their device's newest published generation.

use crate::*;
use engram_core::{
    account::{derive_entry_pseudonym_key, entry_pseudonym},
    commit::{load_entries, CommitRef, DataRef, Entry, Selection},
    control::{EntryFloor, LIFECYCLE_BATCH_MAX},
    envelope::{self, Encoding, ObjectContext, ObjectType},
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

type Refusal = (String, String);
const SIZE_NOTE: &str = "Sizes are uncompressed logical bytes, not cloud storage. Shared objects may make the space actually freed smaller.";
const GRACE_NOTE: &str = "Release removes the floor only. Unreferenced objects are deleted only after normal retention and deletion grace.";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum DeviceStatus {
    #[serde(rename = "thisDevice")]
    This,
    #[serde(rename = "enrolledDevice")]
    Enrolled,
    #[serde(rename = "removedDevice")]
    Removed,
}

impl DeviceStatus {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::This => "this computer",
            Self::Enrolled => "another computer",
            Self::Removed => "removed computer",
        }
    }
}

#[derive(PartialEq, Eq, Deserialize)]
pub(crate) struct FloorView {
    pub(crate) device: String,
    pub(crate) entry: String,
    rank: u64,
    device_status: DeviceStatus,
    manifest_id: String,
    commit_hash: String,
}

#[derive(Deserialize)]
pub(crate) struct FloorPage {
    pub(crate) rows: Vec<FloorView>,
    pub(crate) next: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RetainedEntry {
    pub(crate) entry_id: String,
    pub(crate) device: String,
    pub(crate) device_status: DeviceStatus,
    rank: u64,
    manifest_id: String,
    captured_at_ms: u64,
    object_count: usize,
    pub(crate) logical_bytes: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SelectEntry {
    device: String,
    entry_id: String,
    rank: u64,
    /// The backup that the list showed. Numbers start over after a backup wipe,
    /// so the rank alone can mean a later backup of the same entry.
    manifest_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ReleaseRequest {
    entries: Vec<SelectEntry>,
    worker_url: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ListRequest {
    worker_url: Option<String>,
}

pub(crate) struct ReleasePlan {
    target: cloud::CloudTarget,
    account: [u8; 16],
    signer: [u8; 16],
    approved: Vec<FloorView>,
    floors: Vec<EntryFloor>,
    pub(crate) entries: Vec<RetainedEntry>,
    pub(crate) logical_bytes: u64,
}

fn invalid(detail: impl std::fmt::Display) -> Refusal {
    ("invalid_request".into(), detail.to_string())
}

fn bad_metadata(detail: impl std::fmt::Display) -> Refusal {
    ("entry_floor_metadata_invalid".into(), detail.to_string())
}

fn floor_refusal(error: &cloud::CloudError) -> Option<Refusal> {
    let cloud::CloudError::Rejected(409, body) = error else {
        return None;
    };
    let parsed = serde_json::from_str::<Value>(body).ok();
    let code = parsed
        .as_ref()
        .and_then(|v| v["code"].as_str())
        .unwrap_or(body);
    match code {
        "floor_entry_live" => Some((
            code.into(),
            "the entry is in its capturing device's newest publication".into(),
        )),
        "floor_rank_stale" => Some((
            code.into(),
            "the floor changed or is no longer held; list retained entries again".into(),
        )),
        _ => None,
    }
}

fn connect(
    state: &EngramState,
    worker_url: Option<String>,
) -> Result<(cloud::CloudTarget, keystore::Keystore), Refusal> {
    let ks = state.enrollment_checked()?.ok_or_else(|| {
        (
            "not_enrolled".into(),
            crate::enrollment::NOT_ENROLLED_SENTENCE.into(),
        )
    })?;
    let target = state
        .cloud_target_for_publish(&json!({"workerUrl": worker_url}))?
        .ok_or_else(|| {
            (
                "cloud_unconfigured".into(),
                "a cloud Worker URL is required to read entry floors".into(),
            )
        })?;
    ensure_worker_token_resyncing(&target, &ks, state.keystore.as_ref())
        .map_err(cloud_route_error)?;
    Ok((target, ks))
}

pub(crate) fn list(state: &EngramState, params: &Value) -> Result<Value, Refusal> {
    let request: ListRequest = serde_json::from_value(params.clone()).map_err(invalid)?;
    let (target, ks) = connect(state, request.worker_url)?;
    let mut rows = Vec::new();
    let mut cursor = None::<String>;
    loop {
        let query = cursor.as_deref().map(|after| [("after", after)]);
        let page = target
            .entry_floor_page(&ks.account_id, query.as_ref().map_or(&[], |q| &q[..]))
            .map_err(cloud_route_error)?;
        rows.extend(page.rows);
        let Some(next) = page.next else { break };
        if cursor.as_ref().is_some_and(|previous| previous >= &next) {
            return Err(bad_metadata("entry floor cursor did not advance"));
        }
        cursor = Some(next);
    }
    let entries = describe_floors(&target, &ks, &rows)?;
    Ok(json!({"entries": entries, "sizeNote": SIZE_NOTE}))
}

fn pseudonym_key(ks: &keystore::Keystore) -> Result<zeroize::Zeroizing<[u8; 32]>, Refusal> {
    let bmk = ks
        .bmk_for_epoch(0)
        .ok_or_else(|| bad_metadata("entry pseudonym key is unavailable"))?;
    Ok(derive_entry_pseudonym_key(&bmk))
}

fn describe_floors(
    target: &cloud::CloudTarget,
    ks: &keystore::Keystore,
    rows: &[FloorView],
) -> Result<Vec<RetainedEntry>, Refusal> {
    if rows.is_empty() {
        return Ok(Vec::new());
    }
    let key = pseudonym_key(ks)?;
    let verifier = fetch_manifest_verifier(Some(target), &ks.account_id)?;
    let mut by_manifest = BTreeMap::<_, Vec<_>>::new();
    for floor in rows {
        by_manifest
            .entry((
                &floor.device,
                floor.rank,
                &floor.manifest_id,
                &floor.commit_hash,
            ))
            .or_default()
            .push(floor);
    }
    let mut entries = Vec::with_capacity(rows.len());
    for ((device, rank, manifest_id, commit_hash), floors) in by_manifest {
        let object_id =
            hex_to_16(manifest_id).ok_or_else(|| bad_metadata("invalid manifest id"))?;
        let commit_hash =
            hex_to_32(commit_hash).ok_or_else(|| bad_metadata("invalid manifest commit hash"))?;
        let wire = target
            .get_object(
                &object_id,
                cloud::object_read_metrics::ObjectReadCaller::Browse,
            )
            .map_err(cloud_route_error)?
            .ok_or_else(|| {
                bad_metadata(format!(
                    "manifest for device {device} rank {rank} is missing"
                ))
            })?;
        let header = envelope::parse_header(&wire)
            .map_err(|e| bad_metadata(format!("invalid manifest envelope: {e:?}")))?;
        let bmk = ks
            .bmk_for_epoch(header.key_epoch)
            .ok_or_else(|| bad_metadata("manifest key epoch is unavailable"))?;
        let context = ObjectContext {
            account_id: ks.account_id,
            keyset_id: ks.keyset_id,
            object_id,
            object_type: ObjectType::Manifest,
            key_epoch: header.key_epoch,
            encoding: Encoding::Zstd,
        };
        let plaintext = envelope::open(&bmk, &context, &wire)
            .map_err(|e| bad_metadata(format!("could not open manifest: {e:?}")))?;
        let expected = CommitRef {
            object_id,
            commit_hash,
            key_epoch: header.key_epoch,
            encoding_id: Encoding::Zstd as u8,
        };
        let root = verify_root_with_available_chain(
            object_id,
            &plaintext,
            &expected,
            verifier.as_ref(),
            ks,
        )?;
        if hex16(&root.commit().header.writer_device_id) != *device
            || root.commit().header.writer_device_seq != rank
        {
            return Err(bad_metadata(
                "manifest writer or rank does not match its floor",
            ));
        }
        let by_pseudonym = root
            .entry_ids()
            .into_iter()
            .map(|id| (hex16(&entry_pseudonym(&key, id)), id.to_owned()))
            .collect::<BTreeMap<_, _>>();
        let wanted = floors
            .iter()
            .map(|floor| {
                by_pseudonym.get(&floor.entry).cloned().ok_or_else(|| {
                    bad_metadata(format!(
                        "floor entry is missing from manifest for device {device} rank {rank}"
                    ))
                })
            })
            .collect::<Result<BTreeSet<_>, _>>()?;
        // An old floor can keep only its entry's pieces. Loading unrelated
        // entries would fail if retention has already reclaimed their pieces.
        let loaded = load_entries(
            &root,
            &pieced_keys_from_keystore(ks),
            &mut |id| {
                target
                    .get_object(&id, cloud::object_read_metrics::ObjectReadCaller::Browse)
                    .map_err(|e| format!("{e:?}"))
            },
            Selection::Subset(wanted),
        )
        .map_err(|e| bad_metadata(format!("could not load floor entries: {e}")))?;
        let mut by_name = loaded
            .entries
            .into_iter()
            .map(|entry| (entry.entry_id.clone(), entry))
            .collect::<BTreeMap<_, _>>();
        for floor in floors {
            let entry_id = &by_pseudonym[&floor.entry];
            let entry = by_name
                .remove(entry_id)
                .ok_or_else(|| bad_metadata("duplicate floor or missing loaded entry"))?;
            let (object_count, logical_bytes) = entry_size(&entry)?;
            entries.push(RetainedEntry {
                entry_id: entry.entry_id,
                device: floor.device.clone(),
                device_status: floor.device_status,
                rank: floor.rank,
                manifest_id: floor.manifest_id.clone(),
                captured_at_ms: entry.capture_stamp / 1_000,
                object_count,
                logical_bytes,
            });
        }
    }
    entries.sort_unstable_by(|a, b| (&a.device, &a.entry_id).cmp(&(&b.device, &b.entry_id)));
    Ok(entries)
}

fn entry_size(entry: &Entry) -> Result<(usize, u64), Refusal> {
    let mut ids = BTreeSet::new();
    let mut bytes = 0u64;
    for item in &entry.items {
        bytes = bytes
            .checked_add(item.raw_len)
            .ok_or_else(|| bad_metadata("entry byte count overflows"))?;
        ids.extend(item.data.iter().map(|data| match data {
            DataRef::Whole { obj } => obj.object_id,
            DataRef::Slice { slab, .. } => slab.object_id,
        }));
    }
    Ok((ids.len(), bytes))
}

pub(crate) fn prepare_release(state: &EngramState, params: &Value) -> Result<ReleasePlan, Refusal> {
    let request: ReleaseRequest = serde_json::from_value(params.clone()).map_err(invalid)?;
    if request.entries.is_empty() || request.entries.len() > LIFECYCLE_BATCH_MAX {
        return Err(invalid(format!(
            "entries must contain between 1 and {LIFECYCLE_BATCH_MAX} selectors"
        )));
    }
    let mut seen = BTreeSet::new();
    let is_id = |id: &str| hex_to_16(id).is_some_and(|bytes| hex16(&bytes) == id);
    for entry in &request.entries {
        if !is_id(&entry.device)
            || entry.manifest_id.as_deref().is_some_and(|id| !is_id(id))
            || entry.entry_id.is_empty()
            || entry.rank == 0
        {
            return Err(invalid(
                "each entry needs a lowercase 32-hex device, entryId, and positive rank; manifestId is optional and 32-hex, too",
            ));
        }
        if !seen.insert((&entry.device, &entry.entry_id)) {
            return Err(invalid("duplicate device and entryId selector"));
        }
    }
    let (target, ks) = connect(state, request.worker_url)?;
    let key = pseudonym_key(&ks)?;
    let mut approved = Vec::with_capacity(request.entries.len());
    let mut floors = Vec::with_capacity(request.entries.len());
    for entry in request.entries {
        let pseudonym = entry_pseudonym(&key, &entry.entry_id);
        let floor = target
            .entry_floor(&ks.account_id, &entry.device, &hex16(&pseudonym))
            .map_err(|error| floor_refusal(&error).unwrap_or_else(|| cloud_route_error(error)))?;
        let same_backup = entry
            .manifest_id
            .is_none_or(|manifest| manifest == floor.manifest_id);
        if floor.rank != entry.rank || !same_backup {
            return Err((
                "floor_rank_stale".into(),
                "the captured backup changed; list retained entries again".into(),
            ));
        }
        floors.push(EntryFloor {
            device: hex_to_16(&floor.device).ok_or_else(|| bad_metadata("invalid floor device"))?,
            entry: pseudonym,
            rank: floor.rank,
        });
        approved.push(floor);
    }
    let entries = describe_floors(&target, &ks, &approved)?;
    let logical_bytes = entries
        .iter()
        .try_fold(0u64, |sum, entry| sum.checked_add(entry.logical_bytes))
        .ok_or_else(|| bad_metadata("selected entry byte count overflows"))?;
    Ok(ReleasePlan {
        target,
        account: ks.account_id,
        signer: ks.device_pseudonym,
        approved,
        floors,
        entries,
        logical_bytes,
    })
}

impl ReleasePlan {
    pub(crate) fn apply(self, state: &EngramState) -> Result<Value, Refusal> {
        let _guard = RunGuard::acquire(state, RunKind::GarbageCollection)?;
        let kf = state
            .keystore
            .as_ref()
            .ok_or_else(|| ("no_storage".into(), "no keystore home".into()))?;
        signed_op_fresh_detailed(state, &self.target, kf, |target, current| {
            if current.account_id != self.account || current.device_pseudonym != self.signer {
                return Err(cloud::CloudError::Rejected(409, "floor_rank_stale".into()));
            }
            target.release_entry_floors(current, self.floors.clone(), &self.approved)
        })
        .map_err(|error| match error {
            SignedOperationError::Cloud(ref cloud_error) => {
                floor_refusal(cloud_error).unwrap_or_else(|| error.into_route_error())
            }
            _ => error.into_route_error(),
        })?;
        if let Some(store) = &state.store {
            let own = self
                .entries
                .iter()
                .filter(|entry| entry.device_status == DeviceStatus::This)
                .map(|entry| (entry.entry_id.as_str(), entry.rank));
            crate::last_copy::forget_released(store, own);
        }
        Ok(
            json!({"released": self.entries, "logicalBytes": self.logical_bytes, "sizeNote": SIZE_NOTE, "deletionNote": GRACE_NOTE}),
        )
    }
}
