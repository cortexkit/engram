use std::collections::BTreeMap;

use engram_core::{
    cloud::v3::{publish_wire::Source, session::Hex},
    commit::{load_entries_batched, ManifestResolveError, ObjRef, PieceLoadOptions, Selection},
    dedup::DedupMap,
};

use crate::{
    cloud::{object_read_metrics::ObjectReadCaller, CloudTarget},
    keystore::Keystore,
    restore_runtime::confirmed::reuse::{self, ReadError, RestoreReuse, SavedSource},
    store_error, EngramState,
};

use super::{head_page_map_tips, pieced_keys_from_keystore, HeadMapTips, PublishedHeadMaps};

pub(super) const RECAPTURE: &str = "restored_page_map_unusable";
const NETWORK_WAIT: &str =
    "The first backup after the restore waits until this computer may upload again.";
pub(crate) const METERED_WAIT: &str = "The first backup after the restore waits because this network is metered. Connect to another network, or turn on Upload on metered networks.";

pub(super) fn stage_only(params: &serde_json::Value) -> bool {
    params["captureOnly"] == true || params["stageOnly"] == true
}

pub(super) fn waiting() -> (String, String) {
    (
        engram_store::TRANSIENT_DEDUP_READ_CODE.into(),
        NETWORK_WAIT.into(),
    )
}

pub(in crate::capture) struct RestoredBase {
    pub note: RestoreReuse,
    pub manifest_id: [u8; 16],
    pub map: DedupMap,
    pub tips: HeadMapTips,
    pub pieces: BTreeMap<[u8; 32], ObjRef>,
}

impl RestoredBase {
    pub(super) fn read(
        state: &EngramState,
        ks: &Keystore,
        store: &engram_store::EngramStore,
        cloud: impl FnOnce() -> Option<CloudTarget>,
    ) -> Result<Option<Self>, (String, String)> {
        let Some(note) = reuse::read(state)? else {
            return Ok(None);
        };
        if !note.belongs_to(ks) || store.has_published_full_backup().map_err(store_error)? {
            reuse::forget(state, Some(&note))?;
            return Ok(None);
        }
        super::run::note_capture_phase(store, "rebuilding_dedup_map");
        let target = cloud().ok_or_else(unanswered)?;
        match Self::load(&target, ks, &note) {
            Ok(base) => Ok(Some(base)),
            Err(ReadError::Unanswered) => Err(unanswered()),
            Err(ReadError::Missing | ReadError::Damaged) => {
                reuse::forget(state, Some(&note))?;
                Ok(None)
            }
        }
    }

    fn load(target: &CloudTarget, ks: &Keystore, note: &RestoreReuse) -> Result<Self, ReadError> {
        let root = note.root(target, ks)?;
        let manifest_id = crate::hex_to_16(&note.manifest_id).ok_or(ReadError::Damaged)?;
        let pieces = root
            .piece_rows()
            .iter()
            .map(|row| (row.digest, row.clone()))
            .collect();
        let entries = load_entries_batched(
            root,
            &pieced_keys_from_keystore(ks),
            |ids| {
                ids.iter()
                    .map(|id| {
                        target
                            .get_object(id, ObjectReadCaller::Capture)
                            .map_err(|_| {
                                ManifestResolveError::PieceFetchFailed(
                                    "the cloud did not answer an index read".into(),
                                )
                            })
                    })
                    .collect()
            },
            Selection::All,
            PieceLoadOptions {
                width: 1,
                keep_piece_wires: false,
            },
        )
        .map_err(|error| match error {
            ManifestResolveError::PieceFetchFailed(_) => ReadError::Unanswered,
            ManifestResolveError::PieceMissing(_) => ReadError::Missing,
            _ => ReadError::Damaged,
        })?
        .entries;
        let mut map = DedupMap::default();
        map.warm_from_entries(&entries);
        map.warm_filetree_members(&entries);
        Ok(Self {
            note: note.clone(),
            manifest_id,
            map,
            tips: head_page_map_tips(&entries),
            pieces,
        })
    }

    pub(super) fn publication_sources(
        &self,
        own_device: [u8; 16],
        own_head: Option<&engram_store::PublicationHead>,
    ) -> Result<Vec<u8>, (String, String)> {
        let restored = self.note.source().expect("verified restore source");
        let mut sources: Vec<_> = own_head
            .into_iter()
            .map(|head| Source {
                device: Hex(own_device),
                rank: head.device_seq,
            })
            .filter(|source| source != &restored)
            .map(|source| SavedSource {
                source,
                restored: None,
            })
            .collect();
        sources.push(SavedSource {
            source: restored,
            restored: Some(self.note.clone()),
        });
        serde_json::to_vec(&sources).map_err(|error| ("capture_failed".into(), error.to_string()))
    }
}

fn unanswered() -> (String, String) {
    (
        engram_store::TRANSIENT_DEDUP_READ_CODE.into(),
        "Cloud storage did not answer while reading the backup restored here.".into(),
    )
}

pub(super) fn page_map_failure(
    state: &EngramState,
    base: &RestoredBase,
    maps: Option<&PublishedHeadMaps<'_>>,
    failure: (String, String),
) -> (String, String) {
    let Some(maps) = maps.filter(|maps| maps.map_read_failed) else {
        return failure;
    };
    if maps.reader.outage.get() {
        return unanswered();
    }
    match reuse::forget(state, Some(&base.note)) {
        Ok(()) => (RECAPTURE.into(), failure.1),
        Err(error) => error,
    }
}
