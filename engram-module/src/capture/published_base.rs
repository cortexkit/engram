//! The uploaded backup that a capture builds on, read from the cloud if its
//! local record is gone.
//!
//! What a capture takes over from that backup normally comes from the journal in
//! its staging folder. An older program that is put back for a while deletes the
//! folder, because its database doesn't know the backup. The backup itself is
//! complete in the cloud, and its signed contents list names every object that the
//! journal named, except the inner parts of a database, which the database's page
//! map lists.

use crate::*;
use engram_core::commit::{AuthenticatedManifest, DataRef, Item, ItemKind, ObjRef, Selection};
use engram_core::envelope::ObjectType;
use engram_core::staging::{ChunkRef, Journal, StagedItem, StagedSlice};
use std::cell::{Cell, OnceCell};

pub(crate) struct PublishedBase<'a> {
    kf: &'a keystore::KeystoreFile,
    ks: &'a keystore::Keystore,
    /// The newest uploaded backup; `None` if there is none to build on.
    pub(super) row: Option<&'a engram_store::GenerationRow>,
    cloud: &'a dyn Fn() -> Option<cloud::CloudTarget>,
    verifier: &'a VerifierCell,
    /// Read once per capture, which can ask for it several times.
    journal: OnceCell<Result<Journal, String>>,
}

impl<'a> PublishedBase<'a> {
    pub(super) fn new(
        kf: &'a keystore::KeystoreFile,
        ks: &'a keystore::Keystore,
        row: Option<&'a engram_store::GenerationRow>,
        cloud: &'a dyn Fn() -> Option<cloud::CloudTarget>,
        verifier: &'a VerifierCell,
    ) -> Self {
        Self {
            kf,
            ks,
            row,
            cloud,
            verifier,
            journal: OnceCell::new(),
        }
    }

    /// The signed root of `row`: from its staging folder, or from the cloud if that
    /// copy is gone or damaged and `row` is the uploaded backup.
    pub(super) fn root(
        &self,
        row: &engram_store::GenerationRow,
    ) -> Result<AuthenticatedManifest, String> {
        let staged = self
            .kf
            .data_dir()
            .join("staging")
            .join(hex16(&row.pub_id))
            .join(hex16(&row.manifest_object_id));
        let problem = match std::fs::read(staged)
            .map_err(|error| format!("reading the local manifest: {error}"))
            .and_then(|wire| self.authenticate(row, &wire, None))
        {
            Ok(root) => return Ok(root),
            Err(problem) => problem,
        };
        let Some(target) = self.row.and_then(|_| (self.cloud)()) else {
            return Err(problem);
        };
        let wire = target
            .get_object(
                &row.manifest_object_id,
                cloud::object_read_metrics::ObjectReadCaller::Capture,
            )
            .map_err(|error| format!("{problem}; reading the manifest from the cloud: {error:?}"))?
            .ok_or_else(|| format!("{problem}; the cloud has no such manifest"))?;
        self.authenticate(row, &wire, Some(&target))
    }

    fn authenticate(
        &self,
        row: &engram_store::GenerationRow,
        wire: &[u8],
        target: Option<&cloud::CloudTarget>,
    ) -> Result<AuthenticatedManifest, String> {
        verify_capture_base_root(
            row.manifest_object_id,
            &open_generation_manifest(row, self.ks, wire)?,
            &generation_commit_ref(row),
            self.ks,
            target,
            self.verifier,
        )
        .map_err(|(code, detail)| format!("verifying manifest [{code}]: {detail}"))
    }

    /// What the staging journal of `row`, the uploaded backup, said about its
    /// entries, rebuilt from its signed contents list. No object counts as staged
    /// here, and each keeps the key epoch that its reference names.
    pub(super) fn journal(&self, row: &engram_store::GenerationRow) -> Result<Journal, String> {
        self.journal.get_or_init(|| self.read_journal(row)).clone()
    }

    fn read_journal(&self, row: &engram_store::GenerationRow) -> Result<Journal, String> {
        let reader = MapObjectReader {
            keystore: self.ks,
            staging_root: self.kf.data_dir().join("staging").into(),
            preferred_dir: None,
            cloud_factory: self.cloud,
            cloud: OnceCell::new(),
            used_cloud: Cell::new(false),
        };
        let entries = engram_core::commit::load_entries(
            self.root(row)?,
            &pieced_keys_from_keystore(self.ks),
            |id| reader.wire(&id, "index piece").map(Some),
            Selection::All,
        )
        .map_err(|error| format!("loading entries: {error}"))?
        .entries;
        let cache_key = self
            .ks
            .bmk_for_epoch(0)
            .ok_or("the keystore holds no epoch-0 base key")?;
        let cache = page_map_cache(self.kf, self.ks, &cache_key);
        let mut journal = Journal {
            module_id: "fleet".into(),
            complete: true,
            ..Default::default()
        };
        for entry in entries {
            let items = entry
                .items
                .into_iter()
                .map(|item| {
                    staged_item(item, |tip| {
                        let known = cache.load_any(&entry.entry_id).map(|(_, map)| map);
                        inner_objects(tip, &reader, known)
                    })
                })
                .collect::<Result<Vec<_>, _>>()
                .map_err(|error| format!("entry {}: {error}", entry.entry_id))?;
            journal.entries.insert(entry.entry_id, items);
        }
        tracing::info!(
            generation_ref = row.device_seq,
            "the local record of the previous backup is missing or damaged; its contents were \
            read from the cloud"
        );
        Ok(journal)
    }
}

fn staged_item(
    item: Item,
    inner_objects: impl FnOnce(&ObjRef) -> Result<Vec<ChunkRef>, String>,
) -> Result<StagedItem, String> {
    let is_db = match item.kind {
        ItemKind::File => false,
        ItemKind::Db => true,
        // No capture writes these, so a journal has no form for them.
        kind => return Err(format!("items of kind {kind:?} can't be taken over")),
    };
    let closure_only = match item.data.as_slice() {
        [DataRef::Whole { obj }] if is_db => inner_objects(obj)?,
        _ => Vec::new(),
    };
    let whole = if is_db {
        ObjectType::PageMap
    } else {
        ObjectType::Chunk
    };
    let chunks = item
        .data
        .iter()
        .map(|data| match data {
            DataRef::Whole { obj } => uploaded_object(obj, whole, None),
            DataRef::Slice { slab, offset, len } => uploaded_object(
                slab,
                ObjectType::Slab,
                Some(StagedSlice {
                    offset: *offset,
                    len: *len,
                }),
            ),
        })
        .collect();
    Ok(StagedItem {
        path: item.path,
        mode: item.mode,
        raw_len: item.raw_len,
        digest: item.digest,
        is_db,
        chunks,
        closure_only,
    })
}

/// The objects of a database that the contents list doesn't name: the other parts
/// of its page map, and the slabs that hold its pages.
fn inner_objects(
    tip: &ObjRef,
    reader: &MapObjectReader<'_>,
    known: Option<engram_core::capture_db::MaterializedPageMap>,
) -> Result<Vec<ChunkRef>, String> {
    let map = engram_core::capture_db::materialize_page_map_onto(
        tip,
        &|object| reader.fetch_map(object),
        known,
    )
    .map_err(|error| error.to_string())?;
    let slabs = map
        .rows
        .values()
        .filter_map(|row| row.slab.as_deref())
        .map(|slab| (slab.object_id, slab))
        .collect::<std::collections::BTreeMap<_, _>>();
    Ok(map
        .map_objects
        .iter()
        .filter(|object| object.object_id != tip.object_id)
        .map(|object| uploaded_object(object, ObjectType::PageMap, None))
        .chain(
            slabs
                .values()
                .map(|slab| uploaded_object(&slab.to_obj_ref(), ObjectType::Slab, None)),
        )
        .collect())
}

fn uploaded_object(
    object: &ObjRef,
    object_type: ObjectType,
    slice: Option<StagedSlice>,
) -> ChunkRef {
    ChunkRef {
        object_type,
        object_id: object.object_id,
        digest: object.digest,
        raw_len: object.raw_len,
        encoding_id: object.encoding_id,
        key_epoch: object.key_epoch,
        slice,
        wire_len: Some(object.wire_len),
        wire_b3: Some(object.wire_b3),
        staged_locally: false,
    }
}
