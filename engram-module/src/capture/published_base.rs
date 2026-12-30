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
use std::collections::BTreeMap;

pub(crate) struct PublishedBase<'a> {
    kf: &'a keystore::KeystoreFile,
    ks: &'a keystore::Keystore,
    /// The newest uploaded backup; `None` if there is none to build on.
    pub(super) row: Option<&'a engram_store::GenerationRow>,
    cloud: &'a dyn Fn() -> Option<cloud::CloudTarget>,
    verifier: &'a VerifierCell,
    /// Read once per capture, which can ask for it several times.
    contents: OnceCell<Result<Contents, Unreadable>>,
    /// Set once the capture begins to read the data of the modules.
    pub(super) reads_sources: Cell<bool>,
}

/// What the staging journal of the uploaded backup said about its entries.
#[derive(Clone)]
pub(super) struct Contents {
    pub(super) journal: Journal,
    /// Entries of that backup which can't be taken over, and why.
    pub(super) unreadable: BTreeMap<String, String>,
}

/// Why that backup can't be read.
#[derive(Clone, Debug)]
pub(super) struct Unreadable {
    pub(super) reason: String,
    /// The cloud only gave no verdict, so the next try can work.
    pub(super) outage: bool,
}

impl From<String> for Unreadable {
    fn from(reason: String) -> Self {
        Self {
            reason,
            outage: false,
        }
    }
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
            contents: OnceCell::new(),
            reads_sources: Cell::new(false),
        }
    }

    /// The signed root of `row`: from its staging folder, or from the cloud if that
    /// copy is gone or damaged and `row` is the uploaded backup.
    pub(super) fn root(
        &self,
        row: &engram_store::GenerationRow,
    ) -> Result<AuthenticatedManifest, Unreadable> {
        let staged = self
            .kf
            .data_dir()
            .join("staging")
            .join(hex16(&row.pub_id))
            .join(hex16(&row.manifest_object_id));
        let problem = match std::fs::read(staged)
            .map_err(|error| format!("reading the local manifest: {error}"))
            .map_err(Unreadable::from)
            .and_then(|wire| self.authenticate(row, &wire, None))
        {
            Ok(root) => return Ok(root),
            Err(problem) => problem.reason,
        };
        if self.row.is_none() {
            return Err(problem.into());
        }
        let Some(target) = (self.cloud)() else {
            // As in `MapObjectReader::uploaded`: that says nothing about the backup.
            return Err(Unreadable {
                reason: format!("{problem}; the cloud can't be asked now"),
                outage: true,
            });
        };
        let wire = target
            .get_object(
                &row.manifest_object_id,
                cloud::object_read_metrics::ObjectReadCaller::Capture,
            )
            .map_err(|error| Unreadable {
                reason: format!("{problem}; reading the manifest from the cloud: {error:?}"),
                outage: error.is_outage(),
            })?
            .ok_or_else(|| format!("{problem}; the cloud has no such manifest"))?;
        self.authenticate(row, &wire, Some(&target))
    }

    fn authenticate(
        &self,
        row: &engram_store::GenerationRow,
        wire: &[u8],
        target: Option<&cloud::CloudTarget>,
    ) -> Result<AuthenticatedManifest, Unreadable> {
        verify_capture_base_root(
            row.manifest_object_id,
            &open_generation_manifest(row, self.ks, wire)?,
            &generation_commit_ref(row),
            self.ks,
            target,
            self.verifier,
        )
        .map_err(|(code, detail)| Unreadable {
            outage: code == engram_store::TRANSIENT_DEDUP_READ_CODE,
            reason: format!("verifying manifest [{code}]: {detail}"),
        })
    }

    /// What the staging journal of `row`, the uploaded backup, said about its
    /// entries, rebuilt from its signed contents list. No object counts as staged
    /// here, and each keeps the key epoch that its reference names.
    pub(super) fn contents(
        &self,
        row: &engram_store::GenerationRow,
    ) -> Result<Contents, Unreadable> {
        self.contents
            .get_or_init(|| self.read_contents(row))
            .clone()
    }

    fn read_contents(&self, row: &engram_store::GenerationRow) -> Result<Contents, Unreadable> {
        let reader = MapObjectReader {
            keystore: self.ks,
            staging_root: self.kf.data_dir().join("staging").into(),
            preferred_dir: None,
            cloud_factory: self.cloud,
            cloud: OnceCell::new(),
            used_cloud: Cell::new(false),
            outage: Cell::new(false),
            cloud_errors_unanswered: false,
        };
        let root = self.root(row)?;
        let piece_digests: BTreeMap<_, _> = root
            .piece_rows()
            .iter()
            .map(|piece| (piece.object_id, piece.wire_b3))
            .collect();
        let entries = engram_core::commit::load_entries(
            root,
            &pieced_keys_from_keystore(self.ks),
            |id| {
                // A damaged copy here says nothing about the one in the cloud.
                let staged = reader
                    .staged(&id)
                    .filter(|wire| piece_digests.get(&id) == Some(blake3::hash(wire).as_bytes()));
                match staged {
                    Some(wire) => Ok(Some(wire)),
                    None => reader.uploaded(&id, "index piece").map(Some),
                }
            },
            Selection::All,
        )
        .map_err(|error| Unreadable {
            reason: format!("loading entries: {error}"),
            outage: reader.outage.get(),
        })?
        .entries;
        let cache_key = self
            .ks
            .bmk_for_epoch(0)
            .ok_or_else(|| "the keystore holds no epoch-0 base key".to_string())?;
        let cache = page_map_cache(self.kf, self.ks, &cache_key);
        let mut contents = Contents {
            journal: Journal {
                module_id: "fleet".into(),
                complete: true,
                ..Default::default()
            },
            unreadable: BTreeMap::new(),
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
                .collect::<Result<Vec<_>, _>>();
            match items {
                Ok(items) => {
                    contents.journal.entries.insert(entry.entry_id, items);
                }
                Err(reason) if reader.outage.get() => {
                    return Err(Unreadable {
                        reason: format!("entry {}: {reason}", entry.entry_id),
                        outage: true,
                    });
                }
                Err(reason) => {
                    tracing::warn!(
                        entry_id = %entry.entry_id,
                        generation_ref = row.device_seq,
                        detail = %reason,
                        "the copy of an entry in the previous backup can't be taken over, because \
                        its list of objects could not be read"
                    );
                    contents.unreadable.insert(entry.entry_id, reason);
                }
            }
        }
        tracing::info!(
            generation_ref = row.device_seq,
            "the local record of the previous backup is missing or damaged; its contents were \
            read from the cloud"
        );
        Ok(contents)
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
