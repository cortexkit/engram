use super::{
    check_object_bytes, data_piece_range, data_ref_parts, hex_id, ChunkSource, RestoreError,
};
#[cfg(feature = "capture-db")]
use super::{page_db::fetch_page_map_attributed, page_map_row, page_map_tip};
use crate::{
    commit::{Entry, ObjRef},
    envelope::ObjectType,
};
use std::collections::BTreeMap;
use std::collections::BTreeSet;

#[path = "verification/reassembly.rs"]
mod reassembly;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjectReadSource {
    Local,
    Cloud,
}

impl ObjectReadSource {
    pub fn code(self) -> &'static str {
        match self {
            Self::Local => "local_read_error",
            Self::Cloud => "cloud_read_error",
        }
    }
}

/// A read that could not establish absence or validate any object bytes.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{detail}")]
pub struct ObjectReadError {
    pub from: ObjectReadSource,
    pub object_id: [u8; 16],
    pub detail: String,
}

/// One object a verification pass fetches and checks on its own.
#[derive(Debug, Clone)]
pub enum VerifyObject {
    /// A chunk, filetree pack or legacy slab that item bytes are read from
    /// directly, with every byte range the entry's items take from it.
    /// `item_path` is the first item's; each range names its own.
    Data {
        item_path: String,
        object: ObjRef,
        object_type: ObjectType,
        ranges: Vec<VerifyRange>,
    },
    /// A page-db slab and the page-map rows whose pages it holds.
    #[cfg(feature = "capture-db")]
    PageSlab {
        item_path: String,
        slab: std::sync::Arc<crate::capture_db::SlabRef>,
        page_bytes: u32,
        rows: Vec<crate::capture_db::PageMapRow>,
    },
}

impl VerifyObject {
    pub fn object_id(&self) -> [u8; 16] {
        match self {
            Self::Data { object, .. } => object.object_id,
            #[cfg(feature = "capture-db")]
            Self::PageSlab { slab, .. } => slab.object_id,
        }
    }

    pub fn item_path(&self) -> &str {
        match self {
            Self::Data { item_path, .. } => item_path,
            #[cfg(feature = "capture-db")]
            Self::PageSlab { item_path, .. } => item_path,
        }
    }
}

/// One byte range an item takes from a planned object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyRange {
    pub item_path: String,
    pub offset: u64,
    /// `None` means the rest of the object.
    pub length: Option<u64>,
    /// The item's digest and length, present only when this range is the
    /// item's only data and covers all of it. Then the range's bytes must hash
    /// to the item's digest: that is what proves a pack member's range is the
    /// file, since the pack's own digest covers every member at once. The
    /// range of a multi-reference item is only part of the item, so its bytes
    /// have no digest of their own to compare.
    pub item: Option<([u8; 32], u64)>,
}

/// A problem found while verifying one manifest entry: the item, the object
/// that could not be verified, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyFailure {
    pub item_path: String,
    pub object_id: [u8; 16],
    pub problem: String,
    pub read_source: Option<ObjectReadSource>,
}

impl VerifyFailure {
    fn new(item_path: &str, object_id: [u8; 16], problem: impl Into<String>) -> Self {
        Self {
            item_path: item_path.to_owned(),
            object_id,
            problem: problem.into(),
            read_source: None,
        }
    }

    fn from_restore(item_path: &str, object_id: [u8; 16], error: &RestoreError) -> Self {
        match error {
            RestoreError::ObjectReadUnavailable(error) => Self::read_error(item_path, error),
            _ => Self::new(item_path, object_id, describe_verify_error(error)),
        }
    }

    pub fn read_error(item_path: &str, error: &ObjectReadError) -> Self {
        Self {
            item_path: item_path.to_owned(),
            object_id: error.object_id,
            problem: error.detail.clone(),
            read_source: Some(error.from),
        }
    }
}

/// What verifying one manifest entry takes, once the page maps it names have
/// been fetched and checked.
#[derive(Debug, Default)]
pub struct EntryVerifyPlan {
    /// Every distinct object the entry's bytes are read from, in manifest
    /// order (page-db slabs in the order of the first page each holds).
    pub objects: Vec<VerifyObject>,
    /// Page-map objects (tips, predecessors and row chunks) fetched and
    /// checked while planning. A page map is always read in full: its rows
    /// are what name the slabs, so no slab can be checked without it.
    pub map_objects_checked: u64,
    /// Problems found while planning, such as a page map that did not
    /// materialize.
    pub failures: Vec<VerifyFailure>,
}

/// Plan the verification of one manifest entry by reading its data
/// references the same way restore does. A page-db item's single whole
/// reference is its page-map tip ([`page_map_tip`]); the map is fetched and
/// materialized here, and each slab it names becomes one object to check
/// against the page digests the map records for it. Every other reference is
/// a chunk or slab slice, checked against its own digest and ranges.
pub fn plan_entry_verification(entry: &Entry, source: &dyn ChunkSource) -> EntryVerifyPlan {
    let mut plan = EntryVerifyPlan::default();
    let mut data_positions: BTreeMap<[u8; 16], usize> = BTreeMap::new();
    for item in &entry.items {
        #[cfg(feature = "capture-db")]
        if let Some(tip) = page_map_tip(item) {
            plan_page_db_item(&mut plan, &item.path, tip, source);
            continue;
        }
        for data in &item.data {
            let (object, object_type, offset, length) = data_ref_parts(data);
            let covers_item = item.data.len() == 1
                && length.unwrap_or(object.raw_len.saturating_sub(offset)) == item.raw_len;
            let range = VerifyRange {
                item_path: item.path.clone(),
                offset,
                length,
                item: covers_item.then_some((item.digest, item.raw_len)),
            };
            match data_positions.get(&object.object_id) {
                Some(&position) => {
                    if let VerifyObject::Data {
                        object: first,
                        object_type: first_type,
                        ranges,
                        ..
                    } = &mut plan.objects[position]
                    {
                        if first != object || first_type != &object_type {
                            plan.failures.push(VerifyFailure::new(
                                &item.path,
                                object.object_id,
                                "conflicting authenticated references for one object id",
                            ));
                            continue;
                        }
                        ranges.push(range);
                    }
                }
                None => {
                    data_positions.insert(object.object_id, plan.objects.len());
                    plan.objects.push(VerifyObject::Data {
                        item_path: item.path.clone(),
                        object: object.clone(),
                        object_type,
                        ranges: vec![range],
                    });
                }
            }
        }
    }
    plan
}

/// Full verification also checks that each multi-reference item reassembles.
/// The object plan groups ranges by object across an entry, which does not
/// preserve an individual item's order if it reuses objects. Re-read those
/// items in manifest order through a bounded window instead of buffering
/// all their plaintext. Objects already reported bad cannot prove reassembly.
pub fn verify_multi_reference_items(
    entry: &Entry,
    source: &dyn ChunkSource,
    failed_objects: &BTreeSet<[u8; 16]>,
) -> Vec<VerifyFailure> {
    verify_multi_reference_items_except(entry, source, failed_objects, |_| false)
}

fn verify_multi_reference_items_except(
    entry: &Entry,
    source: &dyn ChunkSource,
    failed_objects: &BTreeSet<[u8; 16]>,
    already_assembled: impl Fn(&str) -> bool,
) -> Vec<VerifyFailure> {
    entry
        .items
        .iter()
        .filter(|item| {
            item.data.len() > 1
                && !already_assembled(&item.path)
                && item.data.iter().all(|data| {
                    let (object, _, _, _) = data_ref_parts(data);
                    !failed_objects.contains(&object.object_id)
                })
        })
        .filter_map(|item| verify_reassembled_item(item, source).err())
        .collect()
}

fn verify_reassembled_item(
    item: &crate::commit::Item,
    source: &dyn ChunkSource,
) -> Result<(), VerifyFailure> {
    let refs = item.data.iter().map(data_ref_parts);
    let mut reads = super::ReadAhead::new(
        source,
        refs.clone()
            .map(|(object, kind, _, _)| Some((object.clone(), kind))),
    );
    let cache = super::SlabCache::default();
    let mut hasher = blake3::Hasher::new();
    let mut len = 0u64;
    let failure = |object_id, problem: &str| VerifyFailure::new(&item.path, object_id, problem);
    for (object, kind, offset, length) in refs {
        let bytes = reads
            .next_verified(source, &cache, object, kind)
            .and_then(|bytes| match bytes {
                Some(bytes) => Ok(bytes),
                None => super::fetch_verified_object(source, object, kind).map(std::rc::Rc::new),
            })
            .map_err(|error| VerifyFailure::from_restore(&item.path, object.object_id, &error))?;
        let range = data_piece_range(&bytes, offset, length, &item.path)
            .map_err(|error| VerifyFailure::from_restore(&item.path, object.object_id, &error))?;
        len = len
            .checked_add(range.len() as u64)
            .ok_or_else(|| failure(object.object_id, "reassembled item length overflows"))?;
        hasher.update(range);
    }
    if len != item.raw_len || *hasher.finalize().as_bytes() != item.digest {
        return Err(failure(
            data_ref_parts(&item.data[0]).0.object_id,
            "reassembled item does not match its manifest length or digest",
        ));
    }
    Ok(())
}

#[cfg(feature = "capture-db")]
fn plan_page_db_item(
    plan: &mut EntryVerifyPlan,
    item_path: &str,
    tip: &ObjRef,
    source: &dyn ChunkSource,
) {
    let map = match fetch_page_map_attributed(source, tip) {
        Ok(map) => map,
        Err((error, object_id)) => {
            let mut failure = VerifyFailure::from_restore(item_path, object_id, &error);
            if failure.read_source.is_none() {
                failure.problem = format!("page map did not materialize: {}", failure.problem);
            }
            plan.failures.push(failure);
            return;
        }
    };
    plan.map_objects_checked += map.map_object_count;
    let mut slab_positions: BTreeMap<[u8; 16], usize> = BTreeMap::new();
    for idx in 0..map.header.page_count {
        let (row, slab) = match page_map_row(&map, idx) {
            Ok(found) => found,
            Err(error) => {
                plan.failures.push(VerifyFailure::from_restore(
                    item_path,
                    tip.object_id,
                    &error,
                ));
                return;
            }
        };
        match slab_positions.get(&slab.object_id) {
            Some(&position) => {
                if let VerifyObject::PageSlab { rows, .. } = &mut plan.objects[position] {
                    rows.push(row.clone());
                }
            }
            None => {
                slab_positions.insert(slab.object_id, plan.objects.len());
                plan.objects.push(VerifyObject::PageSlab {
                    item_path: item_path.to_owned(),
                    slab: std::sync::Arc::clone(slab),
                    page_bytes: map.header.page_bytes,
                    rows: vec![row.clone()],
                });
            }
        }
    }
}

/// Fetch one planned object and check it: its length and digest against its
/// reference, then every byte range or page the entry takes from it. A range
/// that is all of an item is also hashed and compared with the item's digest.
/// The failure names the item whose range failed; a failure of the object as
/// a whole names the first item that reads it.
pub fn verify_object(source: &dyn ChunkSource, object: &VerifyObject) -> Result<(), VerifyFailure> {
    let (reference, kind) = verify_request(object);
    verify_fetched_object(object, source.fetch(&reference, kind), &mut |_, _| {})
}

/// Check a bounded group of independent objects, returning one result per
/// object in the order the objects were given.
pub fn verify_objects(
    source: &dyn ChunkSource,
    objects: &[&VerifyObject],
) -> Vec<Result<(), VerifyFailure>> {
    verify_objects_with_ranges(source, objects, &mut |_, _| {})
}

fn verify_objects_with_ranges(
    source: &dyn ChunkSource,
    objects: &[&VerifyObject],
    verified_range: &mut dyn FnMut(&VerifyRange, &[u8]),
) -> Vec<Result<(), VerifyFailure>> {
    if objects.len() <= 1 {
        return objects
            .iter()
            .map(|object| {
                let (reference, kind) = verify_request(object);
                verify_fetched_object(object, source.fetch(&reference, kind), verified_range)
            })
            .collect();
    }
    let requests: Vec<_> = objects
        .iter()
        .map(|object| verify_request(object))
        .collect();
    let results = source.fetch_batch(&requests);
    assert_eq!(objects.len(), results.len(), "one result per fetch request");
    objects
        .iter()
        .zip(results)
        .map(|(object, result)| verify_fetched_object(object, result, verified_range))
        .collect()
}

fn verify_request(object: &VerifyObject) -> (ObjRef, ObjectType) {
    match object {
        VerifyObject::Data {
            object,
            object_type,
            ..
        } => (object.clone(), *object_type),
        #[cfg(feature = "capture-db")]
        VerifyObject::PageSlab { slab, .. } => (slab.to_obj_ref(), ObjectType::Slab),
    }
}

fn verify_fetched_object(
    object: &VerifyObject,
    fetched: Result<Vec<u8>, RestoreError>,
    verified_range: &mut dyn FnMut(&VerifyRange, &[u8]),
) -> Result<(), VerifyFailure> {
    let failure = |item_path: &str, problem: String| {
        VerifyFailure::new(item_path, object.object_id(), problem)
    };
    match object {
        VerifyObject::Data {
            item_path,
            object,
            ranges,
            ..
        } => {
            let bytes = fetched
                .and_then(|bytes| check_object_bytes(object, bytes))
                .map_err(|error| {
                    VerifyFailure::from_restore(item_path, object.object_id, &error)
                })?;
            for range in ranges {
                let piece = data_piece_range(&bytes, range.offset, range.length, &range.item_path)
                    .map_err(|error| failure(&range.item_path, describe_verify_error(&error)))?;
                if let Some((digest, raw_len)) = range.item {
                    if piece.len() as u64 != raw_len || *blake3::hash(piece).as_bytes() != digest {
                        return Err(failure(
                            &range.item_path,
                            format!(
                                "{}: its range of object {} does not match the item's digest",
                                range.item_path,
                                hex_id(&object.object_id)
                            ),
                        ));
                    }
                }
                verified_range(range, piece);
            }
            Ok(())
        }
        #[cfg(feature = "capture-db")]
        VerifyObject::PageSlab {
            item_path,
            slab,
            page_bytes,
            rows,
        } => {
            let bytes = fetched
                .and_then(|bytes| check_object_bytes(&slab.to_obj_ref(), bytes))
                .map_err(|error| VerifyFailure::from_restore(item_path, slab.object_id, &error))?;
            // Rows that share a slot (every zeroed page of a database may name
            // one) need that slot hashed once: a slot already found to hold a
            // row's digest is not hashed again for the next row naming it.
            let mut verified: BTreeMap<u16, [u8; 32]> = BTreeMap::new();
            for row in rows {
                if verified.get(&row.offset) == Some(&row.page_digest) {
                    continue;
                }
                crate::capture_db::verify_page_row(*page_bytes as usize, &bytes, row)
                    .map_err(|error| failure(item_path, error.to_string()))?;
                verified.insert(row.offset, row.page_digest);
            }
            Ok(())
        }
    }
}

/// A verification failure in words an operator can act on.
pub fn describe_verify_error(error: &RestoreError) -> String {
    match error {
        RestoreError::ObjectCorrupt(_) => {
            "object could not be read or failed authenticated decryption".into()
        }
        RestoreError::KeyUnavailable(epoch) => format!("no key is held for key epoch {epoch}"),
        RestoreError::ObjectReadUnavailable(error) => error.to_string(),
        RestoreError::ValidationFailed(detail) => detail.clone(),
        RestoreError::Io(error) => error.to_string(),
        #[cfg(feature = "capture-db")]
        RestoreError::PageMap(error) => error.to_string(),
        other => format!("{other:?}"),
    }
}
