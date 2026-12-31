use super::{
    check_database, check_object_bytes, fetch_verified_object, read_ahead::ReadAhead,
    restore_bytes, set_item_mode, set_private_dir, set_private_file, ChunkSource, DatabaseFinding,
    PreparedNode, RestoreCheckProgress, RestoreError, SlabCache,
};
use crate::{
    capture_db::{
        materialize_page_map_with_reader, verify_page_row, MaterializedPageMap, PageMapError,
        PageMapReader, PageMapRow, SlabRef,
    },
    commit::ObjRef,
    envelope::ObjectType,
};
use std::{
    cell::Cell,
    collections::{BTreeMap, HashMap},
    io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write},
    path::Path,
    rc::Rc,
};

/// Fetch a page-db map from its tip and materialize it. Materializing walks
/// the tip's `prev` chain and every row chunk, checking each object's
/// identity against the reference that names it.
pub fn fetch_page_map(
    source: &dyn ChunkSource,
    tip_ref: &ObjRef,
) -> Result<MaterializedPageMap, RestoreError> {
    fetch_page_map_attributed(source, tip_ref).map_err(|(error, _)| error)
}

/// Also report the reference that failed: the tip named in the manifest can
/// depend on earlier maps or on separate objects that hold its rows.
pub(super) fn fetch_page_map_attributed(
    source: &dyn ChunkSource,
    tip_ref: &ObjRef,
) -> Result<MaterializedPageMap, (RestoreError, [u8; 16])> {
    let reader = RestoreMapReader {
        source,
        missing_epoch: Cell::new(None),
        failed_object: Cell::new(None),
        cache: SlabCache::default(),
    };
    materialize_page_map_with_reader(tip_ref, &reader, None).map_err(|error| {
        let object_id = reader.failed_object.get().unwrap_or(tip_ref.object_id);
        if let PageMapError::ReadUnavailable(error) = error {
            return (RestoreError::ObjectReadUnavailable(error), object_id);
        }
        let error = reader
            .missing_epoch
            .get()
            .map_or(RestoreError::PageMap(error), RestoreError::KeyUnavailable);
        (error, object_id)
    })
}

struct RestoreMapReader<'a> {
    source: &'a dyn ChunkSource,
    missing_epoch: Cell<Option<u32>>,
    failed_object: Cell<Option<[u8; 16]>>,
    cache: SlabCache,
}

impl RestoreMapReader<'_> {
    fn map_fetch_error(&self, object_id: [u8; 16], error: RestoreError) -> PageMapError {
        self.failed_object.set(Some(object_id));
        if let RestoreError::ObjectReadUnavailable(error) = error {
            return PageMapError::ReadUnavailable(error);
        }
        if let RestoreError::KeyUnavailable(epoch) = error {
            self.missing_epoch.set(Some(epoch));
        }
        PageMapError::ChainBroken(format!("fetch map object: {error:?}"))
    }
}

impl PageMapReader for RestoreMapReader<'_> {
    fn fetch(&self, object: &ObjRef) -> Result<Vec<u8>, PageMapError> {
        fetch_verified_object(self.source, object, ObjectType::PageMap)
            .map_err(|error| self.map_fetch_error(object.object_id, error))
    }

    fn chunks<'a>(
        &'a self,
        siblings: &'a [ObjRef],
    ) -> impl Iterator<Item = Result<Rc<Vec<u8>>, PageMapError>> + 'a {
        // Each active parent holds at most one window while its children are
        // visited in order. Tree depth is capped, and there is no chain-wide
        // queue of fetched plaintext.
        let plan = siblings
            .iter()
            .map(|child| Some((child.clone(), ObjectType::PageMap)));
        let mut ahead = ReadAhead::new(self.source, plan);
        siblings.iter().map(move |child| {
            match ahead.next_verified(self.source, &self.cache, child, ObjectType::PageMap) {
                Ok(Some(bytes)) => Ok(bytes),
                Ok(None) => self.fetch(child).map(Rc::new),
                Err(error) => Err(self.map_fetch_error(child.object_id, error)),
            }
        })
    }
}

struct SlabWrites<'a> {
    slab: &'a SlabRef,
    rows: Vec<&'a PageMapRow>,
}

// Keep first-page order for the groups, and page order within each group. A
// base image still writes mostly sequentially; a patched image visits each
// slab just once even when the database's page order interleaves its slabs.
fn slab_writes(map: &MaterializedPageMap) -> Result<Vec<SlabWrites<'_>>, RestoreError> {
    let mut positions = HashMap::new();
    let mut slabs: Vec<SlabWrites<'_>> = Vec::new();
    for row in map.rows.values() {
        let slab = row.slab.as_deref().ok_or_else(|| {
            PageMapError::Incomplete(format!("tombstone at page {} in final map", row.page_index))
        })?;
        let position = *positions.entry(slab.object_id).or_insert_with(|| {
            let position = slabs.len();
            slabs.push(SlabWrites {
                slab,
                rows: Vec::new(),
            });
            position
        });
        let group = &mut slabs[position];
        // References across different maps on the chain might share an id.
        // Never reuse plaintext authenticated against a different reference.
        if !std::ptr::eq(group.slab, slab) && group.slab != slab {
            return Err(RestoreError::ObjectCorrupt(slab.object_id));
        }
        group.rows.push(row);
    }
    Ok(slabs)
}

pub(super) fn restore_page_db_with_mode(
    source: &dyn ChunkSource,
    tip_ref: &ObjRef,
    dest: &Path,
    mode: Option<u16>,
    progress: Option<&RestoreCheckProgress>,
) -> Result<(PreparedNode, Option<DatabaseFinding>), RestoreError> {
    let map = fetch_page_map(source, tip_ref)?;
    let page_bytes = map.header.page_bytes as usize;
    let file_bytes = u64::from(map.header.page_count) * page_bytes as u64;
    let slabs = slab_writes(&map)?;

    if let Some(parent) = dest.parent() {
        crate::private_fs::create_dir_all(parent)?;
        set_private_dir(parent)?;
    }
    let file = crate::private_fs::open_options()
        .create(true)
        .truncate(true)
        .read(true)
        .open(dest)?;
    let mut file = BufWriter::with_capacity(1024 * 1024, file);
    let result = (|| {
        set_private_file(dest)?;
        file.get_ref().set_len(file_bytes)?;
        let mut cursor = 0;
        let requests: Vec<_> = slabs
            .iter()
            .map(|slab| (slab.slab.to_obj_ref(), ObjectType::Slab))
            .collect();
        source.fetch_for_writer(&requests, &mut |index, fetched| {
            let slab = &slabs[index];
            let (object, _) = &requests[index];
            let bytes = restore_bytes(
                object,
                fetched.and_then(|bytes| check_object_bytes(object, bytes)),
            )?;
            let mut checked = BTreeMap::new();
            for row in &slab.rows {
                let page = verified_page(&bytes, page_bytes, row, &mut checked)?;
                let offset = u64::from(row.page_index) * page_bytes as u64;
                if cursor != offset {
                    file.seek(SeekFrom::Start(offset))?;
                }
                file.write_all(page)?;
                cursor = offset + page_bytes as u64;
            }
            Ok(())
        })?;

        // Slabs can be written out of page order. Hash the assembled bytes
        // in SQLite order, rechecking the page digests so a bad write cannot
        // establish the digest used to validate the install.
        file.flush()?;
        let raw = file.get_mut();
        raw.rewind()?;
        let mut hasher = blake3::Hasher::new();
        let mut reader = BufReader::with_capacity(1024 * 1024, &mut *raw);
        let mut page = vec![0; page_bytes];
        for row in map.rows.values() {
            reader.read_exact(&mut page)?;
            #[cfg(test)]
            super::scan_tests::record(dest, page.len());
            if blake3::hash(&page).as_bytes() != &row.page_digest {
                return Err(PageMapError::DigestMismatch(format!(
                    "page {} in the assembled database does not match the page map",
                    row.page_index
                ))
                .into());
            }
            hasher.update(&page);
        }
        if let Some(mode) = mode {
            set_item_mode(dest, mode)?;
        }
        crate::durability::flush_writer(raw)?;
        let finding = check_database(dest, progress)?;
        let node = PreparedNode {
            digest: *hasher.finalize().as_bytes(),
            bytes: file_bytes,
            symlink: false,
        };
        Ok((node, finding))
    })();
    if result.is_err() {
        drop(file);
        let _ = crate::restore_fs::remove_file(dest);
    }
    result
}

/// Check every referenced slot and all claims about its digest. Repeated rows
/// can share a check only when they name the same slot and expected digest.
pub(super) fn verified_page<'a>(
    slab: &'a [u8],
    page_bytes: usize,
    row: &PageMapRow,
    checked: &mut BTreeMap<u16, [u8; 32]>,
) -> Result<&'a [u8], RestoreError> {
    if checked.get(&row.offset) != Some(&row.page_digest) {
        verify_page_row(page_bytes, slab, row)?;
        checked.insert(row.offset, row.page_digest);
    }
    let start = row.offset as usize * page_bytes;
    Ok(&slab[start..start + page_bytes])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::capture_db::{PageMap, PageMapHeader, PageMapKind, PAGE_MAP_FORMAT_VERSION};
    use std::cell::RefCell;

    #[derive(Default)]
    struct MapSource {
        objects: BTreeMap<[u8; 16], Vec<u8>>,
        windows: RefCell<Vec<Vec<u8>>>,
    }

    impl MapSource {
        fn add(&mut self, id: u8, header: PageMapHeader) -> ObjRef {
            let bytes = PageMap {
                header,
                rows: Vec::new(),
            }
            .encode()
            .unwrap();
            let reference = ObjRef {
                object_id: [id; 16],
                digest: *blake3::hash(&bytes).as_bytes(),
                raw_len: bytes.len() as u64,
                wire_len: 0,
                wire_b3: [0; 32],
                key_epoch: 1,
                encoding_id: 0,
            };
            self.objects.insert(reference.object_id, bytes);
            reference
        }
    }

    impl ChunkSource for MapSource {
        fn fetch(&self, object: &ObjRef, kind: ObjectType) -> Result<Vec<u8>, RestoreError> {
            assert_eq!(kind, ObjectType::PageMap);
            self.objects.get(&object.object_id).cloned().ok_or_else(|| {
                RestoreError::ValidationFailed("test map unavailable from cloud".into())
            })
        }

        fn read_ahead_width(&self) -> usize {
            8
        }

        fn fetch_batch(
            &self,
            objects: &[(ObjRef, ObjectType)],
        ) -> Vec<Result<Vec<u8>, RestoreError>> {
            self.windows.borrow_mut().push(
                objects
                    .iter()
                    .map(|(object, _)| object.object_id[0])
                    .collect(),
            );
            objects
                .iter()
                .map(|(object, kind)| self.fetch(object, *kind))
                .collect()
        }
    }

    fn base_header() -> PageMapHeader {
        PageMapHeader {
            format_version: PAGE_MAP_FORMAT_VERSION,
            kind: PageMapKind::Base,
            entry_id: "pages".into(),
            page_bytes: 4096,
            page_count: 0,
            seq: 0,
            prev: None,
            chunks: Vec::new(),
            slabs: Vec::new(),
        }
    }

    #[test]
    fn page_map_batches_siblings_and_checks_plaintext_in_order() {
        let mut source = MapSource::default();
        let children: Vec<_> = (1..=9).map(|id| source.add(id, base_header())).collect();
        let tip = source.add(
            10,
            PageMapHeader {
                chunks: children.clone(),
                ..base_header()
            },
        );
        let result = fetch_page_map(&source, &tip).unwrap();
        assert_eq!(result.map_object_count, 10);
        assert_eq!(
            *source.windows.borrow(),
            vec![(1..=8).collect::<Vec<_>>(), vec![9]]
        );

        let first = source.objects.get_mut(&children[0].object_id).unwrap();
        first[0] ^= 1;
        let last_in_window = children[7].object_id;
        source.objects.remove(&last_in_window);
        for problem in ["plaintext digest does not match", "its reference records"] {
            source.windows.borrow_mut().clear();
            let result = fetch_page_map(&source, &tip);
            assert!(
                matches!(result, Err(RestoreError::PageMap(PageMapError::ChainBroken(message))) if message.contains(problem))
            );
            let (_, failed) = fetch_page_map_attributed(&source, &tip).unwrap_err();
            assert_eq!(failed, children[0].object_id);
            source.windows.borrow_mut().truncate(1);
            assert_eq!(*source.windows.borrow(), vec![(1..=8).collect::<Vec<_>>()]);
            source
                .objects
                .get_mut(&children[0].object_id)
                .unwrap()
                .pop();
        }

        source.add(1, base_header());
        let result = fetch_page_map(&source, &tip);
        assert!(
            matches!(result, Err(RestoreError::PageMap(PageMapError::ChainBroken(message))) if message.contains("test map unavailable from cloud"))
        );
        let (_, failed) = fetch_page_map_attributed(&source, &tip).unwrap_err();
        assert_eq!(failed, last_in_window);
    }

    #[test]
    fn page_map_refuses_bad_sequence_and_cycle_before_reading_rows() {
        let mut source = MapSource::default();
        let child = source.add(1, base_header());
        let base = source.add(
            2,
            PageMapHeader {
                chunks: vec![child],
                ..base_header()
            },
        );
        let patch = PageMapHeader {
            kind: PageMapKind::Patch,
            seq: 2,
            prev: Some(base),
            ..base_header()
        };
        let gap = source.add(3, patch.clone());
        let result = fetch_page_map(&source, &gap);
        assert!(
            matches!(result, Err(RestoreError::PageMap(PageMapError::ChainBroken(message))) if message.contains("seq discontinuity"))
        );

        let cycle = source.add(
            3,
            PageMapHeader {
                prev: Some(gap),
                ..patch
            },
        );
        let result = fetch_page_map(&source, &cycle);
        assert!(
            matches!(result, Err(RestoreError::PageMap(PageMapError::ChainBroken(message))) if message.contains("cycle detected"))
        );
        assert!(source.windows.borrow().is_empty());
    }

    #[test]
    fn shared_page_slot_is_checked_once_per_digest() {
        let mut slab = vec![0u8; 2 * 4096];
        slab[4096..].fill(1);
        let zeros = *blake3::hash(&slab[..4096]).as_bytes();
        let ones = *blake3::hash(&slab[4096..]).as_bytes();
        let row = |page_index, offset, page_digest| PageMapRow {
            page_index,
            page_digest,
            slab: None,
            offset,
        };
        let mut checked = BTreeMap::new();
        for page in 0..3 {
            assert_eq!(
                verified_page(&slab, 4096, &row(page, 0, zeros), &mut checked).unwrap(),
                &slab[..4096]
            );
        }
        assert_eq!(
            checked,
            BTreeMap::from([(0, zeros)]),
            "three rows on one slot record one check"
        );
        assert!(matches!(
            verified_page(&slab, 4096, &row(3, 0, ones), &mut checked),
            Err(RestoreError::PageMap(_))
        ));
        assert_eq!(
            verified_page(&slab, 4096, &row(4, 1, ones), &mut checked).unwrap(),
            &slab[4096..]
        );
        assert!(matches!(
            verified_page(&slab, 4096, &row(5, 2, zeros), &mut checked),
            Err(RestoreError::PageMap(_))
        ));
    }
}
