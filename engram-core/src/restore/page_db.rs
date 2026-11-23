use super::{
    check_object_bytes, fetch_page_map, restore_bytes, set_item_mode, set_private_dir,
    set_private_file, verify_page_db, ChunkSource, PreparedNode, RestoreError,
};
use crate::{
    capture_db::{verify_page_row, MaterializedPageMap, PageMapError, PageMapRow, SlabRef},
    commit::ObjRef,
    envelope::ObjectType,
};
use std::{
    collections::{BTreeMap, HashMap},
    io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write},
    path::Path,
};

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
) -> Result<PreparedNode, RestoreError> {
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
        for group in slabs.chunks(source.read_ahead_width().max(1)) {
            let requests: Vec<_> = group
                .iter()
                .map(|slab| (slab.slab.to_obj_ref(), ObjectType::Slab))
                .collect();
            let results = source.fetch_batch(&requests);
            assert_eq!(group.len(), results.len(), "one result per fetch request");
            for ((slab, (object, _)), fetched) in group.iter().zip(&requests).zip(results) {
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
            }
        }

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
        verify_page_db(dest)?;
        Ok(PreparedNode {
            digest: *hasher.finalize().as_bytes(),
            bytes: file_bytes,
            symlink: false,
        })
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
