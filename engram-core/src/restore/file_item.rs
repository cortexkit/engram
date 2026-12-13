use super::{
    data_requests, page_map_tip, ChunkSource, ObjRef, ObjectType, ReadAhead, RestoreError,
    SlabCache,
};
use crate::commit::{Item, ItemKind};
use std::io::Write;

/// Stream verified regular files to a caller-owned writer. Reusing the reader
/// across files avoids downloading the same shared chunk more than once.
#[derive(Default)]
pub struct FileItemReader(SlabCache);

impl FileItemReader {
    pub fn copy(
        &mut self,
        source: &dyn ChunkSource,
        item: &Item,
        writer: &mut impl Write,
    ) -> Result<(), RestoreError> {
        if item.kind != ItemKind::File || page_map_tip(item).is_some() {
            return Err(RestoreError::ValidationFailed(
                "expected a regular file".into(),
            ));
        }
        let mut ahead = ReadAhead::new(source, data_requests(std::iter::once(item)));
        copy_verified(source, &mut self.0, &mut ahead, item, writer)
    }
}

pub(super) fn copy_verified(
    source: &dyn ChunkSource,
    slabs: &mut SlabCache,
    ahead: &mut ReadAhead<impl Iterator<Item = Option<(ObjRef, ObjectType)>>>,
    item: &Item,
    writer: &mut impl Write,
) -> Result<(), RestoreError> {
    let mut hasher = blake3::Hasher::new();
    let mut raw_len = 0u64;
    for data in &item.data {
        let piece = slabs.piece(source, ahead, data, &item.path)?;
        hasher.update(&piece);
        raw_len = raw_len
            .checked_add(piece.len() as u64)
            .ok_or_else(|| RestoreError::ValidationFailed("restore length overflow".into()))?;
        writer.write_all(&piece)?;
    }
    if raw_len != item.raw_len || *hasher.finalize().as_bytes() != item.digest {
        return Err(RestoreError::ValidationFailed(format!(
            "{}: materialized item does not match its manifest digest",
            item.path
        )));
    }
    Ok(())
}
