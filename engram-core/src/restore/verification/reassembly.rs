use super::{
    verify_multi_reference_items_except, verify_objects_with_ranges, ChunkSource, EntryVerifyPlan,
    VerifyFailure, VerifyObject,
};
use crate::commit::{DataRef, Entry, Item};
use std::collections::{BTreeMap, BTreeSet};

/// A full verification pass keeps just one in-order item hash in progress.
/// Items whose objects are shared or sliced still use the separate reassembly
/// pass. Checking all ranges of one object together can move one of its ranges
/// before bytes that precede it in the item's reference list.
pub struct SequentialReassembly<'a> {
    items: BTreeMap<&'a str, &'a Item>,
    active: Option<Assembly<'a>>,
    failures: Vec<VerifyFailure>,
}

struct Assembly<'a> {
    item: &'a Item,
    hasher: blake3::Hasher,
    bytes: u64,
    checked: usize,
}

impl EntryVerifyPlan {
    /// Begin consuming all of this plan's objects in plan order. If every
    /// chunk of an item is whole and unique to it, that order is manifest order.
    pub fn sequential_reassembly<'a>(&self, entry: &'a Entry) -> SequentialReassembly<'a> {
        let mut unique = BTreeMap::<&str, usize>::new();
        for object in &self.objects {
            if let VerifyObject::Data { ranges, .. } = object {
                if let [range] = ranges.as_slice() {
                    *unique.entry(&range.item_path).or_default() += 1;
                }
            }
        }
        let items = entry
            .items
            .iter()
            .filter(|item| {
                item.data.len() > 1
                    && unique.get(item.path.as_str()) == Some(&item.data.len())
                    && item
                        .data
                        .iter()
                        .all(|data| matches!(data, DataRef::Whole { .. }))
            })
            .map(|item| (item.path.as_str(), item))
            .collect();
        SequentialReassembly {
            items,
            active: None,
            failures: Vec::new(),
        }
    }
}

impl<'a> SequentialReassembly<'a> {
    pub fn check_batch(
        &mut self,
        source: &dyn ChunkSource,
        objects: &[&VerifyObject],
    ) -> Vec<Result<(), VerifyFailure>> {
        verify_objects_with_ranges(source, objects, &mut |range, bytes| {
            self.push(&range.item_path, bytes)
        })
    }

    fn push(&mut self, path: &str, bytes: &[u8]) {
        let Some(&item) = self.items.get(path) else {
            return;
        };
        if self
            .active
            .as_ref()
            .is_some_and(|active| active.item.path != item.path)
        {
            self.finish_item();
        }
        let active = self.active.get_or_insert_with(|| Assembly {
            item,
            hasher: blake3::Hasher::new(),
            bytes: 0,
            checked: 0,
        });
        active.hasher.update(bytes);
        active.bytes = active.bytes.saturating_add(bytes.len() as u64);
        active.checked += 1;
    }

    fn finish_item(&mut self) {
        let Some(active) = self.active.take() else {
            return;
        };
        let item = active.item;
        // Failed reads already have an object verdict. An incomplete hash
        // says nothing further about those bytes.
        if active.checked == item.data.len()
            && (active.bytes != item.raw_len || *active.hasher.finalize().as_bytes() != item.digest)
        {
            self.failures.push(VerifyFailure::new(
                &item.path,
                super::data_ref_parts(&item.data[0]).0.object_id,
                "reassembled item does not match its manifest length or digest",
            ));
        }
    }

    pub fn finish(
        mut self,
        entry: &Entry,
        source: &dyn ChunkSource,
        failed_objects: &BTreeSet<[u8; 16]>,
    ) -> Vec<VerifyFailure> {
        self.finish_item();
        self.failures.extend(verify_multi_reference_items_except(
            entry,
            source,
            failed_objects,
            |path| self.items.contains_key(path),
        ));
        self.failures
    }
}
