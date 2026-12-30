//! Byte totals for selections from an authenticated backup.

use crate::commit::{DataRef, Entry, Item, ItemKind, LoadedManifest, ManifestResolveError};
use crate::restore::{page_map_tip, ChunkSource, RestoreError};
use std::{collections::BTreeMap, convert::Infallible};

/// A selection either has exact totals or identifies which read prevented them.
/// An unreadable index piece also leaves the selected item bytes unknown.
#[derive(Debug)]
pub enum Inventory {
    Complete(InventoryTotals),
    PieceUnreadable,
    PageMapUnreadable {
        item_bytes: u64,
        failure: PageMapReadFailure,
    },
}

#[derive(Debug)]
pub struct InventoryTotals {
    pub item_bytes: u64,
    transfer_bytes: u64,
    objects: BTreeMap<[u8; 16], u64>,
}

impl InventoryTotals {
    pub fn transfer_bytes(&self) -> u64 {
        self.transfer_bytes
    }

    /// The exact object set used for the total, including already staged objects.
    pub fn into_transfer_objects(self) -> BTreeMap<[u8; 16], u64> {
        self.objects
    }
}

#[derive(Debug)]
pub enum InventoryError<E = Infallible> {
    InvalidManifest,
    InvalidPageMap(PageMapReadFailure),
    ItemBytesOverflow,
    TransferBytesOverflow,
    ConflictingWireLength,
    Interrupted(E),
}

/// Retains the original read error for legacy restore refusal translation.
/// Inventory diagnostics never include details from the source or page map.
pub struct PageMapReadFailure(Option<RestoreError>);

impl std::fmt::Debug for PageMapReadFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PageMapReadFailure")
    }
}

impl PageMapReadFailure {
    /// For callers preserving ordinary restore's existing error contract.
    /// Without `capture-db`, page maps cannot be read and there is no read error.
    pub fn into_restore_error(self) -> Option<RestoreError> {
        self.0
    }
}

/// A selection rebuilt by the authenticated manifest loader.
pub struct InventorySelection<'a> {
    /// Ordinary restore can narrow this view further with a child selector.
    pub entries: &'a [Entry],
    /// Pass all the pieces the loader opened, even after filtering items out.
    pub selected_pieces: &'a [([u8; 16], u64)],
}

impl<'a> From<&'a LoadedManifest> for InventorySelection<'a> {
    fn from(loaded: &'a LoadedManifest) -> Self {
        Self {
            entries: &loaded.entries,
            selected_pieces: loaded.selected_pieces(),
        }
    }
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[error("selected item bytes overflow")]
pub struct ItemBytesOverflow;

fn add_item_bytes(total: u64, item: &Item) -> Result<u64, ItemBytesOverflow> {
    if item.kind == ItemKind::Tombstone {
        return Ok(total);
    }
    total.checked_add(item.raw_len).ok_or(ItemBytesOverflow)
}

/// Sum the lengths recorded in the manifest for the selected items, excluding tombstones.
/// Unlike transfer inventory, this does not read page maps or payloads.
pub fn item_bytes(entries: &[Entry]) -> Result<u64, ItemBytesOverflow> {
    entries
        .iter()
        .flat_map(|entry| &entry.items)
        .try_fold(0, add_item_bytes)
}

/// Measure a selection from the existing authenticated manifest loader.
/// For multiple selections of the same backup, load the union of the entry IDs
/// once: neither total should be added across selections. `root` is the ID and
/// wire length of the root the caller authenticated. `boundary` lets the caller
/// interrupt work before each item; page-map reads use restore's bounded reader.
pub fn inventory<E>(
    selected: Result<InventorySelection<'_>, &ManifestResolveError>,
    root: ([u8; 16], u64),
    source: &dyn ChunkSource,
    mut boundary: impl FnMut() -> Result<(), E>,
) -> Result<Inventory, InventoryError<E>> {
    use ManifestResolveError::*;
    let InventorySelection {
        entries,
        selected_pieces,
    } = match selected {
        Ok(selected) => selected,
        Err(
            PieceFetchFailed(_)
            | PieceReadUnavailable(_)
            | PieceMissing(_)
            | PieceKeyUnavailable(_),
        ) => {
            return Ok(Inventory::PieceUnreadable);
        }
        Err(_) => return Err(InventoryError::InvalidManifest),
    };
    let mut total = InventoryTotals {
        item_bytes: 0,
        transfer_bytes: 0,
        objects: BTreeMap::new(),
    };
    total.include(root.0, root.1)?;
    for &(id, bytes) in selected_pieces {
        total.include(id, bytes)?;
    }

    let mut map_failure = None;
    #[cfg(feature = "capture-db")]
    let mut tips = std::collections::HashSet::new();
    for item in entries.iter().flat_map(|entry| &entry.items) {
        if map_failure.is_none() {
            boundary().map_err(InventoryError::Interrupted)?;
        }
        total.item_bytes = add_item_bytes(total.item_bytes, item)
            .map_err(|ItemBytesOverflow| InventoryError::ItemBytesOverflow)?;
        // After a read failure we still know the item lengths, but further
        // object references cannot contribute to an exact transfer total.
        if map_failure.is_some() {
            continue;
        }
        if let Some(tip) = page_map_tip(item) {
            #[cfg(feature = "capture-db")]
            if tips.insert(tip.object_id) {
                match crate::restore::fetch_page_map(source, tip) {
                    Ok(map) => {
                        for object in &map.map_objects {
                            total.include(object.object_id, object.wire_len)?;
                        }
                        for slab in map.rows.values().filter_map(|row| row.slab.as_ref()) {
                            total.include(slab.object_id, slab.wire_len)?;
                        }
                    }
                    Err(
                        error @ (RestoreError::ObjectReadUnavailable(_)
                        | RestoreError::KeyUnavailable(_)),
                    ) => {
                        map_failure = Some(PageMapReadFailure(Some(error)));
                    }
                    // The verified reader can conflate a missing object with
                    // corruption. Without a distinct read error, fail closed.
                    Err(error) => {
                        return Err(InventoryError::InvalidPageMap(PageMapReadFailure(Some(
                            error,
                        ))))
                    }
                }
            } else {
                total.include(tip.object_id, tip.wire_len)?;
            }
            #[cfg(not(feature = "capture-db"))]
            {
                let _ = (source, tip);
                map_failure = Some(PageMapReadFailure(None));
            }
        } else {
            for data in &item.data {
                let object = match data {
                    DataRef::Whole { obj } => obj,
                    DataRef::Slice { slab, .. } => slab,
                };
                total.include(object.object_id, object.wire_len)?;
            }
        }
    }
    Ok(match map_failure {
        Some(failure) => Inventory::PageMapUnreadable {
            item_bytes: total.item_bytes,
            failure,
        },
        None => Inventory::Complete(total),
    })
}

impl InventoryTotals {
    fn include<E>(&mut self, id: [u8; 16], bytes: u64) -> Result<(), InventoryError<E>> {
        use std::collections::btree_map::Entry;
        match self.objects.entry(id) {
            Entry::Occupied(entry) if *entry.get() != bytes => {
                Err(InventoryError::ConflictingWireLength)
            }
            Entry::Occupied(_) => Ok(()),
            Entry::Vacant(entry) => {
                self.transfer_bytes = self
                    .transfer_bytes
                    .checked_add(bytes)
                    .ok_or(InventoryError::TransferBytesOverflow)?;
                entry.insert(bytes);
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests;
