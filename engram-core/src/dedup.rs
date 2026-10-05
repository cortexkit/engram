//! Local dedup map (design §5.3): the digest → object reference cache.
//!
//! Content addressing exists ONLY client-side. This map is a CACHE:
//! rebuildable at any time by walking the account's decrypted manifest
//! DAG, so losing it costs duplicate uploads, never correctness. Two
//! devices racing on identical content upload duplicates under distinct
//! ids — both valid, quota budgets the slack.
//!
//! Reuse discipline: a map hit turns a chunk into a PIN-SET member of
//! the publication intent rather than an upload. Whether the pinned
//! object still exists is verified SERVER-SIDE at reservation time (the
//! DO refuses pins on quarantined/deleted/unknown objects), forcing
//! re-upload NOW rather than a dangling manifest later — the map never
//! has to be right, only helpful.
//!
//! At rest the map is one envelope-sealed object under the INDEX role
//! (same at-rest posture as the staging journal): it names plaintext
//! digests, which must not sit readable on disk.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::Path;

use crate::commit::{DataRef, Entry, ItemKind, ObjRef};
use crate::envelope::{open, seal, Encoding, ObjectContext, ObjectType};
use crate::staging::StageError;

#[derive(Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DedupMap {
    /// Whole-object and page-to-slab rows, keyed by plaintext digest.
    pub rows: BTreeMap<String, MapRow>,
    /// Filetree pack members of the published head, keyed by entry id and the
    /// file's plaintext digest.
    ///
    /// A separate namespace from `rows` on purpose. A row here is scoped to
    /// one entry (a pack belongs to the entry whose files it holds), it is
    /// vouched only against the head manifest (see
    /// [`DedupMap::warm_filetree_members`], its only construction site), and
    /// it is never persisted: every capture derives it again from the head, so
    /// a failed publish cannot leave a member row naming a pack the cloud never
    /// received.
    #[serde(skip)]
    pub members: BTreeMap<(String, [u8; 32]), MemberRow>,
}

/// Where the head keeps one filetree file: a byte range of one of its entry's
/// packs. `len` equals the file's length.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemberRow {
    /// The pack's full reference as the head manifest names it, including the
    /// key epoch it was sealed under and its wire binding.
    pub pack: ObjRef,
    pub offset: u64,
    pub len: u64,
}

/// What [`DedupMap::warm_filetree_members`] did with the head's File items
/// that name a slice, so a warm that admitted nothing is visible.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct MemberWarm {
    pub inserted: usize,
    /// The item's data is not exactly one slice.
    pub not_single_slice: usize,
    /// The slice length differs from the item's length.
    pub length_mismatch: usize,
    /// The slice does not lie inside the pack.
    pub out_of_bounds: usize,
    /// The object is not a pack of this entry alone in the head.
    pub not_entry_pack: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MapSlice {
    /// Digest of the complete slab plaintext. The map key is the page digest,
    /// so slice rows must carry both digests to authenticate a future reference.
    /// Legacy slice rows remain decodable; current PageDb capture reuses pages
    /// through the authenticated published page map, not this cache.
    pub slab_digest: [u8; 32],
    pub offset: u64,
    pub len: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MapRow {
    pub object_id: [u8; 16],
    pub encoding_id: u8,
    pub key_epoch: u32,
    /// Complete object plaintext length: chunk length for legacy/whole rows,
    /// slab length for slice rows.
    pub raw_len: u64,
    /// Absent means a legacy whole-object row. That meaning never changes when
    /// slabs exist: WholeDb/Filetree may reuse it as a Chunk, while PageDb only
    /// considers rows with an authenticated slice location.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub slice: Option<MapSlice>,
    /// Wire size learned when this object was published locally. Legacy map
    /// rows omit it; a generation using such a row cannot claim complete
    /// saturation accounting until the object is observed again.
    #[serde(default)]
    pub wire_len: Option<u64>,
    /// BLAKE3 of the complete sealed object wire. Missing legacy rows are not
    /// eligible for v2 Reuse claims.
    #[serde(default)]
    pub wire_b3: Option<[u8; 32]>,
}

/// Slab retirement is intentionally absent. A future compactor must first
/// drain or invalidate every staged-but-unpublished generation that names the
/// slab, publish the replacement head, and remove all page rows naming the old
/// slab before it can become GC-eligible. Pinning a retired slab must be a hard
/// failure. Adding a retirement path without that ordered protocol creates a
/// manifest that can publish successfully and become unrestorable after GC.
fn hexd(d: &[u8; 32]) -> String {
    d.iter().map(|b| format!("{b:02x}")).collect()
}

impl DedupMap {
    pub fn lookup(&self, digest: &[u8; 32]) -> Option<&MapRow> {
        self.rows.get(&hexd(digest))
    }

    pub fn insert(&mut self, digest: [u8; 32], row: MapRow) {
        self.rows.insert(hexd(&digest), row);
    }

    /// The head's range for a file of `entry_id` whose plaintext digest is
    /// `digest`. Only this entry's own packs are ever returned.
    pub fn member(&self, entry_id: &str, digest: &[u8; 32]) -> Option<&MemberRow> {
        self.members.get(&(entry_id.to_string(), *digest))
    }

    /// Build the member rows from the published head's manifest entries.
    ///
    /// This is the only place member rows are made, and each is vouched here:
    /// a File item becomes a row only when its data is exactly one slice,
    /// the slice is as long as the file, the range lies inside the pack, and
    /// the pack is one of this entry's packs in the head (every reference to
    /// that object comes from this entry's File items; a page-db slab or an
    /// object another entry also names is not). A row that passes is a range
    /// the head already restores this file from, so reusing it names bytes
    /// that are live and belong to this entry. Whether those bytes hash to
    /// the digest is not provable without fetching the pack; `backup.verify`
    /// and restore check it per member.
    pub fn warm_filetree_members(&mut self, head: &[Entry]) -> MemberWarm {
        // Which entry, if any, owns each object: `Some(entry)` while only
        // that entry's File items slice it, `None` once anything else names it.
        let mut owner: BTreeMap<[u8; 16], Option<&str>> = BTreeMap::new();
        for entry in head {
            for item in &entry.items {
                for data in &item.data {
                    let (object_id, exclusive) = match data {
                        DataRef::Slice { slab, .. } => {
                            (slab.object_id, item.kind == ItemKind::File)
                        }
                        DataRef::Whole { obj } => (obj.object_id, false),
                    };
                    let claim = exclusive.then_some(entry.entry_id.as_str());
                    owner
                        .entry(object_id)
                        .and_modify(|current| {
                            if *current != claim {
                                *current = None;
                            }
                        })
                        .or_insert(claim);
                }
            }
        }

        let mut report = MemberWarm::default();
        for entry in head {
            for item in entry
                .items
                .iter()
                .filter(|item| item.kind == ItemKind::File)
            {
                if !item
                    .data
                    .iter()
                    .any(|data| matches!(data, DataRef::Slice { .. }))
                {
                    continue;
                }
                let [DataRef::Slice { slab, offset, len }] = item.data.as_slice() else {
                    report.not_single_slice += 1;
                    continue;
                };
                if *len != item.raw_len || *len == 0 {
                    report.length_mismatch += 1;
                    continue;
                }
                if offset
                    .checked_add(*len)
                    .is_none_or(|end| end > slab.raw_len)
                {
                    report.out_of_bounds += 1;
                    continue;
                }
                if owner.get(&slab.object_id).copied().flatten() != Some(entry.entry_id.as_str()) {
                    report.not_entry_pack += 1;
                    continue;
                }
                self.members
                    .entry((entry.entry_id.clone(), item.digest))
                    .or_insert_with(|| {
                        report.inserted += 1;
                        MemberRow {
                            pack: slab.clone(),
                            offset: *offset,
                            len: *len,
                        }
                    });
            }
        }
        report
    }

    /// Keep only the member rows `keep` accepts; returns how many were
    /// dropped. A caller with its own liveness evidence (a local-only device
    /// checking that each pack is still in local staging) narrows the rows
    /// [`DedupMap::warm_filetree_members`] vouched for.
    pub fn retain_members(&mut self, mut keep: impl FnMut(&MemberRow) -> bool) -> usize {
        let before = self.members.len();
        self.members.retain(|_, member| keep(member));
        before - self.members.len()
    }

    /// Forget every row naming one of `object_ids`: whole and page rows and
    /// filetree member rows alike. Used when the cloud refuses reuse of an
    /// object, so the re-plan seals those bytes afresh instead of pinning the
    /// refused object again. Returns how many rows were removed.
    pub fn evict_object_ids(&mut self, object_ids: &std::collections::BTreeSet<[u8; 16]>) -> usize {
        let before = self.rows.len() + self.members.len();
        self.rows
            .retain(|_, row| !object_ids.contains(&row.object_id));
        self.members
            .retain(|_, member| !object_ids.contains(&member.pack.object_id));
        before - (self.rows.len() + self.members.len())
    }

    /// Warm the map from decrypted manifest entries (§5.3: rebuildable
    /// by walking the DAG). Later epochs never overwrite earlier rows —
    /// any live object is equally reusable and stability wins.
    pub fn warm_from_entries(&mut self, entries: &[Entry]) {
        for entry in entries {
            for item in &entry.items {
                for d in &item.data {
                    if let DataRef::Whole { obj } = d {
                        self.rows.entry(hexd(&obj.digest)).or_insert(MapRow {
                            object_id: obj.object_id,
                            encoding_id: obj.encoding_id,
                            key_epoch: obj.key_epoch,
                            raw_len: obj.raw_len,
                            slice: None,
                            wire_len: Some(obj.wire_len),
                            wire_b3: Some(obj.wire_b3),
                        });
                    }
                    // A manifest Slice carries the slab digest, not the page
                    // digest used as the map key, so it is not added here:
                    // guessing the key would poison the next generation. PageDb
                    // capture reuses slabs through the previous page map instead.
                }
            }
        }
    }

    /// Attach wire lengths for objects present in the retained staging copy of
    /// a newly published generation. The manifest supplies object identity but
    /// not ciphertext length, so the local upload inventory is the independent
    /// source for this metric.
    pub fn set_wire_lengths(&mut self, lengths: &std::collections::HashMap<[u8; 16], u64>) {
        for row in self.rows.values_mut() {
            if let Some(length) = lengths.get(&row.object_id) {
                row.wire_len = Some(*length);
            }
        }
    }

    pub fn known_wire_lengths(&self) -> std::collections::HashMap<[u8; 16], u64> {
        self.rows
            .values()
            .filter_map(|row| row.wire_len.map(|length| (row.object_id, length)))
            .collect()
    }

    pub fn to_objref(&self, digest: &[u8; 32]) -> Option<ObjRef> {
        let row = self.lookup(digest)?;
        if row.slice.is_some() {
            return None;
        }
        Some(ObjRef {
            object_id: row.object_id,
            digest: *digest,
            encoding_id: row.encoding_id,
            key_epoch: row.key_epoch,
            raw_len: row.raw_len,
            wire_len: row.wire_len?,
            wire_b3: row.wire_b3?,
        })
    }

    /// Resolve a page digest only when the row explicitly names a slab slice.
    /// Legacy whole rows remain whole rows and are deliberately ignored here.
    pub fn to_slice(&self, digest: &[u8; 32]) -> Option<(ObjRef, u64, u64, Option<u64>)> {
        let row = self.lookup(digest)?;
        let slice = row.slice.as_ref()?;
        let wire_len = row.wire_len?;
        let wire_b3 = row.wire_b3?;
        slice
            .offset
            .checked_add(slice.len)
            .filter(|end| *end <= row.raw_len)?;
        Some((
            ObjRef {
                object_id: row.object_id,
                digest: slice.slab_digest,
                encoding_id: row.encoding_id,
                key_epoch: row.key_epoch,
                raw_len: row.raw_len,
                wire_len,
                wire_b3,
            },
            slice.offset,
            slice.len,
            Some(wire_len),
        ))
    }

    /// Persist encrypted under the INDEX role (one sealed object +
    /// id file, same two-file pattern as the staging journal).
    pub fn save(
        &self,
        bmk: &[u8; 32],
        account_id: [u8; 16],
        keyset_id: [u8; 16],
        key_epoch: u32,
        dir: &Path,
        mint_object_id: &mut dyn FnMut() -> [u8; 16],
    ) -> Result<(), StageError> {
        crate::private_fs::create_dir_all(dir)?;
        let body = serde_json::to_vec(self).expect("map serializes");
        let object_id = mint_object_id();
        let ctx = ObjectContext {
            account_id,
            keyset_id,
            object_id,
            object_type: ObjectType::DedupMap,
            key_epoch,
            encoding: Encoding::Zstd,
        };
        let mut nonce = [0u8; 24];
        getrandom::getrandom(&mut nonce).expect("OS CSPRNG");
        let wire = seal(bmk, &ctx, &nonce, &body)?;
        let mut fh = crate::private_fs::create_file(dir.join("dedup.bin"))?;
        fh.write_all(&wire)?;
        fh.sync_all()?;
        let mut fh = crate::private_fs::create_file(dir.join("dedup.id"))?;
        fh.write_all(&object_id)?;
        fh.sync_all()?;
        Ok(())
    }

    /// Load; a missing, unreadable, or tampered map is an EMPTY map —
    /// it is a cache, and fail-open-to-empty costs duplicate uploads,
    /// never correctness (§5.3).
    pub fn load(
        bmk: &[u8; 32],
        account_id: [u8; 16],
        keyset_id: [u8; 16],
        key_epoch: u32,
        dir: &Path,
    ) -> Self {
        let load_inner = || -> Result<Self, StageError> {
            let id_bytes = fs::read(dir.join("dedup.id"))?;
            let object_id: [u8; 16] = id_bytes.try_into().map_err(|_| StageError::Incomplete)?;
            let wire = fs::read(dir.join("dedup.bin"))?;
            let ctx = ObjectContext {
                account_id,
                keyset_id,
                object_id,
                object_type: ObjectType::DedupMap,
                key_epoch,
                encoding: Encoding::Zstd,
            };
            let body = open(bmk, &ctx, &wire)?;
            serde_json::from_slice(&body).map_err(|_| StageError::Incomplete)
        };
        load_inner().unwrap_or_default()
    }
}

#[cfg(test)]
mod member_tests {
    use super::*;
    use crate::commit::{Item, ItemKind};

    fn pack(id: u8) -> ObjRef {
        ObjRef {
            object_id: [id; 16],
            digest: [id; 32],
            encoding_id: 1,
            key_epoch: 3,
            raw_len: 1_000,
            wire_len: 700,
            wire_b3: [id; 32],
        }
    }

    fn slice(id: u8, offset: u64, len: u64) -> DataRef {
        DataRef::Slice {
            slab: pack(id),
            offset,
            len,
        }
    }

    fn item(path: &str, kind: ItemKind, raw_len: u64, data: Vec<DataRef>) -> Item {
        Item {
            path: path.into(),
            kind,
            mode: 0o644,
            raw_len,
            digest: *blake3::hash(path.as_bytes()).as_bytes(),
            data,
            symlink_target: String::new(),
        }
    }

    fn entry(entry_id: &str, items: Vec<Item>) -> Entry {
        Entry {
            entry_id: entry_id.into(),
            adapter_version: 1,
            class: 2,
            capture_stamp: 0,
            cursor_authority: 0,
            items,
        }
    }

    fn digest(path: &str) -> [u8; 32] {
        *blake3::hash(path.as_bytes()).as_bytes()
    }

    #[test]
    fn a_head_member_becomes_an_entry_scoped_row_with_the_packs_full_reference() {
        let head = vec![entry(
            "m/a",
            vec![item("good", ItemKind::File, 100, vec![slice(1, 200, 100)])],
        )];
        let mut map = DedupMap::default();
        let report = map.warm_filetree_members(&head);
        assert_eq!(report.inserted, 1);
        let row = map.member("m/a", &digest("good")).unwrap();
        assert_eq!((row.pack.clone(), row.offset, row.len), (pack(1), 200, 100));
        assert!(
            map.member("m/b", &digest("good")).is_none(),
            "scoped to its entry"
        );
        assert!(map.rows.is_empty(), "never a whole row");
        // Never persisted: a serialized map carries no member rows.
        let reloaded: DedupMap =
            serde_json::from_slice(&serde_json::to_vec(&map).unwrap()).unwrap();
        assert!(reloaded.members.is_empty());
    }

    #[test]
    fn a_member_row_whose_length_differs_from_its_item_is_not_inserted() {
        let head = vec![entry(
            "m/a",
            vec![item("short", ItemKind::File, 60, vec![slice(1, 0, 100)])],
        )];
        let mut map = DedupMap::default();
        let report = map.warm_filetree_members(&head);
        assert_eq!(report.length_mismatch, 1);
        assert!(map.member("m/a", &digest("short")).is_none());
    }

    #[test]
    fn a_member_row_whose_pack_is_not_this_entrys_pack_in_the_head_is_not_inserted() {
        let head = vec![
            entry(
                "m/a",
                vec![
                    // Pack 2 is also named by another entry.
                    item("shared", ItemKind::File, 100, vec![slice(2, 0, 100)]),
                    // Pack 3 is a page-db slab of another entry.
                    item("db-slab", ItemKind::File, 100, vec![slice(3, 0, 100)]),
                ],
            ),
            entry(
                "m/b",
                vec![item("other", ItemKind::File, 100, vec![slice(2, 100, 100)])],
            ),
            entry(
                "m/db",
                vec![item("db", ItemKind::Db, 100, vec![slice(3, 100, 100)])],
            ),
        ];
        let mut map = DedupMap::default();
        let report = map.warm_filetree_members(&head);
        assert_eq!(report.not_entry_pack, 3, "{report:?}");
        assert!(map.members.is_empty());
    }

    #[test]
    fn a_member_row_out_of_its_pack_or_not_a_single_slice_is_not_inserted() {
        let head = vec![entry(
            "m/a",
            vec![
                item("past-end", ItemKind::File, 100, vec![slice(1, 950, 100)]),
                item(
                    "two-slices",
                    ItemKind::File,
                    200,
                    vec![slice(1, 0, 100), slice(1, 100, 100)],
                ),
            ],
        )];
        let mut map = DedupMap::default();
        let report = map.warm_filetree_members(&head);
        assert_eq!((report.out_of_bounds, report.not_single_slice), (1, 1));
        assert!(map.members.is_empty());
    }

    #[test]
    fn evicting_an_object_purges_its_member_rows() {
        let head = vec![entry(
            "m/a",
            vec![
                item("one", ItemKind::File, 100, vec![slice(1, 0, 100)]),
                item("two", ItemKind::File, 100, vec![slice(4, 0, 100)]),
            ],
        )];
        let mut map = DedupMap::default();
        map.warm_filetree_members(&head);
        let removed = map.evict_object_ids(&std::collections::BTreeSet::from([[1u8; 16]]));
        assert_eq!(removed, 1);
        assert!(map.member("m/a", &digest("one")).is_none());
        assert!(map.member("m/a", &digest("two")).is_some());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commit::{Item, ItemKind};

    fn row(fill: u8) -> MapRow {
        MapRow {
            object_id: [fill; 16],
            encoding_id: 1,
            key_epoch: 0,
            raw_len: 100,
            slice: None,
            wire_len: Some(110),
            wire_b3: Some([fill.wrapping_add(1); 32]),
        }
    }

    fn tempdir() -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!(
            "engram-dedup-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[cfg(unix)]
    #[test]
    fn dedup_directory_and_sidecars_are_private() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempdir();
        let dir = root.join("cache/dedup");
        DedupMap::default()
            .save(&[9; 32], [1; 16], [2; 16], 0, &dir, &mut || [3; 16])
            .unwrap();
        for path in [root.join("cache"), dir.clone()] {
            assert_eq!(
                fs::metadata(path).unwrap().permissions().mode() & 0o777,
                0o700
            );
        }
        for name in ["dedup.bin", "dedup.id"] {
            assert_eq!(
                fs::metadata(dir.join(name)).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn encrypted_roundtrip() {
        let dir = tempdir();
        let bmk = [9u8; 32];
        let mut m = DedupMap::default();
        m.insert([1; 32], row(2));
        let mut ids = || [0xAB; 16];
        m.save(&bmk, [1; 16], [2; 16], 0, &dir, &mut ids).unwrap();
        let loaded = DedupMap::load(&bmk, [1; 16], [2; 16], 0, &dir);
        assert_eq!(loaded, m);
        // No plaintext digest hex on disk.
        let bytes = fs::read(dir.join("dedup.bin")).unwrap();
        let needle = hexd(&[1; 32]);
        assert!(!bytes.windows(needle.len()).any(|w| w == needle.as_bytes()));
    }

    /// Cache discipline: tamper (or wrong key) loads as EMPTY, never an
    /// error — duplicate uploads, not broken publication.
    #[test]
    fn tampered_or_missing_map_is_empty() {
        let dir = tempdir();
        let bmk = [9u8; 32];
        let mut m = DedupMap::default();
        m.insert([1; 32], row(2));
        let mut ids = || [0xAB; 16];
        m.save(&bmk, [1; 16], [2; 16], 0, &dir, &mut ids).unwrap();

        let mut bytes = fs::read(dir.join("dedup.bin")).unwrap();
        let mid = bytes.len() / 2;
        bytes[mid] ^= 1;
        fs::write(dir.join("dedup.bin"), &bytes).unwrap();
        assert_eq!(
            DedupMap::load(&bmk, [1; 16], [2; 16], 0, &dir),
            DedupMap::default()
        );
        assert_eq!(
            DedupMap::load(&bmk, [1; 16], [2; 16], 0, &tempdir()),
            DedupMap::default()
        );
    }

    #[test]
    fn legacy_row_without_wire_binding_is_not_reusable() {
        let legacy = serde_json::json!({
            "rows": {
                hexd(&[7; 32]): {
                    "object_id": vec![9; 16],
                    "encoding_id": 1,
                    "key_epoch": 3,
                    "raw_len": 4096
                }
            }
        });
        let map: DedupMap = serde_json::from_value(legacy).unwrap();
        let row = map.lookup(&[7; 32]).unwrap();
        assert!(row.slice.is_none());
        assert!(
            map.to_objref(&[7; 32]).is_none(),
            "v2 reuse requires the authenticated wire binding carried by ObjRef"
        );
        assert!(
            map.to_slice(&[7; 32]).is_none(),
            "PageDb must not reinterpret a legacy Chunk as a slab interior"
        );
    }

    #[test]
    fn warm_from_entries_and_first_row_wins() {
        let obj = |fill: u8, epoch: u32| ObjRef {
            object_id: [fill; 16],
            digest: [7; 32],
            encoding_id: 1,
            key_epoch: epoch,
            raw_len: 10,
            wire_len: 10,
            wire_b3: [0; 32],
        };
        let entry = |o: ObjRef| Entry {
            entry_id: "e".into(),
            adapter_version: 1,
            class: 2,
            capture_stamp: 1,
            cursor_authority: 0,
            items: vec![Item {
                path: "p".into(),
                kind: ItemKind::File,
                mode: 0o644,
                raw_len: 10,
                digest: [7; 32],
                data: vec![DataRef::Whole { obj: o }],
                symlink_target: String::new(),
            }],
        };
        let mut m = DedupMap::default();
        m.warm_from_entries(&[entry(obj(1, 0))]);
        m.warm_from_entries(&[entry(obj(2, 1))]); // same digest, later walk
        let r = m.lookup(&[7; 32]).unwrap();
        assert_eq!(r.object_id, [1; 16], "existing row is stable");
        assert_eq!(m.to_objref(&[7; 32]).unwrap().digest, [7; 32]);
    }
}
