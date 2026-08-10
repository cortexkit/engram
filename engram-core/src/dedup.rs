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

/// Serialized map rows. Key = hex of plaintext digest.
#[derive(Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DedupMap {
    pub rows: BTreeMap<String, MapRow>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MapSlice {
    /// Digest of the complete slab plaintext. The map key is the page digest,
    /// so slice rows must carry both digests to authenticate a future reference.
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

fn validate_slab(slab: &ObjRef, bytes: &[u8], path: &str) -> Result<(), String> {
    if bytes.len() as u64 != slab.raw_len || *blake3::hash(bytes).as_bytes() != slab.digest {
        return Err(format!("{path}: PageDb slab failed authentication"));
    }
    Ok(())
}

fn slab_range<'a>(bytes: &'a [u8], offset: u64, len: u64, path: &str) -> Result<&'a [u8], String> {
    let start = usize::try_from(offset).map_err(|_| format!("{path}: slice offset overflows"))?;
    let length = usize::try_from(len).map_err(|_| format!("{path}: slice length overflows"))?;
    let end = start
        .checked_add(length)
        .ok_or_else(|| format!("{path}: slice range overflows"))?;
    bytes
        .get(start..end)
        .ok_or_else(|| format!("{path}: slice range is outside its slab"))
}

fn sqlite_page_size(first_run: &[u8]) -> Option<usize> {
    let header = first_run.get(..100)?;
    if header.get(..16)? != b"SQLite format 3\0" {
        return None;
    }
    let encoded = u16::from_be_bytes([header[16], header[17]]);
    let page_size = if encoded == 1 {
        65_536
    } else {
        encoded as usize
    };
    (page_size.is_power_of_two() && (512..=65_536).contains(&page_size)).then_some(page_size)
}

impl DedupMap {
    pub fn lookup(&self, digest: &[u8; 32]) -> Option<&MapRow> {
        self.rows.get(&hexd(digest))
    }

    pub fn insert(&mut self, digest: [u8; 32], row: MapRow) {
        self.rows.insert(hexd(&digest), row);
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
                            wire_len: None,
                        });
                    }
                    // A manifest Slice carries the slab digest, not the page
                    // digest used as the map key. Production rebuilds MUST also
                    // call `warm_page_db_slices`, which authenticates and hashes
                    // the referenced slab ranges; guessing the key here would
                    // poison the next generation.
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

    pub fn to_objref(&self, digest: &[u8; 32]) -> Option<ObjRef> {
        self.lookup(digest).and_then(|r| {
            r.slice.is_none().then_some(ObjRef {
                object_id: r.object_id,
                digest: *digest,
                encoding_id: r.encoding_id,
                key_epoch: r.key_epoch,
                raw_len: r.raw_len,
            })
        })
    }

    /// Resolve a page digest only when the row explicitly names a slab slice.
    /// Legacy whole rows remain whole rows and are deliberately ignored here.
    pub fn to_slice(&self, digest: &[u8; 32]) -> Option<(ObjRef, u64, u64, Option<u64>)> {
        let row = self.lookup(digest)?;
        let slice = row.slice.as_ref()?;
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
            },
            slice.offset,
            slice.len,
            row.wire_len,
        ))
    }

    /// Warm page rows from authenticated slab plaintext referenced by published
    /// PageDb manifests. This is the normal post-publish/reset path; without it,
    /// every second capture would silently degrade to a full re-upload.
    pub fn warm_page_db_slices(
        &mut self,
        entries: &[Entry],
        mut resolve: impl FnMut(&ObjRef) -> Option<Vec<u8>>,
    ) -> Result<(), String> {
        for entry in entries {
            for item in &entry.items {
                if item.kind != ItemKind::Db || item.raw_len == 0 {
                    continue;
                }
                let first = item
                    .data
                    .first()
                    .ok_or_else(|| format!("{}: PageDb item has no data", item.path))?;
                let (first_slab, first_offset, first_len) = match first {
                    DataRef::Slice { slab, offset, len } => (slab, *offset, *len),
                    DataRef::Whole { .. } => {
                        return Err(format!(
                            "{}: PageDb item starts with a whole object",
                            item.path
                        ))
                    }
                };
                let first_bytes = resolve(first_slab)
                    .ok_or_else(|| format!("{}: PageDb slab is unavailable", item.path))?;
                validate_slab(first_slab, &first_bytes, &item.path)?;
                let first_piece = slab_range(&first_bytes, first_offset, first_len, &item.path)?;
                let page_size = sqlite_page_size(first_piece)
                    .ok_or_else(|| format!("{}: invalid SQLite page header", item.path))?;
                if item.raw_len % page_size as u64 != 0 {
                    return Err(format!(
                        "{}: database length is not page-aligned",
                        item.path
                    ));
                }

                let mut cached_slab = Some((first_slab.object_id, first_bytes));
                for data in &item.data {
                    let DataRef::Slice { slab, offset, len } = data else {
                        return Err(format!(
                            "{}: PageDb item contains a whole object",
                            item.path
                        ));
                    };
                    if *len == 0 || *len % page_size as u64 != 0 {
                        return Err(format!("{}: PageDb run is not page-aligned", item.path));
                    }
                    if cached_slab
                        .as_ref()
                        .is_none_or(|(object_id, _)| *object_id != slab.object_id)
                    {
                        cached_slab = Some((
                            slab.object_id,
                            resolve(slab).ok_or_else(|| {
                                format!("{}: PageDb slab is unavailable", item.path)
                            })?,
                        ));
                    }
                    let bytes = &cached_slab.as_ref().expect("cache populated").1;
                    validate_slab(slab, bytes, &item.path)?;
                    let piece = slab_range(bytes, *offset, *len, &item.path)?;
                    for (index, page) in piece.chunks_exact(page_size).enumerate() {
                        let page_digest = *blake3::hash(page).as_bytes();
                        let page_offset = offset
                            .checked_add((index * page_size) as u64)
                            .ok_or_else(|| format!("{}: PageDb page offset overflow", item.path))?;
                        self.rows.entry(hexd(&page_digest)).or_insert(MapRow {
                            object_id: slab.object_id,
                            encoding_id: slab.encoding_id,
                            key_epoch: slab.key_epoch,
                            raw_len: slab.raw_len,
                            slice: Some(MapSlice {
                                slab_digest: slab.digest,
                                offset: page_offset,
                                len: page_size as u64,
                            }),
                            wire_len: None,
                        });
                    }
                }
            }
        }
        Ok(())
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
        fs::create_dir_all(dir)?;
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
        let mut fh = fs::File::create(dir.join("dedup.bin"))?;
        fh.write_all(&wire)?;
        fh.sync_all()?;
        let mut fh = fs::File::create(dir.join("dedup.id"))?;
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
            wire_len: None,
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
    fn legacy_row_without_slice_remains_a_whole_chunk() {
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
        assert_eq!(map.to_objref(&[7; 32]).unwrap().object_id, [9; 16]);
        assert!(
            map.to_slice(&[7; 32]).is_none(),
            "PageDb must not reinterpret a legacy Chunk as a slab interior"
        );
    }

    #[test]
    fn published_slice_rows_warm_from_authenticated_page_bytes() {
        let mut slab_bytes = vec![0u8; 8192];
        slab_bytes[..16].copy_from_slice(b"SQLite format 3\0");
        slab_bytes[16..18].copy_from_slice(&4096u16.to_be_bytes());
        let slab = ObjRef {
            object_id: [0xA5; 16],
            digest: *blake3::hash(&slab_bytes).as_bytes(),
            encoding_id: 1,
            key_epoch: 2,
            raw_len: slab_bytes.len() as u64,
        };
        let entries = vec![Entry {
            entry_id: "mod/db".into(),
            adapter_version: 1,
            class: 2,
            capture_stamp: 1,
            cursor_authority: 0,
            items: vec![Item {
                path: "db".into(),
                kind: ItemKind::Db,
                mode: 0o600,
                raw_len: slab_bytes.len() as u64,
                digest: *blake3::hash(&slab_bytes).as_bytes(),
                data: vec![DataRef::Slice {
                    slab: slab.clone(),
                    offset: 0,
                    len: slab_bytes.len() as u64,
                }],
                symlink_target: String::new(),
            }],
        }];
        let first_digest = *blake3::hash(&slab_bytes[..4096]).as_bytes();
        let second_digest = *blake3::hash(&slab_bytes[4096..]).as_bytes();
        let mut map = DedupMap::default();
        map.warm_page_db_slices(&entries, |_| Some(slab_bytes.clone()))
            .unwrap();
        assert_eq!(map.to_slice(&first_digest).unwrap().1, 0);
        assert_eq!(map.to_slice(&second_digest).unwrap().1, 4096);
        assert!(map.to_objref(&first_digest).is_none());

        let mut corrupt = slab_bytes.clone();
        corrupt[100] ^= 1;
        let mut refused = DedupMap::default();
        assert!(refused
            .warm_page_db_slices(&entries, |_| Some(corrupt.clone()))
            .is_err());
        assert!(refused.rows.is_empty());
    }

    #[test]
    fn warm_from_entries_and_first_row_wins() {
        let obj = |fill: u8, epoch: u32| ObjRef {
            object_id: [fill; 16],
            digest: [7; 32],
            encoding_id: 1,
            key_epoch: epoch,
            raw_len: 10,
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
