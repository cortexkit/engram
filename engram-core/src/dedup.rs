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

use crate::commit::{DataRef, Entry, ObjRef};
use crate::envelope::{open, seal, Encoding, ObjectContext, ObjectType};
use crate::staging::StageError;

/// Serialized map rows. Key = hex of plaintext digest.
#[derive(Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DedupMap {
    pub rows: BTreeMap<String, MapRow>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MapRow {
    pub object_id: [u8; 16],
    pub encoding_id: u8,
    pub key_epoch: u32,
    pub raw_len: u64,
    /// Wire size learned when this object was published locally. Legacy map
    /// rows omit it; a generation using such a row cannot claim complete
    /// saturation accounting until the object is observed again.
    #[serde(default)]
    pub wire_len: Option<u64>,
}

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
                            wire_len: None,
                        });
                    }
                    // Slices reference slab interiors — the slab itself
                    // is reusable only whole, and slab dedup rides the
                    // slab slice of work.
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
        self.lookup(digest).map(|r| ObjRef {
            object_id: r.object_id,
            digest: *digest,
            encoding_id: r.encoding_id,
            key_epoch: r.key_epoch,
            raw_len: r.raw_len,
        })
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
