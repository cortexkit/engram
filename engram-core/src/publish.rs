//! The local half of the publication pipeline (design §7): bridge a
//! STAGED journal into a signed §6 commit, and bind the whole
//! publication into the intent digest the reservation carries.
//!
//! Cloud interactions (reserve/upload/CAS) are the account-DO model's
//! job (src/cloud/account.rs, schedule-tested); this module produces
//! the two artifacts they consume:
//! - the SignedCommit (manifest object plaintext), and
//! - the intent digest binding {upload set, pin set, manifest ref,
//!   expected head, totals} — a reservation retry with any different
//!   component is rejected server-side (complete intent binding).

use ed25519_dalek::SigningKey;

use crate::commit::{
    CommitHeader, CommitRef, DataRef, Entry, Item, ItemKind, ObjRef, SignedCommit,
};
use crate::staging::Journal;

pub const CTX_INTENT: &str = "engram/v1/intent";

/// Convert a STAGED journal into sorted §6 entries. Every staged item
/// becomes a File item whose chunks are Whole DataRefs (slab slicing
/// arrives with the small-file slab slice).
pub fn journal_to_entries(journal: &Journal, key_epoch: u32, capture_stamp: u64) -> Vec<Entry> {
    let mut entries: Vec<Entry> = journal
        .entries
        .iter()
        .map(|(entry_id, items)| Entry {
            entry_id: entry_id.clone(),
            adapter_version: 1,
            class: 2, // filetree (log/store mechanisms land with the module slice)
            capture_stamp,
            cursor_authority: 0,
            items: items
                .iter()
                .map(|si| Item {
                    path: si.path.clone(),
                    kind: ItemKind::File,
                    mode: 0o644,
                    raw_len: si.raw_len,
                    digest: si.digest,
                    data: si
                        .chunks
                        .iter()
                        .map(|c| DataRef::Whole {
                            obj: ObjRef {
                                object_id: c.object_id,
                                digest: c.digest,
                                encoding_id: 1, // zstd — staging seals with it
                                key_epoch,
                                raw_len: c.raw_len,
                            },
                        })
                        .collect(),
                    symlink_target: String::new(),
                })
                .collect(),
        })
        .collect();
    entries.sort_by(|a, b| a.entry_id.cmp(&b.entry_id));
    entries
}

/// Everything the reservation binds (§7 RESERVED). `upload_set` is
/// (object_id, wire_len) for objects this publication PUTs; `pin_set`
/// is object_ids reused by reference (dedup).
pub struct PublicationIntent {
    pub upload_set: Vec<([u8; 16], u64)>,
    pub pin_set: Vec<[u8; 16]>,
    pub manifest: CommitRef,
    pub expected_head: CommitRef,
    pub total_bytes: u64,
    pub object_count: u64,
}

impl PublicationIntent {
    /// Canonical intent digest (§7): BLAKE3(ctx || canonical encoding).
    /// Sets are sorted before encoding — the digest must not depend on
    /// upload scheduling order.
    pub fn digest(&self) -> [u8; 32] {
        let mut uploads = self.upload_set.clone();
        uploads.sort();
        let mut pins = self.pin_set.clone();
        pins.sort();

        let mut bytes = Vec::new();
        bytes.extend_from_slice(&(uploads.len() as u32).to_le_bytes());
        for (id, wire_len) in &uploads {
            bytes.extend_from_slice(id);
            bytes.extend_from_slice(&wire_len.to_le_bytes());
        }
        bytes.extend_from_slice(&(pins.len() as u32).to_le_bytes());
        for id in &pins {
            bytes.extend_from_slice(id);
        }
        for r in [&self.manifest, &self.expected_head] {
            bytes.extend_from_slice(&r.object_id);
            bytes.extend_from_slice(&r.commit_hash);
            bytes.extend_from_slice(&r.key_epoch.to_le_bytes());
            bytes.push(r.encoding_id);
        }
        bytes.extend_from_slice(&self.total_bytes.to_le_bytes());
        bytes.extend_from_slice(&self.object_count.to_le_bytes());

        let mut h = blake3::Hasher::new();
        h.update(CTX_INTENT.as_bytes());
        h.update(&bytes);
        *h.finalize().as_bytes()
    }
}

/// Build the signed commit + intent for a STAGED journal (no dedup
/// reuse yet: every staged object uploads; pin_set arrives with the
/// dedup-map slice).
#[allow(clippy::too_many_arguments)]
pub fn build_publication(
    journal: &Journal,
    staged_wire_lens: &[([u8; 16], u64)],
    manifest_object_id: [u8; 16],
    header: CommitHeader,
    signing_key: &SigningKey,
    key_epoch: u32,
    capture_stamp: u64,
    expected_head: CommitRef,
) -> (SignedCommit, Vec<Entry>, PublicationIntent) {
    let entries = journal_to_entries(journal, key_epoch, capture_stamp);
    let commit = SignedCommit::build(header, &entries, signing_key);
    let manifest = CommitRef {
        object_id: manifest_object_id,
        commit_hash: commit.commit_hash(),
        key_epoch,
        encoding_id: 1,
    };
    let total_bytes: u64 = staged_wire_lens.iter().map(|(_, l)| l).sum();
    let intent = PublicationIntent {
        upload_set: staged_wire_lens.to_vec(),
        pin_set: vec![],
        manifest,
        expected_head,
        total_bytes,
        object_count: staged_wire_lens.len() as u64,
    };
    (commit, entries, intent)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::staging::{ChunkRef, StagedItem};
    use std::collections::BTreeMap;

    fn journal() -> Journal {
        let mut entries = BTreeMap::new();
        entries.insert(
            "configs/tree".to_string(),
            vec![StagedItem {
                path: "a.toml".into(),
                raw_len: 10,
                digest: [1; 32],
                chunks: vec![ChunkRef { object_id: [2; 16], digest: [3; 32], raw_len: 10 }],
            }],
        );
        Journal { module_id: "configs".into(), entries, complete: true }
    }

    fn head(fill: u8) -> CommitRef {
        CommitRef { object_id: [fill; 16], commit_hash: [fill; 32], key_epoch: 0, encoding_id: 1 }
    }

    fn header() -> CommitHeader {
        CommitHeader {
            fmt_features: 0,
            writer_device_id: [0xD1; 16],
            writer_device_seq: 1,
            control_head: [0xC0; 32],
            parents: vec![head(0xE0)],
            key_epoch: 0,
            entries_hash: [0; 32],
            state_root: [0; 32],
            checkpoint: false,
            checkpoint_anchors: vec![],
            header_archives: vec![],
        }
    }

    #[test]
    fn journal_bridges_to_verifiable_commit() {
        let key = SigningKey::from_bytes(&[7; 32]);
        let (commit, entries, intent) = build_publication(
            &journal(),
            &[([2; 16], 4139)],
            [9; 16],
            header(),
            &key,
            0,
            123,
            head(0xE0),
        );
        assert!(commit.verify(&key.verifying_key()));
        assert!(commit.body_matches(&entries));
        assert_eq!(intent.manifest.commit_hash, commit.commit_hash());
        assert_eq!(intent.total_bytes, 4139);
        assert_eq!(intent.object_count, 1);
    }

    /// The complete-intent-binding property (§7): ANY component change
    /// — upload set, totals, manifest ref, expected head — changes the
    /// digest, so a divergent retry is rejectable server-side.
    #[test]
    fn intent_digest_binds_every_component() {
        let key = SigningKey::from_bytes(&[7; 32]);
        let build = |wire: u64, head_fill: u8| {
            build_publication(
                &journal(),
                &[([2; 16], wire)],
                [9; 16],
                header(),
                &key,
                0,
                123,
                head(head_fill),
            )
            .2
            .digest()
        };
        let base = build(4139, 0xE0);
        assert_ne!(base, build(4140, 0xE0), "wire_len must bind");
        assert_ne!(base, build(4139, 0xE1), "expected_head must bind");

        // Order independence: shuffled upload set, same digest.
        let mk = |ids: &[([u8; 16], u64)]| PublicationIntent {
            upload_set: ids.to_vec(),
            pin_set: vec![],
            manifest: head(1),
            expected_head: head(2),
            total_bytes: 3,
            object_count: 2,
        };
        let a = mk(&[([1; 16], 1), ([2; 16], 2)]);
        let b = mk(&[([2; 16], 2), ([1; 16], 1)]);
        assert_eq!(a.digest(), b.digest(), "scheduling order must NOT bind");
    }

    #[test]
    fn entries_sorted_regardless_of_journal_order() {
        let mut j = journal();
        j.entries.insert(
            "alfonso/docs".to_string(),
            vec![StagedItem { path: "d.md".into(), raw_len: 1, digest: [4; 32], chunks: vec![] }],
        );
        let entries = journal_to_entries(&j, 0, 1);
        let ids: Vec<_> = entries.iter().map(|e| e.entry_id.as_str()).collect();
        assert_eq!(ids, vec!["alfonso/docs", "configs/tree"]);
    }
}
