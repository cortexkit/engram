//! Manifest commits (design §6): canonical encoding, header/body
//! split, state root, Ed25519 signing.
//!
//! Canonical rules (6.1): fixed field order, little-endian fixed-width
//! ints, u32 length prefixes for byte strings and lists, no optional
//! fields, no maps. Byte-identical re-encode is a golden-vector
//! requirement (F37). Domain separation: every hash/signature is
//! blake3(context || bytes) with the §6.1 context strings.
//!
//! The signature covers the HEADER ONLY (gate-3 finding 8); the header
//! commits to the body via `entries_hash`, so a header record
//! `{commit_header, sig}` self-verifies forever after body pruning.
//!
//! Spike scope: FullSnapshot payloads (deltas are §6.3 and arrive with
//! the retention slice — the wire variant tag is reserved here so the
//! encoding is forward-stable).

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};

pub const CTX_COMMIT: &str = "engram/v1/commit";
pub const CTX_ENTRIES: &str = "engram/v1/entries";
pub const CTX_ROOT_LEAF: &str = "engram/v1/state-root/leaf";
pub const CTX_ROOT_NODE: &str = "engram/v1/state-root/node";

/// §6.0: the universal commit reference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitRef {
    pub object_id: [u8; 16],
    pub commit_hash: [u8; 32],
    pub key_epoch: u32,
    pub encoding_id: u8,
}

/// §6.0: chunk/slab object reference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjRef {
    pub object_id: [u8; 16],
    pub digest: [u8; 32],
    pub encoding_id: u8,
    pub key_epoch: u32,
    pub raw_len: u64,
}

/// §6.1a DataRef: whole object or slab slice (gate-3 finding 9).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DataRef {
    Whole { obj: ObjRef },
    Slice { slab: ObjRef, offset: u64, len: u64 },
}

/// §6.1a Item kinds — closed set for fmt=1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ItemKind {
    File = 0,
    Symlink = 1,
    Db = 2,
    WalSegment = 3,
    /// Canonical deletion marker (gate-3 finding 10) — no data fields.
    Tombstone = 4,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    pub path: String,
    pub kind: ItemKind,
    pub mode: u16,
    pub raw_len: u64,
    pub digest: [u8; 32],
    pub data: Vec<DataRef>,
    /// Empty string = none (canonical encoding has no optionals).
    pub symlink_target: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub entry_id: String,
    pub adapter_version: u32,
    pub class: u8,
    pub capture_stamp: u64,
    pub cursor_authority: u8,
    /// Spike: FullSnapshot only (variant tag 0 on the wire; tag 1 =
    /// DeltaRef, reserved for the retention slice).
    pub items: Vec<Item>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitHeader {
    pub fmt_features: u64,
    pub writer_device_id: [u8; 16],
    pub writer_device_seq: u64,
    pub control_head: [u8; 32],
    pub parents: Vec<CommitRef>,
    pub key_epoch: u32,
    pub entries_hash: [u8; 32],
    pub state_root: [u8; 32],
    pub checkpoint: bool,
    pub checkpoint_anchors: Vec<CommitRef>,
    /// ArchiveRef list — empty on non-checkpoints (spike: always empty;
    /// archives arrive with the retention slice).
    pub header_archives: Vec<(ObjRef, [u8; 16], u64, u64)>,
}

/// Canonical little-endian writer (6.1 rules).
#[derive(Default)]
struct Enc(Vec<u8>);

impl Enc {
    fn u8(&mut self, v: u8) {
        self.0.push(v);
    }
    fn u16(&mut self, v: u16) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    fn bytes_fixed(&mut self, v: &[u8]) {
        self.0.extend_from_slice(v);
    }
    fn bytes(&mut self, v: &[u8]) {
        self.u32(v.len() as u32);
        self.0.extend_from_slice(v);
    }
}

fn enc_objref(e: &mut Enc, r: &ObjRef) {
    e.bytes_fixed(&r.object_id);
    e.bytes_fixed(&r.digest);
    e.u8(r.encoding_id);
    e.u32(r.key_epoch);
    e.u64(r.raw_len);
}

fn enc_commitref(e: &mut Enc, r: &CommitRef) {
    e.bytes_fixed(&r.object_id);
    e.bytes_fixed(&r.commit_hash);
    e.u32(r.key_epoch);
    e.u8(r.encoding_id);
}

fn enc_item(e: &mut Enc, i: &Item) {
    e.bytes(i.path.as_bytes());
    e.u8(i.kind as u8);
    e.u16(i.mode);
    e.u64(i.raw_len);
    e.bytes_fixed(&i.digest);
    e.u32(i.data.len() as u32);
    for d in &i.data {
        match d {
            DataRef::Whole { obj } => {
                e.u8(0);
                enc_objref(e, obj);
            }
            DataRef::Slice { slab, offset, len } => {
                e.u8(1);
                enc_objref(e, slab);
                e.u64(*offset);
                e.u64(*len);
            }
        }
    }
    e.bytes(i.symlink_target.as_bytes());
}

fn enc_entry(e: &mut Enc, en: &Entry) {
    e.bytes(en.entry_id.as_bytes());
    e.u32(en.adapter_version);
    e.u8(en.class);
    e.u64(en.capture_stamp);
    e.u8(en.cursor_authority);
    e.u8(0); // payload variant: 0 = FullSnapshot (1 = DeltaRef, reserved)
    e.u32(en.items.len() as u32);
    for i in &en.items {
        enc_item(e, i);
    }
}

/// Canonical body bytes (entries sorted by entry_id — caller-enforced,
/// checked here).
pub fn encode_body(entries: &[Entry]) -> Vec<u8> {
    debug_assert!(
        entries.windows(2).all(|w| w[0].entry_id < w[1].entry_id),
        "entries must be sorted by entry_id, unique"
    );
    let mut e = Enc::default();
    e.u32(entries.len() as u32);
    for en in entries {
        enc_entry(&mut e, en);
    }
    e.0
}

pub fn encode_header(h: &CommitHeader) -> Vec<u8> {
    let mut e = Enc::default();
    e.u64(h.fmt_features);
    e.bytes_fixed(&h.writer_device_id);
    e.u64(h.writer_device_seq);
    e.bytes_fixed(&h.control_head);
    e.u32(h.parents.len() as u32);
    for p in &h.parents {
        enc_commitref(&mut e, p);
    }
    e.u32(h.key_epoch);
    e.bytes_fixed(&h.entries_hash);
    e.bytes_fixed(&h.state_root);
    e.u8(h.checkpoint as u8);
    e.u32(h.checkpoint_anchors.len() as u32);
    for a in &h.checkpoint_anchors {
        enc_commitref(&mut e, a);
    }
    e.u32(h.header_archives.len() as u32);
    for (obj, device_id, from_seq, to_seq) in &h.header_archives {
        enc_objref(&mut e, obj);
        e.bytes_fixed(device_id);
        e.u64(*from_seq);
        e.u64(*to_seq);
    }
    e.0
}

fn ctx_hash(ctx: &str, bytes: &[u8]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(ctx.as_bytes());
    h.update(bytes);
    *h.finalize().as_bytes()
}

pub fn entries_hash(body_bytes: &[u8]) -> [u8; 32] {
    ctx_hash(CTX_ENTRIES, body_bytes)
}

/// §6.1b: Merkle root over resolved entries. Leaf = hash(ctx || entry_id
/// || canonical FullSnapshot bytes); sorted by entry_id (encode order);
/// odd node promoted.
pub fn state_root(entries: &[Entry]) -> [u8; 32] {
    let mut level: Vec<[u8; 32]> = entries
        .iter()
        .map(|en| {
            let mut e = Enc::default();
            e.u32(en.items.len() as u32);
            for i in &en.items {
                enc_item(&mut e, i);
            }
            let mut h = blake3::Hasher::new();
            h.update(CTX_ROOT_LEAF.as_bytes());
            h.update(en.entry_id.as_bytes());
            h.update(&e.0);
            *h.finalize().as_bytes()
        })
        .collect();
    if level.is_empty() {
        return ctx_hash(CTX_ROOT_NODE, b"");
    }
    while level.len() > 1 {
        level = level
            .chunks(2)
            .map(|pair| {
                if pair.len() == 2 {
                    let mut h = blake3::Hasher::new();
                    h.update(CTX_ROOT_NODE.as_bytes());
                    h.update(&pair[0]);
                    h.update(&pair[1]);
                    *h.finalize().as_bytes()
                } else {
                    pair[0] // odd node promoted
                }
            })
            .collect();
    }
    level[0]
}

/// A signed commit: header + signature (+ body, prunable).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedCommit {
    pub header: CommitHeader,
    pub sig: [u8; 64],
}

impl SignedCommit {
    /// Build + sign from body entries (computes entries_hash and
    /// state_root; the caller supplies everything else).
    pub fn build(mut header: CommitHeader, entries: &[Entry], key: &SigningKey) -> Self {
        let body = encode_body(entries);
        header.entries_hash = entries_hash(&body);
        header.state_root = state_root(entries);
        let digest = ctx_hash(CTX_COMMIT, &encode_header(&header));
        let sig = key.sign(&digest).to_bytes();
        Self { header, sig }
    }

    /// `commit_hash` = the signature's digest (§6.1: one value).
    pub fn commit_hash(&self) -> [u8; 32] {
        ctx_hash(CTX_COMMIT, &encode_header(&self.header))
    }

    /// Header-record verification — works forever, body or no body.
    pub fn verify(&self, pubkey: &VerifyingKey) -> bool {
        let digest = self.commit_hash();
        let Ok(sig) = Signature::from_slice(&self.sig) else {
            return false;
        };
        pubkey.verify(&digest, &sig).is_ok()
    }

    /// Body validation (§6.1): entries_hash must match the decoded body.
    pub fn body_matches(&self, entries: &[Entry]) -> bool {
        entries_hash(&encode_body(entries)) == self.header.entries_hash
    }

    /// Stored manifest plaintext: {header, sig, body} (§6.1).
    pub fn to_manifest_plaintext(&self, entries: &[Entry]) -> Vec<u8> {
        let hb = encode_header(&self.header);
        let mut e = Enc::default();
        e.bytes(&hb);
        e.bytes_fixed(&self.sig);
        e.bytes(&encode_body(entries));
        e.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> SigningKey {
        SigningKey::from_bytes(&[0x42; 32])
    }

    fn item(path: &str, fill: u8) -> Item {
        Item {
            path: path.into(),
            kind: ItemKind::File,
            mode: 0o644,
            raw_len: 10,
            digest: [fill; 32],
            data: vec![DataRef::Whole {
                obj: ObjRef {
                    object_id: [fill; 16],
                    digest: [fill; 32],
                    encoding_id: 1,
                    key_epoch: 0,
                    raw_len: 10,
                },
            }],
            symlink_target: String::new(),
        }
    }

    fn entry(id: &str, items: Vec<Item>) -> Entry {
        Entry {
            entry_id: id.into(),
            adapter_version: 1,
            class: 2,
            capture_stamp: 1_720_000_000_000_000,
            cursor_authority: 0,
            items,
        }
    }

    fn header() -> CommitHeader {
        CommitHeader {
            fmt_features: 0,
            writer_device_id: [0xD1; 16],
            writer_device_seq: 7,
            control_head: [0xC0; 32],
            parents: vec![],
            key_epoch: 0,
            entries_hash: [0; 32],
            state_root: [0; 32],
            checkpoint: false,
            checkpoint_anchors: vec![],
            header_archives: vec![],
        }
    }

    #[test]
    fn canonical_reencode_is_byte_identical() {
        let entries = vec![entry("a", vec![item("x", 1)]), entry("b", vec![item("y", 2)])];
        let one = encode_body(&entries);
        let two = encode_body(&entries.clone());
        assert_eq!(one, two);
    }

    #[test]
    fn sign_verify_and_header_record_survives_body_pruning() {
        let entries = vec![entry("a", vec![item("x", 1)])];
        let sc = SignedCommit::build(header(), &entries, &key());
        assert!(sc.verify(&key().verifying_key()));
        assert!(sc.body_matches(&entries));
        // Header record = {header, sig}: verification needs NO body.
        let pruned = SignedCommit { header: sc.header.clone(), sig: sc.sig };
        assert!(pruned.verify(&key().verifying_key()));
    }

    #[test]
    fn body_tamper_detected_via_entries_hash() {
        let entries = vec![entry("a", vec![item("x", 1)])];
        let sc = SignedCommit::build(header(), &entries, &key());
        let tampered = vec![entry("a", vec![item("x", 9)])];
        assert!(!sc.body_matches(&tampered));
    }

    #[test]
    fn header_tamper_fails_signature() {
        let entries = vec![entry("a", vec![item("x", 1)])];
        let mut sc = SignedCommit::build(header(), &entries, &key());
        sc.header.writer_device_seq = 8;
        assert!(!sc.verify(&key().verifying_key()));
    }

    /// §6.1b: equal resolved state ⇒ equal root, and the root is
    /// sensitive to any item change.
    #[test]
    fn state_root_deterministic_and_sensitive() {
        let a = vec![entry("a", vec![item("x", 1)]), entry("b", vec![item("y", 2)])];
        let b = vec![entry("a", vec![item("x", 1)]), entry("b", vec![item("y", 2)])];
        assert_eq!(state_root(&a), state_root(&b));
        let c = vec![entry("a", vec![item("x", 1)]), entry("b", vec![item("y", 3)])];
        assert_ne!(state_root(&a), state_root(&c));
    }

    /// Different writers signing identical content produce distinct
    /// commit hashes (writer is in the header) — equivocation evidence
    /// requires SAME writer+seq, different content; that pair is what
    /// §2 detects. Here: same content, same seq, two devices = fine.
    #[test]
    fn commit_hash_binds_writer() {
        let entries = vec![entry("a", vec![item("x", 1)])];
        let sc1 = SignedCommit::build(header(), &entries, &key());
        let mut h2 = header();
        h2.writer_device_id = [0xD2; 16];
        let sc2 = SignedCommit::build(h2, &entries, &key());
        assert_ne!(sc1.commit_hash(), sc2.commit_hash());
    }

    #[test]
    fn tombstone_and_slice_encode() {
        let mut tomb = item("gone", 3);
        tomb.kind = ItemKind::Tombstone;
        tomb.data.clear();
        tomb.raw_len = 0;
        let sliced = Item {
            path: "packed".into(),
            kind: ItemKind::File,
            mode: 0o600,
            raw_len: 5,
            digest: [7; 32],
            data: vec![DataRef::Slice {
                slab: ObjRef {
                    object_id: [8; 16],
                    digest: [8; 32],
                    encoding_id: 1,
                    key_epoch: 0,
                    raw_len: 100,
                },
                offset: 10,
                len: 5,
            }],
            symlink_target: String::new(),
        };
        let entries = vec![entry("e", vec![tomb, sliced])];
        let sc = SignedCommit::build(header(), &entries, &key());
        assert!(sc.verify(&key().verifying_key()));
        assert!(sc.body_matches(&entries));
    }
}
