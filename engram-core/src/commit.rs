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

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

use crate::control::{ChainError, ControlRecord, RosterFold};

mod pieced;
mod session_v2;
pub use pieced::*;
pub use session_v2::*;

pub const CTX_COMMIT: &str = "engram/v1/commit";
pub const CTX_ENTRIES: &str = "engram/v1/entries";
pub const CTX_ROOT_LEAF: &str = "engram/v1/state-root/leaf";
pub const CTX_ROOT_NODE: &str = "engram/v1/state-root/node";

/// §6.0: the universal commit reference.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommitRef {
    pub object_id: [u8; 16],
    pub commit_hash: [u8; 32],
    pub key_epoch: u32,
    pub encoding_id: u8,
}

/// §6.0: chunk/slab object reference.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjRef {
    pub object_id: [u8; 16],
    pub digest: [u8; 32],
    pub encoding_id: u8,
    pub key_epoch: u32,
    pub raw_len: u64,
    /// Exact sealed-object length used by v2 claim and reuse admission.
    pub wire_len: u64,
    /// BLAKE3 of the complete sealed object wire.
    pub wire_b3: [u8; 32],
}

/// Maximum children in either a leaf or super session index.
pub const SESSION_INDEX_FANOUT: usize = 448;
pub const SESSION_SUPER_SLOTS: usize = 128;
pub const OBJ_REF_ENCODED_LEN: usize = 101;
pub const TAGGED_OBJ_REF_ENCODED_LEN: usize = 102;
const SESSION_INDEX_MAGIC: [u8; 4] = *b"ESI1";
const SESSION_COMMIT_MAGIC: [u8; 4] = *b"ESC1";
const CTX_SESSION_COMMIT: &str = "engram/v1/session-commit";

/// Depth is explicit: super indexes cannot contain other super indexes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum SessionIndexLevel {
    Leaf = 0,
    Super = 1,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[repr(u8)]
pub enum SessionIndexChildKind {
    Slab = 0,
    HeaderArchive = 1,
    LeafIndex = 2,
}

impl SessionIndexLevel {
    fn allows(self, kind: SessionIndexChildKind) -> bool {
        matches!(
            (self, kind),
            (
                Self::Leaf,
                SessionIndexChildKind::Slab | SessionIndexChildKind::HeaderArchive
            ) | (Self::Super, SessionIndexChildKind::LeafIndex)
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionIndexEntry {
    pub kind: SessionIndexChildKind,
    pub obj: ObjRef,
}

/// Entries retain record order; slabs and archives share the leaf fan-out cap.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionIndex {
    pub level: SessionIndexLevel,
    pub entries: Vec<SessionIndexEntry>,
}

impl SessionIndex {
    pub fn encode(&self) -> Result<Vec<u8>, &'static str> {
        if self.entries.len() > SESSION_INDEX_FANOUT {
            return Err("session_index_fanout_exceeded");
        }
        let mut e = Enc::default();
        e.bytes_fixed(&SESSION_INDEX_MAGIC);
        e.u8(self.level as u8);
        e.u32(self.entries.len() as u32);
        for entry in &self.entries {
            if !self.level.allows(entry.kind) {
                return Err("session_index_child_kind_invalid");
            }
            e.u8(entry.kind as u8);
            enc_objref(&mut e, &entry.obj);
        }
        Ok(e.0)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, &'static str> {
        let malformed = "session_index_malformed";
        let mut c = decode::Cursor::new(bytes);
        if c.fixed::<4>() != Some(SESSION_INDEX_MAGIC) {
            return Err(malformed);
        }
        let level = match c.u8() {
            Some(0) => SessionIndexLevel::Leaf,
            Some(1) => SessionIndexLevel::Super,
            _ => return Err("session_index_level_unknown"),
        };
        let count = c.u32().ok_or(malformed)? as usize;
        if count > SESSION_INDEX_FANOUT {
            return Err("session_index_fanout_exceeded");
        }
        let mut entries = Vec::with_capacity(count);
        for _ in 0..count {
            let kind = match c.u8() {
                Some(0) => SessionIndexChildKind::Slab,
                Some(1) => SessionIndexChildKind::HeaderArchive,
                Some(2) => SessionIndexChildKind::LeafIndex,
                _ => return Err("session_index_child_kind_unknown"),
            };
            if !level.allows(kind) {
                return Err("session_index_child_kind_invalid");
            }
            entries.push(SessionIndexEntry {
                kind,
                obj: decode::objref(&mut c).ok_or(malformed)?,
            });
        }
        if !c.done() {
            return Err(malformed);
        }
        Ok(Self { level, entries })
    }
}

/// Flat session state, independent of the snapshot manifest format. Closed
/// super indexes are carried in record order, never through a parent chain.
/// Stream ends are reconstructed from records, not stored in this bounded body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionCommit {
    pub closed_super_indexes: Vec<ObjRef>,
    pub open_super_index: Option<ObjRef>,
    pub open_leaf: Option<ObjRef>,
    pub open_slab: Option<ObjRef>,
    /// Last WAL sequence incorporated into the indexed record history (F).
    pub folded_seq: u64,
    /// First WAL sequence of the open slab; local pruning must keep records
    /// from this sequence onward so that the slab can be rewritten.
    pub retention_floor: u64,
}

fn enc_optional_objref(e: &mut Enc, obj: &Option<ObjRef>) {
    e.u8(u8::from(obj.is_some()));
    if let Some(obj) = obj {
        enc_objref(e, obj);
    }
}

fn dec_optional_objref(c: &mut decode::Cursor<'_>) -> Option<Option<ObjRef>> {
    match c.u8()? {
        0 => Some(None),
        1 => Some(Some(decode::objref(c)?)),
        _ => None,
    }
}

impl SessionCommit {
    pub fn encode(&self) -> Result<Vec<u8>, &'static str> {
        if self.closed_super_indexes.len() > SESSION_SUPER_SLOTS {
            return Err("session_index_slots_exhausted");
        }
        let mut e = Enc::default();
        e.bytes_fixed(&SESSION_COMMIT_MAGIC);
        self.encode_fields(&mut e);
        Ok(e.0)
    }

    fn encode_fields(&self, e: &mut Enc) {
        e.u64(self.folded_seq);
        e.u64(self.retention_floor);
        e.u32(self.closed_super_indexes.len() as u32);
        for obj in &self.closed_super_indexes {
            enc_objref(e, obj);
        }
        enc_optional_objref(e, &self.open_super_index);
        enc_optional_objref(e, &self.open_leaf);
        enc_optional_objref(e, &self.open_slab);
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, &'static str> {
        let malformed = "session_commit_malformed";
        let mut c = decode::Cursor::new(bytes);
        if c.fixed::<4>() != Some(SESSION_COMMIT_MAGIC) {
            return Err(malformed);
        }
        let body = Self::decode_fields(&mut c)?;
        if !c.done() {
            return Err(malformed);
        }
        Ok(body)
    }

    fn decode_fields(c: &mut decode::Cursor<'_>) -> Result<Self, &'static str> {
        let malformed = "session_commit_malformed";
        let folded_seq = c.u64().ok_or(malformed)?;
        let retention_floor = c.u64().ok_or(malformed)?;
        let count = c.u32().ok_or(malformed)? as usize;
        if count > SESSION_SUPER_SLOTS {
            return Err("session_index_slots_exhausted");
        }
        let mut closed_super_indexes = Vec::with_capacity(count);
        for _ in 0..count {
            closed_super_indexes.push(decode::objref(c).ok_or(malformed)?);
        }
        let open_super_index = dec_optional_objref(c).ok_or(malformed)?;
        let open_leaf = dec_optional_objref(c).ok_or(malformed)?;
        let open_slab = dec_optional_objref(c).ok_or(malformed)?;
        Ok(Self {
            closed_super_indexes,
            open_super_index,
            open_leaf,
            open_slab,
            folded_seq,
            retention_floor,
        })
    }
}

/// The signature authenticates the entire flat session body. The caller must
/// obtain the verifying key from the authorized device roster.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedSessionCommit {
    pub body: SessionCommit,
    pub sig: [u8; 64],
}

impl SignedSessionCommit {
    pub fn build(body: SessionCommit, key: &SigningKey) -> Result<Self, &'static str> {
        let digest = ctx_hash(CTX_SESSION_COMMIT, &body.encode()?);
        Ok(Self {
            body,
            sig: key.sign(&digest).to_bytes(),
        })
    }

    pub fn commit_hash(&self) -> Result<[u8; 32], &'static str> {
        Ok(ctx_hash(CTX_SESSION_COMMIT, &self.body.encode()?))
    }

    pub fn verify(&self, key: &VerifyingKey) -> bool {
        let Ok(digest) = self.commit_hash() else {
            return false;
        };
        key.verify_strict(&digest, &Signature::from_bytes(&self.sig))
            .is_ok()
    }

    pub fn to_plaintext(&self) -> Result<Vec<u8>, &'static str> {
        let mut bytes = self.body.encode()?;
        bytes.extend_from_slice(&self.sig);
        Ok(bytes)
    }

    /// Parse the body and signature without authenticating them. Call `verify`
    /// with the authorized writer's key before trusting the decoded body.
    pub fn decode_plaintext(bytes: &[u8]) -> Result<Self, &'static str> {
        let split = bytes
            .len()
            .checked_sub(64)
            .ok_or("session_commit_malformed")?;
        let body = SessionCommit::decode(&bytes[..split])?;
        let sig = bytes[split..]
            .try_into()
            .map_err(|_| "session_commit_malformed")?;
        Ok(Self { body, sig })
    }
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
    e.u64(r.wire_len);
    e.bytes_fixed(&r.wire_b3);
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

/// Reject manifests with strings or collections that the canonical decoder
/// cannot read, before signing or emitting their bytes.
pub fn validate_body_limits(entries: &[Entry]) -> Result<(), &'static str> {
    if entries.len() > 1 << 20 {
        return Err("manifest_entry_count_over_cap");
    }
    for entry in entries {
        if entry.entry_id.len() > 4096 {
            return Err("manifest_string_over_cap");
        }
        if entry.items.len() > 1 << 20 {
            return Err("manifest_item_count_over_cap");
        }
        for item in &entry.items {
            if item.path.len() > 4096 || item.symlink_target.len() > 4096 {
                return Err("manifest_string_over_cap");
            }
            if item.data.len() > 1 << 16 {
                return Err("manifest_ref_count_over_cap");
            }
        }
    }
    Ok(())
}

/// Encode canonical body bytes; callers supply sorted, unique entry ids.
/// Collection and string bounds are enforced in all build profiles.
pub fn encode_body(entries: &[Entry]) -> Result<Vec<u8>, &'static str> {
    validate_body_limits(entries)?;
    if !entries.windows(2).all(|w| w[0].entry_id < w[1].entry_id) {
        return Err("manifest_entries_not_canonical");
    }
    let mut e = Enc::default();
    e.u32(entries.len() as u32);
    for en in entries {
        enc_entry(&mut e, en);
    }
    Ok(e.0)
}

pub fn encode_header(h: &CommitHeader) -> Result<Vec<u8>, &'static str> {
    validate_header_limits(h)?;
    Ok(header_bytes(h))
}

fn validate_header_limits(h: &CommitHeader) -> Result<(), &'static str> {
    if h.parents.len() > 64 || h.checkpoint_anchors.len() > 64 || h.header_archives.len() > 4096 {
        return Err("manifest_header_over_cap");
    }
    Ok(())
}

// Hashing is total even for caller-constructed headers; signing and verification
// enforce decoder limits before using this representation as authority.
fn header_bytes(h: &CommitHeader) -> Vec<u8> {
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
/// Entry ids remain unprefixed because this is the frozen v1 root format;
/// entries_hash independently binds the length-prefixed complete entry body.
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
    pub fn build(
        mut header: CommitHeader,
        entries: &[Entry],
        key: &SigningKey,
    ) -> Result<Self, &'static str> {
        // The bit tells readers the body is a pieced root; an unpieced body
        // under it would be refused by every reader that knows the bit.
        if header.fmt_features & PIECED_INDEX != 0 {
            return Err("manifest_pieced_bit_on_unpieced_body");
        }
        let body = encode_body(entries)?;
        header.entries_hash = entries_hash(&body);
        header.state_root = state_root(entries);
        let digest = ctx_hash(CTX_COMMIT, &encode_header(&header)?);
        let sig = key.sign(&digest).to_bytes();
        Ok(Self { header, sig })
    }

    /// `commit_hash` = the signature's digest (§6.1: one value).
    pub fn commit_hash(&self) -> [u8; 32] {
        ctx_hash(CTX_COMMIT, &header_bytes(&self.header))
    }

    /// Header-record verification — works forever, body or no body.
    pub fn verify(&self, pubkey: &VerifyingKey) -> bool {
        if validate_header_limits(&self.header).is_err() {
            return false;
        }
        let digest = self.commit_hash();
        let Ok(sig) = Signature::from_slice(&self.sig) else {
            return false;
        };
        pubkey.verify_strict(&digest, &sig).is_ok()
    }

    /// Body validation (§6.1): entries_hash must match the decoded body.
    pub fn body_matches(&self, entries: &[Entry]) -> bool {
        encode_body(entries).is_ok_and(|body| {
            entries_hash(&body) == self.header.entries_hash
                && state_root(entries) == self.header.state_root
        })
    }

    /// Stored manifest plaintext: {header, sig, body} (§6.1).
    pub fn to_manifest_plaintext(&self, entries: &[Entry]) -> Result<Vec<u8>, &'static str> {
        if self.header.fmt_features & PIECED_INDEX != 0 {
            return Err("manifest_pieced_bit_on_unpieced_body");
        }
        let hb = encode_header(&self.header)?;
        let mut e = Enc::default();
        e.bytes(&hb);
        e.bytes_fixed(&self.sig);
        e.bytes(&encode_body(entries)?);
        Ok(e.0)
    }
}

/// Strict decoder for the canonical encodings (the restore path and
/// any cold reader). Every read is bounds-checked; counts are capped
/// per the §6.1 bounds BEFORE allocation; trailing bytes reject.
mod decode {
    use super::*;

    pub struct Cursor<'a> {
        b: &'a [u8],
        at: usize,
    }

    impl<'a> Cursor<'a> {
        pub fn new(b: &'a [u8]) -> Self {
            Self { b, at: 0 }
        }
        pub fn done(&self) -> bool {
            self.at == self.b.len()
        }
        pub fn u8(&mut self) -> Option<u8> {
            let v = *self.b.get(self.at)?;
            self.at += 1;
            Some(v)
        }
        pub fn u16(&mut self) -> Option<u16> {
            let v = u16::from_le_bytes(self.b.get(self.at..self.at + 2)?.try_into().ok()?);
            self.at += 2;
            Some(v)
        }
        pub fn u32(&mut self) -> Option<u32> {
            let v = u32::from_le_bytes(self.b.get(self.at..self.at + 4)?.try_into().ok()?);
            self.at += 4;
            Some(v)
        }
        pub fn u64(&mut self) -> Option<u64> {
            let v = u64::from_le_bytes(self.b.get(self.at..self.at + 8)?.try_into().ok()?);
            self.at += 8;
            Some(v)
        }
        pub fn fixed<const N: usize>(&mut self) -> Option<[u8; N]> {
            let v: [u8; N] = self.b.get(self.at..self.at + N)?.try_into().ok()?;
            self.at += N;
            Some(v)
        }
        pub fn bytes(&mut self) -> Option<&'a [u8]> {
            let len = self.u32()? as usize;
            if len > 4096 {
                return None; // §6.1 bound: utf8 fields ≤ 4 KiB
            }
            let v = self.b.get(self.at..self.at + len)?;
            self.at += len;
            Some(v)
        }
        pub fn string(&mut self) -> Option<String> {
            std::str::from_utf8(self.bytes()?).ok().map(str::to_string)
        }
    }

    pub fn objref(c: &mut Cursor) -> Option<ObjRef> {
        Some(ObjRef {
            object_id: c.fixed()?,
            digest: c.fixed()?,
            encoding_id: c.u8()?,
            key_epoch: c.u32()?,
            raw_len: c.u64()?,
            wire_len: c.u64()?,
            wire_b3: c.fixed()?,
        })
    }

    pub fn commitref(c: &mut Cursor) -> Option<CommitRef> {
        Some(CommitRef {
            object_id: c.fixed()?,
            commit_hash: c.fixed()?,
            key_epoch: c.u32()?,
            encoding_id: c.u8()?,
        })
    }

    pub fn item(c: &mut Cursor) -> Option<Item> {
        let path = c.string()?;
        let kind = match c.u8()? {
            0 => ItemKind::File,
            1 => ItemKind::Symlink,
            2 => ItemKind::Db,
            3 => ItemKind::WalSegment,
            4 => ItemKind::Tombstone,
            _ => return None,
        };
        let mode = c.u16()?;
        let raw_len = c.u64()?;
        let digest = c.fixed()?;
        let data_count = c.u32()? as usize;
        if data_count > 1 << 16 {
            return None;
        }
        let mut data = Vec::with_capacity(data_count);
        for _ in 0..data_count {
            data.push(match c.u8()? {
                0 => DataRef::Whole { obj: objref(c)? },
                1 => DataRef::Slice {
                    slab: objref(c)?,
                    offset: c.u64()?,
                    len: c.u64()?,
                },
                _ => return None,
            });
        }
        let symlink_target = c.string()?;
        Some(Item {
            path,
            kind,
            mode,
            raw_len,
            digest,
            data,
            symlink_target,
        })
    }

    pub fn entry(c: &mut Cursor) -> Option<Entry> {
        let entry_id = c.string()?;
        let adapter_version = c.u32()?;
        let class = c.u8()?;
        let capture_stamp = c.u64()?;
        let cursor_authority = c.u8()?;
        if c.u8()? != 0 {
            return None; // payload variant 1 (DeltaRef) is reserved
        }
        let item_count = c.u32()? as usize;
        if item_count > 1 << 20 {
            return None; // §6.1 bound
        }
        let mut items = Vec::with_capacity(item_count.min(4096));
        for _ in 0..item_count {
            items.push(item(c)?);
        }
        Some(Entry {
            entry_id,
            adapter_version,
            class,
            capture_stamp,
            cursor_authority,
            items,
        })
    }
}

/// Decode canonical body bytes (strict: trailing bytes reject).
pub fn decode_body(bytes: &[u8]) -> Option<Vec<Entry>> {
    let mut c = decode::Cursor::new(bytes);
    let count = c.u32()? as usize;
    if count > 1 << 20 {
        return None;
    }
    let mut entries = Vec::with_capacity(count.min(4096));
    for _ in 0..count {
        entries.push(decode::entry(&mut c)?);
    }
    if !c.done() {
        return None;
    }
    Some(entries)
}

fn decode_header(bytes: &[u8]) -> Option<CommitHeader> {
    let mut c = decode::Cursor::new(bytes);
    let fmt_features = c.u64()?;
    let writer_device_id = c.fixed()?;
    let writer_device_seq = c.u64()?;
    let control_head = c.fixed()?;
    let parent_count = c.u32()? as usize;
    if parent_count > 64 {
        return None; // §6.1 bound
    }
    let mut parents = Vec::with_capacity(parent_count);
    for _ in 0..parent_count {
        parents.push(decode::commitref(&mut c)?);
    }
    let key_epoch = c.u32()?;
    let entries_hash = c.fixed()?;
    let state_root = c.fixed()?;
    let checkpoint = match c.u8()? {
        0 => false,
        1 => true,
        _ => return None,
    };
    let anchor_count = c.u32()? as usize;
    if anchor_count > 64 {
        return None;
    }
    let mut checkpoint_anchors = Vec::with_capacity(anchor_count);
    for _ in 0..anchor_count {
        checkpoint_anchors.push(decode::commitref(&mut c)?);
    }
    let archive_count = c.u32()? as usize;
    if archive_count > 4096 {
        return None;
    }
    let mut header_archives = Vec::with_capacity(archive_count.min(64));
    for _ in 0..archive_count {
        let obj = decode::objref(&mut c)?;
        let device_id = c.fixed()?;
        let from_seq = c.u64()?;
        let to_seq = c.u64()?;
        header_archives.push((obj, device_id, from_seq, to_seq));
    }
    if !c.done() {
        return None;
    }
    Some(CommitHeader {
        fmt_features,
        writer_device_id,
        writer_device_seq,
        control_head,
        parents,
        key_epoch,
        entries_hash,
        state_root,
        checkpoint,
        checkpoint_anchors,
        header_archives,
    })
}

/// Decode a stored manifest plaintext `{header, sig, body}` (§6.1).
/// Verifies NOTHING — the caller runs signature + entries_hash + body
/// re-encode checks (SignedCommit::verify / body_matches); this is
/// parse-only by design so verification stays in one place.
///
/// A root with the [`PIECED_INDEX`] bit has no unpieced entry body, so this
/// parser refuses it rather than reading the pieced tables as entries.
pub fn decode_manifest_plaintext(bytes: &[u8]) -> Option<(SignedCommit, Vec<Entry>)> {
    let mut c = decode::Cursor::new(bytes);
    let header_len = c.u32()? as usize;
    if header_len > 1 << 20 {
        return None;
    }
    // Re-take the header bytes through the cursor's remaining slice.
    let rest_at = 4usize;
    let header_bytes = bytes.get(rest_at..rest_at + header_len)?;
    let header = decode_header(header_bytes)?;
    if header.fmt_features & PIECED_INDEX != 0 {
        return None;
    }
    let sig_at = rest_at + header_len;
    let sig: [u8; 64] = bytes.get(sig_at..sig_at + 64)?.try_into().ok()?;
    let body_len_at = sig_at + 64;
    let body_len =
        u32::from_le_bytes(bytes.get(body_len_at..body_len_at + 4)?.try_into().ok()?) as usize;
    let body_at = body_len_at + 4;
    let body_bytes = bytes.get(body_at..body_at + body_len)?;
    if bytes.len() != body_at + body_len {
        return None;
    }
    let entries = decode_body(body_bytes)?;
    Some((SignedCommit { header, sig }, entries))
}

/// The format-feature bits understood by this version of the manifest
/// walker. A resolver must reject a future format rather than walking only
/// the fields it happens to know about.
pub const KNOWN_MANIFEST_FEATURE_BITS: u64 = PIECED_INDEX;

/// A reference emitted by the authenticated manifest walker. The object type
/// is part of the reference's semantic position: a file's `Whole` ref is a
/// Chunk, a database's map tip is a PageMap, and a `Slice` ref is a Slab.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestRef {
    pub object_id: [u8; 16],
    pub object_type: crate::envelope::ObjectType,
    pub digest: [u8; 32],
    pub encoding_id: u8,
    pub key_epoch: u32,
    pub raw_len: u64,
}

impl DataRef {
    /// Visit every payload reference in this data-ref variant. The match is
    /// intentionally exhaustive so adding a new reference-bearing variant
    /// requires updating the walker.
    pub fn visit_refs(&self, visit: &mut impl FnMut(ManifestRef)) {
        match self {
            Self::Whole { obj } => visit(ManifestRef {
                object_id: obj.object_id,
                object_type: crate::envelope::ObjectType::Chunk,
                digest: obj.digest,
                encoding_id: obj.encoding_id,
                key_epoch: obj.key_epoch,
                raw_len: obj.raw_len,
            }),
            Self::Slice {
                slab,
                offset: _,
                len: _,
            } => visit(ManifestRef {
                object_id: slab.object_id,
                object_type: crate::envelope::ObjectType::Slab,
                digest: slab.digest,
                encoding_id: slab.encoding_id,
                key_epoch: slab.key_epoch,
                raw_len: slab.raw_len,
            }),
        }
    }
}

impl Item {
    /// Visit all reference-bearing fields of an item. Every field is named in
    /// the destructuring pattern so a new field cannot silently be skipped.
    pub fn visit_refs(&self, visit: &mut impl FnMut(ManifestRef)) {
        let Self {
            path: _,
            kind,
            mode: _,
            raw_len: _,
            digest: _,
            data,
            symlink_target: _,
        } = self;
        for data_ref in data {
            data_ref.visit_refs(&mut |mut reference| {
                if *kind == ItemKind::Db && matches!(data_ref, DataRef::Whole { .. }) {
                    reference.object_type = crate::envelope::ObjectType::PageMap;
                }
                visit(reference);
            });
        }
    }
}

impl Entry {
    /// Visit every reference in a versioned entry body.
    pub fn visit_refs(&self, visit: &mut impl FnMut(ManifestRef)) {
        let Self {
            entry_id: _,
            adapter_version: _,
            class: _,
            capture_stamp: _,
            cursor_authority: _,
            items,
        } = self;
        for item in items {
            item.visit_refs(visit);
        }
    }
}

impl CommitHeader {
    /// Visit header archive objects. Commit parents are commit references,
    /// not Chunk/Slab payloads, and are intentionally not returned here.
    pub fn visit_refs(&self, visit: &mut impl FnMut(ManifestRef)) {
        let Self {
            fmt_features: _,
            writer_device_id: _,
            writer_device_seq: _,
            control_head: _,
            parents: _,
            key_epoch: _,
            entries_hash: _,
            state_root: _,
            checkpoint: _,
            checkpoint_anchors: _,
            header_archives,
        } = self;
        for archive in header_archives {
            let (obj, _, _, _) = archive;
            visit(ManifestRef {
                object_id: obj.object_id,
                object_type: crate::envelope::ObjectType::HeaderArchive,
                digest: obj.digest,
                encoding_id: obj.encoding_id,
                key_epoch: obj.key_epoch,
                raw_len: obj.raw_len,
            });
        }
    }
}

/// Visit references in the header, the index piece rows of a pieced root,
/// and the given entries. An unpieced manifest has no piece rows, so passing
/// any for one is refused as malformed.
pub fn visit_refs(
    commit: &SignedCommit,
    pieces: &[ObjRef],
    entries: &[Entry],
    mut visit: impl FnMut(ManifestRef),
) -> Result<(), ManifestResolveError> {
    if commit.header.fmt_features & !KNOWN_MANIFEST_FEATURE_BITS != 0 {
        return Err(ManifestResolveError::UnknownFeatureBits(
            commit.header.fmt_features,
        ));
    }
    if commit.header.fmt_features & PIECED_INDEX == 0 && !pieces.is_empty() {
        return Err(ManifestResolveError::Malformed);
    }
    commit.header.visit_refs(&mut visit);
    for piece in pieces {
        visit(index_piece_ref(piece));
    }
    for entry in entries {
        entry.visit_refs(&mut visit);
    }
    Ok(())
}

/// The resolver's typed fail-closed outcomes. Callers should treat every
/// variant as an aborted sweep and create no plan.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ManifestResolveError {
    #[error("manifest is malformed")]
    Malformed,
    #[error("manifest uses unknown feature bits: {0:#x}")]
    UnknownFeatureBits(u64),
    #[error("manifest body is not canonical")]
    NonCanonicalBody,
    #[error("manifest body hash does not match its header")]
    BodyHashMismatch,
    #[error("manifest state root does not match its body")]
    StateRootMismatch,
    #[error("manifest signature is not authorized")]
    UnauthorizedSignature,
    #[error("manifest object id does not match the expected CommitRef")]
    ObjectIdMismatch,
    #[error("manifest commit hash does not match the expected CommitRef")]
    CommitHashMismatch,
    #[error("manifest key epoch does not match the expected CommitRef")]
    KeyEpochMismatch,
    #[error("manifest control head does not match the expected control head")]
    ControlHeadMismatch,
    #[error("manifest control head is not present in the verified control chain")]
    ControlHeadNotFound,
    #[error("manifest contains conflicting metadata for object {0:02x?}")]
    ConflictingReference([u8; 16]),
    /// A pieced root's piece table, entry spans or a piece's segments do not
    /// describe one consistent layout.
    #[error("index piece layout does not match the root")]
    PieceLayoutMismatch,
    /// The piece fetcher failed for a reason other than absence: transport,
    /// auth, pin or a non-`NotFound` local read. Never reported as missing.
    #[error("index piece fetch failed: {0}")]
    PieceFetchFailed(String),
    /// The piece fetcher reported absence (HTTP 404 or local `NotFound`).
    #[error("index piece is missing")]
    PieceMissing,
    /// The fetched wire's length or BLAKE3 does not match the root row.
    /// A different valid sealing of the same plaintext is still rejected
    /// here, before any open is attempted.
    #[error("index piece wire does not match its root row")]
    PieceWireMismatch,
    /// The piece wire did not open under its root row's object id, key
    /// epoch and encoding.
    #[error("index piece failed to open")]
    PieceOpenFailed,
    /// The opened plaintext's length or `piece_digest` does not match the
    /// root row.
    #[error("index piece digest does not match its root row")]
    PieceDigestMismatch,
    /// No base key is available for the piece row's key epoch (for example a
    /// piece sealed before a rotation whose older key has been forgotten).
    /// A missing key is never reported as tampering.
    #[error("index piece key is unavailable for epoch {0}")]
    PieceKeyUnavailable(u32),
}

/// Verify an authenticated manifest when the caller has the object id from
/// the envelope key context. Keeping this check adjacent to the plaintext
/// verifier makes the CommitRef/object-id binding hard to omit at call sites.
pub fn verify_manifest_object(
    object_id: [u8; 16],
    plaintext: &[u8],
    expected: &CommitRef,
    expected_control_head: Option<[u8; 32]>,
    authorized_keys: &[VerifyingKey],
) -> Result<VerifiedManifest, ManifestResolveError> {
    if object_id != expected.object_id {
        return Err(ManifestResolveError::ObjectIdMismatch);
    }
    verify_manifest_plaintext(plaintext, expected, expected_control_head, authorized_keys)
}

fn manifest_control_head(plaintext: &[u8]) -> Result<[u8; 32], ManifestResolveError> {
    let header_len = u32::from_le_bytes(
        plaintext
            .get(..4)
            .ok_or(ManifestResolveError::Malformed)?
            .try_into()
            .map_err(|_| ManifestResolveError::Malformed)?,
    ) as usize;
    let header_bytes = plaintext
        .get(4..4 + header_len)
        .ok_or(ManifestResolveError::Malformed)?;
    Ok(decode_header(header_bytes)
        .ok_or(ManifestResolveError::Malformed)?
        .control_head)
}

/// Authenticate a manifest with the roster that existed at its own control
/// head. Revocation and later key epochs are not retroactive to old commits.
pub fn verify_manifest_plaintext_at_chain(
    plaintext: &[u8],
    expected: &CommitRef,
    expected_control_head: Option<[u8; 32]>,
    chain: &[ControlRecord],
) -> Result<VerifiedManifest, ManifestResolveError> {
    ManifestVerifier::new(chain)
        .map_err(|_| ManifestResolveError::ControlHeadNotFound)?
        .verify_plaintext(plaintext, expected, expected_control_head)
}

type ManifestDevices = BTreeMap<[u8; 32], [u8; 16]>;
type ManifestDevicesByHead = BTreeMap<[u8; 32], std::sync::Arc<ManifestDevices>>;

/// Verify a chain once for a batch of manifests. Unchanged rosters share key
/// arrays across control heads; later revocations never rewrite old authority.
pub struct ManifestVerifier {
    keys_by_head: BTreeMap<[u8; 32], std::sync::Arc<Vec<VerifyingKey>>>,
    devices_by_head: ManifestDevicesByHead,
}

impl ManifestVerifier {
    pub fn new(chain: &[ControlRecord]) -> Result<Self, ChainError> {
        let mut fold = RosterFold::default();
        let mut keys_by_head = BTreeMap::new();
        let mut devices_by_head = BTreeMap::new();
        let mut devices = std::sync::Arc::new(BTreeMap::new());
        let mut keys = std::sync::Arc::new(Vec::new());
        for record in chain {
            fold.push(record)?;
            if matches!(
                record.body,
                crate::control::RecordBody::Genesis { .. }
                    | crate::control::RecordBody::RosterAdd { .. }
                    | crate::control::RecordBody::RosterRevoke { .. }
                    | crate::control::RecordBody::RecoveryReset { .. }
                    | crate::control::RecordBody::RosterRekey { .. }
            ) {
                // Malformed legacy additions cannot verify a signature, but must
                // not prevent an unrelated historical signer from being read.
                let roster_devices = fold.state().devices.clone();
                keys = std::sync::Arc::new(
                    roster_devices
                        .keys()
                        .filter_map(|bytes| VerifyingKey::from_bytes(bytes).ok())
                        .collect(),
                );
                devices = std::sync::Arc::new(roster_devices);
            }
            keys_by_head.insert(fold.state().head, keys.clone());
            devices_by_head.insert(fold.state().head, devices.clone());
        }
        fold.finish()?;
        Ok(Self {
            keys_by_head,
            devices_by_head,
        })
    }

    /// Return the pseudonym bound to the key that signed a verified commit.
    /// The commit hash is the exact digest covered by its signature, and the
    /// roster snapshot is selected at the control head named by the commit.
    pub fn signer_pseudonym(
        &self,
        commit: &SignedCommit,
        commit_hash: &[u8; 32],
    ) -> Option<[u8; 16]> {
        let devices = self.devices_by_head.get(&commit.header.control_head)?;
        let signature = Signature::from_bytes(&commit.sig);
        devices.iter().find_map(|(key_bytes, pseudonym)| {
            let key = VerifyingKey::from_bytes(key_bytes).ok()?;
            key.verify_strict(commit_hash, &signature)
                .ok()
                .map(|()| *pseudonym)
        })
    }

    pub fn verify_plaintext(
        &self,
        plaintext: &[u8],
        expected: &CommitRef,
        expected_control_head: Option<[u8; 32]>,
    ) -> Result<VerifiedManifest, ManifestResolveError> {
        let head = manifest_control_head(plaintext)?;
        let keys = self
            .keys_by_head
            .get(&head)
            .ok_or(ManifestResolveError::ControlHeadNotFound)?;
        verify_manifest_plaintext(plaintext, expected, expected_control_head, keys)
    }

    pub fn verify_object(
        &self,
        object_id: [u8; 16],
        plaintext: &[u8],
        expected: &CommitRef,
        expected_control_head: Option<[u8; 32]>,
    ) -> Result<VerifiedManifest, ManifestResolveError> {
        if object_id != expected.object_id {
            return Err(ManifestResolveError::ObjectIdMismatch);
        }
        self.verify_plaintext(plaintext, expected, expected_control_head)
    }

    /// Authenticate either body format and return the authenticated root.
    /// Pieced roots yield their piece rows and entry table; unpieced roots
    /// yield their entries. This is the entry point readers use before
    /// [`crate::commit::load_entries`]; the unpieced-only `verify_plaintext`
    /// above is kept for the existing module readers that still expect a
    /// `VerifiedManifest` (`verify_manifest_with_available_chain`,
    /// `verify_ledger_manifest`, `restore_origin` and `VerifierCell` users in
    /// `engram-module/src/main.rs`).
    pub fn verify_root_plaintext(
        &self,
        plaintext: &[u8],
        expected: &CommitRef,
        expected_control_head: Option<[u8; 32]>,
    ) -> Result<crate::commit::AuthenticatedManifest, ManifestResolveError> {
        let head = manifest_control_head(plaintext)?;
        let keys = self
            .keys_by_head
            .get(&head)
            .ok_or(ManifestResolveError::ControlHeadNotFound)?;
        crate::commit::verify_manifest_root_plaintext(
            plaintext,
            expected,
            expected_control_head,
            keys,
        )
    }

    /// Object-id-bound variant of [`Self::verify_root_plaintext`].
    pub fn verify_root_object(
        &self,
        object_id: [u8; 16],
        plaintext: &[u8],
        expected: &CommitRef,
        expected_control_head: Option<[u8; 32]>,
    ) -> Result<crate::commit::AuthenticatedManifest, ManifestResolveError> {
        if object_id != expected.object_id {
            return Err(ManifestResolveError::ObjectIdMismatch);
        }
        self.verify_root_plaintext(plaintext, expected, expected_control_head)
    }
}

/// Object-id-bound historical variant of [`verify_manifest_object`].
/// The control chain is supplied by the caller after its own transport and
/// full-chain verification.
pub fn verify_manifest_object_at_chain(
    object_id: [u8; 16],
    plaintext: &[u8],
    expected: &CommitRef,
    expected_control_head: Option<[u8; 32]>,
    chain: &[ControlRecord],
) -> Result<VerifiedManifest, ManifestResolveError> {
    if object_id != expected.object_id {
        return Err(ManifestResolveError::ObjectIdMismatch);
    }
    verify_manifest_plaintext_at_chain(plaintext, expected, expected_control_head, chain)
}

/// Result of authenticating and exhaustively walking one manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedManifest {
    pub commit: SignedCommit,
    pub entries: Vec<Entry>,
    pub references: Vec<ManifestRef>,
}

/// The authenticated parts of a stored manifest: the header and signature,
/// and the body bytes that `entries_hash` binds. Nothing in the body has been
/// decoded yet.
struct AuthenticatedParts<'a> {
    header: CommitHeader,
    sig: [u8; 64],
    body: &'a [u8],
}

/// Authenticate a manifest's framing, header, signature, expected CommitRef
/// fields, control head and `entries_hash`, and refuse feature bits this
/// build does not know. Both body formats share these checks; only the body
/// decoding that follows differs.
fn authenticate_manifest<'a>(
    plaintext: &'a [u8],
    expected: &CommitRef,
    expected_control_head: Option<[u8; 32]>,
    authorized_keys: &[VerifyingKey],
) -> Result<AuthenticatedParts<'a>, ManifestResolveError> {
    let header_len = u32::from_le_bytes(
        plaintext
            .get(..4)
            .ok_or(ManifestResolveError::Malformed)?
            .try_into()
            .map_err(|_| ManifestResolveError::Malformed)?,
    ) as usize;
    if header_len > 1 << 20 {
        return Err(ManifestResolveError::Malformed);
    }
    let header_bytes = plaintext
        .get(4..4 + header_len)
        .ok_or(ManifestResolveError::Malformed)?;
    let header = decode_header(header_bytes).ok_or(ManifestResolveError::Malformed)?;
    let canonical_header = encode_header(&header).map_err(|_| ManifestResolveError::Malformed)?;
    if canonical_header != header_bytes {
        return Err(ManifestResolveError::NonCanonicalBody);
    }
    let sig_at = 4 + header_len;
    let sig: [u8; 64] = plaintext
        .get(sig_at..sig_at + 64)
        .ok_or(ManifestResolveError::Malformed)?
        .try_into()
        .map_err(|_| ManifestResolveError::Malformed)?;
    let digest = ctx_hash(CTX_COMMIT, &canonical_header);
    if digest != expected.commit_hash {
        return Err(ManifestResolveError::CommitHashMismatch);
    }
    if header.key_epoch != expected.key_epoch {
        return Err(ManifestResolveError::KeyEpochMismatch);
    }
    if expected_control_head.is_some_and(|head| header.control_head != head) {
        return Err(ManifestResolveError::ControlHeadMismatch);
    }
    let signature = Signature::from_bytes(&sig);
    if !authorized_keys
        .iter()
        .any(|key| key.verify_strict(&digest, &signature).is_ok())
    {
        return Err(ManifestResolveError::UnauthorizedSignature);
    }
    let body_len_at = sig_at + 64;
    let body_len = u32::from_le_bytes(
        plaintext
            .get(body_len_at..body_len_at + 4)
            .ok_or(ManifestResolveError::Malformed)?
            .try_into()
            .map_err(|_| ManifestResolveError::Malformed)?,
    ) as usize;
    let body_at = body_len_at + 4;
    let body_end = body_at
        .checked_add(body_len)
        .ok_or(ManifestResolveError::Malformed)?;
    let body = plaintext
        .get(body_at..body_end)
        .filter(|_| plaintext.len() == body_end)
        .ok_or(ManifestResolveError::Malformed)?;
    if entries_hash(body) != header.entries_hash {
        return Err(ManifestResolveError::BodyHashMismatch);
    }
    // Decide the body format only from bits this build understands.
    if header.fmt_features & !KNOWN_MANIFEST_FEATURE_BITS != 0 {
        return Err(ManifestResolveError::UnknownFeatureBits(
            header.fmt_features,
        ));
    }
    Ok(AuthenticatedParts { header, sig, body })
}

/// Refuse when one object id is referenced with differing metadata.
fn check_reference_conflicts(references: &[ManifestRef]) -> Result<(), ManifestResolveError> {
    let mut by_id: BTreeMap<[u8; 16], &ManifestRef> = BTreeMap::new();
    for reference in references {
        if by_id
            .insert(reference.object_id, reference)
            .is_some_and(|previous| previous != reference)
        {
            return Err(ManifestResolveError::ConflictingReference(
                reference.object_id,
            ));
        }
    }
    Ok(())
}

/// Authenticate the header before decoding the potentially large body. Canonical
/// encodings are compared once; the frozen v1 state root is checked alongside
/// the complete, length-prefixed entries hash before references are exposed.
///
/// This verifier returns a manifest's entries, which only an unpieced body
/// carries. A pieced root (the [`PIECED_INDEX`] bit) holds its items in index
/// pieces and is refused here as malformed; [`verify_pieced_root_plaintext`]
/// authenticates it instead.
pub fn verify_manifest_plaintext(
    plaintext: &[u8],
    expected: &CommitRef,
    expected_control_head: Option<[u8; 32]>,
    authorized_keys: &[VerifyingKey],
) -> Result<VerifiedManifest, ManifestResolveError> {
    let AuthenticatedParts { header, sig, body } =
        authenticate_manifest(plaintext, expected, expected_control_head, authorized_keys)?;
    if header.fmt_features & PIECED_INDEX != 0 {
        return Err(ManifestResolveError::Malformed);
    }
    let entries = decode_body(body).ok_or(ManifestResolveError::Malformed)?;
    if encode_body(&entries).map_err(|_| ManifestResolveError::NonCanonicalBody)? != body {
        return Err(ManifestResolveError::NonCanonicalBody);
    }
    if state_root(&entries) != header.state_root {
        return Err(ManifestResolveError::StateRootMismatch);
    }
    let commit = SignedCommit { header, sig };
    let mut references = Vec::new();
    visit_refs(&commit, &[], &entries, |reference| {
        references.push(reference)
    })?;
    check_reference_conflicts(&references)?;
    Ok(VerifiedManifest {
        commit,
        entries,
        references,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session_obj(n: usize) -> ObjRef {
        let mut object_id = [0; 16];
        object_id[..8].copy_from_slice(&(n as u64).to_le_bytes());
        ObjRef {
            object_id,
            digest: [0x31; 32],
            encoding_id: 0,
            key_epoch: u32::MAX,
            raw_len: u64::MAX,
            wire_len: u64::MAX,
            wire_b3: [0x92; 32],
        }
    }

    fn session_index(level: SessionIndexLevel, count: usize) -> SessionIndex {
        SessionIndex {
            level,
            entries: (0..count)
                .map(|n| SessionIndexEntry {
                    kind: match level {
                        SessionIndexLevel::Super => SessionIndexChildKind::LeafIndex,
                        SessionIndexLevel::Leaf if n % 2 == 0 => SessionIndexChildKind::Slab,
                        SessionIndexLevel::Leaf => SessionIndexChildKind::HeaderArchive,
                    },
                    obj: session_obj(n),
                })
                .collect(),
        }
    }

    fn session_body(count: usize) -> SessionCommit {
        SessionCommit {
            closed_super_indexes: (0..count).map(session_obj).collect(),
            open_super_index: Some(session_obj(count)),
            open_leaf: Some(session_obj(count + 1)),
            open_slab: Some(session_obj(count + 2)),
            folded_seq: u64::MAX,
            retention_floor: u64::MAX - 1,
        }
    }

    #[test]
    fn session_index_full_fanout_has_fixed_size_and_roundtrips() {
        for level in [SessionIndexLevel::Leaf, SessionIndexLevel::Super] {
            let index = session_index(level, 448);
            let bytes = index.encode().unwrap();
            let header_len = bytes.len() - 448 * TAGGED_OBJ_REF_ENCODED_LEN;
            assert_eq!(header_len, 9);
            assert!(header_len <= 1024);
            let mut obj_bytes = Enc::default();
            enc_objref(&mut obj_bytes, &session_obj(0));
            assert_eq!(obj_bytes.0.len(), OBJ_REF_ENCODED_LEN);
            assert_eq!(TAGGED_OBJ_REF_ENCODED_LEN, OBJ_REF_ENCODED_LEN + 1);
            assert_eq!(SessionIndex::decode(&bytes), Ok(index));
            assert!(session_index(level, 449).encode().is_err());
        }
    }

    #[test]
    #[cfg(feature = "client")]
    fn session_index_full_fanout_seals_within_49195_bytes() {
        use crate::envelope::{self, Encoding, ObjectContext, ObjectType};
        for level in [SessionIndexLevel::Leaf, SessionIndexLevel::Super] {
            let bytes = session_index(level, 448).encode().unwrap();
            let ctx = ObjectContext {
                account_id: [1; 16],
                keyset_id: [2; 16],
                key_epoch: 3,
                object_type: ObjectType::Slab,
                object_id: [4; 16],
                encoding: Encoding::Raw,
            };
            let wire = envelope::seal(&[5; 32], &ctx, &[6; 24], &bytes).unwrap();
            assert!(wire.len() <= 49_195, "sealed size: {}", wire.len());
            assert_eq!(envelope::open(&[5; 32], &ctx, &wire).unwrap(), bytes);
        }
    }

    #[test]
    fn session_index_reader_refuses_unknown_child_tag() {
        let mut bytes = session_index(SessionIndexLevel::Leaf, 1).encode().unwrap();
        bytes[9] = 255;
        assert_eq!(
            SessionIndex::decode(&bytes),
            Err("session_index_child_kind_unknown")
        );
    }

    #[test]
    fn session_index_reader_enforces_both_levels() {
        for (level, forbidden) in [
            (SessionIndexLevel::Leaf, SessionIndexChildKind::LeafIndex),
            (SessionIndexLevel::Super, SessionIndexChildKind::Slab),
            (
                SessionIndexLevel::Super,
                SessionIndexChildKind::HeaderArchive,
            ),
        ] {
            let mut index = session_index(level, 1);
            let mut bytes = index.encode().unwrap();
            bytes[9] = forbidden as u8;
            assert_eq!(
                SessionIndex::decode(&bytes),
                Err("session_index_child_kind_invalid")
            );
            index.entries[0].kind = forbidden;
            assert_eq!(index.encode(), Err("session_index_child_kind_invalid"));
        }
    }

    #[test]
    fn session_index_reader_rejects_malformed_and_overfull() {
        let bytes = session_index(SessionIndexLevel::Leaf, 2).encode().unwrap();
        for len in 0..bytes.len() {
            assert!(SessionIndex::decode(&bytes[..len]).is_err());
        }
        let mut bad = bytes.clone();
        bad.push(0);
        assert!(SessionIndex::decode(&bad).is_err());
        let mut bad = bytes.clone();
        bad[4] = 2;
        assert_eq!(
            SessionIndex::decode(&bad),
            Err("session_index_level_unknown")
        );
        let mut bad = bytes;
        bad[5..9].copy_from_slice(&449u32.to_le_bytes());
        assert_eq!(
            SessionIndex::decode(&bad),
            Err("session_index_fanout_exceeded")
        );
    }

    #[test]
    fn session_commit_131_refs_stays_under_16352_plaintext_bytes() {
        let signed = SignedSessionCommit::build(session_body(128), &key()).unwrap();
        let bytes = signed.to_plaintext().unwrap();
        assert_eq!(bytes.len(), 131 * 101 + 27 + 64);
        assert!(bytes.len() < 16_352);
        let decoded = SignedSessionCommit::decode_plaintext(&bytes).unwrap();
        assert_eq!(decoded, signed);
        assert!(decoded.verify(&key().verifying_key()));
        assert_eq!(decoded.to_plaintext().unwrap(), bytes);
        assert_eq!(
            session_body(129).encode(),
            Err("session_index_slots_exhausted")
        );
    }

    #[test]
    fn session_commit_signature_covers_refs_and_watermarks() {
        let signed = SignedSessionCommit::build(session_body(1), &key()).unwrap();
        for field in 0..6 {
            let mut bad = signed.clone();
            match field {
                0 => bad.body.closed_super_indexes[0].digest[0] ^= 1,
                1 => bad.body.open_super_index.as_mut().unwrap().wire_b3[0] ^= 1,
                2 => bad.body.open_leaf.as_mut().unwrap().key_epoch ^= 1,
                3 => bad.body.open_slab.as_mut().unwrap().raw_len ^= 1,
                4 => bad.body.folded_seq ^= 1,
                _ => bad.body.retention_floor ^= 1,
            }
            assert!(!bad.verify(&key().verifying_key()));
        }
        let mut bad = signed.clone();
        bad.sig[0] ^= 1;
        assert!(!bad.verify(&key().verifying_key()));
        assert!(!signed.verify(&SigningKey::from_bytes(&[9; 32]).verifying_key()));
    }

    #[test]
    fn session_commit_reader_is_strict_and_allows_absent_open_refs() {
        let body = SessionCommit {
            closed_super_indexes: vec![],
            open_super_index: None,
            open_leaf: None,
            open_slab: None,
            folded_seq: 0,
            retention_floor: 1,
        };
        let bytes = body.encode().unwrap();
        assert_eq!(SessionCommit::decode(&bytes), Ok(body));
        for len in 0..bytes.len() {
            assert!(SessionCommit::decode(&bytes[..len]).is_err());
        }
        let mut bad = bytes.clone();
        bad.push(0);
        assert!(SessionCommit::decode(&bad).is_err());
        let mut bad = bytes.clone();
        bad[24] = 2;
        assert!(SessionCommit::decode(&bad).is_err());
        let mut bad = bytes;
        bad[20..24].copy_from_slice(&129u32.to_le_bytes());
        assert_eq!(
            SessionCommit::decode(&bad),
            Err("session_index_slots_exhausted")
        );
        assert!(SignedSessionCommit::decode_plaintext(&[0; 63]).is_err());
    }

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
                    wire_len: 20,
                    wire_b3: [fill.wrapping_add(1); 32],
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
        let entries = vec![
            entry("a", vec![item("x", 1)]),
            entry("b", vec![item("y", 2)]),
        ];
        let one = encode_body(&entries);
        let two = encode_body(&entries.clone());
        assert_eq!(one, two);
    }

    #[test]
    fn sign_verify_and_header_record_survives_body_pruning() {
        let entries = vec![entry("a", vec![item("x", 1)])];
        let sc = SignedCommit::build(header(), &entries, &key()).unwrap();
        assert!(sc.verify(&key().verifying_key()));
        assert!(sc.body_matches(&entries));
        // Header record = {header, sig}: verification needs NO body.
        let pruned = SignedCommit {
            header: sc.header.clone(),
            sig: sc.sig,
        };
        assert!(pruned.verify(&key().verifying_key()));
    }

    #[test]
    fn body_tamper_detected_via_entries_hash() {
        let entries = vec![entry("a", vec![item("x", 1)])];
        let sc = SignedCommit::build(header(), &entries, &key()).unwrap();
        let tampered = vec![entry("a", vec![item("x", 9)])];
        assert!(!sc.body_matches(&tampered));
    }

    #[test]
    fn header_tamper_fails_signature() {
        let entries = vec![entry("a", vec![item("x", 1)])];
        let mut sc = SignedCommit::build(header(), &entries, &key()).unwrap();
        sc.header.writer_device_seq = 8;
        assert!(!sc.verify(&key().verifying_key()));
    }

    /// §6.1b: equal resolved state ⇒ equal root, and the root is
    /// sensitive to any item change.
    #[test]
    fn state_root_deterministic_and_sensitive() {
        let a = vec![
            entry("a", vec![item("x", 1)]),
            entry("b", vec![item("y", 2)]),
        ];
        let b = vec![
            entry("a", vec![item("x", 1)]),
            entry("b", vec![item("y", 2)]),
        ];
        assert_eq!(state_root(&a), state_root(&b));
        let c = vec![
            entry("a", vec![item("x", 1)]),
            entry("b", vec![item("y", 3)]),
        ];
        assert_ne!(state_root(&a), state_root(&c));
    }

    /// Different writers signing identical content produce distinct
    /// commit hashes (writer is in the header) — equivocation evidence
    /// requires SAME writer+seq, different content; that pair is what
    /// §2 detects. Here: same content, same seq, two devices = fine.
    #[test]
    fn commit_hash_binds_writer() {
        let entries = vec![entry("a", vec![item("x", 1)])];
        let sc1 = SignedCommit::build(header(), &entries, &key()).unwrap();
        let mut h2 = header();
        h2.writer_device_id = [0xD2; 16];
        let sc2 = SignedCommit::build(h2, &entries, &key()).unwrap();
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
                    wire_len: 110,
                    wire_b3: [9; 32],
                },
                offset: 10,
                len: 5,
            }],
            symlink_target: String::new(),
        };
        let entries = vec![entry("e", vec![tomb, sliced])];
        let sc = SignedCommit::build(header(), &entries, &key()).unwrap();
        assert!(sc.verify(&key().verifying_key()));
        assert!(sc.body_matches(&entries));
    }
}

#[cfg(test)]
mod decode_tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    #[test]
    fn encoder_header_caps_return_error() {
        let (sc, entries) = full_commit();
        for field in 0..3 {
            let mut h = sc.header.clone();
            match field {
                0 => h.parents = vec![h.parents[0].clone(); 65],
                1 => h.checkpoint_anchors = vec![h.parents[0].clone(); 65],
                _ => h.header_archives = vec![h.header_archives[0].clone(); 4097],
            }
            assert!(encode_header(&h).is_err());
            assert!(
                SignedCommit::build(h.clone(), &entries, &SigningKey::from_bytes(&[0x42; 32]))
                    .is_err()
            );
            let mut invalid = SignedCommit {
                header: h,
                sig: sc.sig,
            };
            invalid.sig = SigningKey::from_bytes(&[0x42; 32])
                .sign(&invalid.commit_hash())
                .to_bytes();
            assert!(!invalid.verify(&SigningKey::from_bytes(&[0x42; 32]).verifying_key()));
        }
    }

    #[test]
    fn invalid_signature_precedes_body_decoding() {
        let (sc, entries) = full_commit();
        let expected = CommitRef {
            object_id: [9; 16],
            commit_hash: sc.commit_hash(),
            key_epoch: 0,
            encoding_id: 1,
        };
        let mut wire = sc.to_manifest_plaintext(&entries).unwrap();
        let header_len = u32::from_le_bytes(wire[..4].try_into().unwrap()) as usize;
        wire[4 + header_len] ^= 1;
        let body_start = 4 + header_len + 64 + 4;
        wire[body_start..body_start + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(
            verify_manifest_plaintext(
                &wire,
                &expected,
                None,
                &[SigningKey::from_bytes(&[0x42; 32]).verifying_key()]
            ),
            Err(ManifestResolveError::UnauthorizedSignature)
        );
    }

    #[test]
    fn cached_manifest_roster_preserves_historical_authority() {
        use crate::control::{record_hash, sign_record, RecordBody};
        let key = SigningKey::from_bytes(&[0x42; 32]);
        let other = SigningKey::from_bytes(&[3; 32]);
        let g = sign_record(
            [0; 32],
            0,
            &key,
            RecordBody::Genesis {
                account_id: [1; 16],
                keyset_id: [2; 16],
                device_pseudonym: [1; 16],
                recovery_authority_pubkey: other.verifying_key().to_bytes(),
                bmk_commitment: [0; 32],
                wrapper_locator: [0; 32],
                ts: 0,
            },
        );
        let a = sign_record(
            record_hash(&g),
            1,
            &key,
            RecordBody::RosterAdd {
                new_pubkey: other.verifying_key().to_bytes(),
                device_pseudonym: [2; 16],
                ts: 1,
            },
        );
        let r = sign_record(
            record_hash(&a),
            2,
            &other,
            RecordBody::RosterRevoke {
                revoked_pubkey: key.verifying_key().to_bytes(),
                reason_class: 0,
                ts: 2,
            },
        );
        let (sc, entries) = full_commit();
        let mut h = sc.header;
        h.fmt_features = 0;
        h.control_head = record_hash(&g);
        let sc = SignedCommit::build(h, &entries, &key).unwrap();
        let expected = CommitRef {
            object_id: [9; 16],
            commit_hash: sc.commit_hash(),
            key_epoch: 0,
            encoding_id: 1,
        };
        let verifier = ManifestVerifier::new(&[g, a, r]).unwrap();
        for _ in 0..3 {
            assert!(verifier
                .verify_object(
                    [9; 16],
                    &sc.to_manifest_plaintext(&entries).unwrap(),
                    &expected,
                    None
                )
                .is_ok());
        }
    }

    #[test]
    fn security_regression_weak_commit_signature_rejects() {
        let (mut sc, _) = full_commit();
        let mut public = [0; 32];
        public[0] = 1;
        sc.sig = [0; 64];
        sc.sig[0] = 1;
        assert!(!sc.verify(&VerifyingKey::from_bytes(&public).unwrap()));
    }

    #[test]
    fn weak_session_signature_rejects() {
        let mut public = [0; 32];
        public[0] = 1;
        let body = SessionCommit {
            closed_super_indexes: vec![],
            open_super_index: None,
            open_leaf: None,
            open_slab: None,
            folded_seq: 0,
            retention_floor: 0,
        };
        let mut session =
            SignedSessionCommit::build(body, &SigningKey::from_bytes(&[0x42; 32])).unwrap();
        session.sig = [0; 64];
        session.sig[0] = 1;
        assert!(!session.verify(&VerifyingKey::from_bytes(&public).unwrap()));
    }

    #[test]
    fn security_regression_signed_wrong_state_root_rejects() {
        let (mut sc, entries) = full_commit();
        sc.header.fmt_features = 0;
        sc.header.state_root = [0; 32];
        let key = SigningKey::from_bytes(&[0x42; 32]);
        sc.sig = key.sign(&sc.commit_hash()).to_bytes();
        let expected = CommitRef {
            object_id: [9; 16],
            commit_hash: sc.commit_hash(),
            key_epoch: 0,
            encoding_id: 1,
        };
        assert!(verify_manifest_plaintext(
            &sc.to_manifest_plaintext(&entries).unwrap(),
            &expected,
            None,
            &[key.verifying_key()]
        )
        .is_err());
    }

    #[test]
    fn security_regression_duplicate_entries_return_error() {
        let (mut sc, entries) = full_commit();
        sc.header.fmt_features = 0;
        let mut body = Enc::default();
        body.u32(2);
        enc_entry(&mut body, &entries[0]);
        enc_entry(&mut body, &entries[0]);
        sc.header.entries_hash = entries_hash(&body.0);
        sc.header.state_root = state_root(&[entries[0].clone(), entries[0].clone()]);
        let key = SigningKey::from_bytes(&[0x42; 32]);
        sc.sig = key.sign(&sc.commit_hash()).to_bytes();
        let expected = CommitRef {
            object_id: [9; 16],
            commit_hash: sc.commit_hash(),
            key_epoch: 0,
            encoding_id: 1,
        };
        let mut wire = Enc::default();
        wire.bytes(&encode_header(&sc.header).unwrap());
        wire.bytes_fixed(&sc.sig);
        wire.bytes(&body.0);
        let result = std::panic::catch_unwind(|| {
            verify_manifest_plaintext(&wire.0, &expected, None, &[key.verifying_key()])
        });
        assert!(
            result.is_ok_and(|r| r.is_err()),
            "duplicate entries must be refused without panic"
        );
    }

    fn full_commit() -> (SignedCommit, Vec<Entry>) {
        let key = SigningKey::from_bytes(&[0x42; 32]);
        let entries = vec![Entry {
            entry_id: "e/one".into(),
            adapter_version: 1,
            class: 2,
            capture_stamp: 99,
            cursor_authority: 1,
            items: vec![
                Item {
                    path: "f".into(),
                    kind: ItemKind::File,
                    mode: 0o644,
                    raw_len: 5,
                    digest: [1; 32],
                    data: vec![
                        DataRef::Whole {
                            obj: ObjRef {
                                object_id: [2; 16],
                                digest: [3; 32],
                                encoding_id: 1,
                                key_epoch: 0,
                                raw_len: 5,
                                wire_len: 15,
                                wire_b3: [4; 32],
                            },
                        },
                        DataRef::Slice {
                            slab: ObjRef {
                                object_id: [4; 16],
                                digest: [5; 32],
                                encoding_id: 1,
                                key_epoch: 0,
                                raw_len: 100,
                                wire_len: 110,
                                wire_b3: [6; 32],
                            },
                            offset: 10,
                            len: 5,
                        },
                    ],
                    symlink_target: String::new(),
                },
                Item {
                    path: "link".into(),
                    kind: ItemKind::Symlink,
                    mode: 0o777,
                    raw_len: 0,
                    digest: [0; 32],
                    data: vec![],
                    symlink_target: "f".into(),
                },
            ],
        }];
        let header = CommitHeader {
            // Bit 0 marks a pieced root, which this unpieced fixture is not;
            // the remaining bits are unknown to the parser and must survive.
            fmt_features: 6,
            writer_device_id: [0xD1; 16],
            writer_device_seq: 3,
            control_head: [0xC0; 32],
            parents: vec![CommitRef {
                object_id: [0xE0; 16],
                commit_hash: [0xE1; 32],
                key_epoch: 0,
                encoding_id: 1,
            }],
            key_epoch: 0,
            entries_hash: [0; 32],
            state_root: [0; 32],
            checkpoint: true,
            checkpoint_anchors: vec![],
            header_archives: vec![(
                ObjRef {
                    object_id: [6; 16],
                    digest: [7; 32],
                    encoding_id: 1,
                    key_epoch: 0,
                    raw_len: 200,
                    wire_len: 210,
                    wire_b3: [8; 32],
                },
                [0xD1; 16],
                1,
                2,
            )],
        };
        let sc = SignedCommit::build(header, &entries, &key).unwrap();
        (sc, entries)
    }

    /// encode → decode → re-encode is the identity, verification
    /// passes on the decoded form, and every truncation of the wire
    /// rejects (no panic, no partial parse).
    #[test]
    fn manifest_plaintext_round_trip_and_truncation_sweep() {
        let (sc, entries) = full_commit();
        let wire = sc.to_manifest_plaintext(&entries).unwrap();

        let (back_sc, back_entries) = decode_manifest_plaintext(&wire).expect("decodes");
        assert_eq!(back_sc, sc);
        assert_eq!(back_entries, entries);
        let key = SigningKey::from_bytes(&[0x42; 32]);
        assert!(back_sc.verify(&key.verifying_key()));
        assert!(back_sc.body_matches(&back_entries));
        assert_eq!(
            back_sc.to_manifest_plaintext(&back_entries).unwrap(),
            wire,
            "re-encode identity"
        );

        for cut in 0..wire.len() {
            assert!(
                decode_manifest_plaintext(&wire[..cut]).is_none(),
                "truncation at {cut} must reject"
            );
        }
        let mut extended = wire.clone();
        extended.push(0);
        assert!(
            decode_manifest_plaintext(&extended).is_none(),
            "trailing byte rejects"
        );
    }

    /// Body decode enforces the reserved-variant and bound rules.
    #[test]
    fn authenticated_resolver_visits_every_reference_and_rejects_unknown_bits() {
        let (mut sc, entries) = full_commit();
        sc.header.fmt_features = 0;
        sc =
            SignedCommit::build(sc.header, &entries, &SigningKey::from_bytes(&[0x42; 32])).unwrap();
        let plaintext = sc.to_manifest_plaintext(&entries).unwrap();
        let expected = CommitRef {
            object_id: [0x99; 16],
            commit_hash: sc.commit_hash(),
            key_epoch: 0,
            encoding_id: 1,
        };
        let key = SigningKey::from_bytes(&[0x42; 32]);
        let verified = verify_manifest_object(
            expected.object_id,
            &plaintext,
            &expected,
            None,
            &[key.verifying_key()],
        )
        .unwrap();
        let ids: std::collections::BTreeSet<_> = verified
            .references
            .iter()
            .map(|reference| reference.object_id)
            .collect();
        assert_eq!(ids, [[2; 16], [4; 16], [6; 16]].into_iter().collect());

        let mut unknown_header = sc.header.clone();
        unknown_header.fmt_features = 2;
        let unknown = SignedCommit::build(unknown_header, &entries, &key).unwrap();
        let unknown_plaintext = unknown.to_manifest_plaintext(&entries).unwrap();
        let unknown_expected = CommitRef {
            commit_hash: unknown.commit_hash(),
            ..expected
        };
        assert!(matches!(
            verify_manifest_plaintext(
                &unknown_plaintext,
                &unknown_expected,
                None,
                &[key.verifying_key()]
            ),
            Err(ManifestResolveError::UnknownFeatureBits(2))
        ));
    }

    #[test]
    fn decode_body_strictness() {
        let (sc, entries) = full_commit();
        let body = encode_body(&entries).unwrap();
        assert_eq!(decode_body(&body).unwrap(), entries);
        assert!(sc.body_matches(&entries));

        // Corrupt the payload-variant byte of the first entry (0 →
        // 1 = reserved DeltaRef) — find it structurally: it follows
        // entry_id, adapter_version, class, capture_stamp, authority.
        let variant_at = 4 + (4 + 5) + 4 + 1 + 8 + 1;
        let mut evil = body.clone();
        assert_eq!(evil[variant_at], 0);
        evil[variant_at] = 1;
        assert!(decode_body(&evil).is_none(), "reserved variant rejects");
    }
}

#[cfg(test)]
mod regression_tests {
    use super::*;

    fn entry() -> Entry {
        Entry {
            entry_id: "db".into(),
            adapter_version: 1,
            class: 2,
            capture_stamp: 0,
            cursor_authority: 0,
            items: vec![Item {
                path: "db".into(),
                kind: ItemKind::Db,
                mode: 0o644,
                raw_len: 0,
                digest: [0; 32],
                symlink_target: String::new(),
                data: vec![DataRef::Whole {
                    obj: ObjRef {
                        object_id: [1; 16],
                        digest: [2; 32],
                        encoding_id: 0,
                        key_epoch: 0,
                        raw_len: 0,
                        wire_len: 1,
                        wire_b3: [3; 32],
                    },
                }],
            }],
        }
    }

    #[test]
    fn page_db_whole_reference_is_page_map() {
        let mut refs = Vec::new();
        entry().visit_refs(&mut |r| refs.push(r));
        assert_eq!(refs[0].object_type, crate::envelope::ObjectType::PageMap);
    }

    #[test]
    fn encoder_refuses_decoder_incompatible_strings() {
        let mut en = entry();
        en.items[0].path = "x".repeat(4097);
        assert!(encode_body(&[en]).is_err());
    }

    #[test]
    fn encoder_refuses_decoder_incompatible_ref_count() {
        let mut en = entry();
        en.items[0].data = vec![en.items[0].data[0].clone(); 65_537];
        assert!(encode_body(&[en]).is_err());
    }
}
