//! The cryptographic envelope: role-separated key derivation and the
//! sealed object frame's encode/decode with its mandatory decode order.
//! Golden vectors pin every wire byte; see `tests/it/golden_vectors.rs`
//! and `tests/vectors/`.

#[cfg(feature = "client")]
use chacha20poly1305::aead::{Aead, AeadInPlace, KeyInit, Payload};
#[cfg(feature = "client")]
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::fmt;

/// Key-derivation roles. A key derived for one role must never
/// be used in another — enforced by construction: the role tag is part
/// of the HKDF info string.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Chunk,
    Manifest,
    Index,
    Journal,
    DeviceName,
    BackupSource,
    SessionPrefixNote,
}

impl Role {
    fn tag(self) -> &'static str {
        match self {
            Role::Chunk => "chunk",
            Role::Manifest => "manifest",
            Role::Index => "index",
            Role::Journal => "journal",
            Role::DeviceName => "device-name",
            Role::BackupSource => crate::backup_source::METADATA_KEY,
            Role::SessionPrefixNote => "session-prefix-note",
        }
    }
}

/// Object types (a header field). Closed set for fmt = 1;
/// unknown values fail closed at decode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ObjectType {
    Chunk = 0,
    Slab = 1,
    Manifest = 2,
    HeaderArchive = 3,
    Token = 4,
    JournalIntent = 5,
    TokenHeaderArchive = 6,
    /// LOCAL-ONLY: the encrypted staging journal. Never
    /// uploaded — the Worker rejects this type; it exists so the
    /// at-rest journal rides the same envelope and Index role.
    StagingJournal = 7,
    /// LOCAL-ONLY: the encrypted digest→object dedup map. Never
    /// uploaded; Index role (it names plaintext digests).
    DedupMap = 8,
    /// PageDb page map (base or patch) or page map chunk.
    /// Index role, GC-collectible, 16 MiB plaintext cap.
    PageMap = 9,
    /// One piece of a generation's split index: a run of entries' items
    /// named by the signed root manifest. Index role and PageMap's caps;
    /// GC-collectible and a closure member like the payloads it lists. Its
    /// own type keeps the per-object key distinct from a chunk's, so a piece
    /// can never be opened as a chunk or a chunk as a piece.
    IndexPiece = 10,
}

impl ObjectType {
    pub fn from_u8(v: u8) -> Option<Self> {
        Some(match v {
            0 => Self::Chunk,
            1 => Self::Slab,
            2 => Self::Manifest,
            3 => Self::HeaderArchive,
            4 => Self::Token,
            5 => Self::JournalIntent,
            6 => Self::TokenHeaderArchive,
            7 => Self::StagingJournal,
            8 => Self::DedupMap,
            9 => Self::PageMap,
            10 => Self::IndexPiece,
            _ => return None,
        })
    }

    /// The only remotely reclaimable object classes. Keeping this predicate
    /// beside the closed object-type decoder prevents a client and the
    /// gateway from developing different GC allowlists.
    pub const fn is_gc_collectible(self) -> bool {
        matches!(
            self,
            Self::Chunk | Self::Slab | Self::PageMap | Self::IndexPiece
        )
    }

    /// Fail closed for persisted numeric object types. Unknown values are
    /// deliberately not treated as collectible.
    pub fn is_gc_collectible_u8(value: u8) -> bool {
        Self::from_u8(value).is_some_and(Self::is_gc_collectible)
    }

    /// Which role's subkey encrypts this object type.
    pub fn role(self) -> Role {
        match self {
            Self::Chunk | Self::Slab => Role::Chunk,
            Self::Manifest | Self::HeaderArchive | Self::Token | Self::TokenHeaderArchive => {
                Role::Manifest
            }
            Self::JournalIntent => Role::Journal,
            Self::StagingJournal | Self::DedupMap | Self::PageMap | Self::IndexPiece => Role::Index,
        }
    }
}

/// Encoding ids: 0 = raw, 1 = zstd. Closed set for fmt = 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Encoding {
    Raw = 0,
    Zstd = 1,
}

impl Encoding {
    pub fn from_u8(v: u8) -> Option<Self> {
        Some(match v {
            0 => Self::Raw,
            1 => Self::Zstd,
            _ => return None,
        })
    }
}

/// Everything that binds a per-object key. The key is bound to
/// the protocol version, account, key epoch, object type, object id,
/// and encoding — a server that swaps blob A for blob B produces an
/// AEAD failure, not a confused parser.
pub struct ObjectContext {
    pub account_id: [u8; 16],
    pub keyset_id: [u8; 16],
    pub key_epoch: u32,
    pub object_type: ObjectType,
    pub object_id: [u8; 16],
    pub encoding: Encoding,
}

/// Maximum plaintext length of the local, never-uploaded staging journal.
pub const STAGING_JOURNAL_PLAINTEXT_CAP: u64 = 256 * 1024 * 1024;

/// Per-type plaintext caps. Anything over cap is rejected
/// before allocation.
#[cfg_attr(not(feature = "client"), allow(dead_code))]
fn raw_len_cap(object_type: ObjectType) -> u64 {
    match object_type {
        // Chunk raw cap is 4 MiB HARD (closure arithmetic; CDC max).
        ObjectType::Chunk | ObjectType::Slab => 4 * 1024 * 1024,
        // Manifests and archives may resolve large logical state; the
        // staging journal is a local commit-body mirror of one.
        ObjectType::Manifest | ObjectType::HeaderArchive | ObjectType::DedupMap => {
            256 * 1024 * 1024
        }
        ObjectType::StagingJournal => STAGING_JOURNAL_PLAINTEXT_CAP,
        ObjectType::PageMap | ObjectType::IndexPiece => 16 * 1024 * 1024,
        ObjectType::Token | ObjectType::JournalIntent | ObjectType::TokenHeaderArchive => {
            1024 * 1024
        }
    }
}

/// Largest whole-wire object the edge PUT buffers. The chunk-class guard
/// bucket determines the transport ceiling for every uploaded object.
pub const EDGE_OBJECT_WIRE_LIMIT: u64 =
    crate::chunker::MAX_CHUNK as u64 + 1024 * 1024 + fmt::OBJECT_HEADER_LEN as u64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UploadWireLengthError {
    UnknownType,
    Empty,
    EdgeLimit,
    TypeLimit,
}

/// A claim must fit the same whole-wire bounds as the edge PUT that uses it.
pub fn check_upload_wire_length(
    object_type: u8,
    wire_len: u64,
) -> Result<(), UploadWireLengthError> {
    if wire_len > EDGE_OBJECT_WIRE_LIMIT {
        return Err(UploadWireLengthError::EdgeLimit);
    }
    let object_type = ObjectType::from_u8(object_type).ok_or(UploadWireLengthError::UnknownType)?;
    if wire_len == 0 {
        return Err(UploadWireLengthError::Empty);
    }
    if wire_len > wire_cap(object_type) {
        return Err(UploadWireLengthError::TypeLimit);
    }
    Ok(())
}

/// Per-type whole-wire caps (`wire_len = 43 + ct_len`, where 43 is the object header length).
/// Read-side caps include the header and can exceed the smaller seal ceiling.
pub const fn wire_cap(object_type: ObjectType) -> u64 {
    const H: u64 = fmt::OBJECT_HEADER_LEN as u64;
    match object_type {
        // The final 1 MiB is the guard bucket for a MAX_CHUNK payload whose
        // prefix and tag carry its unpadded ciphertext just above 4 MiB.
        ObjectType::Chunk | ObjectType::Slab => EDGE_OBJECT_WIRE_LIMIT,
        ObjectType::Manifest
        | ObjectType::HeaderArchive
        | ObjectType::DedupMap
        | ObjectType::PageMap
        | ObjectType::IndexPiece => 16 * 1024 * 1024 + H,
        // The staging journal is a local-only file: it is never uploaded, so
        // the edge ceiling has no bearing on it. It mirrors the whole
        // generation's commit body, which grows with every file the fleet
        // backs up, so its sealed size is bounded only by its plaintext cap.
        ObjectType::StagingJournal => STAGING_JOURNAL_PLAINTEXT_CAP + H,
        ObjectType::Token | ObjectType::JournalIntent | ObjectType::TokenHeaderArchive => {
            1024 * 1024 + H
        }
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum EnvelopeError {
    /// The single collapsed remote-integrity outcome. All
    /// integrity failures — tag, digest, decompression, caps — map here
    /// before anything crosses a wire or a log boundary; the detailed
    /// cause below exists for local diagnostics only, so remote errors
    /// do not leak which check failed.
    #[error("object corrupt")]
    ObjectCorrupt,
    #[error("unknown critical field (fail closed, §4.4)")]
    UnknownCritical,
    #[error("over cap (§4.3: reject before allocation)")]
    OverCap,
    #[error("manifest sealed size {sealed_size} exceeds upload limit {limit}")]
    ManifestExceedsUploadLimit { sealed_size: u64, limit: u64 },
    #[error("malformed frame")]
    Malformed,
}

/// Derive the role subkey, then the per-object key.
///
/// `info = "engram/v1/" || role || "/" || fmt || account || epoch ||
/// object_type || object_id || encoding` — every field that must bind
/// the key is inside the info string, so two contexts differing in any
/// field derive unrelated keys.
pub fn object_key(bmk: &[u8; 32], ctx: &ObjectContext) -> Zeroizing<[u8; 32]> {
    role_key(
        bmk,
        &ctx.keyset_id,
        ctx.object_type.role(),
        &ctx.account_id,
        ctx.key_epoch,
        &[
            &[ctx.object_type as u8],
            &ctx.object_id,
            &[ctx.encoding as u8],
        ],
    )
}

pub(crate) fn role_key(
    bmk: &[u8; 32],
    keyset_id: &[u8; 16],
    role: Role,
    account: &[u8; 16],
    epoch: u32,
    fields: &[&[u8]],
) -> Zeroizing<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(Some(keyset_id), bmk);
    let mut info = Vec::with_capacity(64);
    info.extend_from_slice(b"engram/v1/");
    info.extend_from_slice(role.tag().as_bytes());
    info.push(b'/');
    info.push(fmt::ENGRAM_FMT);
    info.extend_from_slice(account);
    info.extend_from_slice(&epoch.to_le_bytes());
    for field in fields {
        info.extend_from_slice(field);
    }

    let mut okm = Zeroizing::new([0u8; 32]);
    hk.expand(&info, okm.as_mut())
        .expect("32-byte OKM is always valid for HKDF-SHA256");
    okm
}

/// Ciphertext-length bucket table: 4 KiB steps to 64 KiB, 16 KiB steps
/// to 256 KiB, 64 KiB steps to 1 MiB, 256 KiB steps to 4 MiB, one 5 MiB
/// guard bucket. Per-type bounds and the local-only upper buckets are
/// applied by `bucket_ct_len_for`; this table stays the chunk-class shape.
pub fn bucket_ct_len(ct_len: u64) -> Option<u64> {
    const KIB: u64 = 1024;
    const MIB: u64 = 1024 * 1024;
    let step = match ct_len {
        0..=65_536 => 4 * KIB,
        65_537..=262_144 => 16 * KIB,
        262_145..=1_048_576 => 64 * KIB,
        1_048_577..=4_194_304 => 256 * KIB,
        // Final fixed bucket: a 4 MiB raw chunk that compresses poorly
        // can exceed 4 MiB ciphertext with frame+tag overhead; it pads
        // to exactly 5 MiB rather than leaking its true size.
        4_194_305..=5_242_880 => return Some(5 * MIB),
        _ => return None,
    };
    Some(ct_len.div_ceil(step) * step)
}

/// Per-type bucket table over ct_len.
///
/// Local INDEX objects may fill their documented wire cap. Objects admitted
/// by PUT cannot exceed the edge buffer, even when their raw cap is larger.
pub fn bucket_ct_len_for(object_type: ObjectType, ct_len: u64) -> Option<u64> {
    const MIB: u64 = 1024 * 1024;
    let bucket = match object_type {
        ObjectType::StagingJournal | ObjectType::DedupMap if ct_len > 5 * MIB => {
            let max_ct = wire_cap(object_type) - fmt::OBJECT_HEADER_LEN as u64;
            (ct_len <= max_ct).then(|| ct_len.div_ceil(MIB) * MIB)
        }
        _ => bucket_ct_len(ct_len),
    }?;
    let cap = wire_cap(object_type).min(match object_type {
        ObjectType::StagingJournal | ObjectType::DedupMap => u64::MAX,
        _ => EDGE_OBJECT_WIRE_LIMIT,
    });
    (bucket + fmt::OBJECT_HEADER_LEN as u64 <= cap).then_some(bucket)
}

#[cfg(feature = "client")]
fn seal_size_error(object_type: ObjectType, unpadded_ct: u64) -> EnvelopeError {
    if object_type == ObjectType::Manifest {
        EnvelopeError::ManifestExceedsUploadLimit {
            sealed_size: unpadded_ct.div_ceil(1024 * 1024) * 1024 * 1024
                + fmt::OBJECT_HEADER_LEN as u64,
            limit: EDGE_OBJECT_WIRE_LIMIT,
        }
    } else {
        EnvelopeError::OverCap
    }
}

/// The zstd level for metadata objects.
#[cfg(feature = "client")]
pub const SEAL_ZSTD_LEVEL: i32 = 12;

#[cfg(feature = "client")]
fn seal_zstd_level(object_type: ObjectType) -> i32 {
    match object_type {
        // Data volume dominates capture CPU; about 3% more data wire bytes is
        // an accepted trade for cheaper compression. Metadata stays at 12.
        ObjectType::Chunk | ObjectType::Slab => 3,
        _ => SEAL_ZSTD_LEVEL,
    }
}

#[cfg(all(test, feature = "client"))]
std::thread_local! {
    static COMPRESSION_COUNT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(all(test, feature = "client"))]
pub(crate) fn compression_count() -> usize {
    COMPRESSION_COUNT.with(std::cell::Cell::get)
}

#[cfg(feature = "client")]
fn compress_payload(object_type: ObjectType, content: &[u8]) -> Result<Vec<u8>, EnvelopeError> {
    if content.len() as u64 > raw_len_cap(object_type) {
        return Err(EnvelopeError::OverCap);
    }
    let wire_limit = match object_type {
        ObjectType::StagingJournal | ObjectType::DedupMap => wire_cap(object_type),
        _ => wire_cap(object_type).min(EDGE_OBJECT_WIRE_LIMIT),
    };
    let encoded_cap = (wire_limit
        - fmt::OBJECT_HEADER_LEN as u64
        - fmt::PLAINTEXT_PREFIX_LEN as u64
        - fmt::TAG_LEN as u64) as usize;
    // Compressibility cannot be inferred from raw length. A bounded
    // destination lets zstd stop when output cannot fit, without first
    // allocating compress_bound for a potentially 256 MiB input.
    let capacity = zstd::zstd_safe::compress_bound(content.len()).min(encoded_cap);
    let mut encoded = vec![0; capacity];
    #[cfg(test)]
    COMPRESSION_COUNT.with(|count| count.set(count.get() + 1));
    let mut compressor = zstd::bulk::Compressor::new(seal_zstd_level(object_type))
        .map_err(|_| EnvelopeError::Malformed)?;
    let len = compressor
        .compress_to_buffer(content, &mut encoded[..])
        .map_err(|_| {
            if capacity == encoded_cap {
                seal_size_error(
                    object_type,
                    encoded_cap as u64 + fmt::PLAINTEXT_PREFIX_LEN as u64 + fmt::TAG_LEN as u64 + 1,
                )
            } else {
                EnvelopeError::Malformed
            }
        })?;
    encoded.truncate(len);
    Ok(encoded)
}

/// Encode one object: compress per encoding, build the canonical
/// plaintext `encoded_len | raw_len | payload | padding`, pad the
/// ciphertext length to its bucket, AEAD-seal with the header as AAD.
///
/// Returns the full wire bytes `header || ciphertext`.
#[cfg(feature = "client")]
pub fn seal(
    bmk: &[u8; 32],
    ctx: &ObjectContext,
    nonce: &[u8; 24],
    content: &[u8],
) -> Result<Vec<u8>, EnvelopeError> {
    let raw_len = content.len() as u64;
    if raw_len > raw_len_cap(ctx.object_type) {
        return Err(EnvelopeError::OverCap);
    }

    let payload: std::borrow::Cow<'_, [u8]> = match ctx.encoding {
        Encoding::Raw => std::borrow::Cow::Borrowed(content),
        Encoding::Zstd => std::borrow::Cow::Owned(compress_payload(ctx.object_type, content)?),
    };
    seal_encoded(bmk, ctx, nonce, raw_len, &payload)
}

/// Choose Zstd on ties and reuse the trial compression when it wins, rather
/// than compressing again after deciding how to encode an index piece.
#[cfg(feature = "client")]
pub(crate) fn seal_smallest(
    bmk: &[u8; 32],
    mut ctx: ObjectContext,
    nonce: &[u8; 24],
    content: &[u8],
) -> Result<(Encoding, Vec<u8>), EnvelopeError> {
    let compressed = compress_payload(ctx.object_type, content)?;
    let payload = if compressed.len() <= content.len() {
        ctx.encoding = Encoding::Zstd;
        &compressed[..]
    } else {
        ctx.encoding = Encoding::Raw;
        content
    };
    let wire = seal_encoded(bmk, &ctx, nonce, content.len() as u64, payload)?;
    Ok((ctx.encoding, wire))
}

#[cfg(feature = "client")]
fn seal_encoded(
    bmk: &[u8; 32],
    ctx: &ObjectContext,
    nonce: &[u8; 24],
    raw_len: u64,
    payload: &[u8],
) -> Result<Vec<u8>, EnvelopeError> {
    if raw_len > raw_len_cap(ctx.object_type) {
        return Err(EnvelopeError::OverCap);
    }
    let encoded_len = payload.len() as u64;

    // Canonical plaintext: prefix + payload, then zero padding chosen so
    // ct_len (= 16-prefix + payload + pad + 16-tag ... i.e. plaintext+16)
    // lands exactly on its bucket boundary. Local journal and dedup-map
    // objects can exceed the edge's upload ceiling; uploaded objects cannot.
    let unpadded_ct = fmt::PLAINTEXT_PREFIX_LEN as u64 + encoded_len + fmt::TAG_LEN as u64;
    let target_ct = bucket_ct_len_for(ctx.object_type, unpadded_ct).ok_or_else(|| {
        if ctx.object_type == ObjectType::Manifest
            && unpadded_ct > EDGE_OBJECT_WIRE_LIMIT - fmt::OBJECT_HEADER_LEN as u64
        {
            EnvelopeError::ManifestExceedsUploadLimit {
                sealed_size: unpadded_ct.div_ceil(1024 * 1024) * 1024 * 1024
                    + fmt::OBJECT_HEADER_LEN as u64,
                limit: EDGE_OBJECT_WIRE_LIMIT,
            }
        } else {
            EnvelopeError::OverCap
        }
    })?;
    let pad = (target_ct - unpadded_ct) as usize;

    let mut wire = Vec::with_capacity(fmt::OBJECT_HEADER_LEN + target_ct as usize);
    wire.extend_from_slice(&encode_header(ctx, nonce, target_ct));
    wire.extend_from_slice(&encoded_len.to_le_bytes());
    wire.extend_from_slice(&raw_len.to_le_bytes());
    wire.extend_from_slice(payload);
    wire.resize(wire.len() + pad, 0);
    let key = object_key(bmk, ctx);
    let cipher = XChaCha20Poly1305::new(key.as_ref().into());
    let (header, plaintext) = wire.split_at_mut(fmt::OBJECT_HEADER_LEN);
    let tag = cipher
        .encrypt_in_place_detached(XNonce::from_slice(nonce), header, plaintext)
        .map_err(|_| EnvelopeError::ObjectCorrupt)?;
    wire.extend_from_slice(&tag);
    if wire.len() as u64 > wire_cap(ctx.object_type) {
        return Err(EnvelopeError::OverCap);
    }
    Ok(wire)
}

/// Parsed object header (plaintext, = AAD).
#[derive(Debug)]
pub struct Header {
    pub object_type: ObjectType,
    pub key_epoch: u32,
    pub encoding: Encoding,
    pub nonce: [u8; 24],
    pub ct_len: u64,
}

#[cfg_attr(not(feature = "client"), allow(dead_code))]
fn encode_header(ctx: &ObjectContext, nonce: &[u8; 24], ct_len: u64) -> Vec<u8> {
    let mut h = Vec::with_capacity(fmt::OBJECT_HEADER_LEN);
    h.extend_from_slice(&fmt::OBJECT_MAGIC);
    h.push(fmt::ENGRAM_FMT);
    h.push(ctx.object_type as u8);
    h.extend_from_slice(&ctx.key_epoch.to_le_bytes());
    h.push(ctx.encoding as u8);
    h.extend_from_slice(nonce);
    h.extend_from_slice(&ct_len.to_le_bytes());
    debug_assert_eq!(h.len(), fmt::OBJECT_HEADER_LEN);
    h
}

/// Parse a header with hard field limits (first step of the decode order).
/// Unknown object_type / encoding / fmt fail closed — a format-1
/// reader must cleanly refuse a format-2 object, never misparse it.
pub fn parse_header(wire: &[u8]) -> Result<Header, EnvelopeError> {
    if wire.len() < fmt::OBJECT_HEADER_LEN {
        return Err(EnvelopeError::Malformed);
    }
    if wire[0..4] != fmt::OBJECT_MAGIC {
        return Err(EnvelopeError::Malformed);
    }
    if wire[4] != fmt::ENGRAM_FMT {
        return Err(EnvelopeError::UnknownCritical);
    }
    let object_type = ObjectType::from_u8(wire[5]).ok_or(EnvelopeError::UnknownCritical)?;
    let key_epoch = u32::from_le_bytes(wire[6..10].try_into().unwrap());
    let encoding = Encoding::from_u8(wire[10]).ok_or(EnvelopeError::UnknownCritical)?;
    let nonce: [u8; 24] = wire[11..35].try_into().unwrap();
    let ct_len = u64::from_le_bytes(wire[35..43].try_into().unwrap());

    // Cap check BEFORE any allocation sized by ct_len.
    if (fmt::OBJECT_HEADER_LEN as u64)
        .checked_add(ct_len)
        .is_none_or(|len| len > wire_cap(object_type))
    {
        return Err(EnvelopeError::OverCap);
    }
    Ok(Header {
        object_type,
        key_epoch,
        encoding,
        nonce,
        ct_len,
    })
}

/// Decode one object under the mandatory order: parse header,
/// derive key, AEAD verify+decrypt, read canonical lengths,
/// decompress with pre-allocation cap, and let the caller verify BLAKE3
/// against the manifest entry. Decompression of unauthenticated bytes never
/// happens: the AEAD open precedes any zstd call.
///
/// `expected` carries the binding fields the caller knows from the
/// manifest ref; a swapped blob fails the AEAD because the key context
/// differs.
#[cfg(feature = "client")]
pub fn open(
    bmk: &[u8; 32],
    expected: &ObjectContext,
    wire: &[u8],
) -> Result<Vec<u8>, EnvelopeError> {
    let header = parse_header(wire)?;
    // Header fields must agree with the expected context; a mismatch is
    // treated identically to an AEAD tag failure (one collapsed outcome).
    if header.object_type != expected.object_type
        || header.key_epoch != expected.key_epoch
        || header.encoding != expected.encoding
    {
        return Err(EnvelopeError::ObjectCorrupt);
    }
    let body = &wire[fmt::OBJECT_HEADER_LEN..];
    if body.len() as u64 != header.ct_len {
        return Err(EnvelopeError::Malformed);
    }

    let key = object_key(bmk, expected);
    let cipher = XChaCha20Poly1305::new(key.as_ref().into());
    let aad = &wire[..fmt::OBJECT_HEADER_LEN];
    let mut plaintext = cipher
        .decrypt(
            XNonce::from_slice(&header.nonce),
            Payload { msg: body, aad },
        )
        .map_err(|_| EnvelopeError::ObjectCorrupt)?;

    // Canonical length framing: consume exactly encoded_len, verify
    // raw_len exactly, and reject inconsistent length relations.
    if plaintext.len() < fmt::PLAINTEXT_PREFIX_LEN {
        return Err(EnvelopeError::ObjectCorrupt);
    }
    let encoded_len = u64::from_le_bytes(plaintext[0..8].try_into().unwrap());
    let raw_len = u64::from_le_bytes(plaintext[8..16].try_into().unwrap());
    if raw_len > raw_len_cap(expected.object_type) {
        return Err(EnvelopeError::OverCap);
    }
    let payload_end = (fmt::PLAINTEXT_PREFIX_LEN as u64)
        .checked_add(encoded_len)
        .ok_or(EnvelopeError::ObjectCorrupt)?;
    if payload_end > plaintext.len() as u64 {
        return Err(EnvelopeError::ObjectCorrupt);
    }
    let payload = &plaintext[fmt::PLAINTEXT_PREFIX_LEN..payload_end as usize];
    payload_end
        .checked_add(fmt::TAG_LEN as u64)
        .ok_or(EnvelopeError::ObjectCorrupt)?;
    // Bucket sizing is a changing write policy, not a read invariant: retained
    // and reused objects may use an older table. The AEAD authenticates ct_len,
    // and read-side caps still apply. Padding has always been written as zeros.
    if plaintext[payload_end as usize..]
        .iter()
        .any(|byte| *byte != 0)
    {
        return Err(EnvelopeError::ObjectCorrupt);
    }

    let content = match expected.encoding {
        Encoding::Raw => {
            if encoded_len != raw_len {
                return Err(EnvelopeError::ObjectCorrupt);
            }
            plaintext.copy_within(fmt::PLAINTEXT_PREFIX_LEN..payload_end as usize, 0);
            plaintext.truncate(raw_len as usize);
            plaintext
        }
        Encoding::Zstd => {
            let out = zstd::bulk::decompress(payload, raw_len as usize)
                .map_err(|_| EnvelopeError::ObjectCorrupt)?;
            if out.len() as u64 != raw_len {
                return Err(EnvelopeError::ObjectCorrupt);
            }
            out
        }
    };
    Ok(content)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx(object_type: ObjectType, encoding: Encoding) -> ObjectContext {
        ObjectContext {
            account_id: [7u8; 16],
            keyset_id: [9u8; 16],
            key_epoch: 3,
            object_type,
            object_id: [0xAB; 16],
            encoding,
        }
    }

    #[test]
    fn every_object_type_uses_its_compression_level_and_roundtrips() {
        let content: Vec<u8> = (0..4096)
            .flat_map(|i| {
                format!(
                    "record {i}: capture message kind={} payload={}\n",
                    i % 17,
                    i % 113
                )
                .into_bytes()
            })
            .collect();
        let level3 = zstd::bulk::compress(&content, 3).unwrap();
        let level12 = zstd::bulk::compress(&content, 12).unwrap();
        assert_ne!(level3, level12, "fixture must distinguish the two levels");
        for tag in 0..=10 {
            let object_type = ObjectType::from_u8(tag).unwrap();
            for encoding in [Encoding::Raw, Encoding::Zstd] {
                let context = ctx(object_type, encoding);
                let wire = seal(&[7; 32], &context, &[9; 24], &content).unwrap();
                assert_eq!(open(&[7; 32], &context, &wire).unwrap(), content);
                let cipher = XChaCha20Poly1305::new(object_key(&[7; 32], &context).as_ref().into());
                let plaintext = cipher
                    .decrypt(
                        XNonce::from_slice(&[9; 24]),
                        Payload {
                            msg: &wire[fmt::OBJECT_HEADER_LEN..],
                            aad: &wire[..fmt::OBJECT_HEADER_LEN],
                        },
                    )
                    .unwrap();
                let encoded_len = u64::from_le_bytes(plaintext[..8].try_into().unwrap()) as usize;
                let expected = match (object_type, encoding) {
                    (_, Encoding::Raw) => &content,
                    (ObjectType::Chunk | ObjectType::Slab, Encoding::Zstd) => &level3,
                    (_, Encoding::Zstd) => &level12,
                };
                assert_eq!(
                    &plaintext[16..16 + encoded_len],
                    expected,
                    "{object_type:?} {encoding:?}"
                );
            }
        }
    }

    #[test]
    fn legacy_level12_data_objects_still_open() {
        let content = b"legacy capture data".repeat(4096);
        let payload = zstd::bulk::compress(&content, 12).unwrap();
        for object_type in [ObjectType::Chunk, ObjectType::Slab] {
            let context = ctx(object_type, Encoding::Zstd);
            let wire =
                seal_encoded(&[7; 32], &context, &[9; 24], content.len() as u64, &payload).unwrap();
            assert_eq!(open(&[7; 32], &context, &wire).unwrap(), content);
        }
    }

    const BMK: [u8; 32] = [0x42; 32];
    const NONCE: [u8; 24] = [0x11; 24];

    #[test]
    fn open_accepts_page_map_in_legacy_one_mib_bucket() {
        const MIB: usize = 1024 * 1024;
        let c = ctx(ObjectType::PageMap, Encoding::Raw);
        let content = vec![0xA5; 5 * MIB + 4096];
        let unpadded_ct = fmt::PLAINTEXT_PREFIX_LEN + content.len() + fmt::TAG_LEN;
        // Earlier PageMap writers used 1 MiB steps above 5 MiB. Construct
        // their authenticated frame directly rather than using today's seal.
        let legacy_ct_len = unpadded_ct.div_ceil(MIB) * MIB;
        assert_eq!(legacy_ct_len, 6 * MIB);
        let mut plaintext = Vec::with_capacity(legacy_ct_len - fmt::TAG_LEN);
        plaintext.extend_from_slice(&(content.len() as u64).to_le_bytes());
        plaintext.extend_from_slice(&(content.len() as u64).to_le_bytes());
        plaintext.extend_from_slice(&content);
        plaintext.resize(legacy_ct_len - fmt::TAG_LEN, 0);
        let header = encode_header(&c, &NONCE, legacy_ct_len as u64);
        let key = object_key(&BMK, &c);
        let ciphertext = XChaCha20Poly1305::new(key.as_ref().into())
            .encrypt(
                XNonce::from_slice(&NONCE),
                Payload {
                    msg: &plaintext,
                    aad: &header,
                },
            )
            .unwrap();
        let mut wire = header;
        wire.extend_from_slice(&ciphertext);
        assert_eq!(open(&BMK, &c, &wire).unwrap(), content);
    }

    #[test]
    fn security_regression_authenticated_bad_framing_rejects() {
        let c = ctx(ObjectType::Chunk, Encoding::Raw);
        for (encoded_len, ct_len, nonzero_pad) in [(u64::MAX, 4096, false), (1, 4096, true)] {
            let mut pt = vec![0; ct_len - fmt::TAG_LEN];
            pt[..8].copy_from_slice(&encoded_len.to_le_bytes());
            pt[8..16].copy_from_slice(&1u64.to_le_bytes());
            pt[16] = 42;
            if nonzero_pad {
                pt[17] = 1;
            }
            let header = encode_header(&c, &NONCE, ct_len as u64);
            let key = object_key(&BMK, &c);
            let ct = XChaCha20Poly1305::new(key.as_ref().into())
                .encrypt(
                    XNonce::from_slice(&NONCE),
                    Payload {
                        msg: &pt,
                        aad: &header,
                    },
                )
                .unwrap();
            let mut wire = header;
            wire.extend_from_slice(&ct);
            let result = std::panic::catch_unwind(|| open(&BMK, &c, &wire));
            assert!(
                result.is_ok_and(|r| r.is_err()),
                "bad authenticated framing must fail without panic"
            );
        }
    }

    #[test]
    fn roundtrip_zstd_chunk() {
        let content = vec![7u8; 100_000];
        let c = ctx(ObjectType::Chunk, Encoding::Zstd);
        let wire = seal(&BMK, &c, &NONCE, &content).unwrap();
        assert_eq!(open(&BMK, &c, &wire).unwrap(), content);
    }

    #[test]
    fn ciphertext_lands_exactly_on_bucket() {
        let content = vec![3u8; 10_000];
        let c = ctx(ObjectType::Chunk, Encoding::Raw);
        let wire = seal(&BMK, &c, &NONCE, &content).unwrap();
        let h = parse_header(&wire).unwrap();
        assert_eq!(
            bucket_ct_len(h.ct_len).unwrap(),
            h.ct_len,
            "padded to boundary"
        );
    }

    #[test]
    fn header_tamper_fails_aead() {
        let content = b"attack at dawn".to_vec();
        let c = ctx(ObjectType::Chunk, Encoding::Raw);
        let mut wire = seal(&BMK, &c, &NONCE, &content).unwrap();
        wire[6] ^= 1; // flip a key_epoch bit
                      // Tampered epoch = context mismatch = ObjectCorrupt (collapsed).
        assert_eq!(
            open(&BMK, &c, &wire).unwrap_err(),
            EnvelopeError::ObjectCorrupt
        );
    }

    #[test]
    fn swapped_object_id_fails_key_binding() {
        let content = b"content under id A".to_vec();
        let c_a = ctx(ObjectType::Chunk, Encoding::Raw);
        let wire = seal(&BMK, &c_a, &NONCE, &content).unwrap();
        let mut c_b = ctx(ObjectType::Chunk, Encoding::Raw);
        c_b.object_id = [0xCD; 16];
        // Same header bytes, different expected id -> different key -> AEAD tag
        // failure: a server swapping one stored blob for another is detected.
        assert_eq!(
            open(&BMK, &c_b, &wire).unwrap_err(),
            EnvelopeError::ObjectCorrupt
        );
    }

    #[test]
    fn zstd_bomb_with_bad_tag_fails_before_decompression() {
        // 4.7 vector (f): a valid-looking frame whose tag is broken must
        // die at AEAD, provably before any zstd allocation. We assert the
        // error class; the allocation hook lands with the golden-vector
        // harness.
        let content = vec![0u8; 1_000_000]; // compresses absurdly well
        let c = ctx(ObjectType::Chunk, Encoding::Zstd);
        let mut wire = seal(&BMK, &c, &NONCE, &content).unwrap();
        let last = wire.len() - 1;
        wire[last] ^= 0xFF; // break the tag
        assert_eq!(
            open(&BMK, &c, &wire).unwrap_err(),
            EnvelopeError::ObjectCorrupt
        );
    }

    #[test]
    fn unknown_fmt_fails_closed() {
        let content = b"x".to_vec();
        let c = ctx(ObjectType::Chunk, Encoding::Raw);
        let mut wire = seal(&BMK, &c, &NONCE, &content).unwrap();
        wire[4] = 2; // fmt=2
        assert_eq!(
            open(&BMK, &c, &wire).unwrap_err(),
            EnvelopeError::UnknownCritical
        );
    }

    #[test]
    fn role_separation_distinct_keys() {
        let c_chunk = ctx(ObjectType::Chunk, Encoding::Raw);
        let c_manifest = ObjectContext {
            object_type: ObjectType::Manifest,
            ..ctx(ObjectType::Chunk, Encoding::Raw)
        };
        assert_ne!(
            object_key(&BMK, &c_chunk).as_ref(),
            object_key(&BMK, &c_manifest).as_ref()
        );
    }

    #[test]
    fn bucket_tables_fit_wire_caps_and_uploaded_edge_limit() {
        const TYPES: [ObjectType; 11] = [
            ObjectType::Chunk,
            ObjectType::Slab,
            ObjectType::Manifest,
            ObjectType::HeaderArchive,
            ObjectType::Token,
            ObjectType::JournalIntent,
            ObjectType::TokenHeaderArchive,
            ObjectType::StagingJournal,
            ObjectType::DedupMap,
            ObjectType::PageMap,
            ObjectType::IndexPiece,
        ];
        let header = fmt::OBJECT_HEADER_LEN as u64;
        for object_type in TYPES {
            // Find the actual last accepted bucket, rather than comparing two
            // constants that could agree while the table returns a larger value.
            let mut low = 0;
            let mut high = wire_cap(object_type) + EDGE_OBJECT_WIRE_LIMIT;
            while low + 1 < high {
                let middle = low + (high - low) / 2;
                if bucket_ct_len_for(object_type, middle).is_some() {
                    low = middle;
                } else {
                    high = middle;
                }
            }
            let last = bucket_ct_len_for(object_type, low).unwrap();
            assert!(
                last + header <= wire_cap(object_type),
                "{object_type:?} wire cap"
            );
            if !matches!(
                object_type,
                ObjectType::StagingJournal | ObjectType::DedupMap
            ) {
                assert!(
                    last + header <= EDGE_OBJECT_WIRE_LIMIT,
                    "{object_type:?} edge cap"
                );
            }
            assert_eq!(
                bucket_ct_len_for(object_type, high),
                None,
                "{object_type:?} next bucket"
            );
        }
        for object_type in [ObjectType::StagingJournal, ObjectType::DedupMap] {
            assert_eq!(
                bucket_ct_len_for(object_type, 16 * 1024 * 1024),
                Some(16 * 1024 * 1024)
            );
        }
        // The local journal is not held to the 16 MiB index ceiling: a
        // generation's journal reached 15.99 MiB compressed and grows daily.
        assert_eq!(
            bucket_ct_len_for(ObjectType::StagingJournal, 16 * 1024 * 1024 + 1),
            Some(17 * 1024 * 1024)
        );
        assert_eq!(
            bucket_ct_len_for(ObjectType::DedupMap, 16 * 1024 * 1024 + 1),
            None
        );
        assert_eq!(
            bucket_ct_len_for(ObjectType::PageMap, 5 * 1024 * 1024),
            Some(5 * 1024 * 1024)
        );
    }

    /// A staging journal whose compressed body exceeds the 16 MiB index
    /// ceiling still seals and opens: the journal is local-only, and a live
    /// generation's journal crossed that ceiling and halted every capture.
    #[cfg(feature = "client")]
    #[test]
    fn staging_journal_over_sixteen_mib_compressed_seals_and_opens() {
        // Incompressible content, so the zstd body stays above 16 MiB.
        let mut content = vec![0u8; 20 * 1024 * 1024];
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        for byte in &mut content {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            *byte = state as u8;
        }
        let journal = ctx(ObjectType::StagingJournal, Encoding::Zstd);
        let wire = seal(&BMK, &journal, &NONCE, &content).expect("journal seals");
        assert!(wire.len() as u64 > 16 * 1024 * 1024 + fmt::OBJECT_HEADER_LEN as u64);
        assert_eq!(open(&BMK, &journal, &wire).expect("journal opens"), content);
        // The dedup map keeps the 16 MiB ceiling.
        let dedup = ctx(ObjectType::DedupMap, Encoding::Zstd);
        assert!(seal(&BMK, &dedup, &NONCE, &content).is_err());
    }

    #[test]
    fn over_cap_rejected_without_allocation_path() {
        // A chunk claiming > 5 MiB + 43 wire dies at parse_header.
        let c = ctx(ObjectType::Chunk, Encoding::Raw);
        let mut fake = encode_header(&c, &NONCE, 6 * 1024 * 1024);
        fake.extend_from_slice(&[0u8; 64]);
        assert_eq!(parse_header(&fake).unwrap_err(), EnvelopeError::OverCap);
    }
}

#[cfg(test)]
mod overflow_tests {
    use super::*;
    #[test]
    fn hostile_ciphertext_length_is_over_cap() {
        let mut wire = vec![0; crate::fmt::OBJECT_HEADER_LEN];
        wire[..4].copy_from_slice(&crate::fmt::OBJECT_MAGIC);
        wire[4] = crate::fmt::ENGRAM_FMT;
        wire[5] = ObjectType::Token as u8;
        wire[10] = Encoding::Raw as u8;
        wire[35..43].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(matches!(parse_header(&wire), Err(EnvelopeError::OverCap)));
        assert!(crate::cloud::token::TokenBlob::from_wire([1; 16], wire).is_err());
    }
}
