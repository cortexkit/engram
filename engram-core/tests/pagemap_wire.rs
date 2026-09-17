//! Pinning tests for PageMap wire type, caps, role, and GC-collectibility (C13-2).
//!
//! Acceptance criteria (C13-2):
//! - ObjectType::PageMap = 9 in engram-core/src/envelope.rs, persisted numerically,
//!   with from_u8 still failing closed; pinned by a discriminant round-trip test
//!   and a test that an unknown byte is still refused.
//! - raw_len_cap = 16 MiB and wire_cap = 16 MiB + OBJECT_HEADER_LEN for PageMap (OA3).
//!   Because wire_len = 43 + ct_len and sealing expands plaintext, the design commit
//!   records by file:function at 8795b18 the exact ct_len - raw_len expansion (32 bytes
//!   in engram-core/src/envelope.rs:seal, where PLAINTEXT_PREFIX_LEN = 16 and TAG_LEN = 16)
//!   and names which of the two ruled caps binds (wire_cap binds); the two pinning tests
//!   are stated in those terms — 'at cap accepted' is the largest raw length whose sealed
//!   wire length is at or below wire_cap (16 MiB - 32 = 16,777,184 bytes), 'cap+1 refused'
//!   is the next raw byte (16,777,185 bytes), and each test names the cap that produced
//!   the refusal (wire_cap).
//! - The HKDF role selector gives PageMap the Index role, the same subkey family as the
//!   existing Index role; a named test asserts a PageMap seal derives under the Index subkey
//!   family and not the payload family, and the C8 four-property command stays green.
//! - ObjectType::is_gc_collectible is TRUE for PageMap (OA2 item 1). Collectibility and
//!   closure membership remain two separate predicates in code, neither implemented in
//!   terms of the other, and are asserted separately: PageMap is gc-collectible, a type
//!   outside the collectible list is not, and the two predicates are pinned by distinct
//!   tests.
//! - No retained-page-map-bytes bound is introduced anywhere in this slice; the accepted
//!   branch is deletion of superseded maps to refcount 0 (A4/A8a).

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use engram_core::envelope::{
    bucket_ct_len_for, object_key, open, parse_header, seal, wire_cap, Encoding, EnvelopeError,
    ObjectContext, ObjectType, Role,
};
use engram_core::fmt::{self, OBJECT_HEADER_LEN, PLAINTEXT_PREFIX_LEN, TAG_LEN};

const BMK: [u8; 32] = [0x55; 32];
const NONCE: [u8; 24] = [0x77; 24];

fn make_ctx(object_type: ObjectType, encoding: Encoding) -> ObjectContext {
    ObjectContext {
        account_id: [0x11; 16],
        keyset_id: [0x22; 16],
        key_epoch: 1,
        object_type,
        object_id: [0x33; 16],
        encoding,
    }
}

// ---------------------------------------------------------------------------
// 1. Discriminant round-trip and unknown byte refusal
// ---------------------------------------------------------------------------

#[test]
fn pagemap_discriminant_numeric_roundtrip() {
    // Pinned: ObjectType::PageMap = 9, persisted numerically.
    assert_eq!(ObjectType::PageMap as u8, 9);
    assert_eq!(ObjectType::from_u8(9), Some(ObjectType::PageMap));
    assert_eq!(
        ObjectType::from_u8(ObjectType::PageMap as u8),
        Some(ObjectType::PageMap)
    );

    // Full round-trip across all defined discriminants 0..=9
    let all_types = [
        (0, ObjectType::Chunk),
        (1, ObjectType::Slab),
        (2, ObjectType::Manifest),
        (3, ObjectType::HeaderArchive),
        (4, ObjectType::Token),
        (5, ObjectType::JournalIntent),
        (6, ObjectType::TokenHeaderArchive),
        (7, ObjectType::StagingJournal),
        (8, ObjectType::DedupMap),
        (9, ObjectType::PageMap),
    ];
    for (disc, ot) in all_types {
        assert_eq!(ot as u8, disc);
        assert_eq!(ObjectType::from_u8(disc), Some(ot));
    }
}

#[test]
fn from_u8_unknown_byte_still_refused() {
    // Failing closed: undefined discriminants >= 10 must return None
    assert_eq!(ObjectType::from_u8(10), None);
    assert_eq!(ObjectType::from_u8(11), None);
    assert_eq!(ObjectType::from_u8(100), None);
    assert_eq!(ObjectType::from_u8(255), None);

    for b in 10u8..=255 {
        assert_eq!(ObjectType::from_u8(b), None);
    }
}

// ---------------------------------------------------------------------------
// 2. GC Collectibility Predicate Tests (distinct from closure membership)
// ---------------------------------------------------------------------------

#[test]
fn pagemap_is_gc_collectible() {
    // OA2 item 1: PageMap is gc-collectible
    assert!(
        ObjectType::PageMap.is_gc_collectible(),
        "PageMap must be gc-collectible"
    );
    assert!(
        ObjectType::is_gc_collectible_u8(9),
        "persisted byte 9 must be gc-collectible"
    );
    assert!(
        ObjectType::is_gc_collectible_u8(ObjectType::PageMap as u8),
        "PageMap discriminant byte must be gc-collectible"
    );

    // Existing collectible types remain collectible
    assert!(ObjectType::Chunk.is_gc_collectible());
    assert!(ObjectType::Slab.is_gc_collectible());
}

#[test]
fn non_collectible_types_refused_by_gc_predicate() {
    // Types outside the collectible list are NOT gc-collectible
    let non_collectible = [
        ObjectType::Manifest,
        ObjectType::HeaderArchive,
        ObjectType::Token,
        ObjectType::JournalIntent,
        ObjectType::TokenHeaderArchive,
        ObjectType::StagingJournal,
        ObjectType::DedupMap,
    ];
    for ot in non_collectible {
        assert!(!ot.is_gc_collectible(), "{ot:?} must NOT be gc-collectible");
        assert!(
            !ObjectType::is_gc_collectible_u8(ot as u8),
            "{ot:?} byte must NOT be gc-collectible"
        );
    }

    // Undefined discriminants fail closed
    assert!(!ObjectType::is_gc_collectible_u8(10));
    assert!(!ObjectType::is_gc_collectible_u8(255));
}

// ---------------------------------------------------------------------------
// 3. HKDF role selector and subkey family
// ---------------------------------------------------------------------------

#[test]
fn pagemap_derives_under_index_role_and_not_payload_family() {
    // HKDF role selector gives PageMap the Index role (OA3)
    assert_eq!(
        ObjectType::PageMap.role(),
        Role::Index,
        "PageMap must use Index role"
    );
    assert_ne!(
        ObjectType::PageMap.role(),
        Role::Chunk,
        "PageMap must NOT use Chunk (payload) role"
    );

    // Derived object key for PageMap uses the Index subkey family, not Chunk (payload)
    let ctx_pagemap = make_ctx(ObjectType::PageMap, Encoding::Raw);
    let key_pagemap = object_key(&BMK, &ctx_pagemap);

    // Construct a context identical except for payload family (Chunk)
    let ctx_chunk = make_ctx(ObjectType::Chunk, Encoding::Raw);
    let key_chunk = object_key(&BMK, &ctx_chunk);

    assert_ne!(
        key_pagemap.as_ref(),
        key_chunk.as_ref(),
        "PageMap key must differ from payload (Chunk) key"
    );

    // Sealing a PageMap derives under Index role: attempting to open with a
    // context expecting Chunk role must fail AEAD authentication.
    let payload_bytes = b"sample page map content".to_vec();
    let wire = seal(&BMK, &ctx_pagemap, &NONCE, &payload_bytes).unwrap();

    let mut ctx_chunk_expected = make_ctx(ObjectType::Chunk, Encoding::Raw);
    ctx_chunk_expected.object_type = ObjectType::Chunk;
    assert_eq!(
        open(&BMK, &ctx_chunk_expected, &wire).unwrap_err(),
        EnvelopeError::ObjectCorrupt
    );

    // Successfully opens under the matching PageMap context
    let opened = open(&BMK, &ctx_pagemap, &wire).unwrap();
    assert_eq!(opened, payload_bytes);
}

// ---------------------------------------------------------------------------
// 4. Cap satisfiability: expansion arithmetic, binding cap, and pinning tests
// ---------------------------------------------------------------------------

// Arithmetic at 8795b18:
// wire_len = OBJECT_HEADER_LEN (43) + ct_len
// In engram-core/src/envelope.rs:seal:
// ct_len = PLAINTEXT_PREFIX_LEN (16) + encoded_len + pad + TAG_LEN (16)
// With Encoding::Raw, encoded_len = raw_len. PageMap pads to its bucket like
// every other type (see bucket_ct_len_for); at a 1 MiB boundary pad = 0, so:
// ct_len = raw_len + 32 (exact ct_len - raw_len expansion = 32 bytes)
// wire_len = 43 + raw_len + 32 = raw_len + 75
//
// Ruled caps (OA3):
// raw_len_cap = 16 MiB = 16,777,216 bytes
// wire_cap = 16 MiB + OBJECT_HEADER_LEN = 16,777,216 + 43 = 16,777,259 bytes
//
// Binding cap analysis:
// For wire_len <= wire_cap:
// raw_len + 75 <= 16,777,259 => raw_len <= 16,777,184 (16 MiB - 32)
// Because 16,777,184 < 16,777,216 (raw_len_cap), wire_cap binds.
// A raw length of 16 MiB cannot be sealed because wire_len would be 16 MiB + 75 > wire_cap.
// Therefore:
// - Largest raw length whose sealed wire length is at or below wire_cap: 16,777,184 bytes (16 MiB - 32)
// - Cap+1 refused: 16,777,185 bytes, refused by wire_cap.

const MIB_16: u64 = 16 * 1024 * 1024;
const RAW_LEN_EXPANSION: u64 = (PLAINTEXT_PREFIX_LEN + TAG_LEN) as u64; // 16 + 16 = 32
const LARGEST_RAW_AT_WIRE_CAP: u64 = MIB_16 - RAW_LEN_EXPANSION; // 16,777,184 bytes

#[test]
fn pagemap_padding_buckets_to_next_mib_boundary() {
    const MIB: u64 = 1024 * 1024;

    // Direct table assertions for bucket_ct_len_for
    // Below 5 MiB: PageMap follows the chunk-class table (coarser than 1 MiB)
    assert_eq!(bucket_ct_len_for(ObjectType::PageMap, 100), Some(4096));
    assert_eq!(
        bucket_ct_len_for(ObjectType::PageMap, 2 * MIB + 1),
        Some(2 * MIB + 256 * 1024)
    );
    assert_eq!(
        bucket_ct_len_for(ObjectType::PageMap, 5 * MIB),
        Some(5 * MIB)
    );
    assert_eq!(
        bucket_ct_len_for(ObjectType::PageMap, 5 * MIB + 1),
        Some(6 * MIB)
    );
    assert_eq!(
        bucket_ct_len_for(ObjectType::PageMap, 16 * MIB),
        Some(16 * MIB)
    );
    assert_eq!(bucket_ct_len_for(ObjectType::PageMap, 16 * MIB + 1), None);
    // Non-PageMap types remain capped at the 5 MiB guard bucket
    assert_eq!(bucket_ct_len_for(ObjectType::Chunk, 5 * MIB + 1), None);

    // End-to-end seal test: raw 5 MiB + 1 byte seals to ct_len exactly 6 MiB
    // (proves the extension is padding, not pass-through).
    let raw_len = 5 * MIB + 1;
    let ctx = make_ctx(ObjectType::PageMap, Encoding::Raw);
    let content = vec![0x42; raw_len as usize];

    let wire = seal(&BMK, &ctx, &NONCE, &content).expect("5 MiB + 1 raw PageMap must seal");
    let header = parse_header(&wire).expect("header parses");

    assert_eq!(
        header.ct_len,
        6 * MIB,
        "PageMap of raw 5 MiB + 1 byte must pad to ct_len exactly 6 MiB"
    );
    assert_eq!(
        wire.len(),
        (OBJECT_HEADER_LEN as u64 + 6 * MIB) as usize,
        "sealed wire length must equal 43 + 6 MiB"
    );

    let opened = open(&BMK, &ctx, &wire).expect("opens cleanly");
    assert_eq!(opened.len(), raw_len as usize);
}

#[test]
fn pagemap_wire_cap_largest_raw_length_at_cap_accepted() {
    assert_eq!(RAW_LEN_EXPANSION, 32);
    assert_eq!(LARGEST_RAW_AT_WIRE_CAP, 16_777_184);
    assert_eq!(
        wire_cap(ObjectType::PageMap),
        MIB_16 + OBJECT_HEADER_LEN as u64
    );

    let ctx = make_ctx(ObjectType::PageMap, Encoding::Raw);
    let content = vec![0x3A; LARGEST_RAW_AT_WIRE_CAP as usize];

    let wire = seal(&BMK, &ctx, &NONCE, &content).expect(
        "largest raw length whose sealed wire length is at or below wire_cap must be accepted",
    );

    // The sealed wire length lands exactly at wire_cap
    assert_eq!(wire.len() as u64, wire_cap(ObjectType::PageMap));
    assert_eq!(wire.len() as u64, MIB_16 + OBJECT_HEADER_LEN as u64);

    // Verify header parses and opens cleanly
    let header = parse_header(&wire).expect("header parses at wire_cap");
    assert_eq!(header.object_type, ObjectType::PageMap);
    assert_eq!(header.ct_len, MIB_16);

    let opened = open(&BMK, &ctx, &wire).expect("opens at wire_cap");
    assert_eq!(opened.len(), LARGEST_RAW_AT_WIRE_CAP as usize);
}

#[test]
fn pagemap_wire_cap_plus_one_raw_byte_refused_by_wire_cap() {
    // cap+1 is the next raw byte: 16,777,185 bytes
    let cap_plus_one = LARGEST_RAW_AT_WIRE_CAP + 1;
    assert_eq!(cap_plus_one, 16_777_185);

    // Note: cap_plus_one is still well below raw_len_cap (16,777,216),
    // so this refusal is exclusively produced by wire_cap, proving wire_cap binds.
    assert!(cap_plus_one <= MIB_16);

    let ctx = make_ctx(ObjectType::PageMap, Encoding::Raw);
    let content = vec![0x3A; cap_plus_one as usize];

    let err = seal(&BMK, &ctx, &NONCE, &content).unwrap_err();
    assert_eq!(
        err,
        EnvelopeError::OverCap,
        "cap+1 raw byte must be refused by wire_cap"
    );
}

#[test]
fn pagemap_parse_header_enforces_wire_cap() {
    // Directly test wire_cap enforcement in parse_header:
    // wire_cap = 16 MiB + OBJECT_HEADER_LEN (16,777,259 bytes)
    // Header check: OBJECT_HEADER_LEN + ct_len > wire_cap(object_type)
    let ctx = make_ctx(ObjectType::PageMap, Encoding::Raw);

    // At cap: ct_len = 16 MiB -> wire_len = 43 + 16 MiB = wire_cap -> OK
    let mut fake_at_cap = encode_mock_header(&ctx, &NONCE, MIB_16);
    fake_at_cap.extend_from_slice(&[0u8; 64]);
    assert!(parse_header(&fake_at_cap).is_ok());

    // Over cap: ct_len = 16 MiB + 1 -> wire_len = 43 + 16 MiB + 1 > wire_cap -> OverCap
    let mut fake_over_cap = encode_mock_header(&ctx, &NONCE, MIB_16 + 1);
    fake_over_cap.extend_from_slice(&[0u8; 64]);
    assert_eq!(
        parse_header(&fake_over_cap).unwrap_err(),
        EnvelopeError::OverCap,
        "parse_header must enforce wire_cap for PageMap"
    );
}

#[test]
fn pagemap_open_enforces_raw_len_cap() {
    // Directly test raw_len_cap enforcement in open:
    // raw_len_cap = 16 MiB.
    // Construct a valid ciphertext whose plaintext payload declares raw_len > 16 MiB.
    let ctx = make_ctx(ObjectType::PageMap, Encoding::Raw);
    let key = object_key(&BMK, &ctx);
    let cipher = XChaCha20Poly1305::new(key.as_ref().into());

    let encoded_len: u64 = 10;
    let over_raw_len: u64 = MIB_16 + 1; // 1 byte over raw_len_cap

    let mut plaintext = Vec::new();
    plaintext.extend_from_slice(&encoded_len.to_le_bytes());
    plaintext.extend_from_slice(&over_raw_len.to_le_bytes());
    plaintext.extend_from_slice(&[0xAA; 10]);

    let ct_len = plaintext.len() as u64 + TAG_LEN as u64;
    let header = encode_mock_header(&ctx, &NONCE, ct_len);

    let ciphertext = cipher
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

    // open must fail with OverCap because raw_len exceeds raw_len_cap
    assert_eq!(
        open(&BMK, &ctx, &wire).unwrap_err(),
        EnvelopeError::OverCap,
        "open must enforce raw_len_cap (16 MiB) on PageMap"
    );
}

fn encode_mock_header(ctx: &ObjectContext, nonce: &[u8; 24], ct_len: u64) -> Vec<u8> {
    let mut h = Vec::with_capacity(OBJECT_HEADER_LEN);
    h.extend_from_slice(&fmt::OBJECT_MAGIC);
    h.push(fmt::ENGRAM_FMT);
    h.push(ctx.object_type as u8);
    h.extend_from_slice(&ctx.key_epoch.to_le_bytes());
    h.push(ctx.encoding as u8);
    h.extend_from_slice(nonce);
    h.extend_from_slice(&ct_len.to_le_bytes());
    assert_eq!(h.len(), OBJECT_HEADER_LEN);
    h
}
