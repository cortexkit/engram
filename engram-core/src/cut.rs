//! Canonical encoding of a cut's items.
//!
//! A cut names, for each (container, stream), the stream's end offset and the
//! SHA-256 digest of the stream's bytes up to it. The canonical encoding is
//! what the seal row's idempotency digest, the worker receipt's `id_reused`
//! comparison and the sealed manifest all use, so the module and the worker
//! share this one encoder.
//!
//! Each item is the 16-byte `sessionRef`, the stream label zero-padded to 64
//! bytes, `endOffset` as u64 big-endian, and the 32-byte digest. Items are
//! concatenated in (`sessionRef`, `stream`) order with no separators.

use sha2::{Digest, Sha256};

pub const SESSION_REF_LEN: usize = 16;
pub const STREAM_FIELD_LEN: usize = crate::session_index::STREAM_LABEL_MAX;
pub const DIGEST_LEN: usize = 32;
/// Encoded bytes per item: sessionRef, padded label, endOffset, digest.
pub const ITEM_LEN: usize = SESSION_REF_LEN + STREAM_FIELD_LEN + 8 + DIGEST_LEN;
/// Most items one cut may name.
pub const MAX_ITEMS: usize = 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CutItem {
    pub session_ref: [u8; 16],
    pub stream: String,
    pub end_offset: u64,
    pub digest: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CutItemError {
    #[error("too_large: a cut names at most {MAX_ITEMS} items")]
    TooLarge,
    #[error("cut_item_duplicate: two items name the same session and stream")]
    Duplicate {
        session_ref: [u8; 16],
        stream: String,
    },
    /// Labels are 1..=64 bytes without NUL: the encoding pads with NUL, so a
    /// label ending in NUL would encode identically to its shorter prefix.
    #[error("invalid stream label")]
    InvalidStream { stream: String },
    #[error("invalid canonical cut encoding")]
    InvalidEncoding,
}

fn check_stream(stream: &str) -> Result<(), CutItemError> {
    if stream.is_empty() || stream.len() > STREAM_FIELD_LEN || stream.as_bytes().contains(&0) {
        return Err(CutItemError::InvalidStream {
            stream: stream.to_owned(),
        });
    }
    Ok(())
}

/// Encode items canonically. Input order does not matter; the encoding sorts
/// by (`sessionRef`, `stream`) and refuses a repeated pair.
pub fn encode_items(items: &[CutItem]) -> Result<Vec<u8>, CutItemError> {
    if items.len() > MAX_ITEMS {
        return Err(CutItemError::TooLarge);
    }
    for item in items {
        check_stream(&item.stream)?;
    }
    let mut sorted: Vec<&CutItem> = items.iter().collect();
    sorted.sort_by(|a, b| (a.session_ref, &a.stream).cmp(&(b.session_ref, &b.stream)));
    if let Some(pair) = sorted.windows(2).find(|pair| {
        (pair[0].session_ref, &pair[0].stream) == (pair[1].session_ref, &pair[1].stream)
    }) {
        return Err(CutItemError::Duplicate {
            session_ref: pair[0].session_ref,
            stream: pair[0].stream.clone(),
        });
    }
    let mut out = Vec::with_capacity(sorted.len() * ITEM_LEN);
    for item in sorted {
        out.extend_from_slice(&item.session_ref);
        let mut label = [0u8; STREAM_FIELD_LEN];
        label[..item.stream.len()].copy_from_slice(item.stream.as_bytes());
        out.extend_from_slice(&label);
        out.extend_from_slice(&item.end_offset.to_be_bytes());
        out.extend_from_slice(&item.digest);
    }
    Ok(out)
}

/// Decode a canonical encoding. Anything [`encode_items`] would not produce
/// (wrong length, out of order, repeated, bad padding) is refused, so one set
/// of items has exactly one accepted encoding.
pub fn decode_items(bytes: &[u8]) -> Result<Vec<CutItem>, CutItemError> {
    if !bytes.len().is_multiple_of(ITEM_LEN) {
        return Err(CutItemError::InvalidEncoding);
    }
    if bytes.len() / ITEM_LEN > MAX_ITEMS {
        return Err(CutItemError::TooLarge);
    }
    let mut items = Vec::with_capacity(bytes.len() / ITEM_LEN);
    for chunk in bytes.as_chunks::<ITEM_LEN>().0 {
        let (session_ref, rest) = chunk.split_at(SESSION_REF_LEN);
        let (label, rest) = rest.split_at(STREAM_FIELD_LEN);
        let (end_offset, digest) = rest.split_at(8);
        let used = label
            .iter()
            .position(|byte| *byte == 0)
            .unwrap_or(label.len());
        if label[used..].iter().any(|byte| *byte != 0) {
            return Err(CutItemError::InvalidEncoding);
        }
        let stream = std::str::from_utf8(&label[..used])
            .map_err(|_| CutItemError::InvalidEncoding)?
            .to_owned();
        check_stream(&stream).map_err(|_| CutItemError::InvalidEncoding)?;
        items.push(CutItem {
            session_ref: session_ref.try_into().expect("sixteen bytes"),
            stream,
            end_offset: u64::from_be_bytes(end_offset.try_into().expect("eight bytes")),
            digest: digest.try_into().expect("thirty-two bytes"),
        });
    }
    if items.windows(2).any(|pair| {
        (pair[0].session_ref, &pair[0].stream) >= (pair[1].session_ref, &pair[1].stream)
    }) {
        return Err(CutItemError::InvalidEncoding);
    }
    Ok(items)
}

/// SHA-256 over the canonical encoding.
pub fn items_digest(items: &[CutItem]) -> Result<[u8; 32], CutItemError> {
    Ok(Sha256::digest(encode_items(items)?).into())
}

/// [`items_digest`] in lowercase hex, as the seal row and the wire carry it.
pub fn items_digest_hex(items: &[CutItem]) -> Result<String, CutItemError> {
    Ok(items_digest(items)?
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex32(text: &str) -> [u8; 32] {
        crate::wire_hex::decode::<32>(text).unwrap()
    }

    fn golden_items() -> Vec<CutItem> {
        vec![
            CutItem {
                session_ref: [0x22; 16],
                stream: "reserved:mc".into(),
                end_offset: 5,
                // SHA-256("hello")
                digest: hex32("2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"),
            },
            CutItem {
                session_ref: [0x11; 16],
                stream: "reserved:opencode".into(),
                end_offset: 0,
                // SHA-256("")
                digest: hex32("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
            },
            CutItem {
                session_ref: [0x11; 16],
                stream: "reserved:broca".into(),
                end_offset: 0x0102_0304_0506_0708,
                digest: [0xab; 32],
            },
        ]
    }

    #[test]
    fn canonical_item_digest_matches_golden_vector() {
        // The expected digest was computed outside this crate (Python hashlib
        // over the layout in the module docs), not by this encoder.
        let items = golden_items();
        assert_eq!(
            items_digest_hex(&items).unwrap(),
            "7f1308ab193b748409328315f6f2d4bc1c4fe2a5d6a1b14cc074d081f6cf54c5"
        );
        let encoded = encode_items(&items).unwrap();
        assert_eq!(encoded.len(), 3 * ITEM_LEN);
        assert_eq!(ITEM_LEN, 120);
        // First item: the lowest sessionRef, then the lowest label.
        assert_eq!(&encoded[..16], &[0x11; 16]);
        assert_eq!(&encoded[16..30], b"reserved:broca");
        assert!(encoded[30..80].iter().all(|byte| *byte == 0));
        assert_eq!(&encoded[80..88], &[1, 2, 3, 4, 5, 6, 7, 8]);
        // Input order does not change the encoding.
        let mut reversed = items.clone();
        reversed.reverse();
        assert_eq!(encode_items(&reversed).unwrap(), encoded);
        let mut sorted = items;
        sorted.sort_by(|a, b| (a.session_ref, &a.stream).cmp(&(b.session_ref, &b.stream)));
        assert_eq!(decode_items(&encoded).unwrap(), sorted);
    }

    #[test]
    fn empty_items_encode_to_nothing_and_digest_to_the_empty_hash() {
        // A cut for an agent with no sessions names no items. Its canonical
        // encoding is zero bytes, so its digest is SHA-256 of the empty string
        // (the well-known constant below, not computed by this encoder).
        assert_eq!(encode_items(&[]).unwrap(), Vec::<u8>::new());
        assert_eq!(
            items_digest_hex(&[]).unwrap(),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(decode_items(&[]).unwrap(), Vec::<CutItem>::new());
    }

    #[test]
    fn encoder_refuses_duplicates_bad_labels_and_more_than_the_item_cap() {
        let mut items = golden_items();
        items.push(CutItem {
            end_offset: 9,
            ..items[0].clone()
        });
        assert_eq!(
            encode_items(&items),
            Err(CutItemError::Duplicate {
                session_ref: [0x22; 16],
                stream: "reserved:mc".into()
            }),
            "duplicate items must be refused"
        );
        for stream in [String::new(), "x".repeat(65), "a\0".into()] {
            let item = CutItem {
                stream: stream.clone(),
                ..golden_items()[0].clone()
            };
            assert_eq!(
                encode_items(&[item]),
                Err(CutItemError::InvalidStream { stream }),
                "invalid labels must be refused"
            );
        }
        let full: Vec<CutItem> = (0..MAX_ITEMS as u32 + 1)
            .map(|i| CutItem {
                session_ref: [0; 16],
                stream: format!("s{i:063}"),
                end_offset: 0,
                digest: [0; 32],
            })
            .collect();
        assert_eq!(
            encode_items(&full[..MAX_ITEMS]).unwrap().len(),
            MAX_ITEMS * ITEM_LEN
        );
        assert_eq!(
            encode_items(&full),
            Err(CutItemError::TooLarge),
            "more than 1,024 items must be refused"
        );
        // Decoding refuses more than the cap as well.
        let mut over = encode_items(&full[..MAX_ITEMS]).unwrap();
        over.extend_from_slice(&[0xff; ITEM_LEN]);
        assert_eq!(
            decode_items(&over),
            Err(CutItemError::TooLarge),
            "decoding more than 1,024 items must be refused"
        );
    }

    #[test]
    fn decoder_accepts_only_the_canonical_encoding() {
        let encoded = encode_items(&golden_items()).unwrap();
        // The first two items swapped out of canonical order.
        let mut swapped = encoded[ITEM_LEN..2 * ITEM_LEN].to_vec();
        swapped.extend_from_slice(&encoded[..ITEM_LEN]);
        swapped.extend_from_slice(&encoded[2 * ITEM_LEN..]);
        assert_eq!(
            decode_items(&swapped),
            Err(CutItemError::InvalidEncoding),
            "out-of-order items must be refused"
        );
        // The first item twice.
        let mut repeated = encoded[..ITEM_LEN].to_vec();
        repeated.extend_from_slice(&encoded[..ITEM_LEN]);
        assert_eq!(
            decode_items(&repeated),
            Err(CutItemError::InvalidEncoding),
            "repeated items must be refused"
        );
        // A nonzero byte inside the label's NUL padding.
        let mut padded = encoded.clone();
        padded[16 + 63] = b'x';
        assert_eq!(
            decode_items(&padded),
            Err(CutItemError::InvalidEncoding),
            "label padding must be all zero"
        );
        // The encoding shortened by one byte.
        assert_eq!(
            decode_items(&encoded[..encoded.len() - 1]),
            Err(CutItemError::InvalidEncoding)
        );
        // An all-zero (empty) label field.
        let mut empty = encoded;
        empty[16..80].fill(0);
        assert_eq!(
            decode_items(&empty[..ITEM_LEN]),
            Err(CutItemError::InvalidEncoding)
        );
    }
}
