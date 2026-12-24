//! The vault item `keys`: every secret one enrollment holds, in one value.
//!
//! Format 1 is UTF-8 JSON with a fixed key order and lowercase hex:
//! `{"format":1,"account_id":"<32 hex>","keyset_id":"<32 hex>",
//! "device_seed":"<64 hex>","pending_device_seed":"<64 hex>","bmks":[[<epoch>,"<64 hex>"],...]}`,
//! where `pending_device_seed` is left out when there is none and `bmks` is
//! ascending by epoch. The encoding is canonical, so two values hold the same
//! keys exactly when their bytes are equal; migration relies on that when it
//! compares what the vault holds with what the file held. The vault client
//! base64-encodes these bytes for the wire.

use serde::Deserialize;
use zeroize::{Zeroize, Zeroizing};

/// The name of engram's one item in its private vault space.
pub(crate) const KEYS_ITEM_NAME: &str = "keys";

const FORMAT: u64 = 1;

/// The secrets of one enrollment, bound to the account and keyset ids of the
/// state file they belong to. Scrubbed on drop and never `Clone`; a copy is
/// made only through [`KeysItem::duplicate`], so every copy is visible.
pub(crate) struct KeysItem {
    pub(crate) account_id: [u8; 16],
    pub(crate) keyset_id: [u8; 16],
    pub(crate) device_seed: [u8; 32],
    pub(crate) pending_device_seed: Option<[u8; 32]>,
    /// Ascending by epoch, one key per epoch.
    pub(crate) bmks: Vec<(u32, [u8; 32])>,
}

impl Drop for KeysItem {
    fn drop(&mut self) {
        self.device_seed.zeroize();
        if let Some(seed) = self.pending_device_seed.as_mut() {
            seed.zeroize();
        }
        for (_, bmk) in self.bmks.iter_mut() {
            bmk.zeroize();
        }
    }
}

/// Names the ids and epochs only, never a key byte.
impl std::fmt::Debug for KeysItem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeysItem")
            .field("account_id", &self.account_id)
            .field("keyset_id", &self.keyset_id)
            .field("device_seed", &"<redacted>")
            .field(
                "pending_device_seed",
                &self.pending_device_seed.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "bmk_epochs",
                &self
                    .bmks
                    .iter()
                    .map(|(epoch, _)| *epoch)
                    .collect::<Vec<_>>(),
            )
            .finish()
    }
}

/// Why a stored value is not a format 1 keys item. Carries no value bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeysItemError {
    /// Not JSON, an unexpected or missing field, or a field of the wrong type.
    Malformed,
    /// A `format` other than 1, written by a build this one cannot read.
    UnsupportedFormat,
    /// A hex field with the wrong length or a character outside `0-9a-f`.
    BadHex,
    /// BMK epochs that are not strictly ascending.
    UnorderedEpochs,
}

impl KeysItem {
    /// An explicit copy, for the cache and for building a changed item.
    pub(crate) fn duplicate(&self) -> Self {
        Self {
            account_id: self.account_id,
            keyset_id: self.keyset_id,
            device_seed: self.device_seed,
            pending_device_seed: self.pending_device_seed,
            bmks: self.bmks.clone(),
        }
    }

    /// Sort the BMKs ascending by epoch, as the encoding requires.
    pub(crate) fn sort_epochs(&mut self) {
        self.bmks.sort_by_key(|(epoch, _)| *epoch);
    }

    /// The canonical format 1 bytes. The buffer is sized up front so that no
    /// reallocation leaves an unscrubbed partial copy behind, and it is
    /// scrubbed when the caller drops it.
    pub(crate) fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut order: Vec<usize> = (0..self.bmks.len()).collect();
        order.sort_by_key(|index| self.bmks[*index].0);
        // Fixed text, ids, seeds and the pending seed fit in 320 bytes; each
        // BMK entry is at most `[4294967295,"<64 hex>"],`, 80 bytes.
        let capacity = 320 + 80 * self.bmks.len();
        let mut out = Zeroizing::new(Vec::with_capacity(capacity));
        out.extend_from_slice(b"{\"format\":1,\"account_id\":\"");
        push_hex(&mut out, &self.account_id);
        out.extend_from_slice(b"\",\"keyset_id\":\"");
        push_hex(&mut out, &self.keyset_id);
        out.extend_from_slice(b"\",\"device_seed\":\"");
        push_hex(&mut out, &self.device_seed);
        out.push(b'"');
        if let Some(seed) = &self.pending_device_seed {
            out.extend_from_slice(b",\"pending_device_seed\":\"");
            push_hex(&mut out, seed);
            out.push(b'"');
        }
        out.extend_from_slice(b",\"bmks\":[");
        for (position, index) in order.iter().enumerate() {
            let (epoch, bmk) = &self.bmks[*index];
            if position > 0 {
                out.push(b',');
            }
            out.push(b'[');
            out.extend_from_slice(epoch.to_string().as_bytes());
            out.extend_from_slice(b",\"");
            push_hex(&mut out, bmk);
            out.extend_from_slice(b"\"]");
        }
        out.extend_from_slice(b"]}");
        debug_assert_eq!(out.capacity(), capacity, "the encoding never reallocates");
        out
    }

    /// Parse a format 1 value. Every intermediate string is scrubbed on drop,
    /// including on a parse failure.
    pub(crate) fn decode(bytes: &[u8]) -> Result<Self, KeysItemError> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            format: u64,
            account_id: Zeroizing<String>,
            keyset_id: Zeroizing<String>,
            device_seed: Zeroizing<String>,
            #[serde(default)]
            pending_device_seed: Option<Zeroizing<String>>,
            bmks: Vec<(u32, Zeroizing<String>)>,
        }
        let wire: Wire = serde_json::from_slice(bytes).map_err(|_| KeysItemError::Malformed)?;
        if wire.format != FORMAT {
            return Err(KeysItemError::UnsupportedFormat);
        }
        let mut item = Self {
            account_id: parse_hex(&wire.account_id)?,
            keyset_id: parse_hex(&wire.keyset_id)?,
            device_seed: parse_hex(&wire.device_seed)?,
            pending_device_seed: None,
            bmks: Vec::with_capacity(wire.bmks.len()),
        };
        if let Some(seed) = &wire.pending_device_seed {
            item.pending_device_seed = Some(parse_hex(seed)?);
        }
        for (epoch, bmk) in &wire.bmks {
            if item
                .bmks
                .last()
                .is_some_and(|(previous, _)| previous >= epoch)
            {
                return Err(KeysItemError::UnorderedEpochs);
            }
            item.bmks.push((*epoch, parse_hex(bmk)?));
        }
        Ok(item)
    }
}

pub(super) fn push_hex(out: &mut Vec<u8>, bytes: &[u8]) {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    for byte in bytes {
        out.push(DIGITS[usize::from(byte >> 4)]);
        out.push(DIGITS[usize::from(byte & 0x0f)]);
    }
}

/// Lowercase hex of exactly `N` bytes. Uppercase is refused so that a value
/// has one encoding only.
pub(super) fn parse_hex<const N: usize>(text: &str) -> Result<[u8; N], KeysItemError> {
    let digits = text.as_bytes();
    if digits.len() != 2 * N {
        return Err(KeysItemError::BadHex);
    }
    let nibble = |digit: u8| match digit {
        b'0'..=b'9' => Ok(digit - b'0'),
        b'a'..=b'f' => Ok(digit - b'a' + 10),
        _ => Err(KeysItemError::BadHex),
    };
    let mut out = [0u8; N];
    for (index, slot) in out.iter_mut().enumerate() {
        *slot = (nibble(digits[2 * index])? << 4) | nibble(digits[2 * index + 1])?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item() -> KeysItem {
        KeysItem {
            account_id: [0xAA; 16],
            keyset_id: [0xBB; 16],
            device_seed: [0x11; 32],
            pending_device_seed: Some([0x5E; 32]),
            bmks: vec![(3, [0x43; 32]), (0, [0x42; 32])],
        }
    }

    #[test]
    fn encoding_is_the_canonical_format_one_text() {
        let encoded = item().encode();
        let expected = format!(
            "{{\"format\":1,\"account_id\":\"{}\",\"keyset_id\":\"{}\",\"device_seed\":\"{}\",\
             \"pending_device_seed\":\"{}\",\"bmks\":[[0,\"{}\"],[3,\"{}\"]]}}",
            "aa".repeat(16),
            "bb".repeat(16),
            "11".repeat(32),
            "5e".repeat(32),
            "42".repeat(32),
            "43".repeat(32),
        );
        assert_eq!(std::str::from_utf8(&encoded).unwrap(), expected);

        let mut without_pending = item();
        without_pending.pending_device_seed = None;
        let text = String::from_utf8(without_pending.encode().to_vec()).unwrap();
        assert!(!text.contains("pending_device_seed"), "{text}");
    }

    #[test]
    fn decoding_round_trips_and_refuses_non_canonical_values() {
        let decoded = KeysItem::decode(&item().encode()).unwrap();
        assert_eq!(decoded.account_id, [0xAA; 16]);
        assert_eq!(decoded.keyset_id, [0xBB; 16]);
        assert_eq!(decoded.device_seed, [0x11; 32]);
        assert_eq!(decoded.pending_device_seed, Some([0x5E; 32]));
        assert_eq!(decoded.bmks, vec![(0, [0x42; 32]), (3, [0x43; 32])]);
        assert_eq!(*decoded.encode(), *item().encode());

        let text = String::from_utf8(item().encode().to_vec()).unwrap();
        for (bad, expected) in [
            (
                text.replace("\"format\":1", "\"format\":2"),
                KeysItemError::UnsupportedFormat,
            ),
            (text.replacen("aa", "AA", 1), KeysItemError::BadHex),
            (text.replacen("aaaa", "aa", 1), KeysItemError::BadHex),
            (text.replace("[[0,", "[[5,"), KeysItemError::UnorderedEpochs),
            (
                text.replace("{\"format\"", "{\"extra\":1,\"format\""),
                KeysItemError::Malformed,
            ),
            ("not json".to_string(), KeysItemError::Malformed),
        ] {
            assert_eq!(
                KeysItem::decode(bad.as_bytes()).unwrap_err(),
                expected,
                "{bad}"
            );
        }
    }

    #[test]
    fn debug_names_epochs_and_never_key_bytes() {
        let rendered = format!("{:?}", item());
        for secret in [[0x11u8; 32], [0x5E; 32], [0x42; 32], [0x43; 32]] {
            let as_debug = format!("{secret:?}");
            assert!(
                !rendered.contains(&as_debug[1..as_debug.len() - 1]),
                "{rendered}"
            );
        }
        assert!(rendered.contains("redacted"), "{rendered}");
    }
}
