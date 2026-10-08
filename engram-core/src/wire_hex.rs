//! Serde encoding for fixed-size byte fields on the publish wire: a lowercase
//! hex string instead of serde's default JSON array of numbers.
//!
//! The default spelling of a `[u8; 16]` is `[12,250,3,...]`, three to four
//! characters per byte. A production publication declaration carries tens of
//! thousands of object ids and digests, and in that spelling it grew large
//! enough to limit how many objects one publication can carry under the
//! Worker's signed-request size cap, and to dominate the time the Worker
//! spends re-reading the stored declaration on every page. Hex costs exactly
//! two characters per byte.
//!
//! There is one accepted spelling. The decoder refuses the old array form
//! with an error naming [`LEGACY_ENCODING`], so a client or stored row that
//! still uses it is refused by name instead of failing as a generic parse
//! error. Uppercase hex is refused as malformed, so every value has exactly
//! one wire form.
//!
//! Use with `#[serde(with = "crate::wire_hex")]` on a `[u8; N]` field, or
//! `#[serde(with = "crate::wire_hex::option")]` on an `Option<[u8; N]>`.

use serde::de::{self, Deserializer, Visitor};
use serde::Serializer;

/// Error token for a publish wire value in the retired number-array encoding.
/// The Worker matches on this token to refuse the request (or stored
/// declaration) by name.
pub const LEGACY_ENCODING: &str = "declaration_encoding_unsupported";

const DIGITS: &[u8; 16] = b"0123456789abcdef";

#[cfg(test)]
#[test]
fn generic_large_hex_serializer_uses_heap_fallback() {
    #[derive(serde::Serialize)]
    struct Large {
        #[serde(with = "super::wire_hex")]
        bytes: [u8; 65],
    }
    let encoded = serde_json::to_value(Large { bytes: [0xab; 65] }).unwrap();
    assert_eq!(encoded["bytes"], "ab".repeat(65));
}

/// True when a serde error message says the input used the retired
/// number-array encoding.
pub fn is_legacy_encoding_error(message: &str) -> bool {
    message.contains(LEGACY_ENCODING)
}

fn digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

/// Decode exactly `N` bytes from lowercase hex, or `None`.
pub fn decode<const N: usize>(text: &str) -> Option<[u8; N]> {
    let text = text.as_bytes();
    if text.len() != N * 2 {
        return None;
    }
    let mut out = [0u8; N];
    for (byte, pair) in out.iter_mut().zip(text.as_chunks::<2>().0) {
        *byte = (digit(pair[0])? << 4) | digit(pair[1])?;
    }
    Some(out)
}

pub fn serialize<const N: usize, S: Serializer>(
    bytes: &[u8; N],
    serializer: S,
) -> Result<S::Ok, S::Error> {
    // The largest field on the publish wire today is a 32-byte digest (64 hex
    // characters); a stack buffer avoids an allocation per id on large pages.
    let mut buffer = [0u8; 128];
    if N * 2 <= buffer.len() {
        for (pair, byte) in buffer.as_chunks_mut::<2>().0.iter_mut().zip(bytes) {
            pair[0] = DIGITS[(byte >> 4) as usize];
            pair[1] = DIGITS[(byte & 0x0f) as usize];
        }
        let text = std::str::from_utf8(&buffer[..N * 2]).expect("hex digits are ASCII");
        serializer.serialize_str(text)
    } else {
        // Public generic serializers also support fields larger than the stack
        // buffer; those callers need an allocation rather than a size refusal.
        let text: String = bytes
            .iter()
            .flat_map(|byte| {
                [
                    DIGITS[(byte >> 4) as usize] as char,
                    DIGITS[(byte & 0x0f) as usize] as char,
                ]
            })
            .collect();
        serializer.serialize_str(&text)
    }
}

struct HexVisitor<const N: usize>;

impl<'de, const N: usize> Visitor<'de> for HexVisitor<N> {
    type Value = [u8; N];

    fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(formatter, "{} lowercase hex characters", N * 2)
    }

    fn visit_str<E: de::Error>(self, text: &str) -> Result<Self::Value, E> {
        // The offending text is deliberately not echoed: the legacy refusal
        // is recognised by its token in the error message, and a hex field
        // whose text happened to be that token must not be mistaken for it.
        decode::<N>(text).ok_or_else(|| {
            E::custom(format!(
                "expected {} lowercase hex characters, got {} characters",
                N * 2,
                text.len()
            ))
        })
    }

    // The retired encoding: a JSON array of byte values. Refused by name, not
    // decoded, so an old client or an old stored declaration is identifiable.
    fn visit_seq<A: de::SeqAccess<'de>>(self, _seq: A) -> Result<Self::Value, A::Error> {
        Err(de::Error::custom(LEGACY_ENCODING))
    }
}

pub fn deserialize<'de, const N: usize, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<[u8; N], D::Error> {
    // `deserialize_any`, not `deserialize_str`: a self-describing format then
    // hands an old number array to `visit_seq`, which refuses it by name,
    // instead of failing earlier with an anonymous type error.
    deserializer.deserialize_any(HexVisitor::<N>)
}

/// The same encoding for an optional field: `null` or a hex string.
pub mod option {
    use super::*;

    pub fn serialize<const N: usize, S: Serializer>(
        bytes: &Option<[u8; N]>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match bytes {
            Some(bytes) => super::serialize(bytes, serializer),
            None => serializer.serialize_none(),
        }
    }

    struct OptionVisitor<const N: usize>;

    impl<'de, const N: usize> Visitor<'de> for OptionVisitor<N> {
        type Value = Option<[u8; N]>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
            write!(formatter, "null or {} lowercase hex characters", N * 2)
        }

        fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_some<D: Deserializer<'de>>(
            self,
            deserializer: D,
        ) -> Result<Self::Value, D::Error> {
            super::deserialize(deserializer).map(Some)
        }
    }

    pub fn deserialize<'de, const N: usize, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<[u8; N]>, D::Error> {
        deserializer.deserialize_option(OptionVisitor::<N>)
    }
}

#[cfg(test)]
mod tests {
    use serde::{Deserialize, Serialize};

    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct Probe {
        #[serde(with = "super")]
        id: [u8; 4],
        #[serde(with = "super::option")]
        parent: Option<[u8; 2]>,
    }

    #[test]
    fn fields_round_trip_as_lowercase_hex() {
        let probe = Probe {
            id: [0x00, 0x0f, 0xa0, 0xff],
            parent: Some([0x12, 0xab]),
        };
        let json = serde_json::to_string(&probe).unwrap();
        assert_eq!(json, r#"{"id":"000fa0ff","parent":"12ab"}"#);
        assert_eq!(serde_json::from_str::<Probe>(&json).unwrap(), probe);
        let absent = Probe {
            id: [1, 2, 3, 4],
            parent: None,
        };
        let json = serde_json::to_string(&absent).unwrap();
        assert_eq!(json, r#"{"id":"01020304","parent":null}"#);
        assert_eq!(serde_json::from_str::<Probe>(&json).unwrap(), absent);
    }

    #[test]
    fn number_arrays_are_refused_by_name() {
        for json in [
            r#"{"id":[0,15,160,255],"parent":null}"#,
            r#"{"id":"000fa0ff","parent":[18,171]}"#,
        ] {
            let error = serde_json::from_str::<Probe>(json).unwrap_err().to_string();
            assert!(super::is_legacy_encoding_error(&error), "{json}: {error}");
        }
    }

    #[test]
    fn malformed_hex_is_refused_without_the_legacy_name() {
        for json in [
            r#"{"id":"000FA0FF","parent":null}"#,
            r#"{"id":"000fa0f","parent":null}"#,
            r#"{"id":"000fa0ff00","parent":null}"#,
            r#"{"id":"000fa0fg","parent":null}"#,
            r#"{"id":7,"parent":null}"#,
            r#"{"id":"declaration_encoding_unsupported","parent":null}"#,
        ] {
            let error = serde_json::from_str::<Probe>(json).unwrap_err().to_string();
            assert!(!super::is_legacy_encoding_error(&error), "{json}: {error}");
        }
    }
}
