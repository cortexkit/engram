//! Crockford-base32 ULID codec for the CortexKit account identity.
//!
//! The CortexKit account service issues the account identity: its JWT's
//! `sub` (and the attestation's `account_id`) is a 26-character
//! uppercase Crockford-base32 ULID whose decoded value is exactly 16
//! bytes. Engram adopts that identity at enrollment — the decoded bytes
//! ARE the `account_id` used in envelope AAD, signed requests, and DO
//! addressing — so the decode here is consumed by both the module
//! (enroll) and the Worker edge (sub-vs-path account binding).
//!
//! Alphabet per Crockford: 0-9 then A-Z excluding I, L, O, U. Decoding
//! is strict: exact length, uppercase only, no ambiguity aliases —
//! an identity claim is not user input, so there is nothing to be
//! lenient about (fail closed).

const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

fn digit(byte: u8) -> Option<u128> {
    ALPHABET
        .iter()
        .position(|&candidate| candidate == byte)
        .map(|position| position as u128)
}

/// Decode a 26-char uppercase Crockford ULID into its 16 raw bytes.
/// Returns None for anything malformed (wrong length, lowercase,
/// excluded letters, or a value exceeding 128 bits).
pub fn decode(text: &str) -> Option<[u8; 16]> {
    let bytes = text.as_bytes();
    if bytes.len() != 26 {
        return None;
    }
    // 26 chars carry 130 bits; a valid 128-bit ULID's first char holds
    // only 3 significant bits (digit value <= 7).
    if digit(bytes[0])? > 7 {
        return None;
    }
    let mut value: u128 = 0;
    for &byte in bytes {
        value = (value << 5) | digit(byte)?;
    }
    Some(value.to_be_bytes())
}

/// Encode 16 raw bytes as the canonical 26-char uppercase ULID string.
pub fn encode(bytes: [u8; 16]) -> String {
    let value = u128::from_be_bytes(bytes);
    let mut out = [0u8; 26];
    for (index, slot) in out.iter_mut().enumerate() {
        let shift = 125usize.saturating_sub(5 * index);
        *slot = ALPHABET[((value >> shift) & 0x1F) as usize];
    }
    String::from_utf8(out.to_vec()).expect("alphabet is ASCII")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spec_vector_round_trips() {
        // The ULID spec's canonical example value.
        let text = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
        let bytes = decode(text).expect("spec vector decodes");
        assert_eq!(encode(bytes), text);
    }

    #[test]
    fn zero_and_max_round_trip() {
        assert_eq!(decode(&encode([0; 16])), Some([0; 16]));
        assert_eq!(decode(&encode([0xFF; 16])), Some([0xFF; 16]));
        assert_eq!(encode([0xFF; 16]).as_bytes()[0], b'7');
    }

    #[test]
    fn malformed_identities_fail_closed() {
        // Wrong length.
        assert_eq!(decode("01ARZ3NDEKTSV4RRFFQ69G5FA"), None);
        assert_eq!(decode("01ARZ3NDEKTSV4RRFFQ69G5FAV0"), None);
        // Excluded Crockford letters (the account JWT fixture's fake
        // sub contains I and L — it must NOT decode).
        assert_eq!(decode("01SAMPLEACCOUNTID000000000"), None);
        assert_eq!(decode("0ILOU3NDEKTSV4RRFFQ69G5FAV"), None);
        // Lowercase is not an identity encoding.
        assert_eq!(decode("01arz3ndektsv4rrffq69g5fav"), None);
        // First char above 7 overflows 128 bits.
        assert_eq!(decode("81ARZ3NDEKTSV4RRFFQ69G5FAV"), None);
    }
}
