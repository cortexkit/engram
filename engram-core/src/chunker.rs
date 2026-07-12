//! Content-defined chunking (design §5.1): FastCDC with an
//! ACCOUNT-KEYED gear table.
//!
//! The gear table — the 256 random u64s driving the rolling hash — is
//! derived per account via HKDF(bmk[0], info="engram/v1/cdc-gear")
//! instead of the algorithm's published constants, so chunk boundaries
//! (and therefore chunk-size patterns) are not comparable across
//! accounts or against public corpora. This is the first-line
//! mitigation for known-content confirmation (F28) and the reason the
//! stock fastcdc crate is not used: it hard-codes the public gear.
//!
//! Parameters are format constants (changing them = new fmt):
//! target 1 MiB, min 256 KiB, max 4 MiB. Normalization level 2 masks
//! per the FastCDC paper (bits centered on the target size).

use hkdf::Hkdf;
use sha2::Sha256;

pub const MIN_CHUNK: usize = 256 * 1024;
pub const TARGET_CHUNK: usize = 1024 * 1024;
pub const MAX_CHUNK: usize = 4 * 1024 * 1024;

/// Mask with `bits` one-bits spread per the FastCDC paper's approach —
/// consecutive low bits work equally well for gear hashing because the
/// gear values themselves are uniformly random.
const fn mask(bits: u32) -> u64 {
    (1u64 << bits) - 1
}

/// target 1 MiB = 2^20 → 20 bits nominal; normalization level 2:
/// small mask = 22 bits (harder, before target), large mask = 18 bits
/// (easier, after target).
const MASK_S: u64 = mask(22);
const MASK_L: u64 = mask(18);

/// Account-keyed gear table (§5.1).
pub struct Gear {
    table: [u64; 256],
}

impl Gear {
    /// Derive from the account's epoch-0 BMK. The gear is boundary
    /// placement only — no confidentiality rides on it — so deriving
    /// from bmk[0] permanently (not per-epoch) is fine and keeps chunk
    /// identity stable across key rotations (dedup survives rotation).
    pub fn derive(bmk0: &[u8; 32]) -> Self {
        let hk = Hkdf::<Sha256>::new(None, bmk0);
        let mut okm = [0u8; 2048];
        hk.expand(b"engram/v1/cdc-gear", &mut okm)
            .expect("2048 bytes is within HKDF-SHA256 output limit");
        let mut table = [0u64; 256];
        for (i, chunk) in okm.chunks_exact(8).enumerate() {
            table[i] = u64::from_le_bytes(chunk.try_into().unwrap());
        }
        Self { table }
    }

    /// Split `data` into chunk lengths (each in [MIN_CHUNK, MAX_CHUNK]
    /// except a shorter final chunk). Deterministic for (gear, data).
    pub fn chunk_lengths(&self, data: &[u8]) -> Vec<usize> {
        let mut out = Vec::new();
        let mut off = 0;
        while off < data.len() {
            let len = self.cut(&data[off..]);
            out.push(len);
            off += len;
        }
        out
    }

    /// One FastCDC cut point on `data` (length of the first chunk).
    fn cut(&self, data: &[u8]) -> usize {
        let n = data.len();
        if n <= MIN_CHUNK {
            return n;
        }
        let end = n.min(MAX_CHUNK);
        let target = n.min(TARGET_CHUNK);
        let mut hash: u64 = 0;
        let mut i = MIN_CHUNK;
        // Phase 1: harder mask up to the target size.
        while i < target {
            hash = (hash << 1).wrapping_add(self.table[data[i] as usize]);
            if hash & MASK_S == 0 {
                return i + 1;
            }
            i += 1;
        }
        // Phase 2: easier mask up to the max size.
        while i < end {
            hash = (hash << 1).wrapping_add(self.table[data[i] as usize]);
            if hash & MASK_L == 0 {
                return i + 1;
            }
            i += 1;
        }
        end
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gear(seed: u8) -> Gear {
        Gear::derive(&[seed; 32])
    }

    /// Deterministic pseudo-random data (not compressible garbage from
    /// a real corpus — boundary statistics are what matters here).
    fn data(len: usize, seed: u64) -> Vec<u8> {
        let mut x = seed | 1;
        (0..len)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x as u8
            })
            .collect()
    }

    #[test]
    fn bounds_respected_and_deterministic() {
        let g = gear(1);
        let d = data(20 * 1024 * 1024, 42);
        let lens = g.chunk_lengths(&d);
        assert!(lens.len() >= 3, "20 MiB must split");
        let (last, body) = lens.split_last().unwrap();
        for l in body {
            assert!((MIN_CHUNK..=MAX_CHUNK).contains(l), "bounds violated: {l}");
        }
        assert!(*last <= MAX_CHUNK);
        assert_eq!(lens.iter().sum::<usize>(), d.len());
        assert_eq!(lens, g.chunk_lengths(&d), "must be deterministic");
    }

    /// The account-keying property itself (F28): same bytes, different
    /// account key ⇒ different boundaries. This is the negative test
    /// that stock (public-gear) FastCDC would fail.
    #[test]
    fn different_accounts_get_different_boundaries() {
        let d = data(16 * 1024 * 1024, 7);
        let a = gear(1).chunk_lengths(&d);
        let b = gear(2).chunk_lengths(&d);
        assert_ne!(a, b, "keyed gear must decorrelate boundaries across accounts");
    }

    /// Boundary-shift resilience — the reason CDC exists: inserting
    /// bytes near the front must not re-chunk the whole stream.
    #[test]
    fn insertion_relimits_locally_not_globally() {
        let g = gear(3);
        let d = data(16 * 1024 * 1024, 9);
        let mut shifted = d[..1000].to_vec();
        shifted.extend_from_slice(b"INSERTED BYTES");
        shifted.extend_from_slice(&d[1000..]);

        let orig = g.chunk_lengths(&d);
        let after = g.chunk_lengths(&shifted);
        // The tail chunks must re-align: compare trailing chunk lists.
        let common = orig
            .iter()
            .rev()
            .zip(after.iter().rev())
            .take_while(|(a, b)| a == b)
            .count();
        assert!(
            common >= orig.len().saturating_sub(3),
            "tail must re-align after a front insertion (common={common} of {})",
            orig.len()
        );
    }

    #[test]
    fn small_input_is_single_chunk() {
        let g = gear(4);
        let d = data(10_000, 5);
        assert_eq!(g.chunk_lengths(&d), vec![10_000]);
    }
}
