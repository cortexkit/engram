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

/// Fixed-chunk policy for experiments; production WholeDb capture uses CDC.
/// Every legal SQLite page
/// size is a power of two from 512 B through 64 KiB, and each of those sizes
/// divides 262,144 exactly, so this constant is page-aligned without reading
/// `PRAGMA page_size` at capture time.
pub const FIXED_CHUNK: usize = 256 * 1024;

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
        for (i, chunk) in okm.as_chunks::<8>().0.iter().enumerate() {
            table[i] = u64::from_le_bytes(*chunk);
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

    /// Streaming chunker over this gear: feed bytes incrementally,
    /// complete chunks come out — bounded memory (≤ MAX_CHUNK + one
    /// feed's length buffered), identical boundaries to
    /// `chunk_lengths` on the concatenated input.
    pub fn stream(&self) -> StreamChunker<'_> {
        StreamChunker {
            gear: self,
            buf: Vec::with_capacity(TARGET_CHUNK),
            start: 0,
            out: Vec::new(),
        }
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

/// Incremental CDC (design §5.1 over a stream): the memory-bounded
/// front end for capture paths that must not read whole files —
/// `feed` emits once the UNREAD region (`buf[start..]`) holds more than
/// MAX_CHUNK bytes of lookahead, `finish` flushes the sub-minimum tail.
/// Boundary-identical to the batch path because `cut` only ever needs
/// MAX_CHUNK bytes of lookahead.
///
/// Emitted chunks are sliced off a read cursor (`start`) rather than
/// peeled from the front of the Vec: front-removal via `Vec::split_off`
/// copied the still-pinned ~4 MiB tail into a fresh allocation on every
/// ~1 MiB emission. The cursor advances in place and the dead prefix is
/// dropped by an amortized compaction only once it crosses MAX_CHUNK, so
/// the tail moves at most once per several MiB. Total buffering stays
/// bounded (≤ ~2×MAX_CHUNK plus one feed between compactions).
pub struct StreamChunker<'a> {
    gear: &'a Gear,
    buf: Vec<u8>,
    /// Read cursor: `buf[..start]` is already-emitted (dead) prefix,
    /// `buf[start..]` is the unread region `cut` runs over.
    start: usize,
    out: Vec<Vec<u8>>,
}

/// Incremental fixed-size chunking for mechanisms whose source has stable
/// page boundaries rather than byte shifts. The buffer contains at most the
/// current partial chunk plus the caller's next feed.
pub struct FixedChunker {
    buf: Vec<u8>,
    out: Vec<Vec<u8>>,
}

impl Default for FixedChunker {
    fn default() -> Self {
        Self::new()
    }
}

impl FixedChunker {
    pub fn new() -> Self {
        Self {
            buf: Vec::new(),
            out: Vec::new(),
        }
    }

    /// Feed more bytes and emit every complete 256 KiB chunk. The caller can
    /// keep feeding a reader-sized slice at a time; this never needs the whole
    /// source in memory.
    pub fn feed(&mut self, bytes: &[u8]) -> Vec<Vec<u8>> {
        self.buf.extend_from_slice(bytes);
        while self.buf.len() >= FIXED_CHUNK {
            self.out.push(self.buf.drain(..FIXED_CHUNK).collect());
        }
        std::mem::take(&mut self.out)
    }

    /// Emit the final short chunk, if any.
    pub fn finish(mut self) -> Vec<Vec<u8>> {
        if !self.buf.is_empty() {
            self.out.push(std::mem::take(&mut self.buf));
        }
        self.out
    }
}

/// Split a complete buffer using the fixed policy. Capture itself uses
/// `FixedChunker`; this helper keeps boundary assertions readable in tests.
pub fn fixed_chunk_lengths(data: &[u8]) -> Vec<usize> {
    let mut chunker = FixedChunker::new();
    let mut lengths = chunker
        .feed(data)
        .into_iter()
        .map(|chunk| chunk.len())
        .collect::<Vec<_>>();
    lengths.extend(chunker.finish().into_iter().map(|chunk| chunk.len()));
    lengths
}

impl StreamChunker<'_> {
    /// Feed more bytes; returns complete chunks ready to seal (may be
    /// empty). A chunk is emitted only once the unread region
    /// (`buf[start..]`) holds more than MAX_CHUNK bytes of lookahead, so
    /// the cut point cannot change with more input.
    pub fn feed(&mut self, bytes: &[u8]) -> Vec<Vec<u8>> {
        self.buf.extend_from_slice(bytes);
        // Emit while a cut decision cannot change with more input: the
        // batch `cut` inspects at most MAX_CHUNK bytes, so any cut found
        // while the UNREAD region (buf[start..]) holds > MAX_CHUNK bytes
        // is final. The lookahead rule applies to the unread length
        // (buf.len() - start), not buf.len() — the dead prefix must not
        // count toward it or boundaries shift near a feed-cycle end.
        while self.buf.len() - self.start > MAX_CHUNK {
            let len = self.gear.cut(&self.buf[self.start..]);
            self.out
                .push(self.buf[self.start..self.start + len].to_vec());
            self.start += len;
            // Amortized compaction (see struct docs): drop the dead
            // prefix only once it crosses MAX_CHUNK, so the tail is moved
            // at most once per several MiB instead of once per chunk.
            if self.start > MAX_CHUNK {
                self.buf.drain(..self.start);
                self.start = 0;
            }
        }
        std::mem::take(&mut self.out)
    }

    /// End of stream: flush remaining buffered bytes as final chunks.
    pub fn finish(mut self) -> Vec<Vec<u8>> {
        // Flush the unread region as final chunks. No compaction here:
        // `cut` returns the whole region once it is ≤ MIN_CHUNK, so the
        // cursor reaches buf.len() and the buffer is dropped on return.
        while self.start < self.buf.len() {
            let len = self.gear.cut(&self.buf[self.start..]);
            self.out
                .push(self.buf[self.start..self.start + len].to_vec());
            self.start += len;
        }
        self.out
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
        assert_ne!(
            a, b,
            "keyed gear must decorrelate boundaries across accounts"
        );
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

    #[test]
    fn fixed_boundaries_stay_put_when_middle_bytes_change() {
        let original = data(8 * FIXED_CHUNK + 17, 31);
        let cdc_before = gear(8).chunk_lengths(&original);
        // Mutate just before a known CDC cut. The location is still in the
        // middle of the source and makes the boundary-moving assertion
        // deterministic rather than relying on a probabilistic edit.
        let mutation_start = cdc_before[0] - 3;
        assert!(mutation_start > original.len() / 3 && mutation_start < 2 * original.len() / 3);
        let mut changed = original.clone();
        changed[mutation_start..mutation_start + 3].copy_from_slice(&[0xE1, 0xE2, 0xE3]);

        let fixed_before = fixed_chunks(&original);
        let fixed_after = fixed_chunks(&changed);
        assert_eq!(
            fixed_before.iter().map(Vec::len).collect::<Vec<_>>(),
            fixed_after.iter().map(Vec::len).collect::<Vec<_>>(),
            "fixed chunk boundaries must not move"
        );
        let changed_chunks = fixed_before
            .iter()
            .zip(&fixed_after)
            .enumerate()
            .filter_map(|(index, (before, after))| (before != after).then_some(index))
            .collect::<Vec<_>>();
        assert_eq!(
            changed_chunks,
            vec![mutation_start / FIXED_CHUNK],
            "only the fixed chunk containing the mutation should differ"
        );

        let cdc_after = gear(8).chunk_lengths(&changed);
        assert_ne!(
            boundaries(&cdc_before),
            boundaries(&cdc_after),
            "the same middle mutation must move a CDC boundary"
        );
    }

    #[test]
    fn fixed_boundaries_are_page_aligned_and_final_tail_is_short() {
        for length in [
            1,
            FIXED_CHUNK - 1,
            FIXED_CHUNK,
            FIXED_CHUNK + 1,
            3 * FIXED_CHUNK + 123,
        ] {
            let lengths = fixed_chunk_lengths(&vec![0xA5; length]);
            assert_eq!(lengths.iter().sum::<usize>(), length);
            let mut end = 0;
            for (index, chunk_len) in lengths.iter().copied().enumerate() {
                end += chunk_len;
                if index + 1 < lengths.len() {
                    assert_eq!(end % FIXED_CHUNK, 0);
                } else {
                    assert!(chunk_len <= FIXED_CHUNK);
                }
            }
        }
        for page_size in [512, 1024, 2048, 4096, 8192, 16384, 32768, 65536] {
            assert_eq!(FIXED_CHUNK % page_size, 0);
        }
    }

    #[test]
    fn fixed_chunker_is_fed_incrementally_for_large_sources() {
        let source = data(20 * FIXED_CHUNK + 37, 41);
        let mut chunker = FixedChunker::new();
        let mut chunks = Vec::new();
        for feed in source.chunks(64 * 1024) {
            assert!(
                feed.len() < source.len(),
                "the source must not be handed whole"
            );
            chunks.extend(chunker.feed(feed));
        }
        chunks.extend(chunker.finish());
        assert_eq!(
            chunks.iter().map(Vec::len).collect::<Vec<_>>(),
            fixed_chunk_lengths(&source)
        );
        assert_eq!(chunks.concat(), source);
    }

    fn fixed_chunks(data: &[u8]) -> Vec<Vec<u8>> {
        let mut chunker = FixedChunker::new();
        let mut chunks = Vec::new();
        for feed in data.chunks(64 * 1024) {
            chunks.extend(chunker.feed(feed));
        }
        chunks.extend(chunker.finish());
        chunks
    }

    fn boundaries(lengths: &[usize]) -> Vec<usize> {
        lengths
            .iter()
            .scan(0, |offset, length| {
                *offset += length;
                Some(*offset)
            })
            .collect()
    }

    /// The streaming front end must produce EXACTLY the batch
    /// boundaries regardless of feed granularity, with bounded
    /// buffering — the §5.1 incremental-sealing obligation's core.
    #[test]
    fn stream_matches_batch_at_any_feed_size() {
        let g = gear(5);
        let d = data(20 * 1024 * 1024, 11);
        let batch = g.chunk_lengths(&d);

        for feed_size in [4096, 65536, 1024 * 1024, 7 * 1024 * 1024] {
            let mut s = g.stream();
            let mut lens = Vec::new();
            for piece in d.chunks(feed_size) {
                for c in s.feed(piece) {
                    lens.push(c.len());
                }
            }
            for c in s.finish() {
                lens.push(c.len());
            }
            assert_eq!(lens, batch, "feed_size {feed_size} diverged from batch");
        }
    }

    /// Reassembly sanity: streamed chunks concatenate to the input.
    #[test]
    fn stream_chunks_reassemble() {
        let g = gear(6);
        let d = data(9 * 1024 * 1024, 13);
        let mut s = g.stream();
        let mut all = Vec::new();
        for piece in d.chunks(100_000) {
            for c in s.feed(piece) {
                all.extend_from_slice(&c);
            }
        }
        for c in s.finish() {
            all.extend_from_slice(&c);
        }
        assert_eq!(all, d);
    }

    /// Adversarial parity: total input a few bytes past the emission
    /// threshold (MAX_CHUNK) delivered one byte at a time. This walks the
    /// cursor across the exact feed-cycle boundary where a miscounted
    /// lookahead (buf.len() vs the unread buf.len() - start) would shift a
    /// boundary. Chunk-for-chunk identical to the batch path.
    #[test]
    fn one_byte_feeds_around_emission_threshold_match_batch() {
        let g = gear(7);
        let d = data(MAX_CHUNK + 1_000, 21);
        let batch = g.chunk_lengths(&d);

        let mut s = g.stream();
        let mut lens = Vec::new();
        for byte in &d {
            for c in s.feed(std::slice::from_ref(byte)) {
                lens.push(c.len());
            }
        }
        for c in s.finish() {
            lens.push(c.len());
        }
        assert_eq!(lens, batch, "1-byte feeds diverged from batch");
        assert_eq!(lens.iter().sum::<usize>(), d.len());
    }

    /// Adversarial parity: a single feed of >= 3×MAX_CHUNK forces several
    /// emissions (and a mid-loop compaction) inside one `feed` call.
    /// Chunk-for-chunk identical to the batch path.
    #[test]
    fn single_oversized_feed_multi_emission_matches_batch() {
        let g = gear(8);
        let d = data(3 * MAX_CHUNK + 12_345, 22);
        let batch = g.chunk_lengths(&d);

        let mut s = g.stream();
        let mut lens = Vec::new();
        for c in s.feed(&d) {
            lens.push(c.len());
        }
        for c in s.finish() {
            lens.push(c.len());
        }
        assert_eq!(lens, batch, "single oversized feed diverged from batch");
        assert_eq!(lens.iter().sum::<usize>(), d.len());
        // The oversized feed must actually emit more than one chunk.
        assert!(
            lens.len() >= 3,
            "expected multiple emissions, got {}",
            lens.len()
        );
    }
}
