//! Per-record session stream index primitives.
//!
//! Uploaded session WAL payloads are pruned locally, so a stream's SHA-256
//! prefix digest cannot be recomputed from its bytes later. Instead every WAL
//! append stores the hash's running state at the record's end: the 32-byte
//! chaining value, the unprocessed tail (under one 64-byte block) and the byte
//! count. A digest over `[0, end)` is then finished from the stored state
//! without reading any payload.
//!
//! This module also parses the session record frame (`ESR1`) the module
//! writes into the WAL, so the store can index a record it is handed as
//! opaque framed bytes.

use sha2::digest::generic_array::{typenum::U64, GenericArray};

/// SHA-256 compression block length.
pub const BLOCK_LEN: usize = 64;

/// SHA-256 initial chaining value (FIPS 180-4 §5.3.3).
const SHA256_IV: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

/// A SHA-256 computation that can be suspended after any byte and resumed
/// from its persisted parts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunningSha256 {
    state: [u32; 8],
    tail: Vec<u8>,
    len: u64,
}

impl Default for RunningSha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl RunningSha256 {
    pub fn new() -> Self {
        Self {
            state: SHA256_IV,
            tail: Vec::with_capacity(BLOCK_LEN),
            len: 0,
        }
    }

    /// Resume from persisted parts. The tail must hold exactly the bytes past
    /// the last whole block, so a row whose parts disagree is refused rather
    /// than finishing to a wrong digest.
    pub fn from_parts(chaining_value: [u8; 32], tail: &[u8], len: u64) -> Option<Self> {
        if tail.len() >= BLOCK_LEN || tail.len() as u64 != len % BLOCK_LEN as u64 {
            return None;
        }
        let mut state = [0u32; 8];
        for (word, bytes) in state.iter_mut().zip(chaining_value.as_chunks::<4>().0) {
            *word = u32::from_be_bytes(*bytes);
        }
        Some(Self {
            state,
            tail: tail.to_vec(),
            len,
        })
    }

    /// The chaining value after the last whole block, as big-endian words.
    pub fn chaining_value(&self) -> [u8; 32] {
        words_to_bytes(self.state)
    }

    /// Bytes past the last whole block; always shorter than one block.
    pub fn tail(&self) -> &[u8] {
        &self.tail
    }

    /// Total bytes hashed so far.
    pub fn len(&self) -> u64 {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn update(&mut self, mut bytes: &[u8]) {
        self.len = self
            .len
            .checked_add(bytes.len() as u64)
            .expect("SHA-256 input length fits u64");
        if !self.tail.is_empty() {
            let take = (BLOCK_LEN - self.tail.len()).min(bytes.len());
            self.tail.extend_from_slice(&bytes[..take]);
            bytes = &bytes[take..];
            if self.tail.len() < BLOCK_LEN {
                return;
            }
            let block = GenericArray::clone_from_slice(&self.tail);
            sha2::compress256(&mut self.state, std::slice::from_ref(&block));
            self.tail.clear();
        }
        let (whole, rest) = bytes.as_chunks::<BLOCK_LEN>();
        compress_blocks(&mut self.state, whole);
        self.tail.extend_from_slice(rest);
    }

    /// The digest of every byte hashed so far; the running state is unchanged.
    pub fn finish(&self) -> [u8; 32] {
        let mut state = self.state;
        let mut last = self.tail.clone();
        last.push(0x80);
        while last.len() % BLOCK_LEN != BLOCK_LEN - 8 {
            last.push(0);
        }
        last.extend_from_slice(&self.len.wrapping_mul(8).to_be_bytes());
        compress_blocks(&mut state, last.as_chunks::<BLOCK_LEN>().0);
        words_to_bytes(state)
    }
}

/// Blocks copied onto the stack per `compress256` call.
const STACK_BATCH_BLOCKS: usize = 16;

/// Compress whole blocks through a small stack buffer. `compress256` takes a
/// slice of `GenericArray` blocks, and copying the whole input into a heap
/// vector of them first doubled the memory traffic and allocated an
/// input-sized buffer on every update.
fn compress_blocks(state: &mut [u32; 8], blocks: &[[u8; BLOCK_LEN]]) {
    let mut batch: [GenericArray<u8, U64>; STACK_BATCH_BLOCKS] = Default::default();
    for chunk in blocks.chunks(STACK_BATCH_BLOCKS) {
        for (slot, block) in batch.iter_mut().zip(chunk) {
            slot.copy_from_slice(block);
        }
        sha2::compress256(state, &batch[..chunk.len()]);
    }
}

fn words_to_bytes(words: [u32; 8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (bytes, word) in out.as_chunks_mut::<4>().0.iter_mut().zip(words) {
        *bytes = word.to_be_bytes();
    }
    out
}

/// Session record frame magic. The layout is: magic, one label-length byte,
/// the UTF-8 label (1..=64 bytes), the stream offset as u64 little-endian, the
/// payload length as u32 little-endian, then the payload. engram-module's
/// `session::records` writes the same layout.
pub const RECORD_MAGIC: &[u8; 4] = b"ESR1";
pub const STREAM_LABEL_MAX: usize = 64;

/// One parsed session record frame, borrowing from the framed bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordFrame<'a> {
    pub stream: &'a str,
    pub offset: u64,
    pub payload: &'a [u8],
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FrameError {
    #[error("session record framing is malformed")]
    Malformed,
    #[error("session stream label must be 1..=64 UTF-8 bytes")]
    InvalidLabel,
    #[error("session record payload is too large to frame")]
    TooLarge,
}

pub fn encode_record_frame(
    stream: &str,
    offset: u64,
    payload: &[u8],
) -> Result<Vec<u8>, FrameError> {
    if stream.is_empty() || stream.len() > STREAM_LABEL_MAX {
        return Err(FrameError::InvalidLabel);
    }
    let len = u32::try_from(payload.len()).map_err(|_| FrameError::TooLarge)?;
    let mut out = Vec::with_capacity(RECORD_MAGIC.len() + 1 + stream.len() + 12 + payload.len());
    out.extend_from_slice(RECORD_MAGIC);
    out.push(stream.len() as u8);
    out.extend_from_slice(stream.as_bytes());
    out.extend_from_slice(&offset.to_le_bytes());
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// Parse exactly one record frame; trailing bytes after it are refused, because
/// the index keeps one row per WAL record.
pub fn parse_record_frame(bytes: &[u8]) -> Result<RecordFrame<'_>, FrameError> {
    let (frame, remaining) = parse_record_frame_prefix(bytes)?;
    if !remaining.is_empty() {
        return Err(FrameError::Malformed);
    }
    Ok(frame)
}

/// Parse the next complete frame of a packed write-ahead log, leaving the following records.
pub fn parse_record_frame_prefix(bytes: &[u8]) -> Result<(RecordFrame<'_>, &[u8]), FrameError> {
    let rest = bytes
        .strip_prefix(RECORD_MAGIC.as_slice())
        .ok_or(FrameError::Malformed)?;
    let (&label_len, rest) = rest.split_first().ok_or(FrameError::Malformed)?;
    let label_len = label_len as usize;
    if label_len == 0 || label_len > STREAM_LABEL_MAX {
        return Err(FrameError::InvalidLabel);
    }
    if rest.len() < label_len + 12 {
        return Err(FrameError::Malformed);
    }
    let (label, rest) = rest.split_at(label_len);
    let stream = std::str::from_utf8(label).map_err(|_| FrameError::InvalidLabel)?;
    let offset = u64::from_le_bytes(rest[..8].try_into().expect("eight bytes"));
    let len = u32::from_le_bytes(rest[8..12].try_into().expect("four bytes")) as usize;
    let (payload, remaining) = rest[12..]
        .split_at_checked(len)
        .ok_or(FrameError::Malformed)?;
    Ok((
        RecordFrame {
            stream,
            offset,
            payload,
        },
        remaining,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    fn bytes(n: usize) -> Vec<u8> {
        (0..n).map(|i| (i * 31 + 7) as u8).collect()
    }

    #[test]
    fn running_state_matches_sha256_at_every_block_boundary() {
        for n in [0, 1, 55, 56, 57, 63, 64, 65, 119, 120, 127, 128, 129, 1000] {
            let data = bytes(n);
            let mut running = RunningSha256::new();
            running.update(&data);
            assert_eq!(running.len(), n as u64);
            assert_eq!(
                running.finish(),
                <[u8; 32]>::from(Sha256::digest(&data)),
                "length {n}"
            );
        }
        // Independent vector: SHA-256("abc").
        let mut abc = RunningSha256::new();
        abc.update(b"abc");
        assert_eq!(
            abc.finish(),
            [
                0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
                0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
                0xf2, 0x00, 0x15, 0xad
            ]
        );
    }

    #[test]
    fn suspended_state_resumes_from_parts_across_arbitrary_splits() {
        let data = bytes(700);
        let expected = <[u8; 32]>::from(Sha256::digest(&data));
        for first in [0, 1, 3, 63, 64, 65, 200, 699, 700] {
            for second in [first, first + 1, first + 64, first + 130] {
                let second = second.min(data.len());
                let mut running = RunningSha256::new();
                running.update(&data[..first]);
                let resumed = RunningSha256::from_parts(
                    running.chaining_value(),
                    running.tail(),
                    running.len(),
                );
                let mut resumed = resumed.expect("parts written by the hasher are valid");
                assert_eq!(
                    resumed.finish(),
                    <[u8; 32]>::from(Sha256::digest(&data[..first]))
                );
                resumed.update(&data[first..second]);
                let mut again = RunningSha256::from_parts(
                    resumed.chaining_value(),
                    resumed.tail(),
                    resumed.len(),
                )
                .unwrap();
                again.update(&data[second..]);
                assert_eq!(again.finish(), expected, "split at {first}/{second}");
            }
        }
    }

    #[test]
    fn inconsistent_parts_are_refused() {
        let mut running = RunningSha256::new();
        running.update(&bytes(70));
        let cv = running.chaining_value();
        assert!(RunningSha256::from_parts(cv, running.tail(), 70).is_some());
        assert!(RunningSha256::from_parts(cv, running.tail(), 71).is_none());
        assert!(RunningSha256::from_parts(cv, &[0; 64], 128).is_none());
        assert!(RunningSha256::from_parts(cv, &[], 64).is_some());
    }

    /// Hashing must not allocate a copy of its input: a 64 MiB update used to
    /// allocate the full 64 MiB on the heap before compressing a block.
    #[test]
    fn update_hashes_without_copying_its_input_to_the_heap() {
        let data = bytes(64 << 20);
        let (digest, heap) = crate::test_heap::measure(|| {
            let mut running = RunningSha256::new();
            running.update(&data);
            running.finish()
        });
        assert_eq!(digest, <[u8; 32]>::from(Sha256::digest(&data)));
        assert!(
            heap.peak < 1 << 20,
            "hashing 64 MiB used {} bytes of heap",
            heap.peak
        );
    }

    #[test]
    fn record_frame_layout_is_pinned_and_round_trips() {
        let frame = encode_record_frame("host", 0x0102, b"ab").unwrap();
        assert_eq!(
            frame,
            [
                b'E', b'S', b'R', b'1', 4, b'h', b'o', b's', b't', 0x02, 0x01, 0, 0, 0, 0, 0, 0, 2,
                0, 0, 0, b'a', b'b'
            ]
        );
        assert_eq!(
            parse_record_frame(&frame).unwrap(),
            RecordFrame {
                stream: "host",
                offset: 0x0102,
                payload: b"ab"
            }
        );
        for n in 0..frame.len() {
            assert!(parse_record_frame(&frame[..n]).is_err(), "prefix {n}");
        }
        let mut two = frame.clone();
        two.extend_from_slice(&frame);
        assert_eq!(parse_record_frame(&two), Err(FrameError::Malformed));
        assert_eq!(
            encode_record_frame(&"x".repeat(65), 0, b""),
            Err(FrameError::InvalidLabel)
        );
        assert_eq!(
            encode_record_frame("", 0, b""),
            Err(FrameError::InvalidLabel)
        );
        let long = "y".repeat(64);
        let frame = encode_record_frame(&long, 9, b"").unwrap();
        assert_eq!(parse_record_frame(&frame).unwrap().stream, long);
    }
}
