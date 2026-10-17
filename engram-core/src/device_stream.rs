//! Device-owned opaque streams. All integers and length prefixes are little-endian.
//!
//! Each wire format starts with version 1. Envelopes authenticate their raw header
//! as AEAD associated data; signatures additionally bind a stream-specific domain.
//! Roster membership and the header's account, writer and control head are checked
//! by callers, not by cryptographic signature verification alone.

pub use crate::agent_sync::{fresh_nonce, CommonHeader, Error, KeyId};
use crate::cloud::rows::MAX_SQL_INTEGER;
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

pub const STREAM_VERSION: u8 = 1;
pub const STREAM_ENTRY_CAP: usize = 65_536;
pub const STREAM_BATCH_DATA_CAP: usize = 1_048_576;
pub const STREAM_COUNT_CAP: usize = 256;
pub const STREAM_HEADS_CAP: usize = 64;
pub const STREAM_PAGE_DATA_CAP: usize = 1_048_576;
pub const STREAM_HEADER_LEN: usize = 1 + 16 + 16 + 32 + 8 + 32 + 32 + 32 + 8 + 1 + 4 + 24;
pub const STREAM_ENVELOPE_OVERHEAD: usize = STREAM_HEADER_LEN + 4 + 16 + 64;
pub const STREAM_ENVELOPE_CAP: usize = STREAM_ENTRY_CAP + STREAM_ENVELOPE_OVERHEAD;
pub const STREAM_BATCH_WIRE_CAP: usize =
    STREAM_BATCH_DATA_CAP + STREAM_COUNT_CAP * STREAM_ENVELOPE_OVERHEAD;
const APPEND_PREFIX_LEN: usize = 1 + 32 + 8 + 1 + 4;
const FENCE_LEN: usize = 32 + 8;
/// Encoded maximum: 256 envelopes carrying 1 MiB of plaintext, their length
/// prefixes, and an optional record-version fence (row key plus expected version).
pub const STREAM_APPEND_BODY_CAP: usize =
    APPEND_PREFIX_LEN + FENCE_LEN + STREAM_COUNT_CAP * 4 + STREAM_BATCH_WIRE_CAP;

pub const STREAM_SIGNATURE_DOMAIN: &[u8] = b"engram/device-stream/sig/v1";
const SEAL_KEY_INFO: &[u8] = b"engram/device-stream/v1";
const MODULE_TAG_KEY_INFO: &[u8] = b"engram/device-stream/v1/module-tag";
const ENTRY_DIGEST_KEY_INFO: &[u8] = b"engram/device-stream/v1/entry-digest";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamHeader {
    pub common: CommonHeader,
    pub writer: [u8; 16],
    pub module_tag: [u8; 32],
    pub seq: u64,
    pub entry_digest: [u8; 32],
}

impl StreamHeader {
    /// The complete 206-byte header, without a domain prefix.
    pub fn associated_data(&self) -> Vec<u8> {
        let c = &self.common;
        let mut out = Vec::with_capacity(STREAM_HEADER_LEN);
        out.push(c.envelope_version);
        out.extend_from_slice(&c.account_id);
        out.extend_from_slice(&self.writer);
        out.extend_from_slice(&self.module_tag);
        out.extend_from_slice(&self.seq.to_le_bytes());
        out.extend_from_slice(&self.entry_digest);
        out.extend_from_slice(&c.signer);
        out.extend_from_slice(&c.control_head);
        out.extend_from_slice(&c.control_seq.to_le_bytes());
        out.push(KeyId::FAMILY);
        out.extend_from_slice(&c.key_id.epoch.to_le_bytes());
        out.extend_from_slice(&c.nonce);
        out
    }

    fn validate(&self) -> Result<(), Error> {
        if self.common.envelope_version != STREAM_VERSION {
            return Err(Error::InvalidEncoding);
        }
        position(self.seq)
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        r.version()?;
        let account_id = r.array()?;
        let writer = r.array()?;
        let module_tag = r.array()?;
        let seq = r.u64()?;
        let entry_digest = r.array()?;
        let signer = r.array()?;
        let control_head = r.array()?;
        let control_seq = r.u64()?;
        if r.byte()? != KeyId::FAMILY {
            return Err(Error::InvalidEncoding);
        }
        let key_id = KeyId { epoch: r.u32()? };
        let nonce = r.array()?;
        let header = Self {
            common: CommonHeader {
                envelope_version: STREAM_VERSION,
                account_id,
                signer,
                control_head,
                control_seq,
                key_id,
                nonce,
            },
            writer,
            module_tag,
            seq,
            entry_digest,
        };
        header.validate()?;
        Ok(header)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamEnvelope {
    pub header: StreamHeader,
    pub ciphertext: Vec<u8>,
    pub signature: [u8; 64],
}

impl StreamEnvelope {
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut out = STREAM_SIGNATURE_DOMAIN.to_vec();
        out.extend_from_slice(&self.header.associated_data());
        put_bytes(&mut out, &self.ciphertext);
        out
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.header.associated_data();
        put_bytes(&mut out, &self.ciphertext);
        out.extend_from_slice(&self.signature);
        out
    }

    pub fn decode(wire: &[u8]) -> Result<Self, Error> {
        cap(wire.len(), STREAM_ENVELOPE_CAP, "envelope")?;
        let mut r = Reader(wire);
        let header = StreamHeader::read(&mut r)?;
        let ciphertext = r.bytes(STREAM_ENTRY_CAP + 16)?.to_vec();
        ciphertext_length(ciphertext.len())?;
        let signature = r.array()?;
        r.end()?;
        Ok(Self {
            header,
            ciphertext,
            signature,
        })
    }

    /// Cryptographic verification only. Historical roster binding is the caller's check.
    pub fn verify_signature(&self) -> Result<(), Error> {
        self.header.validate()?;
        ciphertext_length(self.ciphertext.len())?;
        let key = VerifyingKey::from_bytes(&self.header.common.signer)
            .map_err(|_| Error::VerifyFailed)?;
        key.verify_strict(
            &self.signing_bytes(),
            &Signature::from_bytes(&self.signature),
        )
        .map_err(|_| Error::VerifyFailed)
    }
}

/// Seal a nonempty entry using the backup master key for `header.common.key_id.epoch`.
/// The caller computes the stable entry digest before constructing the header.
pub fn seal_stream(
    header: StreamHeader,
    plaintext: &[u8],
    bmk: &[u8; 32],
    signer: &SigningKey,
) -> Result<StreamEnvelope, Error> {
    header.validate()?;
    entry_length(plaintext.len())?;
    if header.common.signer != signer.verifying_key().to_bytes() {
        return Err(Error::VerifyFailed);
    }
    let ciphertext = crypt(&header, plaintext, bmk, false)?;
    let mut envelope = StreamEnvelope {
        header,
        ciphertext,
        signature: [0; 64],
    };
    envelope.signature = signer.sign(&envelope.signing_bytes()).to_bytes();
    Ok(envelope)
}

/// Verify and decrypt. The caller separately checks metadata, historical roster
/// membership and the stable plaintext digest, in that order around this operation.
pub fn open_stream(
    envelope: &StreamEnvelope,
    key_for_epoch: impl FnOnce(u32) -> Option<[u8; 32]>,
) -> Result<Vec<u8>, Error> {
    envelope.verify_signature()?;
    let bmk = Zeroizing::new(
        key_for_epoch(envelope.header.common.key_id.epoch).ok_or(Error::KeyUnavailable)?,
    );
    crypt(&envelope.header, &envelope.ciphertext, &bmk, true)
}

/// Purpose-separated keys derived only from the account's epoch-zero backup master key.
pub struct StreamStableKeys {
    module_tag: Zeroizing<[u8; 32]>,
    entry_digest: Zeroizing<[u8; 32]>,
}

impl StreamStableKeys {
    pub fn from_epoch_zero(epoch_zero: Option<&[u8; 32]>) -> Result<Self, Error> {
        let bmk = epoch_zero.ok_or(Error::KeyUnavailable)?;
        Ok(Self {
            module_tag: derive(bmk, MODULE_TAG_KEY_INFO),
            entry_digest: derive(bmk, ENTRY_DIGEST_KEY_INFO),
        })
    }

    /// Hash the bare module id (`magic-context`). The daemon principal's `reserved:`
    /// prefix describes caller authorization and is not part of the module's identity.
    pub fn module_tag(&self, module_id: &str) -> [u8; 32] {
        *blake3::keyed_hash(&self.module_tag, module_id.as_bytes()).as_bytes()
    }

    /// Preimage: writer[16] || module_tag[32] || seq:u64 || length:u32 || plaintext.
    /// No sealing or control-chain metadata is included, so retries survive rotation.
    pub fn entry_digest(
        &self,
        writer: &[u8; 16],
        module_tag: &[u8; 32],
        seq: u64,
        plaintext: &[u8],
    ) -> Result<[u8; 32], Error> {
        position(seq)?;
        entry_length(plaintext.len())?;
        let mut hash = blake3::Hasher::new_keyed(&self.entry_digest);
        hash.update(writer);
        hash.update(module_tag);
        hash.update(&seq.to_le_bytes());
        hash.update(&(plaintext.len() as u32).to_le_bytes());
        hash.update(plaintext);
        Ok(*hash.finalize().as_bytes())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamFence {
    pub row_key: [u8; 32],
    pub version: u64,
}

/// Version, module_tag, first seq, fence flag and optional fence, count:u32,
/// then count envelopes prefixed by their wire lengths (u32). No outer digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamAppendRequest {
    pub module_tag: [u8; 32],
    pub seq: u64,
    pub fence: Option<StreamFence>,
    pub entries: Vec<Vec<u8>>,
}

impl StreamAppendRequest {
    fn validate(&self) -> Result<(), Error> {
        count(self.entries.len(), STREAM_COUNT_CAP, false)?;
        position(self.seq)?;
        position(
            self.seq
                .checked_add(self.entries.len() as u64 - 1)
                .ok_or(Error::InvalidEncoding)?,
        )?;
        if let Some(fence) = &self.fence {
            position(fence.version)?;
        }
        wire_lengths(self.entries.iter().map(Vec::len), STREAM_BATCH_WIRE_CAP)
    }

    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.validate()?;
        let mut out = vec![STREAM_VERSION];
        out.extend_from_slice(&self.module_tag);
        out.extend_from_slice(&self.seq.to_le_bytes());
        out.push(u8::from(self.fence.is_some()));
        if let Some(fence) = &self.fence {
            out.extend_from_slice(&fence.row_key);
            out.extend_from_slice(&fence.version.to_le_bytes());
        }
        out.extend_from_slice(&(self.entries.len() as u32).to_le_bytes());
        for entry in &self.entries {
            put_bytes(&mut out, entry);
        }
        Ok(out)
    }

    pub fn decode(wire: &[u8]) -> Result<Self, Error> {
        cap(wire.len(), STREAM_APPEND_BODY_CAP, "body")?;
        let mut r = Reader(wire);
        r.version()?;
        let module_tag = r.array()?;
        let seq = r.u64()?;
        let fence = match r.byte()? {
            0 => None,
            1 => Some(StreamFence {
                row_key: r.array()?,
                version: r.u64()?,
            }),
            _ => return Err(Error::InvalidEncoding),
        };
        let n = r.count(STREAM_COUNT_CAP, false)?;
        let mut entries = Vec::with_capacity(n);
        let mut total = 0;
        for _ in 0..n {
            let entry = r.bytes(STREAM_ENVELOPE_CAP)?;
            total += entry.len();
            cap(total, STREAM_BATCH_WIRE_CAP, "batch")?;
            entries.push(entry.to_vec());
        }
        r.end()?;
        let request = Self {
            module_tag,
            seq,
            fence,
            entries,
        };
        request.validate()?;
        Ok(request)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamPageEntry {
    pub seq: u64,
    pub wire: Vec<u8>,
}

/// Version, head:u64, count:u32, then (seq:u64, length:u32, wire) rows.
/// Wires remain opaque here: a corrupt stored envelope must not hide earlier rows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamPage {
    pub head: u64,
    pub entries: Vec<StreamPageEntry>,
}

impl StreamPage {
    fn validate(&self) -> Result<(), Error> {
        head(self.head)?;
        count(self.entries.len(), STREAM_COUNT_CAP, true)?;
        wire_lengths(
            self.entries.iter().map(|entry| entry.wire.len()),
            STREAM_PAGE_DATA_CAP,
        )?;
        let mut previous = 0;
        for entry in &self.entries {
            position(entry.seq)?;
            if entry.seq <= previous || entry.seq > self.head {
                return Err(Error::InvalidEncoding);
            }
            previous = entry.seq;
        }
        Ok(())
    }

    /// Bind a decoded page to the requested window. Gaps are allowed; the reader
    /// reports the first missing position rather than refusing the whole page.
    pub fn validate_range(&self, after: u64, limit: usize) -> Result<(), Error> {
        self.validate()?;
        head(after)?;
        count(limit, STREAM_COUNT_CAP, false)?;
        if after > self.head || self.entries.len() > limit {
            return Err(Error::InvalidEncoding);
        }
        let end = after.saturating_add(limit as u64).min(self.head);
        if self
            .entries
            .iter()
            .any(|entry| entry.seq <= after || entry.seq > end)
        {
            return Err(Error::InvalidEncoding);
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.validate()?;
        let mut out = vec![STREAM_VERSION];
        out.extend_from_slice(&self.head.to_le_bytes());
        out.extend_from_slice(&(self.entries.len() as u32).to_le_bytes());
        for entry in &self.entries {
            out.extend_from_slice(&entry.seq.to_le_bytes());
            put_bytes(&mut out, &entry.wire);
        }
        Ok(out)
    }

    pub fn decode(wire: &[u8]) -> Result<Self, Error> {
        cap(
            wire.len(),
            1 + 8 + 4 + STREAM_COUNT_CAP * (8 + 4) + STREAM_PAGE_DATA_CAP,
            "page",
        )?;
        let mut r = Reader(wire);
        r.version()?;
        let head = r.u64()?;
        let n = r.count(STREAM_COUNT_CAP, true)?;
        let mut entries = Vec::with_capacity(n);
        let mut total = 0;
        for _ in 0..n {
            let seq = r.u64()?;
            let wire = r.bytes(STREAM_ENVELOPE_CAP)?;
            total += wire.len();
            cap(total, STREAM_PAGE_DATA_CAP, "page")?;
            entries.push(StreamPageEntry {
                seq,
                wire: wire.to_vec(),
            });
        }
        r.end()?;
        let page = Self { head, entries };
        page.validate()?;
        Ok(page)
    }
}

/// Version, module_tag[32], count:u32, then writer[16] in request order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamHeadsRequest {
    pub module_tag: [u8; 32],
    pub writers: Vec<[u8; 16]>,
}

impl StreamHeadsRequest {
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        writers(self.writers.iter())?;
        let mut out = vec![STREAM_VERSION];
        out.extend_from_slice(&self.module_tag);
        out.extend_from_slice(&(self.writers.len() as u32).to_le_bytes());
        for writer in &self.writers {
            out.extend_from_slice(writer);
        }
        Ok(out)
    }

    pub fn decode(wire: &[u8]) -> Result<Self, Error> {
        let mut r = Reader(wire);
        r.version()?;
        let module_tag = r.array()?;
        let n = r.count(STREAM_HEADS_CAP, false)?;
        let mut result = Vec::with_capacity(n);
        for _ in 0..n {
            result.push(r.array()?);
        }
        r.end()?;
        writers(result.iter())?;
        Ok(Self {
            module_tag,
            writers: result,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamHead {
    pub writer: [u8; 16],
    pub head: u64,
}

/// Version, count:u32, then (writer[16], head:u64) in request order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamHeadsResponse {
    pub heads: Vec<StreamHead>,
}

impl StreamHeadsResponse {
    fn validate(&self) -> Result<(), Error> {
        writers(self.heads.iter().map(|entry| &entry.writer))?;
        for entry in &self.heads {
            head(entry.head)?;
        }
        Ok(())
    }

    pub fn validate_request(&self, request: &StreamHeadsRequest) -> Result<(), Error> {
        self.validate()?;
        writers(request.writers.iter())?;
        if !self
            .heads
            .iter()
            .map(|entry| &entry.writer)
            .eq(request.writers.iter())
        {
            return Err(Error::InvalidEncoding);
        }
        Ok(())
    }

    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.validate()?;
        let mut out = vec![STREAM_VERSION];
        out.extend_from_slice(&(self.heads.len() as u32).to_le_bytes());
        for entry in &self.heads {
            out.extend_from_slice(&entry.writer);
            out.extend_from_slice(&entry.head.to_le_bytes());
        }
        Ok(out)
    }

    pub fn decode(wire: &[u8]) -> Result<Self, Error> {
        let mut r = Reader(wire);
        r.version()?;
        let n = r.count(STREAM_HEADS_CAP, false)?;
        let mut heads = Vec::with_capacity(n);
        for _ in 0..n {
            heads.push(StreamHead {
                writer: r.array()?,
                head: r.u64()?,
            });
        }
        r.end()?;
        let response = Self { heads };
        response.validate()?;
        Ok(response)
    }
}

fn crypt(
    header: &StreamHeader,
    bytes: &[u8],
    bmk: &[u8; 32],
    opening: bool,
) -> Result<Vec<u8>, Error> {
    let key = derive(bmk, SEAL_KEY_INFO);
    let cipher = XChaCha20Poly1305::new_from_slice(key.as_ref()).expect("32-byte key");
    let aad = header.associated_data();
    let payload = Payload {
        msg: bytes,
        aad: &aad,
    };
    let nonce = XNonce::from_slice(&header.common.nonce);
    if opening {
        cipher.decrypt(nonce, payload)
    } else {
        cipher.encrypt(nonce, payload)
    }
    .map_err(|_| Error::DecryptFailed)
}

fn derive(bmk: &[u8; 32], info: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut key = Zeroizing::new([0; 32]);
    Hkdf::<Sha256>::new(None, bmk)
        .expand(info, key.as_mut())
        .expect("32-byte HKDF output");
    key
}

fn cap(len: usize, maximum: usize, field: &'static str) -> Result<(), Error> {
    if len > maximum {
        Err(Error::TooLarge {
            field,
            cap: maximum,
        })
    } else {
        Ok(())
    }
}

fn head(value: u64) -> Result<(), Error> {
    if value > MAX_SQL_INTEGER {
        Err(Error::InvalidEncoding)
    } else {
        Ok(())
    }
}

fn position(value: u64) -> Result<(), Error> {
    if value == 0 {
        return Err(Error::InvalidEncoding);
    }
    head(value)
}

fn count(n: usize, maximum: usize, empty: bool) -> Result<(), Error> {
    if n > maximum || (!empty && n == 0) {
        Err(Error::InvalidEncoding)
    } else {
        Ok(())
    }
}

fn entry_length(n: usize) -> Result<(), Error> {
    if n == 0 {
        return Err(Error::InvalidEncoding);
    }
    cap(n, STREAM_ENTRY_CAP, "entry")
}

fn ciphertext_length(n: usize) -> Result<(), Error> {
    if n <= 16 {
        return Err(Error::InvalidEncoding);
    }
    cap(n, STREAM_ENTRY_CAP + 16, "ciphertext")
}

fn wire_lengths(lengths: impl Iterator<Item = usize>, maximum: usize) -> Result<(), Error> {
    let mut total = 0;
    for len in lengths {
        cap(len, STREAM_ENVELOPE_CAP, "envelope")?;
        total += len;
        cap(total, maximum, "batch")?;
    }
    Ok(())
}

fn writers<'a>(values: impl Iterator<Item = &'a [u8; 16]>) -> Result<(), Error> {
    let mut seen = std::collections::BTreeSet::new();
    let mut n = 0;
    for writer in values {
        n += 1;
        count(n, STREAM_HEADS_CAP, false)?;
        if !seen.insert(*writer) {
            return Err(Error::InvalidEncoding);
        }
    }
    count(n, STREAM_HEADS_CAP, false)
}

fn put_bytes(out: &mut Vec<u8>, value: &[u8]) {
    out.extend_from_slice(&(value.len() as u32).to_le_bytes());
    out.extend_from_slice(value);
}

struct Reader<'a>(&'a [u8]);
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let value = self.0.get(..n).ok_or(Error::InvalidEncoding)?;
        self.0 = &self.0[n..];
        Ok(value)
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        self.take(N)?.try_into().map_err(|_| Error::InvalidEncoding)
    }
    fn byte(&mut self) -> Result<u8, Error> {
        Ok(self.array::<1>()?[0])
    }
    fn version(&mut self) -> Result<(), Error> {
        if self.byte()? != STREAM_VERSION {
            Err(Error::InvalidEncoding)
        } else {
            Ok(())
        }
    }
    fn u32(&mut self) -> Result<u32, Error> {
        Ok(u32::from_le_bytes(self.array()?))
    }
    fn u64(&mut self) -> Result<u64, Error> {
        Ok(u64::from_le_bytes(self.array()?))
    }
    fn count(&mut self, maximum: usize, empty: bool) -> Result<usize, Error> {
        let n = self.u32()? as usize;
        count(n, maximum, empty)?;
        Ok(n)
    }
    fn bytes(&mut self, maximum: usize) -> Result<&'a [u8], Error> {
        let n = self.u32()? as usize;
        cap(n, maximum, "wire")?;
        self.take(n)
    }
    fn end(&self) -> Result<(), Error> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(Error::InvalidEncoding)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BMK: [u8; 32] = [0x11; 32];
    const BODY: &[u8] = b"\xff\x00\xfe";

    fn keys() -> StreamStableKeys {
        StreamStableKeys::from_epoch_zero(Some(&BMK)).unwrap()
    }
    fn signer() -> SigningKey {
        SigningKey::from_bytes(&[0x22; 32])
    }
    fn header() -> StreamHeader {
        let writer = [0x44; 16];
        let module_tag = keys().module_tag("magic-context");
        StreamHeader {
            common: CommonHeader {
                envelope_version: 1,
                account_id: [0x33; 16],
                signer: signer().verifying_key().to_bytes(),
                control_head: [0x55; 32],
                control_seq: 7,
                key_id: KeyId { epoch: 0 },
                nonce: [0x66; 24],
            },
            writer,
            module_tag,
            seq: 1,
            entry_digest: keys().entry_digest(&writer, &module_tag, 1, BODY).unwrap(),
        }
    }
    fn envelope() -> StreamEnvelope {
        seal_stream(header(), BODY, &BMK, &signer()).unwrap()
    }
    fn append() -> StreamAppendRequest {
        StreamAppendRequest {
            module_tag: header().module_tag,
            seq: 1,
            fence: Some(StreamFence {
                row_key: [0x77; 32],
                version: 9,
            }),
            entries: vec![envelope().encode()],
        }
    }
    fn page() -> StreamPage {
        StreamPage {
            head: 1,
            entries: vec![StreamPageEntry {
                seq: 1,
                wire: envelope().encode(),
            }],
        }
    }
    fn heads_request() -> StreamHeadsRequest {
        StreamHeadsRequest {
            module_tag: header().module_tag,
            writers: vec![[0x44; 16], [0x88; 16]],
        }
    }
    fn heads_response() -> StreamHeadsResponse {
        StreamHeadsResponse {
            heads: vec![
                StreamHead {
                    writer: [0x44; 16],
                    head: 1,
                },
                StreamHead {
                    writer: [0x88; 16],
                    head: 0,
                },
            ],
        }
    }
    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    // Fixed BMK 11*32, signing seed 22*32, account 33*16, writer 44*16,
    // control head 55*32, control seq 7, epoch 0, nonce 66*24, plaintext ff00fe.
    const ENVELOPE_HEX: &str = concat!(
        "013333333333333333333333333333333344444444444444444444444444444444",
        "4bd0a7771daf241f0b24b34cb589c17ba5a863d777d0b72f08e5132f6af5eff7",
        "010000000000000020417f444e8dd835f4a53b8e6e0b7e945162facd533d4caa8bb8bc915675d226",
        "a09aa5f47a6759802ff955f8dc2d2a14a5c99d23be97f864127ff9383455a4f0",
        "5555555555555555555555555555555555555555555555555555555555555555",
        "07000000000000000000000000666666666666666666666666666666666666666666666666",
        "130000008cb3640a8bafe5ede3e2428ade833aa934c791",
        "45faa3cec856125dadd5fe080907102d856611aaf0b74e40165b18400fbda35b3869e",
        "53d97298e142675c0c60c803d68d3fd6b7f2536f96855064cdc6851f20b",
    );

    fn unhex(value: &str) -> Vec<u8> {
        assert_eq!(value.len() % 2, 0);
        (0..value.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&value[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn golden_module_tag_and_digest() {
        assert_eq!(
            hex(&header().module_tag),
            "4bd0a7771daf241f0b24b34cb589c17ba5a863d777d0b72f08e5132f6af5eff7",
            "module tag literal changed"
        );
        assert_eq!(
            hex(&header().entry_digest),
            "20417f444e8dd835f4a53b8e6e0b7e945162facd533d4caa8bb8bc915675d226",
            "entry digest literal changed"
        );
    }

    #[test]
    fn golden_signed_envelope() {
        let wire = unhex(ENVELOPE_HEX);
        assert_eq!(envelope().encode(), wire, "stream envelope literal changed");
        let decoded = StreamEnvelope::decode(&wire).unwrap();
        assert_eq!(decoded.encode(), wire);
        decoded.verify_signature().unwrap();
        assert_eq!(open_stream(&decoded, |_| Some(BMK)).unwrap(), BODY);
        assert_eq!(wire.len() - BODY.len(), STREAM_ENVELOPE_OVERHEAD);
        assert_eq!(decoded.header.associated_data().len(), STREAM_HEADER_LEN);
    }

    #[test]
    fn golden_append_page_and_heads() {
        let append_hex = [
            concat!(
            "014bd0a7771daf241f0b24b34cb589c17ba5a863d777d0b72f08e5132f6af5eff7",
            "0100000000000000017777777777777777777777777777777777777777777777777777777777777777",
            "09000000000000000100000025010000",
        ),
            ENVELOPE_HEX,
        ]
        .concat();
        let page_hex = [
            "01010000000000000001000000010000000000000025010000",
            ENVELOPE_HEX,
        ]
        .concat();
        let request_hex = concat!(
            "014bd0a7771daf241f0b24b34cb589c17ba5a863d777d0b72f08e5132f6af5eff702000000",
            "4444444444444444444444444444444488888888888888888888888888888888",
        );
        let response_hex = concat!(
            "0102000000444444444444444444444444444444440100000000000000",
            "888888888888888888888888888888880000000000000000",
        );
        assert_eq!(
            hex(&append().encode().unwrap()),
            append_hex,
            "append literal changed"
        );
        assert_eq!(
            StreamAppendRequest::decode(&unhex(&append_hex)).unwrap(),
            append()
        );
        assert_eq!(
            hex(&page().encode().unwrap()),
            page_hex,
            "page literal changed"
        );
        assert_eq!(StreamPage::decode(&unhex(&page_hex)).unwrap(), page());
        assert_eq!(
            hex(&heads_request().encode().unwrap()),
            request_hex,
            "heads request literal changed"
        );
        assert_eq!(
            StreamHeadsRequest::decode(&unhex(request_hex)).unwrap(),
            heads_request()
        );
        assert_eq!(
            hex(&heads_response().encode().unwrap()),
            response_hex,
            "heads response literal changed"
        );
        assert_eq!(
            StreamHeadsResponse::decode(&unhex(response_hex)).unwrap(),
            heads_response()
        );
    }

    #[test]
    fn every_envelope_byte_is_authenticated() {
        let wire = envelope().encode();
        for i in 0..wire.len() {
            let mut altered = wire.clone();
            altered[i] ^= 1;
            assert!(
                StreamEnvelope::decode(&altered)
                    .and_then(|e| e.verify_signature())
                    .is_err(),
                "unauthenticated envelope byte {i}"
            );
        }
    }

    #[test]
    fn aead_authenticates_the_header_even_when_resigned() {
        let original = envelope();
        for i in 0..STREAM_HEADER_LEN {
            let mut wire = original.encode();
            wire[i] ^= 1;
            let Ok(mut altered) = StreamEnvelope::decode(&wire) else {
                continue;
            };
            // Re-sign each changed header so failure proves AEAD binding, not signature binding.
            altered.header.common.signer = signer().verifying_key().to_bytes();
            if altered.header == original.header {
                continue;
            }
            altered.signature = signer().sign(&altered.signing_bytes()).to_bytes();
            assert_eq!(
                open_stream(&altered, |_| Some(BMK)),
                Err(Error::DecryptFailed),
                "AEAD did not bind header byte {i}"
            );
        }
        let mut altered = original;
        altered.ciphertext[0] ^= 1;
        altered.signature = signer().sign(&altered.signing_bytes()).to_bytes();
        assert_eq!(
            open_stream(&altered, |_| Some(BMK)),
            Err(Error::DecryptFailed)
        );
    }

    #[test]
    fn resealed_retry_preserves_digest_across_all_rotations() {
        let original = envelope();
        let mut moved = original.header.clone();
        moved.common.key_id.epoch = 1;
        moved.common.nonce = [0x99; 24];
        moved.common.control_head = [0xaa; 32];
        moved.common.control_seq = 8;
        let rekeyed = SigningKey::from_bytes(&[0xbb; 32]);
        moved.common.signer = rekeyed.verifying_key().to_bytes();
        moved.entry_digest = keys()
            .entry_digest(&moved.writer, &moved.module_tag, moved.seq, BODY)
            .unwrap();
        let retried = seal_stream(moved, BODY, &[0xcc; 32], &rekeyed).unwrap();
        assert_eq!(retried.header.entry_digest, original.header.entry_digest);
        assert_eq!(retried.header.module_tag, original.header.module_tag);
        assert_ne!(retried.encode(), original.encode());
        assert_eq!(open_stream(&original, |_| Some(BMK)).unwrap(), BODY);
        assert_eq!(
            open_stream(&retried, |epoch| (epoch == 1).then_some([0xcc; 32])).unwrap(),
            BODY
        );
        assert_eq!(open_stream(&retried, |_| None), Err(Error::KeyUnavailable));
        assert_eq!(
            open_stream(&retried, |_| Some(BMK)),
            Err(Error::DecryptFailed)
        );
        assert!(matches!(
            StreamStableKeys::from_epoch_zero(None),
            Err(Error::KeyUnavailable)
        ));
    }

    #[test]
    fn entry_digest_covers_each_logical_input() {
        let h = header();
        let digest = |writer: &[u8; 16], tag: &[u8; 32], seq, body: &[u8]| {
            keys().entry_digest(writer, tag, seq, body).unwrap()
        };
        for other in [
            digest(&[0; 16], &h.module_tag, h.seq, BODY),
            digest(&h.writer, &[0; 32], h.seq, BODY),
            digest(&h.writer, &h.module_tag, 2, BODY),
            digest(&h.writer, &h.module_tag, h.seq, b"\xff\x00"),
            digest(&h.writer, &h.module_tag, h.seq, b"\xff\x00\xff"),
        ] {
            assert_ne!(h.entry_digest, other);
        }
        assert_ne!(
            keys().module_tag("magic-context"),
            keys().module_tag("reserved:magic-context")
        );
    }

    fn rejects_framing<T: std::fmt::Debug>(
        wire: &[u8],
        decode: impl Fn(&[u8]) -> Result<T, Error>,
    ) {
        for end in 0..wire.len() {
            assert!(
                decode(&wire[..end]).is_err(),
                "truncation accepted at {end}"
            );
        }
        let mut trailing = wire.to_vec();
        trailing.push(0);
        assert!(decode(&trailing).is_err(), "trailing bytes accepted");
        let mut version = wire.to_vec();
        version[0] = 2;
        assert!(decode(&version).is_err(), "unknown version accepted");
    }

    #[test]
    fn all_codecs_refuse_truncation_trailing_and_unknown_version() {
        rejects_framing(&envelope().encode(), StreamEnvelope::decode);
        rejects_framing(&append().encode().unwrap(), StreamAppendRequest::decode);
        rejects_framing(&page().encode().unwrap(), StreamPage::decode);
        rejects_framing(
            &heads_request().encode().unwrap(),
            StreamHeadsRequest::decode,
        );
        rejects_framing(
            &heads_response().encode().unwrap(),
            StreamHeadsResponse::decode,
        );
    }

    #[test]
    fn counts_and_fence_flags_are_canonical() {
        let wire = append().encode().unwrap();
        let mut unfenced = append();
        unfenced.fence = None;
        for flag in 2..=255 {
            for wire in [&wire, &unfenced.encode().unwrap()] {
                let mut bad = wire.clone();
                bad[41] = flag;
                assert!(
                    StreamAppendRequest::decode(&bad).is_err(),
                    "invalid fence flag accepted"
                );
            }
        }
        // Encode every extra row completely so only the row-count limit, not
        // a truncated-input error, can reject this otherwise valid page.
        let mut excess_page = vec![1];
        excess_page.extend_from_slice(&257u64.to_le_bytes());
        excess_page.extend_from_slice(&257u32.to_le_bytes());
        for seq in 1..=257u64 {
            excess_page.extend_from_slice(&seq.to_le_bytes());
            excess_page.extend_from_slice(&0u32.to_le_bytes());
        }
        assert!(
            StreamPage::decode(&excess_page).is_err(),
            "count bound accepted"
        );
        let mut excess_heads = vec![1];
        excess_heads.extend_from_slice(&[0; 32]);
        excess_heads.extend_from_slice(&65u32.to_le_bytes());
        for writer in 0..65 {
            excess_heads.extend_from_slice(&[writer; 16]);
        }
        assert!(
            StreamHeadsRequest::decode(&excess_heads).is_err(),
            "heads count bound accepted"
        );
        assert!(
            StreamHeadsResponse::decode(&[1, 0, 0, 0, 0]).is_err(),
            "empty heads response accepted"
        );
        for n in [0u32, 2, 257, u32::MAX] {
            let mut bad = wire.clone();
            bad[82..86].copy_from_slice(&n.to_le_bytes());
            assert!(
                StreamAppendRequest::decode(&bad).is_err(),
                "append count mismatch accepted"
            );
        }
        for n in [0u32, 2, 257, u32::MAX] {
            let mut bad = page().encode().unwrap();
            bad[9..13].copy_from_slice(&n.to_le_bytes());
            assert!(
                StreamPage::decode(&bad).is_err(),
                "page count mismatch accepted"
            );
        }
        for n in [0u32, 1, 3, 65, u32::MAX] {
            let mut bad = heads_request().encode().unwrap();
            bad[33..37].copy_from_slice(&n.to_le_bytes());
            assert!(
                StreamHeadsRequest::decode(&bad).is_err(),
                "heads request count mismatch accepted"
            );
            let mut bad = heads_response().encode().unwrap();
            bad[1..5].copy_from_slice(&n.to_le_bytes());
            assert!(
                StreamHeadsResponse::decode(&bad).is_err(),
                "heads response count mismatch accepted"
            );
        }
        assert_eq!(
            StreamAppendRequest::decode(&unfenced.encode().unwrap()).unwrap(),
            unfenced
        );
        let empty = StreamPage {
            head: 0,
            entries: vec![],
        };
        assert_eq!(StreamPage::decode(&empty.encode().unwrap()).unwrap(), empty);
    }

    #[test]
    fn positions_are_nonzero_exact_sql_integers() {
        for seq in [0, MAX_SQL_INTEGER + 1, u64::MAX] {
            let mut wire = envelope().encode();
            wire[65..73].copy_from_slice(&seq.to_le_bytes());
            assert!(
                StreamEnvelope::decode(&wire).is_err(),
                "invalid header seq accepted"
            );
            let mut wire = append().encode().unwrap();
            wire[33..41].copy_from_slice(&seq.to_le_bytes());
            assert!(
                StreamAppendRequest::decode(&wire).is_err(),
                "invalid append seq accepted"
            );
            let mut wire = append().encode().unwrap();
            wire[74..82].copy_from_slice(&seq.to_le_bytes());
            assert!(
                StreamAppendRequest::decode(&wire).is_err(),
                "invalid fence version accepted"
            );
            let mut wire = page().encode().unwrap();
            wire[13..21].copy_from_slice(&seq.to_le_bytes());
            assert!(
                StreamPage::decode(&wire).is_err(),
                "invalid page seq accepted"
            );
        }
        let mut wire = page().encode().unwrap();
        wire[1..9].copy_from_slice(&(MAX_SQL_INTEGER + 1).to_le_bytes());
        assert!(StreamPage::decode(&wire).is_err());
        let mut wire = heads_response().encode().unwrap();
        wire[21..29].copy_from_slice(&(MAX_SQL_INTEGER + 1).to_le_bytes());
        assert!(StreamHeadsResponse::decode(&wire).is_err());
        let mut request = append();
        request.seq = MAX_SQL_INTEGER;
        assert!(request.encode().is_ok());
        request.entries.push(envelope().encode());
        assert!(
            request.encode().is_err(),
            "append seq end overflow accepted"
        );
        let mut h = header();
        h.seq = MAX_SQL_INTEGER;
        let wire = seal_stream(h, BODY, &BMK, &signer()).unwrap().encode();
        assert!(StreamEnvelope::decode(&wire).is_ok());
    }

    #[test]
    fn heads_preserve_order_and_refuse_duplicate_writers() {
        let request = heads_request();
        let response = heads_response();
        response.validate_request(&request).unwrap();
        let mut reordered = response.clone();
        reordered.heads.reverse();
        assert!(
            reordered.validate_request(&request).is_err(),
            "reordered heads accepted"
        );
        let mut missing = response.clone();
        missing.heads.pop();
        assert!(
            missing.validate_request(&request).is_err(),
            "missing head accepted"
        );
        let mut wire = request.encode().unwrap();
        wire[53..69].copy_from_slice(&[0x44; 16]);
        assert!(
            StreamHeadsRequest::decode(&wire).is_err(),
            "duplicate writer accepted"
        );
        let mut wire = response.encode().unwrap();
        wire[29..45].copy_from_slice(&[0x44; 16]);
        assert!(
            StreamHeadsResponse::decode(&wire).is_err(),
            "duplicate writer accepted"
        );
        for n in [1, 64] {
            let request = StreamHeadsRequest {
                module_tag: [1; 32],
                writers: (0..n).map(|i| [i; 16]).collect(),
            };
            assert_eq!(
                StreamHeadsRequest::decode(&request.encode().unwrap()).unwrap(),
                request
            );
            let response = StreamHeadsResponse {
                heads: request
                    .writers
                    .iter()
                    .map(|&writer| StreamHead { writer, head: 0 })
                    .collect(),
            };
            assert_eq!(
                StreamHeadsResponse::decode(&response.encode().unwrap()).unwrap(),
                response
            );
            response.validate_request(&request).unwrap();
        }
    }

    #[test]
    fn pages_are_bounded_ordered_windows_but_keep_opaque_bad_rows() {
        let page = StreamPage {
            head: 10,
            entries: vec![
                StreamPageEntry {
                    seq: 2,
                    wire: vec![0xff],
                },
                StreamPageEntry {
                    seq: 4,
                    wire: vec![],
                },
            ],
        };
        assert_eq!(StreamPage::decode(&page.encode().unwrap()).unwrap(), page);
        page.validate_range(1, 3).unwrap();
        for (after, limit) in [(2, 3), (0, 3), (1, 1), (1, 0), (1, 257), (11, 1)] {
            assert!(
                page.validate_range(after, limit).is_err(),
                "out-of-window page accepted"
            );
        }
        for seq in [1u64, 2, 11] {
            let mut wire = page.encode().unwrap();
            wire[26..34].copy_from_slice(&seq.to_le_bytes());
            assert!(
                StreamPage::decode(&wire).is_err(),
                "unordered or past-head row accepted"
            );
        }
    }

    #[test]
    fn entry_and_envelope_caps_are_enforced() {
        assert!(seal_stream(header(), &[], &BMK, &signer()).is_err());
        let maximum = seal_stream(header(), &vec![0; STREAM_ENTRY_CAP], &BMK, &signer()).unwrap();
        assert_eq!(maximum.encode().len(), STREAM_ENVELOPE_CAP);
        assert!(StreamEnvelope::decode(&maximum.encode()).is_ok());
        assert!(
            seal_stream(header(), &vec![0; STREAM_ENTRY_CAP + 1], &BMK, &signer()).is_err(),
            "oversized plaintext accepted"
        );
        let mut over = maximum;
        over.ciphertext.push(0);
        assert!(
            StreamEnvelope::decode(&over.encode()).is_err(),
            "oversized envelope accepted"
        );
        let mut wire = envelope().encode();
        wire[206..210].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(StreamEnvelope::decode(&wire).is_err());
        let mut wrong_family = envelope().encode();
        wrong_family[177] = 1;
        assert!(
            StreamEnvelope::decode(&wrong_family).is_err(),
            "unknown key family accepted"
        );
        let mut short = envelope();
        short.ciphertext = vec![0; 16];
        assert!(
            StreamEnvelope::decode(&short.encode()).is_err(),
            "empty entry ciphertext accepted"
        );
        assert!(seal_stream(header(), BODY, &BMK, &SigningKey::from_bytes(&[0; 32])).is_err());
    }

    #[test]
    fn batch_caps_and_body_cap_match_the_maximal_codec() {
        let wire = seal_stream(header(), &vec![0; 4096], &BMK, &signer())
            .unwrap()
            .encode();
        let mut maximum = append();
        maximum.entries = vec![wire; 256];
        let encoded = maximum.encode().unwrap();
        assert_eq!(encoded.len(), STREAM_APPEND_BODY_CAP);
        const { assert!(STREAM_APPEND_BODY_CAP <= 1_310_720) };
        assert_eq!(StreamAppendRequest::decode(&encoded).unwrap(), maximum);
        let mut too_many = encoded.clone();
        too_many[82..86].copy_from_slice(&257u32.to_le_bytes());
        assert!(StreamAppendRequest::decode(&too_many).is_err());
        let mut oversized = encoded;
        oversized[86..90].copy_from_slice(&((STREAM_ENVELOPE_CAP + 1) as u32).to_le_bytes());
        assert!(StreamAppendRequest::decode(&oversized).is_err());
        // Removing the 40-byte record fence keeps this request below the HTTP
        // body cap even when its envelope batch exceeds the wire limit by one byte.
        maximum.fence = None;
        let mut oversized = maximum.encode().unwrap();
        let len = maximum.entries[0].len();
        oversized[46..50].copy_from_slice(&((len + 1) as u32).to_le_bytes());
        oversized.insert(50 + len, 0);
        assert!(
            StreamAppendRequest::decode(&oversized).is_err(),
            "oversized cumulative batch accepted"
        );
        maximum.entries.push(vec![]);
        assert!(maximum.encode().is_err());
    }

    #[test]
    fn page_wire_byte_cap_is_enforced() {
        let full_count = StreamPage {
            head: 256,
            entries: (1..=256)
                .map(|seq| StreamPageEntry { seq, wire: vec![0] })
                .collect(),
        };
        assert_eq!(
            StreamPage::decode(&full_count.encode().unwrap()).unwrap(),
            full_count
        );
        let page = StreamPage {
            head: 16,
            entries: (1..=16)
                .map(|seq| StreamPageEntry {
                    seq,
                    wire: vec![0; 65536],
                })
                .collect(),
        };
        let mut wire = page.encode().unwrap();
        assert!(StreamPage::decode(&wire).is_ok());
        wire[21..25].copy_from_slice(&65537u32.to_le_bytes());
        wire.insert(25 + 65536, 0);
        assert!(
            StreamPage::decode(&wire).is_err(),
            "oversized page accepted"
        );
    }
}
