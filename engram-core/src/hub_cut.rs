//! The encrypted object, manifest and wrapped key for a hub cut.

use std::collections::{HashMap, HashSet};

use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine as _,
};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hpke::{
    aead::ChaCha20Poly1305, kdf::HkdfSha256, kem::X25519HkdfSha256, Deserializable, Kem, OpModeS,
    Serializable,
};
use rand_core::{CryptoRng, OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{cut, session_index::RunningSha256, wire_hex};

pub const FRAME_WIRE_LEN: usize = 512 * 1024;
const NONCE_LEN: usize = 24;
const FRAME_OVERHEAD: usize = NONCE_LEN + 16;
pub const FRAME_PLAIN_LEN: usize = FRAME_WIRE_LEN - FRAME_OVERHEAD;

const INFO_PREFIX: &str = "ck-bus-seal/v1/engram/";
const KEY_AAD: &[u8] = b"engram-cut-key/v1";
const OBJECT_ID_DOMAIN: &[u8] = b"engram-cut-object/v1";
const ENC_LEN: usize = 32;
const HPKE_PAYLOAD_LEN: usize = ENC_LEN + 32 + 16;
const LEGACY_SEALED_KEY_LEN: usize = 80;
const MAX_SEALED_KEY_LEN: usize = 4096;
const MANIFEST_VERSION: u8 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("verify_failed")]
    VerifyFailed,
    #[error("could not seal hub cut")]
    SealFailed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CutIdentity {
    pub author_box: [u8; 16],
    pub cut_id: [u8; 16],
    pub receiver_box: [u8; 16],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjectIndex {
    Stream(usize),
    Manifest,
}

impl ObjectIndex {
    fn label(self) -> String {
        match self {
            Self::Stream(index) => index.to_string(),
            Self::Manifest => "manifest".into(),
        }
    }
}

/// The last part of an object's name on the hub: 22 characters of
/// `[A-Za-z0-9_-]`. The sender and the receiver each compute it, because both
/// have the sealed key. Every upload attempt seals its key with new randomness,
/// so no two attempts share an id.
///
/// The hash input is the domain string, the cut id (16 bytes), the sealed key
/// without its scheme byte (80 bytes), and the index label after one byte with
/// its length.
pub fn object_id(cut_id: &[u8; 16], key: &SealedKey, index: ObjectIndex) -> String {
    let KeyEnvelope::HpkeX25519(sealed) = &key.0;
    let label = index.label();
    let mut hash = Sha256::new();
    hash.update(OBJECT_ID_DOMAIN);
    hash.update(cut_id);
    hash.update(sealed);
    hash.update([u8::try_from(label.len()).expect("an index has at most 20 digits")]);
    hash.update(label);
    URL_SAFE_NO_PAD.encode(&hash.finalize()[..16])
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;

    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(&mut out, "{byte:02x}").expect("formatting into a String is infallible");
    }
    out
}

pub fn frame_aad(cut_id: &[u8; 16], index: ObjectIndex, frame: usize, last: bool) -> String {
    format!(
        "engram-cut-frame/v1|{}|{}|{frame}|{}",
        hex(cut_id),
        index.label(),
        u8::from(last)
    )
}

/// Seal one object a frame at a time so each yielded frame can be published as
/// a chunk. The same content key is used for every object of one cut only.
pub fn seal_frames<'a>(
    key: &[u8; 32],
    cut_id: &[u8; 16],
    index: ObjectIndex,
    plaintext: &'a [u8],
) -> impl Iterator<Item = Result<Vec<u8>, Error>> + 'a {
    let mut sealer = FrameSealer::new(key, cut_id, index);
    let count = plaintext.len().div_ceil(FRAME_PLAIN_LEN).max(1);
    (0..count).map(move |frame| {
        let start = frame * FRAME_PLAIN_LEN;
        let end = start + (plaintext.len() - start).min(FRAME_PLAIN_LEN);
        sealer.seal_frame(&plaintext[start..end], frame + 1 == count)
    })
}

/// Seal an object from a stream of plaintext frames without buffering it.
pub struct FrameSealer {
    cipher: XChaCha20Poly1305,
    cut_id: [u8; 16],
    index: ObjectIndex,
    state: FrameState,
}

impl FrameSealer {
    pub fn new(key: &[u8; 32], cut_id: &[u8; 16], index: ObjectIndex) -> Self {
        Self {
            cipher: XChaCha20Poly1305::new(key.into()),
            cut_id: *cut_id,
            index,
            state: FrameState::Next(0),
        }
    }

    /// Set `last` on the final frame. An empty object has one empty final
    /// frame; a nonempty object has no empty frames. An error closes the sealer.
    pub fn seal_frame(&mut self, plaintext: &[u8], last: bool) -> Result<Vec<u8>, Error> {
        let FrameState::Next(number) = std::mem::replace(&mut self.state, FrameState::Failed)
        else {
            return Err(Error::SealFailed);
        };
        if plaintext.len() > FRAME_PLAIN_LEN
            || (!last && plaintext.len() != FRAME_PLAIN_LEN)
            || (number != 0 && plaintext.is_empty())
        {
            return Err(Error::SealFailed);
        }
        let aad = frame_aad(&self.cut_id, self.index, number, last);
        let mut nonce = [0; NONCE_LEN];
        getrandom::getrandom(&mut nonce).map_err(|_| Error::SealFailed)?;
        let ciphertext = self
            .cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| Error::SealFailed)?;
        let mut wire = Vec::with_capacity(NONCE_LEN + ciphertext.len());
        wire.extend_from_slice(&nonce);
        wire.extend_from_slice(&ciphertext);
        self.state = if last {
            FrameState::Final
        } else {
            FrameState::Next(number.checked_add(1).ok_or(Error::SealFailed)?)
        };
        Ok(wire)
    }
}

/// Open an object one wire frame at a time without retaining previous frames.
///
/// Set `last` only on the frame ending at the object's reported wire length.
/// Call [`Self::finish`] at EOF. Even authenticated frame plaintext is only
/// provisional: the receiver must not commit an import until the final frame
/// has verified and the stream digest matches the manifest.
pub struct FrameOpener {
    cipher: XChaCha20Poly1305,
    cut_id: [u8; 16],
    index: ObjectIndex,
    state: FrameState,
}

enum FrameState {
    Next(usize),
    Final,
    Failed,
}

impl FrameOpener {
    pub fn new(key: &[u8; 32], cut_id: &[u8; 16], index: ObjectIndex) -> Self {
        Self {
            cipher: XChaCha20Poly1305::new(key.into()),
            cut_id: *cut_id,
            index,
            state: FrameState::Next(0),
        }
    }

    /// Open exactly one frame. Any error makes the opener unusable for the
    /// rest of the object, including an attempt to feed data after the final frame.
    pub fn open_frame(&mut self, wire: &[u8], last: bool) -> Result<Vec<u8>, Error> {
        let FrameState::Next(number) = std::mem::replace(&mut self.state, FrameState::Failed)
        else {
            return Err(Error::VerifyFailed);
        };
        if !(FRAME_OVERHEAD..=FRAME_WIRE_LEN).contains(&wire.len())
            || (!last && wire.len() != FRAME_WIRE_LEN)
        {
            return Err(Error::VerifyFailed);
        }

        let (nonce, ciphertext) = wire.split_at(NONCE_LEN);
        let aad = frame_aad(&self.cut_id, self.index, number, last);
        let plaintext = self
            .cipher
            .decrypt(
                XNonce::from_slice(nonce),
                Payload {
                    msg: ciphertext,
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| Error::VerifyFailed)?;
        self.state = if last {
            FrameState::Final
        } else {
            FrameState::Next(number.checked_add(1).ok_or(Error::VerifyFailed)?)
        };
        Ok(plaintext)
    }

    /// Refuse an empty, truncated, or failed object rather than accepting EOF
    /// without an authenticated final frame.
    pub fn finish(self) -> Result<(), Error> {
        match self.state {
            FrameState::Final => Ok(()),
            FrameState::Next(_) | FrameState::Failed => Err(Error::VerifyFailed),
        }
    }
}

/// Open a manifest or another small object before returning any plaintext.
pub fn open_frames(
    key: &[u8; 32],
    cut_id: &[u8; 16],
    index: ObjectIndex,
    wire: &[u8],
) -> Result<Vec<u8>, Error> {
    let mut opener = FrameOpener::new(key, cut_id, index);
    let frames = wire.chunks(FRAME_WIRE_LEN);
    let count = frames.len();
    let mut plaintext = Vec::new();
    for (number, frame) in frames.enumerate() {
        plaintext.extend(opener.open_frame(frame, number + 1 == count)?);
    }
    opener.finish()?;
    Ok(plaintext)
}

/// Draw a per-cut key that is wiped when dropped. It is never part of the
/// manifest or any other serialized cut metadata.
pub fn generate_content_key() -> Result<Zeroizing<[u8; 32]>, Error> {
    let mut key = Zeroizing::new([0; 32]);
    getrandom::getrandom(key.as_mut()).map_err(|_| Error::SealFailed)?;
    Ok(key)
}

fn key_info(identity: &CutIdentity) -> String {
    format!(
        "{INFO_PREFIX}{}|{}|{}",
        hex(&identity.author_box),
        hex(&identity.receiver_box),
        hex(&identity.cut_id)
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SealedKeyError {
    #[error("malformed sealed key")]
    Malformed,
    #[error("This move's key uses an encryption scheme this computer doesn't support. Update this computer to open the move.")]
    UnsupportedScheme,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum KeyEnvelope {
    HpkeX25519([u8; HPKE_PAYLOAD_LEN]),
}

impl KeyEnvelope {
    const HPKE_X25519: u8 = 0x01;

    fn scheme(&self) -> u8 {
        match self {
            Self::HpkeX25519(_) => Self::HPKE_X25519,
        }
    }
}

fn key_aad(scheme: u8) -> [u8; KEY_AAD.len() + 1] {
    let mut aad = [0; KEY_AAD.len() + 1];
    aad[..KEY_AAD.len()].copy_from_slice(KEY_AAD);
    aad[KEY_AAD.len()] = scheme;
    aad
}

/// A scheme byte followed by the scheme's payload for a 32-byte content key.
/// The vault holds the private recipient key and opens the envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedKey(KeyEnvelope);

impl SealedKey {
    pub fn from_hex(encoded: &str) -> Result<Self, SealedKeyError> {
        if encoded.len() > MAX_SEALED_KEY_LEN * 2 || !encoded.len().is_multiple_of(2) {
            return Err(SealedKeyError::Malformed);
        }
        let bytes = encoded
            .as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| {
                std::str::from_utf8(pair)
                    .ok()
                    .and_then(wire_hex::decode::<1>)
                    .map(|[byte]| byte)
                    .ok_or(SealedKeyError::Malformed)
            })
            .collect::<Result<Vec<_>, _>>()?;
        Self::from_bytes(&bytes)
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, SealedKeyError> {
        if bytes.len() > MAX_SEALED_KEY_LEN {
            return Err(SealedKeyError::Malformed);
        }
        if bytes.len() == LEGACY_SEALED_KEY_LEN {
            return Err(SealedKeyError::UnsupportedScheme);
        }
        let (&scheme, payload) = bytes.split_first().ok_or(SealedKeyError::Malformed)?;
        match scheme {
            KeyEnvelope::HPKE_X25519 => Ok(Self(KeyEnvelope::HpkeX25519(
                payload.try_into().map_err(|_| SealedKeyError::Malformed)?,
            ))),
            _ => Err(SealedKeyError::UnsupportedScheme),
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        match &self.0 {
            KeyEnvelope::HpkeX25519(payload) => [&[self.0.scheme()][..], payload].concat(),
        }
    }

    pub fn to_hex(&self) -> String {
        hex(&self.to_bytes())
    }

    pub fn credential_open_request(&self, identity: &CutIdentity) -> CredentialOpenRequest {
        match &self.0 {
            KeyEnvelope::HpkeX25519(payload) => {
                let (enc, ciphertext) = payload.split_at(ENC_LEN);
                CredentialOpenRequest {
                    credential_id: "kem:bus-seal:1",
                    enc_b64: STANDARD.encode(enc),
                    ciphertext_b64: STANDARD.encode(ciphertext),
                    info_b64: STANDARD.encode(key_info(identity)),
                    aad_b64: STANDARD.encode(key_aad(self.0.scheme())),
                }
            }
        }
    }
}

#[derive(Debug, Serialize)]
pub struct CredentialOpenRequest {
    pub credential_id: &'static str,
    pub enc_b64: String,
    pub ciphertext_b64: String,
    pub info_b64: String,
    pub aad_b64: String,
}

pub fn seal_key(
    key: &[u8; 32],
    identity: &CutIdentity,
    recipient: &[u8; 32],
) -> Result<SealedKey, Error> {
    seal_key_with_rng(key, identity, recipient, &mut OsRng)
}

fn seal_key_with_rng(
    key: &[u8; 32],
    identity: &CutIdentity,
    recipient: &[u8; 32],
    rng: &mut (impl CryptoRng + RngCore),
) -> Result<SealedKey, Error> {
    let (enc, ciphertext) = base_seal(
        recipient,
        key_info(identity).as_bytes(),
        &key_aad(KeyEnvelope::HPKE_X25519),
        key,
        rng,
    )?;
    let mut payload = [0; HPKE_PAYLOAD_LEN];
    payload[..ENC_LEN].copy_from_slice(&enc);
    payload[ENC_LEN..].copy_from_slice(&ciphertext);
    Ok(SealedKey(KeyEnvelope::HpkeX25519(payload)))
}

fn base_seal(
    recipient: &[u8; 32],
    info: &[u8],
    aad: &[u8],
    plaintext: &[u8],
    rng: &mut (impl CryptoRng + RngCore),
) -> Result<([u8; ENC_LEN], Vec<u8>), Error> {
    let recipient = <X25519HkdfSha256 as Kem>::PublicKey::from_bytes(recipient)
        .map_err(|_| Error::SealFailed)?;
    let (enc, mut sender) =
        hpke::setup_sender::<ChaCha20Poly1305, HkdfSha256, X25519HkdfSha256, _>(
            &OpModeS::Base,
            &recipient,
            info,
            rng,
        )
        .map_err(|_| Error::SealFailed)?;
    let ciphertext = sender.seal(plaintext, aad).map_err(|_| Error::SealFailed)?;
    Ok((enc.to_bytes().into(), ciphertext))
}

/// Field order is the pinned compact JSON format. The hash covers these
/// plaintext bytes, not a parsed value or the encrypted frames.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    #[serde(with = "wire_hex")]
    author_box: [u8; 16],
    #[serde(with = "wire_hex")]
    cut_id: [u8; 16],
    pub items: Vec<ManifestItem>,
    #[serde(with = "wire_hex")]
    receiver_box: [u8; 16],
    v: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ManifestItem {
    #[serde(with = "wire_hex")]
    pub digest: [u8; 32],
    pub end_offset: u64,
    pub floor: u64,
    pub index: usize,
    pub midstate: Midstate,
    pub plain_length: u64,
    /// Each pair is (original sequence number, end offset).
    pub records: Vec<(u64, u64)>,
    pub seq_head: u64,
    #[serde(with = "wire_hex")]
    pub session_ref: [u8; 16],
    pub stream: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Midstate {
    #[serde(with = "wire_hex")]
    pub chaining: [u8; 32],
    #[serde(with = "tail_hex")]
    pub tail: Vec<u8>,
}

mod tail_hex {
    use serde::{de, Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&super::hex(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(deserializer)?;
        if text.len() >= 2 * crate::session_index::BLOCK_LEN || !text.len().is_multiple_of(2) {
            return Err(de::Error::custom("invalid SHA-256 tail length"));
        }
        text.as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| {
                std::str::from_utf8(pair)
                    .ok()
                    .and_then(crate::wire_hex::decode::<1>)
                    .map(|[byte]| byte)
                    .ok_or_else(|| de::Error::custom("invalid lowercase hex SHA-256 tail"))
            })
            .collect()
    }
}

impl ManifestItem {
    /// Resume the stream's SHA-256 at the authenticated floor.
    pub fn running_at_floor(&self) -> Result<RunningSha256, Error> {
        if self.floor == 0 && self.midstate.chaining != RunningSha256::new().chaining_value() {
            return Err(Error::VerifyFailed);
        }
        RunningSha256::from_parts(self.midstate.chaining, &self.midstate.tail, self.floor)
            .ok_or(Error::VerifyFailed)
    }
}

impl Manifest {
    pub fn new(identity: CutIdentity, items: Vec<ManifestItem>) -> Self {
        Self {
            author_box: identity.author_box,
            cut_id: identity.cut_id,
            items,
            receiver_box: identity.receiver_box,
            v: MANIFEST_VERSION,
        }
    }

    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        validate_manifest_items(&self.items)?;
        serde_json::to_vec(self).map_err(|_| Error::VerifyFailed)
    }

    /// Estimate JetStream storage for the encoded manifest and every stream object.
    pub fn estimated_store_bytes(&self, manifest_len: u64) -> u64 {
        fn object_bytes(plain: u64) -> u64 {
            // JetStream counts the chunk subject and message bookkeeping as well
            // as its encrypted payload. One description message follows per
            // object. Leave room for both in the stream's byte cap.
            const MESSAGE_ALLOWANCE: u64 = 128;
            const METADATA_ALLOWANCE: u64 = 1024;
            let frames = plain.div_ceil(FRAME_PLAIN_LEN as u64).max(1);
            plain
                .saturating_add(frames.saturating_mul(FRAME_OVERHEAD as u64 + MESSAGE_ALLOWANCE))
                .saturating_add(METADATA_ALLOWANCE)
        }

        self.items
            .iter()
            .fold(object_bytes(manifest_len), |sum, item| {
                sum.saturating_add(object_bytes(item.plain_length))
            })
    }

    /// Check the plaintext against the expected hash before interpreting any
    /// manifest field. The caller takes that hash from the signed move message,
    /// which is what makes the manifest tamper-evident.
    pub fn decode(
        plaintext: &[u8],
        identity: &CutIdentity,
        expected_sha256: &[u8; 32],
    ) -> Result<Self, Error> {
        let sha256: [u8; 32] = Sha256::digest(plaintext).into();
        if &sha256 != expected_sha256 {
            return Err(Error::VerifyFailed);
        }
        let manifest: Self = serde_json::from_slice(plaintext).map_err(|_| Error::VerifyFailed)?;
        if manifest.v != MANIFEST_VERSION
            || manifest.author_box != identity.author_box
            || manifest.cut_id != identity.cut_id
            || manifest.receiver_box != identity.receiver_box
            || manifest.encode()? != plaintext
        {
            return Err(Error::VerifyFailed);
        }
        Ok(manifest)
    }

    pub fn open(
        wire: &[u8],
        key: &[u8; 32],
        identity: &CutIdentity,
        expected_sha256: &[u8; 32],
    ) -> Result<Self, Error> {
        let plaintext = open_frames(key, &identity.cut_id, ObjectIndex::Manifest, wire)?;
        Self::decode(&plaintext, identity, expected_sha256)
    }
}

pub(crate) fn validate_manifest_items(items: &[ManifestItem]) -> Result<(), Error> {
    if items.len() > cut::MAX_ITEMS {
        return Err(Error::VerifyFailed);
    }
    let mut streams = HashSet::new();
    let mut seq_heads = HashMap::new();
    let mut sequences = HashSet::new();
    for (index, item) in items.iter().enumerate() {
        if item.index != index
            || !valid_stream(&item.stream)
            || !streams.insert((item.session_ref, item.stream.as_str()))
            || item.floor > item.end_offset
            || item.end_offset > i64::MAX as u64
            || item.plain_length != item.end_offset - item.floor
            // The receiver must be able to allocate the next sequence.
            || item.seq_head >= i64::MAX as u64
            || seq_heads
                .insert(item.session_ref, item.seq_head)
                .is_some_and(|head| head != item.seq_head)
        {
            return Err(Error::VerifyFailed);
        }
        item.running_at_floor()?;
        let mut prev_seq = 0;
        let mut prev_end = item.floor;
        for &(seq, end) in &item.records {
            if seq <= prev_seq
                || seq > item.seq_head
                || end <= prev_end
                || end > item.end_offset
                || !sequences.insert((item.session_ref, seq))
            {
                return Err(Error::VerifyFailed);
            }
            prev_seq = seq;
            prev_end = end;
        }
        if prev_end != item.end_offset {
            return Err(Error::VerifyFailed);
        }
    }
    Ok(())
}

fn valid_stream(stream: &str) -> bool {
    stream.len() <= cut::STREAM_FIELD_LEN
        && stream.strip_prefix("reserved:").is_some_and(|module| {
            !module.is_empty()
                && module
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        })
}

#[cfg(test)]
mod tests;
