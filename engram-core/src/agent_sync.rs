//! Shared identity-log, typed-claim and cut-manifest wire format. The Worker can verify and
//! store envelopes without receiving plaintext. Membership and freshness are
//! policy checks performed by callers against their verified control chain.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

/// Limits count decoded bytes, except for the explicitly raw HTTP body limit.
pub mod limits {
    pub const ENTRY_DATA_CAP: usize = 256 * 1024;
    pub const CUT_CAP: usize = 16 * 1024;
    pub const REASON_CAP: usize = 1024;
    pub const ID_LEN: usize = 16;
    pub const PAGE_ENTRIES_CAP: usize = 128;
    pub const PAGE_DATA_CAP: usize = 1024 * 1024;
    pub const AEAD_TAG_LEN: usize = 16;
    pub const NONCE_LEN: usize = 24;
    pub const SIGNATURE_LEN: usize = 64;
    // Plaintexts use u32 lengths; the log additionally has a one-byte kind.
    pub const LOG_PLAINTEXT_OVERHEAD: usize = 1 + 4;
    pub const CLAIM_PLAINTEXT_OVERHEAD: usize = 4 + 4;
    pub const LOG_CIPHERTEXT_CAP: usize = ENTRY_DATA_CAP + LOG_PLAINTEXT_OVERHEAD + AEAD_TAG_LEN;
    pub const CLAIM_CIPHERTEXT_CAP: usize =
        CUT_CAP + REASON_CAP + CLAIM_PLAINTEXT_OVERHEAD + AEAD_TAG_LEN;
    // Version, account, record identity, signer, control hash/seq, key family/epoch, nonce.
    pub const LOG_HEADER_LEN: usize = 1 + 16 + 16 + 8 + 32 + 32 + 8 + 1 + 4 + 24;
    pub const CLAIM_HEADER_LEN: usize = 1 + 16 + 32 + 1 + 8 + 16 + 32 + 32 + 8 + 1 + 4 + 24;
    pub const CIPHERTEXT_LENGTH_LEN: usize = 4;
    // The mutation frame carries a request id and stable digest before the envelope.
    pub const REQUEST_OVERHEAD: usize = ID_LEN + 32;
    pub const LOG_BODY_CAP: usize = REQUEST_OVERHEAD
        + LOG_HEADER_LEN
        + CIPHERTEXT_LENGTH_LEN
        + LOG_CIPHERTEXT_CAP
        + SIGNATURE_LEN;
    pub const CLAIM_BODY_CAP: usize = REQUEST_OVERHEAD
        + CLAIM_HEADER_LEN
        + CIPHERTEXT_LENGTH_LEN
        + CLAIM_CIPHERTEXT_CAP
        + SIGNATURE_LEN;
    pub const WORKER_BODY_CAP: usize = LOG_BODY_CAP;

    // A cut manifest's plaintext is the sealing device's roster pseudonym and
    // the canonical item encoding, at most `cut::MAX_ITEMS` items.
    pub const CUT_AUTHOR_LEN: usize = 16;
    pub const CUT_MANIFEST_PLAINTEXT_CAP: usize =
        CUT_AUTHOR_LEN + crate::cut::MAX_ITEMS * crate::cut::ITEM_LEN;
    pub const CUT_MANIFEST_CIPHERTEXT_CAP: usize = CUT_MANIFEST_PLAINTEXT_CAP + AEAD_TAG_LEN;
    // Version, account, cut id, kind, signer, control hash/seq, key family/epoch, nonce.
    pub const CUT_HEADER_LEN: usize = 1 + 16 + 16 + 1 + 32 + 32 + 8 + 1 + 4 + 24;
    // The cut request carries the canonical item digest before the envelope.
    pub const CUT_REQUEST_OVERHEAD: usize = 32;
    /// Content-length limit for the cut manifest route: the sealed request of
    /// a manifest naming the maximum number of items.
    pub const CUT_MANIFEST_BODY_CAP: usize = CUT_REQUEST_OVERHEAD
        + CUT_HEADER_LEN
        + CIPHERTEXT_LENGTH_LEN
        + CUT_MANIFEST_CIPHERTEXT_CAP
        + SIGNATURE_LEN;
}

pub const LOG_DOMAIN: &[u8] = b"engram/identity-log/v1";
pub const CLAIM_DOMAIN: &[u8] = b"engram/agent-claim/v1";
pub const CUT_DOMAIN: &[u8] = b"engram/cut-manifest/v1";
pub const ENVELOPE_VERSION: u8 = 1;
// Separate HKDF labels prevent encryption and keyed hashes from sharing a key.
// Signature and associated-data prefixes identify record types, not key purposes.
const LOG_SEAL_KEY_INFO: &[u8] = b"engram/identity-log/v1/seal";
const CLAIM_SEAL_KEY_INFO: &[u8] = b"engram/agent-claim/v1/seal";
const CUT_SEAL_KEY_INFO: &[u8] = b"engram/cut-manifest/v1/seal";
const CLAIM_ROW_KEY_INFO: &[u8] = b"engram/agent-claim/v1/row-key";
const REQUEST_DIGEST_KEY_INFO: &[u8] = b"engram/agent-sync/v1/request-digest";

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("invalid canonical encoding")]
    InvalidEncoding,
    #[error("invalid typed subject")]
    InvalidSubject,
    #[error("too_large: {field} (cap {cap})")]
    TooLarge { field: &'static str, cap: usize },
    #[error("verify_failed")]
    VerifyFailed,
    #[error("key_unavailable")]
    KeyUnavailable,
    #[error("decrypt_failed")]
    DecryptFailed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeyId {
    pub epoch: u32,
}
impl KeyId {
    /// The closed v1 key family. A future family requires a new decoder branch.
    pub const FAMILY: u8 = 0; // backup master key (bmk)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum EntryKind {
    Change = 0,
    Snapshot = 1,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ClaimKind {
    Move = 0,
    Force = 1,
}

/// What a cut envelope records: the sealed manifest, or the abort receipt
/// that keeps any later manifest for the same cut from being stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CutKind {
    Manifest = 0,
    Abort = 1,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub kind: EntryKind,
    pub data: Vec<u8>,
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimPayload {
    pub cut: Vec<u8>,
    pub reason: Option<String>,
}

/// The row hash includes the `agent:` or `role:` prefix so equal names of
/// different subject types address different rows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subject(String);
impl Subject {
    pub fn parse(value: &str) -> Result<Self, Error> {
        if value
            .strip_prefix("agent:")
            .or_else(|| value.strip_prefix("role:"))
            .is_some_and(|id| !id.is_empty())
        {
            Ok(Self(value.to_owned()))
        } else {
            Err(Error::InvalidSubject)
        }
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommonHeader {
    pub envelope_version: u8,
    pub account_id: [u8; 16],
    pub signer: [u8; 32],
    pub control_head: [u8; 32],
    pub control_seq: u64,
    pub key_id: KeyId,
    /// Call `fresh_nonce` for every seal, including a retry of the same request id.
    pub nonce: [u8; 24],
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Header {
    Log {
        common: CommonHeader,
        entry_id: [u8; 16],
        position: u64,
    },
    Claim {
        common: CommonHeader,
        row_key: [u8; 32],
        kind: ClaimKind,
        epoch: u64,
        holder: [u8; 16],
    },
    /// A cut manifest or abort receipt, stored under `cut_id`.
    Cut {
        common: CommonHeader,
        cut_id: [u8; 16],
        kind: CutKind,
    },
}
impl Header {
    pub fn common(&self) -> &CommonHeader {
        match self {
            Self::Log { common, .. } | Self::Claim { common, .. } | Self::Cut { common, .. } => {
                common
            }
        }
    }
    pub fn domain(&self) -> &'static [u8] {
        match self {
            Self::Log { .. } => LOG_DOMAIN,
            Self::Claim { .. } => CLAIM_DOMAIN,
            Self::Cut { .. } => CUT_DOMAIN,
        }
    }
    fn seal_key_info(&self) -> &'static [u8] {
        match self {
            Self::Log { .. } => LOG_SEAL_KEY_INFO,
            Self::Claim { .. } => CLAIM_SEAL_KEY_INFO,
            Self::Cut { .. } => CUT_SEAL_KEY_INFO,
        }
    }
    pub fn ciphertext_cap(&self) -> usize {
        match self {
            Self::Log { .. } => limits::LOG_CIPHERTEXT_CAP,
            Self::Claim { .. } => limits::CLAIM_CIPHERTEXT_CAP,
            Self::Cut { .. } => limits::CUT_MANIFEST_CIPHERTEXT_CAP,
        }
    }
    /// Fixed-order little-endian header; the domain is prepended for both AEAD and signatures.
    pub fn associated_data(&self) -> Vec<u8> {
        let c = self.common();
        let mut out = self.domain().to_vec();
        out.push(c.envelope_version);
        out.extend_from_slice(&c.account_id);
        match self {
            Self::Log {
                entry_id, position, ..
            } => {
                out.extend_from_slice(entry_id);
                out.extend_from_slice(&position.to_le_bytes());
            }
            Self::Claim {
                row_key,
                kind,
                epoch,
                holder,
                ..
            } => {
                out.extend_from_slice(row_key);
                out.push(*kind as u8);
                out.extend_from_slice(&epoch.to_le_bytes());
                out.extend_from_slice(holder);
            }
            Self::Cut { cut_id, kind, .. } => {
                out.extend_from_slice(cut_id);
                out.push(*kind as u8);
            }
        }
        out.extend_from_slice(&c.signer);
        out.extend_from_slice(&c.control_head);
        out.extend_from_slice(&c.control_seq.to_le_bytes());
        out.push(KeyId::FAMILY);
        out.extend_from_slice(&c.key_id.epoch.to_le_bytes());
        out.extend_from_slice(&c.nonce);
        out
    }
    fn validate(&self) -> Result<(), Error> {
        if self.common().envelope_version != ENVELOPE_VERSION {
            return Err(Error::VerifyFailed);
        }
        if matches!(
            self,
            Self::Log { position: 0, .. } | Self::Claim { epoch: 0, .. }
        ) {
            return Err(Error::VerifyFailed);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Envelope {
    pub header: Header,
    pub ciphertext: Vec<u8>,
    pub signature: [u8; 64],
}
impl Envelope {
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut out = self.header.associated_data();
        put_bytes(&mut out, &self.ciphertext);
        out
    }
    /// Wire bytes omit the route-specific domain label but retain every signed field.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.signing_bytes()[self.header.domain().len()..].to_vec();
        out.extend_from_slice(&self.signature);
        out
    }
    pub fn decode_log(wire: &[u8]) -> Result<Self, Error> {
        Self::decode(wire, false)
    }
    pub fn decode_claim(wire: &[u8]) -> Result<Self, Error> {
        Self::decode(wire, true)
    }
    pub fn decode_cut(wire: &[u8]) -> Result<Self, Error> {
        Self::decode_as(wire, WireKind::Cut)
    }
    fn decode(wire: &[u8], claim: bool) -> Result<Self, Error> {
        Self::decode_as(
            wire,
            if claim {
                WireKind::Claim
            } else {
                WireKind::Log
            },
        )
    }
    fn decode_as(wire: &[u8], kind: WireKind) -> Result<Self, Error> {
        enum Fields {
            Log([u8; 16], u64),
            Claim([u8; 32], ClaimKind, u64, [u8; 16]),
            Cut([u8; 16], CutKind),
        }
        let mut r = Reader(wire);
        let envelope_version = r.byte()?;
        let account_id = r.array()?;
        let fields = match kind {
            WireKind::Log => Fields::Log(r.array()?, r.u64()?),
            WireKind::Claim => {
                Fields::Claim(r.array()?, claim_kind(r.byte()?)?, r.u64()?, r.array()?)
            }
            WireKind::Cut => Fields::Cut(r.array()?, cut_kind(r.byte()?)?),
        };
        let signer = r.array()?;
        let control_head = r.array()?;
        let control_seq = r.u64()?;
        if r.byte()? != KeyId::FAMILY {
            return Err(Error::KeyUnavailable);
        }
        let key_id = KeyId { epoch: r.u32()? };
        let nonce = r.array()?;
        let common = CommonHeader {
            envelope_version,
            account_id,
            signer,
            control_head,
            control_seq,
            key_id,
            nonce,
        };
        let header = match fields {
            Fields::Claim(row_key, kind, epoch, holder) => Header::Claim {
                common,
                row_key,
                kind,
                epoch,
                holder,
            },
            Fields::Log(entry_id, position) => Header::Log {
                common,
                entry_id,
                position,
            },
            Fields::Cut(cut_id, kind) => Header::Cut {
                common,
                cut_id,
                kind,
            },
        };
        header.validate()?;
        let ciphertext = r.bytes(header.ciphertext_cap(), "ciphertext")?.to_vec();
        let signature = r.array()?;
        r.end()?;
        Ok(Self {
            header,
            ciphertext,
            signature,
        })
    }
    /// Cryptographic verification only; callers also check roster, account, head and row binding.
    pub fn verify_signature(&self) -> Result<(), Error> {
        self.header.validate()?;
        cap(
            self.ciphertext.len(),
            self.header.ciphertext_cap(),
            "ciphertext",
        )?;
        let key = VerifyingKey::from_bytes(&self.header.common().signer)
            .map_err(|_| Error::VerifyFailed)?;
        key.verify_strict(
            &self.signing_bytes(),
            &Signature::from_bytes(&self.signature),
        )
        .map_err(|_| Error::VerifyFailed)
    }
    fn seal(
        header: Header,
        plaintext: &[u8],
        bmk: &[u8; 32],
        signer: &SigningKey,
    ) -> Result<Self, Error> {
        header.validate()?;
        if header.common().signer != signer.verifying_key().to_bytes() {
            return Err(Error::VerifyFailed);
        }
        let key = derive(bmk, header.seal_key_info());
        let ciphertext = XChaCha20Poly1305::new_from_slice(key.as_ref())
            .expect("32-byte key")
            .encrypt(
                XNonce::from_slice(&header.common().nonce),
                Payload {
                    msg: plaintext,
                    aad: &header.associated_data(),
                },
            )
            .map_err(|_| Error::DecryptFailed)?;
        cap(ciphertext.len(), header.ciphertext_cap(), "ciphertext")?;
        let mut envelope = Self {
            header,
            ciphertext,
            signature: [0; 64],
        };
        envelope.signature = signer.sign(&envelope.signing_bytes()).to_bytes();
        Ok(envelope)
    }
    fn open(
        &self,
        key_for_epoch: impl FnOnce(u32) -> Option<[u8; 32]>,
    ) -> Result<Zeroizing<Vec<u8>>, Error> {
        self.verify_signature()?;
        let bmk = Zeroizing::new(
            key_for_epoch(self.header.common().key_id.epoch).ok_or(Error::KeyUnavailable)?,
        );
        let key = derive(&bmk, self.header.seal_key_info());
        XChaCha20Poly1305::new_from_slice(key.as_ref())
            .expect("32-byte key")
            .decrypt(
                XNonce::from_slice(&self.header.common().nonce),
                Payload {
                    msg: &self.ciphertext,
                    aad: &self.header.associated_data(),
                },
            )
            .map(Zeroizing::new)
            .map_err(|_| Error::DecryptFailed)
    }
}

#[derive(Clone, Copy)]
enum WireKind {
    Log,
    Claim,
    Cut,
}

/// Generate a fresh nonce for each sealing attempt, including retries.
pub fn fresh_nonce() -> Result<[u8; 24], getrandom::Error> {
    let mut nonce = [0; 24];
    getrandom::getrandom(&mut nonce)?;
    Ok(nonce)
}
pub fn seal_log(
    header: Header,
    entry: &Entry,
    bmk: &[u8; 32],
    signer: &SigningKey,
) -> Result<Envelope, Error> {
    if !matches!(header, Header::Log { .. }) {
        return Err(Error::InvalidEncoding);
    }
    let mut plaintext = Zeroizing::new(Vec::new());
    cap(entry.data.len(), limits::ENTRY_DATA_CAP, "entry.data")?;
    plaintext.push(entry.kind as u8);
    put_bytes(&mut plaintext, &entry.data);
    Envelope::seal(header, &plaintext, bmk, signer)
}
pub fn open_log(
    envelope: &Envelope,
    key_for_epoch: impl FnOnce(u32) -> Option<[u8; 32]>,
) -> Result<Entry, Error> {
    if !matches!(envelope.header, Header::Log { .. }) {
        return Err(Error::VerifyFailed);
    }
    let plaintext = envelope.open(key_for_epoch)?;
    let mut r = Reader(&plaintext);
    let kind = entry_kind(r.byte()?)?;
    let data = r.bytes(limits::ENTRY_DATA_CAP, "entry.data")?.to_vec();
    r.end()?;
    Ok(Entry { kind, data })
}
pub fn seal_claim(
    header: Header,
    payload: &ClaimPayload,
    bmk: &[u8; 32],
    signer: &SigningKey,
) -> Result<Envelope, Error> {
    let Header::Claim { kind, .. } = &header else {
        return Err(Error::InvalidEncoding);
    };
    validate_payload(*kind, payload)?;
    let mut plaintext = Zeroizing::new(Vec::new());
    put_bytes(&mut plaintext, &payload.cut);
    put_bytes(
        &mut plaintext,
        payload.reason.as_deref().unwrap_or("").as_bytes(),
    );
    Envelope::seal(header, &plaintext, bmk, signer)
}
pub fn open_claim(
    envelope: &Envelope,
    key_for_epoch: impl FnOnce(u32) -> Option<[u8; 32]>,
) -> Result<ClaimPayload, Error> {
    let Header::Claim { kind, .. } = &envelope.header else {
        return Err(Error::VerifyFailed);
    };
    let plaintext = envelope.open(key_for_epoch)?;
    let mut r = Reader(&plaintext);
    let cut = r.bytes(limits::CUT_CAP, "cut")?.to_vec();
    let reason = std::str::from_utf8(r.bytes(limits::REASON_CAP, "reason")?)
        .map_err(|_| Error::InvalidEncoding)?;
    if *kind == ClaimKind::Move && !reason.is_empty() {
        return Err(Error::InvalidEncoding);
    }
    let payload = ClaimPayload {
        cut,
        reason: (*kind == ClaimKind::Force).then(|| reason.to_owned()),
    };
    r.end()?;
    validate_payload(*kind, &payload)?;
    Ok(payload)
}
fn validate_payload(kind: ClaimKind, payload: &ClaimPayload) -> Result<(), Error> {
    cap(payload.cut.len(), limits::CUT_CAP, "cut")?;
    cap(
        payload.reason.as_deref().unwrap_or("").len(),
        limits::REASON_CAP,
        "reason",
    )?;
    if (kind == ClaimKind::Force) != payload.reason.is_some() {
        return Err(Error::InvalidEncoding);
    }
    Ok(())
}

/// The plaintext of a cut envelope. A manifest names 1..=`cut::MAX_ITEMS`
/// items; an abort receipt names none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CutBody {
    /// Roster pseudonym of the device that sealed the cut.
    pub author: [u8; 16],
    pub items: Vec<crate::cut::CutItem>,
}

fn check_cut_items(kind: CutKind, count: usize) -> Result<(), Error> {
    match kind {
        CutKind::Manifest if count == 0 => Err(Error::InvalidEncoding),
        CutKind::Abort if count != 0 => Err(Error::InvalidEncoding),
        _ => Ok(()),
    }
}

fn cut_item_error(error: crate::cut::CutItemError) -> Error {
    match error {
        crate::cut::CutItemError::TooLarge => Error::TooLarge {
            field: "cut.items",
            cap: crate::cut::MAX_ITEMS,
        },
        _ => Error::InvalidEncoding,
    }
}

pub fn seal_cut(
    header: Header,
    body: &CutBody,
    bmk: &[u8; 32],
    signer: &SigningKey,
) -> Result<Envelope, Error> {
    let Header::Cut { kind, .. } = &header else {
        return Err(Error::InvalidEncoding);
    };
    check_cut_items(*kind, body.items.len())?;
    let items = crate::cut::encode_items(&body.items).map_err(cut_item_error)?;
    let mut plaintext = Zeroizing::new(body.author.to_vec());
    plaintext.extend_from_slice(&items);
    Envelope::seal(header, &plaintext, bmk, signer)
}

/// Open a cut envelope fetched for `requested_cut_id`. An envelope whose
/// authenticated cut id is another cut's is refused `VerifyFailed`, so a valid
/// manifest served for a different cut never reads back. Callers still check
/// the signer against the roster at the envelope's control head.
pub fn open_cut(
    envelope: &Envelope,
    requested_cut_id: &[u8; 16],
    key_for_epoch: impl FnOnce(u32) -> Option<[u8; 32]>,
) -> Result<CutBody, Error> {
    let Header::Cut { cut_id, kind, .. } = &envelope.header else {
        return Err(Error::VerifyFailed);
    };
    if cut_id != requested_cut_id {
        return Err(Error::VerifyFailed);
    }
    let plaintext = envelope.open(key_for_epoch)?;
    let (author, items) = plaintext
        .split_first_chunk::<{ limits::CUT_AUTHOR_LEN }>()
        .ok_or(Error::InvalidEncoding)?;
    let items = crate::cut::decode_items(items).map_err(cut_item_error)?;
    check_cut_items(*kind, items.len())?;
    Ok(CutBody {
        author: *author,
        items,
    })
}

/// Binary body of a cut manifest or abort write. `digest` is the canonical
/// item digest (`cut::items_digest`) for a manifest and all zero for an
/// abort, so the worker can name a stored receipt without decrypting it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CutRequest {
    pub digest: [u8; 32],
    pub envelope: Envelope,
}
impl CutRequest {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.digest.to_vec();
        out.extend_from_slice(&self.envelope.encode());
        out
    }
    /// The content-length cap is checked before any parsing.
    pub fn decode(wire: &[u8]) -> Result<Self, Error> {
        cap(wire.len(), limits::CUT_MANIFEST_BODY_CAP, "body")?;
        let mut r = Reader(wire);
        let digest = r.array()?;
        let envelope = Envelope::decode_cut(r.0)?;
        Ok(Self { digest, envelope })
    }
}

/// Stable keys must be constructed from epoch zero, never from the current write key.
pub struct StableKeys {
    claim: Zeroizing<[u8; 32]>,
    digest: Zeroizing<[u8; 32]>,
}
impl StableKeys {
    pub fn from_epoch_zero(epoch_zero: Option<&[u8; 32]>) -> Result<Self, Error> {
        let bmk = epoch_zero.ok_or(Error::KeyUnavailable)?;
        Ok(Self {
            claim: derive(bmk, CLAIM_ROW_KEY_INFO),
            digest: derive(bmk, REQUEST_DIGEST_KEY_INFO),
        })
    }
    pub fn row_key(&self, subject: &Subject) -> [u8; 32] {
        *blake3::keyed_hash(&self.claim, subject.as_str().as_bytes()).as_bytes()
    }
    pub fn request_digest(&self, request: &DigestRequest<'_>) -> Result<[u8; 32], Error> {
        let mut out = Zeroizing::new(Vec::new());
        match request {
            DigestRequest::Append {
                id,
                signer,
                expected_head,
                entry,
            } => {
                cap(entry.data.len(), limits::ENTRY_DATA_CAP, "entry.data")?;
                out.push(0);
                out.extend_from_slice(*id);
                out.extend_from_slice(*signer);
                out.extend_from_slice(&expected_head.to_le_bytes());
                out.push(entry.kind as u8);
                put_bytes(&mut out, &entry.data);
            }
            DigestRequest::Claim {
                id,
                signer,
                expected_epoch,
                row_key,
                holder,
                kind,
                payload,
            } => {
                validate_payload(*kind, payload)?;
                out.push(match kind {
                    ClaimKind::Move => 1,
                    ClaimKind::Force => 2,
                });
                out.extend_from_slice(*id);
                out.extend_from_slice(*signer);
                out.extend_from_slice(&expected_epoch.to_le_bytes());
                out.extend_from_slice(*row_key);
                out.extend_from_slice(*holder);
                put_bytes(&mut out, payload.reason.as_deref().unwrap_or("").as_bytes());
                put_bytes(&mut out, &payload.cut);
            }
        }
        Ok(*blake3::keyed_hash(&self.digest, &out).as_bytes())
    }
}
/// Digest inputs exclude nonce, ciphertext, key epoch and signing public key so retries survive rotation/rekey.
pub enum DigestRequest<'a> {
    Append {
        id: &'a [u8; 16],
        signer: &'a [u8; 16],
        expected_head: u64,
        entry: &'a Entry,
    },
    Claim {
        id: &'a [u8; 16],
        signer: &'a [u8; 16],
        expected_epoch: u64,
        row_key: &'a [u8; 32],
        holder: &'a [u8; 16],
        kind: ClaimKind,
        payload: &'a ClaimPayload,
    },
}

/// Binary mutation body shared by clients and the HTTP body guard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MutationRequest {
    pub request_id: [u8; 16],
    pub digest: [u8; 32],
    pub envelope: Envelope,
}
impl MutationRequest {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.request_id.to_vec();
        out.extend_from_slice(&self.digest);
        out.extend_from_slice(&self.envelope.encode());
        out
    }
    pub fn decode(wire: &[u8], claim: bool) -> Result<Self, Error> {
        cap(wire.len(), limits::WORKER_BODY_CAP, "body")?;
        let mut r = Reader(wire);
        let request_id = r.array()?;
        let digest = r.array()?;
        let envelope = if claim {
            Envelope::decode_claim(r.0)?
        } else {
            Envelope::decode_log(r.0)?
        };
        Ok(Self {
            request_id,
            digest,
            envelope,
        })
    }
}

fn derive(bmk: &[u8; 32], domain: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut key = Zeroizing::new([0; 32]);
    Hkdf::<Sha256>::new(None, bmk)
        .expand(domain, key.as_mut())
        .expect("32-byte HKDF output");
    key
}
fn cap(len: usize, cap: usize, field: &'static str) -> Result<(), Error> {
    if len > cap {
        Err(Error::TooLarge { field, cap })
    } else {
        Ok(())
    }
}
fn put_bytes(out: &mut Vec<u8>, value: &[u8]) {
    out.extend_from_slice(&(value.len() as u32).to_le_bytes());
    out.extend_from_slice(value);
}
fn entry_kind(value: u8) -> Result<EntryKind, Error> {
    match value {
        0 => Ok(EntryKind::Change),
        1 => Ok(EntryKind::Snapshot),
        _ => Err(Error::InvalidEncoding),
    }
}
fn cut_kind(value: u8) -> Result<CutKind, Error> {
    match value {
        0 => Ok(CutKind::Manifest),
        1 => Ok(CutKind::Abort),
        _ => Err(Error::InvalidEncoding),
    }
}
fn claim_kind(value: u8) -> Result<ClaimKind, Error> {
    match value {
        0 => Ok(ClaimKind::Move),
        1 => Ok(ClaimKind::Force),
        _ => Err(Error::InvalidEncoding),
    }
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
    fn u32(&mut self) -> Result<u32, Error> {
        Ok(u32::from_le_bytes(self.array()?))
    }
    fn u64(&mut self) -> Result<u64, Error> {
        Ok(u64::from_le_bytes(self.array()?))
    }
    fn bytes(&mut self, maximum: usize, field: &'static str) -> Result<&'a [u8], Error> {
        let n = self.u32()? as usize;
        cap(n, maximum, field)?;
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
    use crate::control::{self, RecordBody};

    fn signer() -> SigningKey {
        SigningKey::from_bytes(&[7; 32])
    }
    fn common(epoch: u32) -> CommonHeader {
        CommonHeader {
            envelope_version: 1,
            account_id: [1; 16],
            signer: signer().verifying_key().to_bytes(),
            control_head: [2; 32],
            control_seq: 3,
            key_id: KeyId { epoch },
            nonce: [4; 24],
        }
    }
    fn log_header(epoch: u32) -> Header {
        Header::Log {
            common: common(epoch),
            entry_id: [5; 16],
            position: 1,
        }
    }
    fn claim_header(epoch: u32, kind: ClaimKind) -> Header {
        Header::Claim {
            common: common(epoch),
            row_key: [6; 32],
            kind,
            epoch: 1,
            holder: [8; 16],
        }
    }
    fn cut_header(cut_id: [u8; 16], kind: CutKind) -> Header {
        Header::Cut {
            common: common(0),
            cut_id,
            kind,
        }
    }
    fn cut_body(count: usize) -> CutBody {
        CutBody {
            author: [10; 16],
            items: (0..count)
                .map(|i| crate::cut::CutItem {
                    // Already in canonical order, so an opened body compares equal.
                    session_ref: [(i / 200) as u8; 16],
                    // Full-width labels: every item uses all 64 label bytes.
                    stream: format!("reserved:{i:055}"),
                    end_offset: i as u64,
                    digest: [(i % 251) as u8; 32],
                })
                .collect(),
        }
    }
    fn entry() -> Entry {
        Entry {
            kind: EntryKind::Snapshot,
            data: b"private after-image".to_vec(),
        }
    }
    fn payload() -> ClaimPayload {
        ClaimPayload {
            cut: b"private cut".to_vec(),
            reason: Some("private reason".into()),
        }
    }
    fn genesis() -> control::ControlRecord {
        control::sign_record(
            [0; 32],
            0,
            &signer(),
            RecordBody::Genesis {
                account_id: [1; 16],
                keyset_id: [9; 16],
                device_pseudonym: [10; 16],
                recovery_authority_pubkey: signer().verifying_key().to_bytes(),
                bmk_commitment: control::bmk_commitment(&[9; 16], 0, &[11; 32]),
                wrapper_locator: [12; 32],
                ts: 1,
            },
        )
    }

    #[test]
    fn signature_domain_separation_both_directions() {
        // Pin label bytes independently of the encoder and use the existing control/request verifiers.
        assert_eq!(LOG_DOMAIN, b"engram/identity-log/v1");
        assert_eq!(CLAIM_DOMAIN, b"engram/agent-claim/v1");
        let key = signer();
        let vk = key.verifying_key();
        let g = genesis();
        let roster = control::verify_chain(std::slice::from_ref(&g)).unwrap();
        let request = crate::signed_req::sign_req(
            &key,
            [1; 16],
            crate::signed_req::Operation::DeviceAuth,
            [0; 32],
            b"body",
            [0; 16],
            [0; 24],
            123,
            roster.head,
            0,
        );
        assert!(crate::signed_req::verify_req(&request, b"body", &roster, 0).is_ok());
        for domain in [LOG_DOMAIN, CLAIM_DOMAIN] {
            let canonical = control::encode_record(&g.parent, g.seq, &g.signer_pubkey, &g.body);
            let mut signed = domain.to_vec();
            signed.extend_from_slice(&canonical);
            let mut forged = g.clone();
            forged.sig = key.sign(&signed).to_bytes();
            assert!(matches!(
                control::verify_chain(&[forged]),
                Err(control::ChainError::BadSignature { .. })
            ));
            assert!(vk
                .verify_strict(&signed, &Signature::from_bytes(&g.sig))
                .is_err());

            let wire = crate::signed_req::req_to_bytes(&request);
            let mut signed = domain.to_vec();
            signed.extend_from_slice(&wire[..wire.len() - 64]);
            let mut forged = request.clone();
            forged.sig = key.sign(&signed).to_bytes();
            assert_eq!(
                crate::signed_req::verify_req(&forged, b"body", &roster, 0),
                Err(crate::signed_req::ReqError::BadSignature)
            );
            assert!(vk
                .verify_strict(&signed, &Signature::from_bytes(&request.sig))
                .is_err());
        }
        for envelope in [
            seal_log(log_header(0), &entry(), &[11; 32], &key).unwrap(),
            seal_claim(
                claim_header(0, ClaimKind::Force),
                &payload(),
                &[11; 32],
                &key,
            )
            .unwrap(),
        ] {
            let canonical = envelope.encode();
            let canonical = &canonical[..canonical.len() - 64];
            let mut intended = if matches!(envelope.header, Header::Log { .. }) {
                b"engram/identity-log/v1".to_vec()
            } else {
                b"engram/agent-claim/v1".to_vec()
            };
            intended.extend_from_slice(canonical);
            assert_eq!(envelope.signing_bytes(), intended);
            assert!(vk
                .verify_strict(&intended, &Signature::from_bytes(&envelope.signature))
                .is_ok());
            // The same canonical bytes under another domain must not authenticate.
            for domain in [
                LOG_DOMAIN,
                CLAIM_DOMAIN,
                b"engram/v1/control",
                b"engram/v1/req",
                b"engram/v1/commit",
            ] {
                if domain == envelope.header.domain() {
                    continue;
                }
                let mut signed = domain.to_vec();
                signed.extend_from_slice(canonical);
                assert!(vk
                    .verify_strict(&signed, &Signature::from_bytes(&envelope.signature))
                    .is_err());
                let mut forged = envelope.clone();
                forged.signature = key.sign(&signed).to_bytes();
                assert_eq!(forged.verify_signature(), Err(Error::VerifyFailed));
                // Legacy signatures cover a BLAKE3 domain digest rather than raw bytes.
                forged.signature = key.sign(blake3::hash(&signed).as_bytes()).to_bytes();
                assert_eq!(forged.verify_signature(), Err(Error::VerifyFailed));
            }
        }
        #[cfg(feature = "client")]
        {
            let ctx = crate::envelope::ObjectContext {
                account_id: [1; 16],
                keyset_id: [9; 16],
                key_epoch: 0,
                object_type: crate::envelope::ObjectType::Chunk,
                object_id: [5; 16],
                encoding: crate::envelope::Encoding::Raw,
            };
            let backup = crate::envelope::seal(&[11; 32], &ctx, &[4; 24], b"backup").unwrap();
            assert!(!backup.starts_with(LOG_DOMAIN));
            assert!(!backup.starts_with(CLAIM_DOMAIN));
            assert!(Envelope::decode_log(&backup).is_err());
            assert!(Envelope::decode_claim(&backup).is_err());
            for header in [log_header(0), claim_header(0, ClaimKind::Force)] {
                let envelope = Envelope::seal(header, b"backup", &[11; 32], &key).unwrap();
                assert!(crate::envelope::parse_header(&envelope.encode()).is_err());
            }
        }
    }

    #[test]
    fn canonical_round_trip_and_entry_one_key_metadata() {
        let log = seal_log(log_header(0), &entry(), &[11; 32], &signer()).unwrap();
        let claim = seal_claim(
            claim_header(0, ClaimKind::Force),
            &payload(),
            &[11; 32],
            &signer(),
        )
        .unwrap();
        for (envelope, claim_route) in [(&log, false), (&claim, true)] {
            let wire = envelope.encode();
            assert_eq!(wire[0], 1);
            let key_offset = if claim_route {
                limits::CLAIM_HEADER_LEN
            } else {
                limits::LOG_HEADER_LEN
            } - 29;
            assert_eq!(&wire[key_offset..key_offset + 5], &[0, 0, 0, 0, 0]);
            let parsed = Envelope::decode(&wire, claim_route).unwrap();
            assert_eq!(&parsed, envelope);
            assert_eq!(parsed.encode(), wire);
            for n in 0..wire.len() {
                assert!(Envelope::decode(&wire[..n], claim_route).is_err());
            }
            let mut extra = wire.clone();
            extra.push(0);
            assert_eq!(
                Envelope::decode(&extra, claim_route),
                Err(Error::InvalidEncoding)
            );
            let request = MutationRequest {
                request_id: [13; 16],
                digest: [14; 32],
                envelope: envelope.clone(),
            };
            assert_eq!(
                MutationRequest::decode(&request.encode(), claim_route).unwrap(),
                request
            );
        }
        assert_eq!(open_log(&log, |_| Some([11; 32])).unwrap(), entry());
        assert_eq!(open_claim(&claim, |_| Some([11; 32])).unwrap(), payload());
        let moving = ClaimPayload {
            cut: vec![1],
            reason: None,
        };
        let moved = seal_claim(
            claim_header(0, ClaimKind::Move),
            &moving,
            &[11; 32],
            &signer(),
        )
        .unwrap();
        assert_eq!(open_claim(&moved, |_| Some([11; 32])).unwrap(), moving);
    }

    #[test]
    fn caps_match_maximum_wire_requests() {
        let max_entry = Entry {
            kind: EntryKind::Change,
            data: vec![0; limits::ENTRY_DATA_CAP],
        };
        let log = seal_log(log_header(0), &max_entry, &[11; 32], &signer()).unwrap();
        assert_eq!(log.ciphertext.len(), limits::LOG_CIPHERTEXT_CAP);
        assert_eq!(open_log(&log, |_| Some([11; 32])).unwrap(), max_entry);
        let request = MutationRequest {
            request_id: [0; 16],
            digest: [0; 32],
            envelope: log,
        };
        assert_eq!(request.encode().len(), limits::WORKER_BODY_CAP);
        assert!(MutationRequest::decode(&request.encode(), false).is_ok());
        let mut over_body = request.encode();
        over_body.push(0);
        assert_eq!(
            MutationRequest::decode(&over_body, false),
            Err(Error::TooLarge {
                field: "body",
                cap: limits::WORKER_BODY_CAP
            })
        );
        let mut over = max_entry;
        over.data.push(0);
        assert_eq!(
            seal_log(log_header(0), &over, &[11; 32], &signer()),
            Err(Error::TooLarge {
                field: "entry.data",
                cap: limits::ENTRY_DATA_CAP
            })
        );
        let max_payload = ClaimPayload {
            cut: vec![0; limits::CUT_CAP],
            reason: Some("a".repeat(limits::REASON_CAP)),
        };
        let claim = seal_claim(
            claim_header(0, ClaimKind::Force),
            &max_payload,
            &[11; 32],
            &signer(),
        )
        .unwrap();
        assert_eq!(claim.ciphertext.len(), limits::CLAIM_CIPHERTEXT_CAP);
        assert_eq!(open_claim(&claim, |_| Some([11; 32])).unwrap(), max_payload);
        let request = MutationRequest {
            request_id: [0; 16],
            digest: [0; 32],
            envelope: claim,
        };
        assert_eq!(request.encode().len(), limits::CLAIM_BODY_CAP);
        assert!(request.encode().len() < limits::WORKER_BODY_CAP);
        let mut over = max_payload.clone();
        over.cut.push(0);
        assert_eq!(
            seal_claim(
                claim_header(0, ClaimKind::Force),
                &over,
                &[11; 32],
                &signer()
            ),
            Err(Error::TooLarge {
                field: "cut",
                cap: limits::CUT_CAP
            })
        );
        let mut over = max_payload;
        over.reason.as_mut().unwrap().push('é');
        assert_eq!(
            seal_claim(
                claim_header(0, ClaimKind::Force),
                &over,
                &[11; 32],
                &signer()
            ),
            Err(Error::TooLarge {
                field: "reason",
                cap: limits::REASON_CAP
            })
        );
        let mut envelope = request.envelope;
        envelope.ciphertext.push(0);
        assert_eq!(
            Envelope::decode_claim(&envelope.encode()),
            Err(Error::TooLarge {
                field: "ciphertext",
                cap: limits::CLAIM_CIPHERTEXT_CAP
            })
        );
    }

    #[test]
    fn row_key_mac_is_typed_and_opaque() {
        let keys = StableKeys::from_epoch_zero(Some(&[11; 32])).unwrap();
        let subject = Subject::parse("agent:distinctive-private-agent").unwrap();
        let row = keys.row_key(&subject);
        assert!(!row
            .windows(subject.as_str().len())
            .any(|w| w == subject.as_str().as_bytes()));
        assert_ne!(
            row,
            keys.row_key(&Subject::parse("role:distinctive-private-agent").unwrap())
        );
        assert_ne!(row, keys.row_key(&Subject::parse("agent:other").unwrap()));
        assert!(matches!(
            StableKeys::from_epoch_zero(None),
            Err(Error::KeyUnavailable)
        ));
        for invalid in ["", "agent:", "role:", "untyped"] {
            assert_eq!(Subject::parse(invalid), Err(Error::InvalidSubject));
        }
    }

    #[test]
    fn derived_keys_are_pairwise_separated() {
        let bmk = [11; 32];
        let stable = StableKeys::from_epoch_zero(Some(&bmk)).unwrap();
        let log = derive(&bmk, log_header(0).seal_key_info());
        let claim = derive(&bmk, claim_header(0, ClaimKind::Force).seal_key_info());
        let cut = derive(&bmk, cut_header([3; 16], CutKind::Manifest).seal_key_info());
        let keys = [&*log, &*claim, &*cut, &*stable.claim, &*stable.digest];
        for i in 0..keys.len() {
            for j in i + 1..keys.len() {
                assert_ne!(keys[i], keys[j], "derived keys {i} and {j} share a purpose");
            }
        }
        for info in [
            LOG_SEAL_KEY_INFO,
            CLAIM_SEAL_KEY_INFO,
            CLAIM_ROW_KEY_INFO,
            REQUEST_DIGEST_KEY_INFO,
            CUT_SEAL_KEY_INFO,
        ] {
            assert_ne!(info, LOG_DOMAIN);
            assert_ne!(info, CLAIM_DOMAIN);
            assert_ne!(info, CUT_DOMAIN);
        }
    }

    #[test]
    fn entry_opens_after_key_rotate_and_stable_keys_do_not_move() {
        let g = genesis();
        let rotation = control::sign_record(
            control::record_hash(&g),
            1,
            &signer(),
            RecordBody::KeyRotate {
                new_key_epoch: 1,
                new_wrapper_locator: [15; 32],
                new_wrapper_ct_hash: [16; 32],
                new_recovery_authority_pubkey: signer().verifying_key().to_bytes(),
                bmk_commitment: control::bmk_commitment(&[9; 16], 1, &[17; 32]),
                ts: 2,
            },
        );
        let sealed = seal_log(log_header(0), &entry(), &[11; 32], &signer()).unwrap();
        let roster = control::verify_chain(&[g, rotation]).unwrap();
        assert_eq!(roster.key_epoch, 1);
        let epochs = [[11; 32], [17; 32]];
        assert_eq!(
            open_log(&sealed, |epoch| epochs.get(epoch as usize).copied()).unwrap(),
            entry()
        );
        assert_eq!(open_log(&sealed, |_| None), Err(Error::KeyUnavailable));
        assert_eq!(
            open_log(&sealed, |_| Some([17; 32])),
            Err(Error::DecryptFailed)
        );
        let before = StableKeys::from_epoch_zero(Some(&epochs[0])).unwrap();
        let after = StableKeys::from_epoch_zero(epochs.first()).unwrap();
        let subject = Subject::parse("agent:private").unwrap();
        let row = before.row_key(&subject);
        assert_eq!(after.row_key(&subject), row);
        let payload = payload();
        let request = DigestRequest::Claim {
            id: &[1; 16],
            signer: &[10; 16],
            expected_epoch: 0,
            row_key: &row,
            holder: &[10; 16],
            kind: ClaimKind::Force,
            payload: &payload,
        };
        assert_eq!(
            before.request_digest(&request).unwrap(),
            after.request_digest(&request).unwrap()
        );
        let retry = seal_log(log_header(1), &entry(), &epochs[1], &signer()).unwrap();
        assert_eq!(
            open_log(&retry, |epoch| epochs.get(epoch as usize).copied()).unwrap(),
            entry()
        );
        let data = entry();
        let request = DigestRequest::Append {
            id: &[1; 16],
            signer: &[10; 16],
            expected_head: 0,
            entry: &data,
        };
        assert_eq!(
            before.request_digest(&request).unwrap(),
            after.request_digest(&request).unwrap()
        );
        let changed = Entry {
            kind: EntryKind::Change,
            data: data.data.clone(),
        };
        assert_ne!(
            before.request_digest(&request).unwrap(),
            before
                .request_digest(&DigestRequest::Append {
                    id: &[1; 16],
                    signer: &[10; 16],
                    expected_head: 0,
                    entry: &changed
                })
                .unwrap()
        );
    }

    #[test]
    fn signed_fields_and_ciphertext_cannot_be_tampered() {
        for envelope in [
            seal_log(log_header(0), &entry(), &[11; 32], &signer()).unwrap(),
            seal_claim(
                claim_header(0, ClaimKind::Force),
                &payload(),
                &[11; 32],
                &signer(),
            )
            .unwrap(),
        ] {
            let wire = envelope.encode();
            for i in 0..wire.len() {
                let mut changed = wire.clone();
                changed[i] ^= 1;
                if let Ok(forged) =
                    Envelope::decode(&changed, matches!(envelope.header, Header::Claim { .. }))
                {
                    assert!(
                        forged.verify_signature().is_err(),
                        "accepted modified byte {i}"
                    );
                }
            }
        }
        let mut future = log_header(0);
        if let Header::Log { common, .. } = &mut future {
            common.envelope_version = 2;
        }
        assert_eq!(
            seal_log(future, &entry(), &[11; 32], &signer()),
            Err(Error::VerifyFailed)
        );
        assert_ne!(fresh_nonce().unwrap(), fresh_nonce().unwrap());
    }
    #[test]
    fn cut_envelope_binds_cut_id_and_kind_and_refuses_another_cuts_manifest() {
        let x = [0x58; 16];
        let y = [0x59; 16];
        let body = cut_body(3);
        let sealed = seal_cut(
            cut_header(x, CutKind::Manifest),
            &body,
            &[11; 32],
            &signer(),
        )
        .unwrap();
        // The cut id and kind follow the domain label, version and account.
        let ad = sealed.header.associated_data();
        assert!(ad.starts_with(b"engram/cut-manifest/v1"));
        let at = CUT_DOMAIN.len() + 1 + 16;
        assert_eq!(&ad[at..at + 16], &x);
        assert_eq!(ad[at + 16], CutKind::Manifest as u8);

        let wire = sealed.encode();
        assert_eq!(
            wire.len(),
            limits::CUT_HEADER_LEN + 4 + sealed.ciphertext.len() + 64
        );
        let parsed = Envelope::decode_cut(&wire).unwrap();
        assert_eq!(parsed, sealed);
        assert_eq!(open_cut(&parsed, &x, |_| Some([11; 32])).unwrap(), body);

        // A valid manifest for cut X, from the same member and account, served
        // for cut Y is refused.
        assert_eq!(
            open_cut(&parsed, &y, |_| Some([11; 32])),
            Err(Error::VerifyFailed),
            "a manifest for another cut must be refused verify_failed"
        );
        // Relabelling the cut id or the kind on the wire breaks the signature.
        for at in [1 + 16, 1 + 16 + 16] {
            let mut changed = wire.clone();
            changed[at] ^= 1;
            match Envelope::decode_cut(&changed) {
                Ok(forged) => {
                    assert_eq!(forged.verify_signature(), Err(Error::VerifyFailed));
                    let id = match &forged.header {
                        Header::Cut { cut_id, .. } => *cut_id,
                        _ => unreachable!(),
                    };
                    assert!(open_cut(&forged, &id, |_| Some([11; 32])).is_err());
                }
                Err(error) => assert_eq!(error, Error::InvalidEncoding),
            }
        }
        // Re-signing a relabelled header still cannot decrypt: the cut id is
        // part of the AEAD associated data.
        let mut relabelled = parsed.clone();
        if let Header::Cut { cut_id, .. } = &mut relabelled.header {
            *cut_id = y;
        }
        relabelled.signature = signer().sign(&relabelled.signing_bytes()).to_bytes();
        assert_eq!(
            open_cut(&relabelled, &y, |_| Some([11; 32])),
            Err(Error::DecryptFailed)
        );
        let mut rekinded = parsed.clone();
        if let Header::Cut { kind, .. } = &mut rekinded.header {
            *kind = CutKind::Abort;
        }
        rekinded.signature = signer().sign(&rekinded.signing_bytes()).to_bytes();
        assert_eq!(
            open_cut(&rekinded, &x, |_| Some([11; 32])),
            Err(Error::DecryptFailed)
        );
        // The cut wire is not a log or claim envelope, and a log or claim
        // envelope is not a cut.
        assert!(Envelope::decode_log(&wire).map_or(true, |e| e.verify_signature().is_err()));
        assert!(Envelope::decode_claim(&wire).map_or(true, |e| e.verify_signature().is_err()));
        let log = seal_log(log_header(0), &entry(), &[11; 32], &signer()).unwrap();
        assert!(Envelope::decode_cut(&log.encode()).map_or(true, |e| e.verify_signature().is_err()));
        assert_eq!(
            open_cut(&log, &x, |_| Some([11; 32])),
            Err(Error::VerifyFailed)
        );
    }

    #[test]
    fn cut_abort_receipts_name_no_items_and_manifests_name_some() {
        let id = [0x41; 16];
        let abort = CutBody {
            author: [10; 16],
            items: vec![],
        };
        let sealed =
            seal_cut(cut_header(id, CutKind::Abort), &abort, &[11; 32], &signer()).unwrap();
        assert_eq!(open_cut(&sealed, &id, |_| Some([11; 32])).unwrap(), abort);
        assert_eq!(
            seal_cut(
                cut_header(id, CutKind::Manifest),
                &abort,
                &[11; 32],
                &signer()
            ),
            Err(Error::InvalidEncoding),
            "a manifest must name at least one item"
        );
        assert_eq!(
            seal_cut(
                cut_header(id, CutKind::Abort),
                &cut_body(1),
                &[11; 32],
                &signer()
            ),
            Err(Error::InvalidEncoding),
            "an abort receipt must name no items"
        );
        assert_eq!(
            seal_cut(log_header(0), &cut_body(1), &[11; 32], &signer()),
            Err(Error::InvalidEncoding)
        );
    }

    #[test]
    fn cut_manifest_body_cap_admits_1024_items_and_refuses_1025() {
        assert_eq!(crate::cut::MAX_ITEMS, 1024);
        let id = [0x42; 16];
        let body = cut_body(1024);
        assert!(body.items.iter().all(|item| item.stream.len() == 64));
        let envelope = seal_cut(
            cut_header(id, CutKind::Manifest),
            &body,
            &[11; 32],
            &signer(),
        )
        .unwrap();
        assert_eq!(
            envelope.ciphertext.len(),
            limits::CUT_MANIFEST_CIPHERTEXT_CAP
        );
        let request = CutRequest {
            digest: crate::cut::items_digest(&body.items).unwrap(),
            envelope,
        };
        let wire = request.encode();
        // 1,024 items of 120 bytes plus the author, sealed and framed.
        assert_eq!(
            limits::CUT_MANIFEST_BODY_CAP,
            32 + limits::CUT_HEADER_LEN + 4 + (16 + 1024 * 120 + 16) + 64
        );
        assert_eq!(wire.len(), limits::CUT_MANIFEST_BODY_CAP);
        let decoded = CutRequest::decode(&wire).unwrap();
        assert_eq!(decoded, request);
        assert_eq!(
            open_cut(&decoded.envelope, &id, |_| Some([11; 32])).unwrap(),
            body
        );

        // A 1,025-item manifest cannot be sealed, and its wire, signed by hand,
        // is refused by content length before parsing.
        let over = cut_body(1025);
        assert_eq!(
            seal_cut(
                cut_header(id, CutKind::Manifest),
                &over,
                &[11; 32],
                &signer()
            ),
            Err(Error::TooLarge {
                field: "cut.items",
                cap: 1024
            }),
            "a 1,025-item manifest must not seal"
        );
        let mut envelope = request.envelope.clone();
        envelope
            .ciphertext
            .extend_from_slice(&[0; crate::cut::ITEM_LEN]);
        envelope.signature = signer().sign(&envelope.signing_bytes()).to_bytes();
        let wire = CutRequest {
            digest: request.digest,
            envelope,
        }
        .encode();
        assert_eq!(wire.len(), limits::CUT_MANIFEST_BODY_CAP + 120);
        assert_eq!(
            CutRequest::decode(&wire),
            Err(Error::TooLarge {
                field: "body",
                cap: limits::CUT_MANIFEST_BODY_CAP
            }),
            "a 1,025-item manifest must be refused by content length"
        );
        // One byte over is refused too.
        let mut one_over = request.encode();
        one_over.push(0);
        assert!(matches!(
            CutRequest::decode(&one_over),
            Err(Error::TooLarge { field: "body", .. })
        ));
    }
}
