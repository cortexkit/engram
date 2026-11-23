//! Encrypted cut manifests and abort receipts. The Worker can verify and
//! store envelopes without the plaintext; callers check membership against
//! the verified control chain.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

/// Limits count decoded bytes, except for the explicitly raw HTTP body limit.
pub mod limits {
    pub const AEAD_TAG_LEN: usize = 16;
    pub const NONCE_LEN: usize = 24;
    pub const SIGNATURE_LEN: usize = 64;
    pub const CIPHERTEXT_LENGTH_LEN: usize = 4;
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

pub const CUT_DOMAIN: &[u8] = b"engram/cut-manifest/v1";
pub const ENVELOPE_VERSION: u8 = 1;
const CUT_SEAL_KEY_INFO: &[u8] = b"engram/cut-manifest/v1/seal";

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("invalid canonical encoding")]
    InvalidEncoding,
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

/// What a cut envelope records: the sealed manifest, or the abort receipt
/// that keeps any later manifest for the same cut from being stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum CutKind {
    Manifest = 0,
    Abort = 1,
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
            Self::Cut { common, .. } => common,
        }
    }
    pub fn domain(&self) -> &'static [u8] {
        CUT_DOMAIN
    }
    pub fn ciphertext_cap(&self) -> usize {
        limits::CUT_MANIFEST_CIPHERTEXT_CAP
    }
    /// Fixed-order little-endian header; the domain is prepended for both AEAD and signatures.
    pub fn associated_data(&self) -> Vec<u8> {
        let c = self.common();
        let mut out = self.domain().to_vec();
        out.push(c.envelope_version);
        out.extend_from_slice(&c.account_id);
        match self {
            Self::Cut { cut_id, kind, .. } => {
                out.extend_from_slice(cut_id);
                out.push(*kind as u8);
            }
        }
        put_common_tail(&mut out, c);
        out
    }
    fn validate(&self) -> Result<(), Error> {
        if self.common().envelope_version != ENVELOPE_VERSION {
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
    pub fn decode_cut(wire: &[u8]) -> Result<Self, Error> {
        let mut r = Reader(wire);
        let envelope_version = r.byte()?;
        let account_id = r.array()?;
        let cut_id = r.array()?;
        let kind = cut_kind(r.byte()?)?;
        let common = read_common_tail(&mut r, envelope_version, account_id)?;
        let header = Header::Cut {
            common,
            cut_id,
            kind,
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
        let ciphertext = encrypt(
            bmk,
            CUT_SEAL_KEY_INFO,
            &header.common().nonce,
            &header.associated_data(),
            plaintext,
        )?;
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
        decrypt(
            &bmk,
            CUT_SEAL_KEY_INFO,
            &self.header.common().nonce,
            &self.header.associated_data(),
            &self.ciphertext,
        )
    }
}

/// Generate a fresh nonce for each sealing attempt, including retries.
pub fn fresh_nonce() -> Result<[u8; 24], getrandom::Error> {
    let mut nonce = [0; 24];
    getrandom::getrandom(&mut nonce)?;
    Ok(nonce)
}
/// The plaintext of a cut envelope. A manifest names 0..=`cut::MAX_ITEMS`
/// items; an abort receipt names none. An empty manifest is a valid cut: an
/// agent with no sessions still moves, and its manifest records that nothing
/// had to travel. The header's kind, not the item count, tells the two apart,
/// and the worker receipt digest differs too (SHA-256 of the empty encoding for
/// an empty manifest, all zero for an abort).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CutBody {
    /// Roster pseudonym of the device that sealed the cut.
    pub author: [u8; 16],
    pub items: Vec<crate::cut::CutItem>,
}

fn check_cut_items(kind: CutKind, count: usize) -> Result<(), Error> {
    match kind {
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
    let Header::Cut { kind, .. } = &header;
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
    let Header::Cut { cut_id, kind, .. } = &envelope.header;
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

fn derive(bmk: &[u8; 32], domain: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut key = Zeroizing::new([0; 32]);
    Hkdf::<Sha256>::new(None, bmk)
        .expand(domain, key.as_mut())
        .expect("32-byte HKDF output");
    key
}
fn encrypt(
    bmk: &[u8; 32],
    key_info: &[u8],
    nonce: &[u8; 24],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, Error> {
    let key = derive(bmk, key_info);
    XChaCha20Poly1305::new_from_slice(key.as_ref())
        .expect("32-byte key")
        .encrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| Error::DecryptFailed)
}
fn decrypt(
    bmk: &[u8; 32],
    key_info: &[u8],
    nonce: &[u8; 24],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let key = derive(bmk, key_info);
    XChaCha20Poly1305::new_from_slice(key.as_ref())
        .expect("32-byte key")
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| Error::DecryptFailed)
}
/// The header fields every envelope type ends with, in wire order.
fn put_common_tail(out: &mut Vec<u8>, c: &CommonHeader) {
    out.extend_from_slice(&c.signer);
    out.extend_from_slice(&c.control_head);
    out.extend_from_slice(&c.control_seq.to_le_bytes());
    out.push(KeyId::FAMILY);
    out.extend_from_slice(&c.key_id.epoch.to_le_bytes());
    out.extend_from_slice(&c.nonce);
}
fn read_common_tail(
    r: &mut Reader<'_>,
    envelope_version: u8,
    account_id: [u8; 16],
) -> Result<CommonHeader, Error> {
    let signer = r.array()?;
    let control_head = r.array()?;
    let control_seq = r.u64()?;
    if r.byte()? != KeyId::FAMILY {
        return Err(Error::KeyUnavailable);
    }
    let key_id = KeyId { epoch: r.u32()? };
    let nonce = r.array()?;
    Ok(CommonHeader {
        envelope_version,
        account_id,
        signer,
        control_head,
        control_seq,
        key_id,
        nonce,
    })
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
fn cut_kind(value: u8) -> Result<CutKind, Error> {
    match value {
        0 => Ok(CutKind::Manifest),
        1 => Ok(CutKind::Abort),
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
                    let Header::Cut { cut_id: id, .. } = &forged.header;
                    assert!(open_cut(&forged, id, |_| Some([11; 32])).is_err());
                }
                Err(error) => assert_eq!(error, Error::InvalidEncoding),
            }
        }
        // Re-signing a relabelled header still cannot decrypt: the cut id is
        // part of the AEAD associated data.
        let mut relabelled = parsed.clone();
        let Header::Cut { cut_id, .. } = &mut relabelled.header;
        *cut_id = y;
        relabelled.signature = signer().sign(&relabelled.signing_bytes()).to_bytes();
        assert_eq!(
            open_cut(&relabelled, &y, |_| Some([11; 32])),
            Err(Error::DecryptFailed)
        );
        let mut rekinded = parsed.clone();
        let Header::Cut { kind, .. } = &mut rekinded.header;
        *kind = CutKind::Abort;
        rekinded.signature = signer().sign(&rekinded.signing_bytes()).to_bytes();
        assert_eq!(
            open_cut(&rekinded, &x, |_| Some([11; 32])),
            Err(Error::DecryptFailed)
        );
    }

    #[test]
    fn cut_abort_receipts_name_no_items_and_manifests_may_name_none() {
        let id = [0x41; 16];
        let abort = CutBody {
            author: [10; 16],
            items: vec![],
        };
        let sealed =
            seal_cut(cut_header(id, CutKind::Abort), &abort, &[11; 32], &signer()).unwrap();
        assert_eq!(open_cut(&sealed, &id, |_| Some([11; 32])).unwrap(), abort);
        // An agent with no sessions moves with an empty manifest. It round-trips
        // and stays distinct from an abort receipt through the header's kind.
        let empty = seal_cut(
            cut_header(id, CutKind::Manifest),
            &abort,
            &[11; 32],
            &signer(),
        )
        .expect("an empty manifest is a valid cut");
        assert_eq!(open_cut(&empty, &id, |_| Some([11; 32])).unwrap(), abort);
        assert!(matches!(
            empty.header,
            Header::Cut {
                kind: CutKind::Manifest,
                ..
            }
        ));
        let wire = CutRequest {
            digest: crate::cut::items_digest(&[]).unwrap(),
            envelope: empty,
        }
        .encode();
        let decoded = CutRequest::decode(&wire).unwrap();
        assert_ne!(
            decoded.digest, [0; 32],
            "an empty manifest's receipt digest must differ from an abort's"
        );
        assert_eq!(
            open_cut(&decoded.envelope, &id, |_| Some([11; 32]))
                .unwrap()
                .items,
            vec![]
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
