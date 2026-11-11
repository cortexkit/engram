//! Canonical checkpoint-token wire types (design §16.1 and erratum E1).
//!
//! Token hashes are over the plaintext canonical body.  Token blobs are
//! opaque to a session DO, while the separately signed ancestry header lets
//! that DO enforce chain and retention rules without decrypting a blob.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};

pub use crate::commit::{CommitRef, ObjRef};

pub const TOKEN_FMT: u8 = 1;
pub const CTX_TOKEN: &[u8] = b"engram/v1/token";
pub const CTX_TOKEN_HEADER: &[u8] = b"engram/v1/token-header";
pub const MAX_TOKEN_BLOB_BYTES: usize = 64 * 1024;
pub const MAX_TOKEN_TAILS: usize = 256;
pub const MAX_FOLD_RECORD_OBJECTS: usize = MAX_TOKEN_TAILS + 1;
pub const MAX_FOLD_INDEX_OBJECTS: usize = 2;
pub const MAX_FOLD_ARCHIVE_OBJECTS: usize = 1;
pub const MAX_FOLD_COMMIT_OBJECTS: usize = 1;
pub const MAX_FOLD_TOKEN_OBJECTS: usize = 1;
pub const MAX_FOLD_PLAN_OBJECTS: usize = MAX_FOLD_RECORD_OBJECTS
    + MAX_FOLD_INDEX_OBJECTS
    + MAX_FOLD_ARCHIVE_OBJECTS
    + MAX_FOLD_COMMIT_OBJECTS
    + MAX_FOLD_TOKEN_OBJECTS;
/// One claim batch can refresh a maximum fold plan together with every
/// unpublished input tail; the cap is derived from those protocol limits.
pub const MAX_SESSION_CLAIM_BATCH: usize =
    (MAX_FOLD_PLAN_OBJECTS + MAX_TOKEN_TAILS).div_ceil(10) * 10;
const _: () = assert!(MAX_FOLD_PLAN_OBJECTS + MAX_TOKEN_TAILS <= MAX_SESSION_CLAIM_BATCH);
/// Archives named directly by the fold marker, excluding archives protected
/// through leaf-index membership.
pub const MAX_CUMULATIVE_ARCHIVES: usize = 62;
pub const MAX_PROTECTED_UNION: usize = 512;
pub const MAX_HEADER_BYTES: usize = 4 * 1024;
pub const HEADER_INTERVAL_LIMIT: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenError {
    Malformed,
    UnsupportedFormat,
    OverCap,
    InvalidObjectType,
    InvalidSignature,
    InvalidFold,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenHints {
    pub segment_id: [u8; 16],
    pub end_offset: u64,
    pub end_hash: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FoldMarker {
    pub archive: ObjRef,
    pub cumulative_index_len: u32,
    pub cumulative_index: Vec<ObjRef>,
}

impl FoldMarker {
    pub fn new(archive: ObjRef, cumulative_index: Vec<ObjRef>) -> Result<Self, TokenError> {
        if cumulative_index.is_empty() || cumulative_index.len() > MAX_CUMULATIVE_ARCHIVES {
            return Err(TokenError::OverCap);
        }
        Ok(Self {
            archive,
            cumulative_index_len: cumulative_index.len() as u32,
            cumulative_index,
        })
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>, TokenError> {
        if self.cumulative_index_len as usize != self.cumulative_index.len()
            || self.cumulative_index.is_empty()
            || self.cumulative_index.len() > MAX_CUMULATIVE_ARCHIVES
        {
            return Err(TokenError::InvalidFold);
        }
        let mut out = Vec::with_capacity(4 + 61 * (self.cumulative_index.len() + 1));
        put_objref(&mut out, &self.archive);
        put_u32(&mut out, self.cumulative_index_len);
        for reference in &self.cumulative_index {
            put_objref(&mut out, reference);
        }
        Ok(out)
    }

    pub fn digest(&self) -> Result<[u8; 32], TokenError> {
        Ok(*blake3::hash(&self.canonical_bytes()?).as_bytes())
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, TokenError> {
        let mut c = Cursor::new(bytes);
        let archive = get_objref(&mut c)?;
        let count = c.u32()? as usize;
        if count == 0 || count > MAX_CUMULATIVE_ARCHIVES {
            return Err(TokenError::OverCap);
        }
        let mut cumulative_index = Vec::with_capacity(count);
        for _ in 0..count {
            cumulative_index.push(get_objref(&mut c)?);
        }
        if !c.done() {
            return Err(TokenError::Malformed);
        }
        let result = Self {
            archive,
            cumulative_index_len: count as u32,
            cumulative_index,
        };
        if result.canonical_bytes()? != bytes {
            return Err(TokenError::Malformed);
        }
        Ok(result)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenBody {
    pub fmt: u8,
    pub account_id: [u8; 16],
    pub session_ref: [u8; 16],
    pub term: u64,
    pub account_generation: u32,
    pub holder: [u8; 16],
    pub token_seq: u64,
    pub predecessor_token_hash: [u8; 32],
    pub control_head: [u8; 32],
    pub lineage_id: [u8; 16],
    pub last_seq: u64,
    pub fence_epoch: u64,
    pub folded_commit: Option<CommitRef>,
    pub tails: Vec<ObjRef>,
    pub hints: TokenHints,
}

impl TokenBody {
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, TokenError> {
        if self.fmt != TOKEN_FMT {
            return Err(TokenError::UnsupportedFormat);
        }
        if self.tails.len() > MAX_TOKEN_TAILS {
            return Err(TokenError::OverCap);
        }
        let mut out = Vec::with_capacity(256 + 61 * self.tails.len());
        out.push(self.fmt);
        out.extend_from_slice(&self.account_id);
        out.extend_from_slice(&self.session_ref);
        put_u64(&mut out, self.term);
        put_u32(&mut out, self.account_generation);
        out.extend_from_slice(&self.holder);
        put_u64(&mut out, self.token_seq);
        out.extend_from_slice(&self.predecessor_token_hash);
        out.extend_from_slice(&self.control_head);
        out.extend_from_slice(&self.lineage_id);
        put_u64(&mut out, self.last_seq);
        put_u64(&mut out, self.fence_epoch);
        match &self.folded_commit {
            None => out.push(0),
            Some(commit) => {
                out.push(1);
                put_commitref(&mut out, commit);
            }
        }
        put_u32(&mut out, self.tails.len() as u32);
        for tail in &self.tails {
            put_objref(&mut out, tail);
        }
        out.extend_from_slice(&self.hints.segment_id);
        put_u64(&mut out, self.hints.end_offset);
        out.extend_from_slice(&self.hints.end_hash);
        if out.len() > MAX_TOKEN_BLOB_BYTES {
            return Err(TokenError::OverCap);
        }
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, TokenError> {
        let mut c = Cursor::new(bytes);
        let fmt = c.u8()?;
        if fmt != TOKEN_FMT {
            return Err(TokenError::UnsupportedFormat);
        }
        let account_id = c.fixed()?;
        let session_ref = c.fixed()?;
        let term = c.u64()?;
        let account_generation = c.u32()?;
        let holder = c.fixed()?;
        let token_seq = c.u64()?;
        let predecessor_token_hash = c.fixed()?;
        let control_head = c.fixed()?;
        let lineage_id = c.fixed()?;
        let last_seq = c.u64()?;
        let fence_epoch = c.u64()?;
        let folded_commit = match c.u8()? {
            0 => None,
            1 => Some(get_commitref(&mut c)?),
            _ => return Err(TokenError::Malformed),
        };
        let tail_count = c.u32()? as usize;
        if tail_count > MAX_TOKEN_TAILS {
            return Err(TokenError::OverCap);
        }
        let mut tails = Vec::with_capacity(tail_count);
        for _ in 0..tail_count {
            tails.push(get_objref(&mut c)?);
        }
        let hints = TokenHints {
            segment_id: c.fixed()?,
            end_offset: c.u64()?,
            end_hash: c.fixed()?,
        };
        if !c.done() {
            return Err(TokenError::Malformed);
        }
        let body = Self {
            fmt,
            account_id,
            session_ref,
            term,
            account_generation,
            holder,
            token_seq,
            predecessor_token_hash,
            control_head,
            lineage_id,
            last_seq,
            fence_epoch,
            folded_commit,
            tails,
            hints,
        };
        if body.canonical_bytes()? != bytes {
            return Err(TokenError::Malformed);
        }
        Ok(body)
    }

    pub fn plaintext_hash(&self) -> Result<[u8; 32], TokenError> {
        Ok(token_hash(&self.canonical_bytes()?))
    }

    /// Build the public ancestry header while explicitly naming its previous
    /// header. The token body keeps its separate plaintext predecessor hash;
    /// this additional field is only for the DO-visible header chain.
    pub fn header_body_with_predecessor_hash(
        &self,
        predecessor_header_hash: [u8; 32],
    ) -> Result<TokenHeaderBody, TokenError> {
        Ok(TokenHeaderBody {
            fmt: self.fmt,
            account_id: self.account_id,
            session_ref: self.session_ref,
            term: self.term,
            account_generation: self.account_generation,
            holder: self.holder,
            token_seq: self.token_seq,
            predecessor_token_hash: self.predecessor_token_hash,
            predecessor_header_hash,
            control_head: self.control_head,
            lineage_id: self.lineage_id,
            last_seq: self.last_seq,
            fence_epoch: self.fence_epoch,
            folded_commit: self.folded_commit.clone(),
        })
    }

    pub fn sign(&self, key: &SigningKey) -> Result<SignedToken, TokenError> {
        let bytes = self.canonical_bytes()?;
        let sig = key.sign(&token_hash(&bytes)).to_bytes();
        Ok(SignedToken {
            body: self.clone(),
            sig,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedToken {
    pub body: TokenBody,
    pub sig: [u8; 64],
}

impl SignedToken {
    pub fn verify(&self, key: &VerifyingKey) -> bool {
        let Ok(bytes) = self.body.canonical_bytes() else {
            return false;
        };
        let Ok(sig) = Signature::from_slice(&self.sig) else {
            return false;
        };
        key.verify(&token_hash(&bytes), &sig).is_ok()
    }

    pub fn canonical_plaintext(&self) -> Result<Vec<u8>, TokenError> {
        let mut bytes = self.body.canonical_bytes()?;
        bytes.extend_from_slice(&self.sig);
        Ok(bytes)
    }

    pub fn decode_plaintext(bytes: &[u8]) -> Result<Self, TokenError> {
        if bytes.len() < 64 {
            return Err(TokenError::Malformed);
        }
        let body_end = bytes.len() - 64;
        let body = TokenBody::decode(&bytes[..body_end])?;
        let sig = bytes[body_end..]
            .try_into()
            .map_err(|_| TokenError::Malformed)?;
        Ok(Self { body, sig })
    }
}

/// A complete stored record: the random object id plus the sealed
/// envelope frame (header and ciphertext). The object id is kept outside
/// the frame because it is part of key derivation context, not the
/// authenticated frame header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenBlob {
    pub object_id: [u8; 16],
    pub wire: Vec<u8>,
}

impl TokenBlob {
    pub fn from_wire(object_id: [u8; 16], wire: Vec<u8>) -> Result<Self, TokenError> {
        if object_id == [0; 16] || wire.len() + 16 > MAX_TOKEN_BLOB_BYTES {
            return Err(TokenError::OverCap);
        }
        let header = crate::envelope::parse_header(&wire).map_err(|_| TokenError::Malformed)?;
        if header.object_type != crate::envelope::ObjectType::Token {
            return Err(TokenError::InvalidObjectType);
        }
        if Some(wire.len() as u64)
            != (crate::fmt::OBJECT_HEADER_LEN as u64).checked_add(header.ct_len)
        {
            return Err(TokenError::Malformed);
        }
        if wire.len() % 4096 != crate::fmt::OBJECT_HEADER_LEN % 4096 {
            return Err(TokenError::Malformed);
        }
        Ok(Self { object_id, wire })
    }

    pub fn encoded(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(16 + self.wire.len());
        out.extend_from_slice(&self.object_id);
        out.extend_from_slice(&self.wire);
        out
    }

    pub fn wire_b3(&self) -> [u8; 32] {
        *blake3::hash(&self.encoded()).as_bytes()
    }

    /// Digest of the v3 stored object: the encrypted envelope alone. Unlike
    /// v2's `wire_b3`, this excludes the object id because v3 stores the id in
    /// the R2 key, not in the object bytes. The envelope key derivation still
    /// binds the id, so the ciphertext cannot open under another object id.
    pub fn object_b3(&self) -> [u8; 32] {
        *blake3::hash(&self.wire).as_bytes()
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, TokenError> {
        if bytes.len() < 16 {
            return Err(TokenError::Malformed);
        }
        Self::from_wire(bytes[..16].try_into().unwrap(), bytes[16..].to_vec())
    }

    #[cfg(feature = "client")]
    pub fn seal(
        object_id: [u8; 16],
        bmk: &[u8; 32],
        context: &crate::envelope::ObjectContext,
        nonce: &[u8; 24],
        token: &SignedToken,
    ) -> Result<Self, TokenError> {
        if context.object_type != crate::envelope::ObjectType::Token
            || context.object_id != object_id
        {
            return Err(TokenError::InvalidObjectType);
        }
        let plaintext = token.canonical_plaintext()?;
        let wire = crate::envelope::seal(bmk, context, nonce, &plaintext)
            .map_err(|_| TokenError::Malformed)?;
        Self::from_wire(object_id, wire)
    }

    #[cfg(feature = "client")]
    pub fn open(
        &self,
        bmk: &[u8; 32],
        context: &crate::envelope::ObjectContext,
    ) -> Result<SignedToken, TokenError> {
        if context.object_type != crate::envelope::ObjectType::Token
            || context.object_id != self.object_id
        {
            return Err(TokenError::InvalidObjectType);
        }
        let plaintext =
            crate::envelope::open(bmk, context, &self.wire).map_err(|_| TokenError::Malformed)?;
        SignedToken::decode_plaintext(&plaintext)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenHeaderBody {
    pub fmt: u8,
    pub account_id: [u8; 16],
    pub session_ref: [u8; 16],
    pub term: u64,
    pub account_generation: u32,
    pub holder: [u8; 16],
    pub token_seq: u64,
    pub predecessor_token_hash: [u8; 32],
    /// Hash of the previous signed ancestry header. This is the chain anchor
    /// a zero-knowledge session DO can verify without opening the token body.
    pub predecessor_header_hash: [u8; 32],
    pub control_head: [u8; 32],
    pub lineage_id: [u8; 16],
    pub last_seq: u64,
    pub fence_epoch: u64,
    pub folded_commit: Option<CommitRef>,
}

impl TokenHeaderBody {
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, TokenError> {
        if self.fmt != TOKEN_FMT {
            return Err(TokenError::UnsupportedFormat);
        }
        let mut out = Vec::with_capacity(256);
        out.push(self.fmt);
        out.extend_from_slice(&self.account_id);
        out.extend_from_slice(&self.session_ref);
        put_u64(&mut out, self.term);
        put_u32(&mut out, self.account_generation);
        out.extend_from_slice(&self.holder);
        put_u64(&mut out, self.token_seq);
        out.extend_from_slice(&self.predecessor_token_hash);
        out.extend_from_slice(&self.predecessor_header_hash);
        out.extend_from_slice(&self.control_head);
        out.extend_from_slice(&self.lineage_id);
        put_u64(&mut out, self.last_seq);
        put_u64(&mut out, self.fence_epoch);
        match &self.folded_commit {
            None => out.push(0),
            Some(commit) => {
                out.push(1);
                put_commitref(&mut out, commit);
            }
        }
        Ok(out)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AncestryHeader {
    pub body: TokenHeaderBody,
    pub token_blob_b3: [u8; 32],
    pub fold_b3: [u8; 32],
    pub sig: [u8; 64],
}

impl AncestryHeader {
    pub fn sign(
        body: TokenHeaderBody,
        token_blob_b3: [u8; 32],
        fold_marker: Option<&FoldMarker>,
        key: &SigningKey,
    ) -> Result<Self, TokenError> {
        let fold_b3 = match fold_marker {
            Some(marker) => marker.digest()?,
            None => [0; 32],
        };
        let mut header = Self {
            body,
            token_blob_b3,
            fold_b3,
            sig: [0; 64],
        };
        let digest = header.signing_digest()?;
        header.sig = key.sign(&digest).to_bytes();
        Ok(header)
    }

    pub fn signing_bytes(&self) -> Result<Vec<u8>, TokenError> {
        let body = self.body.canonical_bytes()?;
        let mut out = Vec::with_capacity(body.len() + 64);
        out.extend_from_slice(&body);
        out.extend_from_slice(&self.token_blob_b3);
        out.extend_from_slice(&self.fold_b3);
        Ok(out)
    }

    pub fn signing_digest(&self) -> Result<[u8; 32], TokenError> {
        let bytes = self.signing_bytes()?;
        let mut h = blake3::Hasher::new();
        h.update(CTX_TOKEN_HEADER);
        h.update(&bytes);
        Ok(*h.finalize().as_bytes())
    }

    pub fn verify(&self, key: &VerifyingKey) -> bool {
        let Ok(digest) = self.signing_digest() else {
            return false;
        };
        let Ok(sig) = Signature::from_slice(&self.sig) else {
            return false;
        };
        key.verify(&digest, &sig).is_ok()
    }

    pub fn hash(&self) -> Result<[u8; 32], TokenError> {
        Ok(*blake3::hash(&self.canonical_bytes()?).as_bytes())
    }

    pub fn canonical_bytes(&self) -> Result<Vec<u8>, TokenError> {
        let body = self.body.canonical_bytes()?;
        let mut out = Vec::with_capacity(body.len() + 32 + 32 + 64);
        out.extend_from_slice(&body);
        out.extend_from_slice(&self.token_blob_b3);
        out.extend_from_slice(&self.fold_b3);
        out.extend_from_slice(&self.sig);
        if out.len() > MAX_HEADER_BYTES {
            return Err(TokenError::OverCap);
        }
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, TokenError> {
        if bytes.len() > MAX_HEADER_BYTES {
            return Err(TokenError::OverCap);
        }
        let body_len = bytes
            .len()
            .checked_sub(32 + 32 + 64)
            .ok_or(TokenError::Malformed)?;
        if body_len == 0 {
            return Err(TokenError::Malformed);
        }
        let mut c = Cursor::new(bytes);
        let body = decode_header_body(c.bytes_exact(body_len)?)?;
        let token_blob_b3 = c.fixed()?;
        let fold_b3 = c.fixed()?;
        let sig = c.fixed()?;
        if !c.done() {
            return Err(TokenError::Malformed);
        }
        let header = Self {
            body,
            token_blob_b3,
            fold_b3,
            sig,
        };
        if header.canonical_bytes()? != bytes {
            return Err(TokenError::Malformed);
        }
        Ok(header)
    }
}

pub fn token_hash(canonical_body: &[u8]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(CTX_TOKEN);
    h.update(canonical_body);
    *h.finalize().as_bytes()
}

/// Encode the sealed header-archive plaintext as a canonical length-prefixed
/// list. The session writer uses these exact bytes for the R2 object that a
/// fold marker protects.
pub fn encode_header_archive(headers: &[Vec<u8>]) -> Vec<u8> {
    let mut out =
        Vec::with_capacity(4 + headers.iter().map(|header| 4 + header.len()).sum::<usize>());
    put_u32(&mut out, headers.len() as u32);
    for header in headers {
        put_u32(&mut out, header.len() as u32);
        out.extend_from_slice(header);
    }
    out
}

/// Decode a canonical header-archive plaintext without interpreting its
/// individual canonical ancestry-header records.
pub fn decode_header_archive(bytes: &[u8]) -> Result<Vec<Vec<u8>>, TokenError> {
    let mut cursor = Cursor::new(bytes);
    let count = cursor.u32()? as usize;
    if count == 0 || count > HEADER_INTERVAL_LIMIT {
        return Err(TokenError::Malformed);
    }
    let mut headers = Vec::with_capacity(count);
    for _ in 0..count {
        let length = cursor.u32()? as usize;
        if length == 0 || length > MAX_HEADER_BYTES {
            return Err(TokenError::Malformed);
        }
        headers.push(cursor.bytes_exact(length)?.to_vec());
    }
    if !cursor.done() {
        return Err(TokenError::Malformed);
    }
    Ok(headers)
}

fn decode_header_body(bytes: &[u8]) -> Result<TokenHeaderBody, TokenError> {
    let mut c = Cursor::new(bytes);
    let fmt = c.u8()?;
    if fmt != TOKEN_FMT {
        return Err(TokenError::UnsupportedFormat);
    }
    let body = TokenHeaderBody {
        fmt,
        account_id: c.fixed()?,
        session_ref: c.fixed()?,
        term: c.u64()?,
        account_generation: c.u32()?,
        holder: c.fixed()?,
        token_seq: c.u64()?,
        predecessor_token_hash: c.fixed()?,
        predecessor_header_hash: c.fixed()?,
        control_head: c.fixed()?,
        lineage_id: c.fixed()?,
        last_seq: c.u64()?,
        fence_epoch: c.u64()?,
        folded_commit: match c.u8()? {
            0 => None,
            1 => Some(get_commitref(&mut c)?),
            _ => return Err(TokenError::Malformed),
        },
    };
    if !c.done() || body.canonical_bytes()? != bytes {
        return Err(TokenError::Malformed);
    }
    Ok(body)
}

fn put_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn put_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_le_bytes());
}

fn put_commitref(out: &mut Vec<u8>, value: &CommitRef) {
    out.extend_from_slice(&value.object_id);
    out.extend_from_slice(&value.commit_hash);
    out.extend_from_slice(&value.key_epoch.to_le_bytes());
    out.push(value.encoding_id);
}

fn put_objref(out: &mut Vec<u8>, value: &ObjRef) {
    out.extend_from_slice(&value.object_id);
    out.extend_from_slice(&value.digest);
    out.push(value.encoding_id);
    out.extend_from_slice(&value.key_epoch.to_le_bytes());
    out.extend_from_slice(&value.raw_len.to_le_bytes());
    out.extend_from_slice(&value.wire_len.to_le_bytes());
    out.extend_from_slice(&value.wire_b3);
}

struct Cursor<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, at: 0 }
    }

    fn done(&self) -> bool {
        self.at == self.bytes.len()
    }

    fn bytes_exact(&mut self, len: usize) -> Result<&'a [u8], TokenError> {
        let end = self.at.checked_add(len).ok_or(TokenError::Malformed)?;
        let value = self.bytes.get(self.at..end).ok_or(TokenError::Malformed)?;
        self.at = end;
        Ok(value)
    }

    fn u8(&mut self) -> Result<u8, TokenError> {
        Ok(*self.bytes_exact(1)?.first().ok_or(TokenError::Malformed)?)
    }

    fn u32(&mut self) -> Result<u32, TokenError> {
        Ok(u32::from_le_bytes(
            self.bytes_exact(4)?
                .try_into()
                .map_err(|_| TokenError::Malformed)?,
        ))
    }

    fn u64(&mut self) -> Result<u64, TokenError> {
        Ok(u64::from_le_bytes(
            self.bytes_exact(8)?
                .try_into()
                .map_err(|_| TokenError::Malformed)?,
        ))
    }

    fn fixed<const N: usize>(&mut self) -> Result<[u8; N], TokenError> {
        self.bytes_exact(N)?
            .try_into()
            .map_err(|_| TokenError::Malformed)
    }
}

fn get_commitref(c: &mut Cursor<'_>) -> Result<CommitRef, TokenError> {
    Ok(CommitRef {
        object_id: c.fixed()?,
        commit_hash: c.fixed()?,
        key_epoch: c.u32()?,
        encoding_id: c.u8()?,
    })
}

fn get_objref(c: &mut Cursor<'_>) -> Result<ObjRef, TokenError> {
    Ok(ObjRef {
        object_id: c.fixed()?,
        digest: c.fixed()?,
        encoding_id: c.u8()?,
        key_epoch: c.u32()?,
        raw_len: c.u64()?,
        wire_len: c.u64()?,
        wire_b3: c.fixed()?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body() -> TokenBody {
        TokenBody {
            fmt: TOKEN_FMT,
            account_id: [1; 16],
            session_ref: [2; 16],
            term: 7,
            account_generation: 3,
            holder: [4; 16],
            token_seq: 9,
            predecessor_token_hash: [5; 32],
            control_head: [6; 32],
            lineage_id: [7; 16],
            last_seq: 12,
            fence_epoch: 13,
            folded_commit: Some(CommitRef {
                object_id: [8; 16],
                commit_hash: [9; 32],
                key_epoch: 2,
                encoding_id: 1,
            }),
            tails: vec![ObjRef {
                object_id: [10; 16],
                digest: [11; 32],
                encoding_id: 1,
                key_epoch: 2,
                raw_len: 4096,
                wire_len: 4200,
                wire_b3: [14; 32],
            }],
            hints: TokenHints {
                segment_id: [12; 16],
                end_offset: 99,
                end_hash: [13; 32],
            },
        }
    }

    #[test]
    fn token_body_round_trip_and_domain_hash() {
        let body = body();
        let bytes = body.canonical_bytes().unwrap();
        assert_eq!(TokenBody::decode(&bytes).unwrap(), body);
        assert_ne!(token_hash(&bytes), *blake3::hash(&bytes).as_bytes());
    }

    #[test]
    fn v3_object_digest_covers_stored_envelope_and_ciphertext_binds_id() {
        use crate::envelope::{ObjectContext, ObjectType};
        let key = SigningKey::from_bytes(&[7; 32]);
        let context = ObjectContext {
            account_id: [1; 16],
            keyset_id: [2; 16],
            object_id: [3; 16],
            object_type: ObjectType::Token,
            key_epoch: 1,
            encoding: crate::envelope::Encoding::Raw,
        };
        let blob = TokenBlob::seal(
            context.object_id,
            &[4; 32],
            &context,
            &[5; 24],
            &body().sign(&key).unwrap(),
        )
        .unwrap();
        assert_eq!(blob.object_b3(), *blake3::hash(&blob.wire).as_bytes());
        assert_ne!(blob.object_b3(), blob.wire_b3());
        assert!(blob.open(&[4; 32], &context).is_ok());
        let wrong = ObjectContext {
            object_id: [6; 16],
            ..context
        };
        assert!(blob.open(&[4; 32], &wrong).is_err());
    }

    #[test]
    fn signature_and_header_bind_blob_and_fold() {
        let key = SigningKey::from_bytes(&[42; 32]);
        let signed = body().sign(&key).unwrap();
        assert!(signed.verify(&key.verifying_key()));
        let h = AncestryHeader::sign(
            signed
                .body
                .header_body_with_predecessor_hash([0; 32])
                .unwrap(),
            [3; 32],
            None,
            &key,
        )
        .unwrap();
        assert!(h.verify(&key.verifying_key()));
        assert_eq!(
            AncestryHeader::decode(&h.canonical_bytes().unwrap()).unwrap(),
            h
        );
        let mut changed = h.clone();
        changed.token_blob_b3[0] ^= 1;
        assert!(!changed.verify(&key.verifying_key()));
    }

    #[test]
    fn cap_and_cap_plus_one_are_rejected() {
        let mut body = body();
        body.tails = (0..=MAX_TOKEN_TAILS)
            .map(|i| ObjRef {
                object_id: (i as u128).to_le_bytes(),
                digest: [0; 32],
                encoding_id: 0,
                key_epoch: 0,
                raw_len: 0,
                wire_len: 0,
                wire_b3: [0; 32],
            })
            .collect();
        assert_eq!(body.canonical_bytes(), Err(TokenError::OverCap));
        body.tails.truncate(MAX_TOKEN_TAILS);
        assert!(body.canonical_bytes().is_ok());
    }

    #[test]
    fn fold_marker_caps_direct_archives_at_62() {
        let refs: Vec<_> = (0u128..63)
            .map(|i| ObjRef {
                object_id: i.to_be_bytes(),
                digest: [0; 32],
                encoding_id: 0,
                key_epoch: 0,
                raw_len: 0,
                wire_len: 0,
                wire_b3: [0; 32],
            })
            .collect();
        let marker = FoldMarker::new(refs[0].clone(), refs[..62].to_vec()).unwrap();
        assert_eq!(
            FoldMarker::decode(&marker.canonical_bytes().unwrap()),
            Ok(marker)
        );
        assert_eq!(
            FoldMarker::new(refs[0].clone(), refs.clone()),
            Err(TokenError::OverCap)
        );
        let over = FoldMarker {
            archive: refs[0].clone(),
            cumulative_index_len: 63,
            cumulative_index: refs,
        };
        assert_eq!(over.canonical_bytes(), Err(TokenError::InvalidFold));
        let mut wire = Vec::new();
        put_objref(&mut wire, &over.archive);
        put_u32(&mut wire, 63);
        for reference in &over.cumulative_index {
            put_objref(&mut wire, reference);
        }
        assert_eq!(FoldMarker::decode(&wire), Err(TokenError::OverCap));
    }

    #[test]
    fn header_archive_round_trips_and_rejects_invalid_lengths() {
        let key = SigningKey::from_bytes(&[42; 32]);
        let header = AncestryHeader::sign(
            body().header_body_with_predecessor_hash([0; 32]).unwrap(),
            [3; 32],
            None,
            &key,
        )
        .unwrap()
        .canonical_bytes()
        .unwrap();
        let archive = encode_header_archive(&[header.clone(), header.clone()]);
        assert_eq!(
            decode_header_archive(&archive).unwrap(),
            vec![header.clone(), header]
        );
        assert!(decode_header_archive(&[]).is_err());
        assert!(decode_header_archive(&encode_header_archive(&[])).is_err());
        for length in 0..archive.len() {
            assert!(decode_header_archive(&archive[..length]).is_err());
        }
    }
}
