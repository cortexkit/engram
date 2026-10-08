//! Session token-CAS wire codecs shared by the client and Worker.
//! Durable lease, authorization and replay policies belong to the row-backed
//! session implementation, not a parallel in-memory gateway.

use std::collections::BTreeSet;

use crate::cloud::token::{
    AncestryHeader, FoldMarker, TokenBlob, TokenError, MAX_CUMULATIVE_ARCHIVES, MAX_PROTECTED_UNION,
};
use crate::signed_req::TokenHeadCasSubtype;

pub const FORCE_RETIRE_DELAY_MS: u64 = 7 * 24 * 60 * 60 * 1000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionError {
    Malformed,
    Token(TokenError),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenCasRequest {
    pub expected_term: u64,
    pub expected_blob_b3: [u8; 32],
    pub new_blob: TokenBlob,
    pub ancestry_header: AncestryHeader,
    pub fold_marker: Option<FoldMarker>,
    /// Authenticated closure of the token's tails, folded commit, and
    /// archive-index objects.  The DO stores this because it cannot decrypt.
    pub protected_union: Vec<[u8; 16]>,
}

impl TokenCasRequest {
    /// Build the authenticated closure from the plaintext token fields and
    /// the fold marker. Object ids are sorted so the request has one wire
    /// representation regardless of the order in which refs were gathered.
    pub fn protected_union_for(
        body: &crate::cloud::token::TokenBody,
        fold_marker: Option<&FoldMarker>,
    ) -> Result<Vec<[u8; 16]>, SessionError> {
        Self::protected_union_with_index_ids(body, fold_marker, &[])
    }

    /// Include index objects in the authenticated closure without flattening
    /// their slab and archive children into the token's protected union.
    pub fn protected_union_with_index_ids(
        body: &crate::cloud::token::TokenBody,
        fold_marker: Option<&FoldMarker>,
        index_ids: &[[u8; 16]],
    ) -> Result<Vec<[u8; 16]>, SessionError> {
        let mut ids = BTreeSet::new();
        ids.extend(index_ids.iter().copied());
        ids.extend(body.tails.iter().map(|reference| reference.object_id));
        if let Some(commit) = &body.folded_commit {
            ids.insert(commit.object_id);
        }
        if let Some(marker) = fold_marker {
            ids.insert(marker.archive.object_id);
            ids.extend(
                marker
                    .cumulative_index
                    .iter()
                    .map(|reference| reference.object_id),
            );
        }
        let ids: Vec<[u8; 16]> = ids.into_iter().collect();
        validate_protected_union(&ids)?;
        Ok(ids)
    }

    fn encode_fields(&self) -> Result<Vec<u8>, SessionError> {
        let blob = self.new_blob.encoded();
        let header = self
            .ancestry_header
            .canonical_bytes()
            .map_err(SessionError::Token)?;
        let fold = self
            .fold_marker
            .as_ref()
            .map(FoldMarker::canonical_bytes)
            .transpose()
            .map_err(SessionError::Token)?;
        let mut out = Vec::with_capacity(1 + 8 + 32 + 4 + blob.len() + 4 + header.len() + 1);
        out.extend_from_slice(&self.expected_term.to_le_bytes());
        out.extend_from_slice(&self.expected_blob_b3);
        put_u32(&mut out, blob.len() as u32);
        out.extend_from_slice(&blob);
        put_u32(&mut out, header.len() as u32);
        out.extend_from_slice(&header);
        match fold {
            None => out.push(0),
            Some(bytes) => {
                out.push(1);
                out.extend_from_slice(&bytes);
            }
        }
        validate_protected_union(&self.protected_union)?;
        put_u32(&mut out, self.protected_union.len() as u32);
        for object_id in &self.protected_union {
            out.extend_from_slice(object_id);
        }
        put_u32(&mut out, 0);
        Ok(out)
    }

    /// Encode the account-declared index ids alongside the opaque token closure.
    /// The list is authenticated by the same request signature as the union.
    pub fn encode_with_index_ids(&self, index_ids: &[[u8; 16]]) -> Result<Vec<u8>, SessionError> {
        validate_protected_union(index_ids)?;
        let mut out = self.encode()?;
        out.truncate(out.len() - 4);
        put_u32(&mut out, index_ids.len() as u32);
        for id in index_ids {
            out.extend_from_slice(id);
        }
        Ok(out)
    }

    /// Encode the complete TokenHeadCas token-CAS body, including subtype 1.
    pub fn encode(&self) -> Result<Vec<u8>, SessionError> {
        let mut out = vec![TokenHeadCasSubtype::TokenCas as u8];
        out.extend_from_slice(&self.encode_fields()?);
        Ok(out)
    }

    /// Encode the frozen request plus the signer acknowledgement trailer.
    pub fn encode_with_ack(&self, ack_through_seq: u64) -> Result<Vec<u8>, SessionError> {
        let mut out = self.encode()?;
        out.extend_from_slice(&ack_through_seq.to_le_bytes());
        Ok(out)
    }

    pub fn ack_through_seq(body: &[u8]) -> Result<u64, SessionError> {
        if body.first() != Some(&(TokenHeadCasSubtype::TokenCas as u8)) {
            return Err(SessionError::Malformed);
        }
        Self::decode_fields_and_indexes(&body[1..], true).map(|(_, _, ack)| ack)
    }

    fn decode_fields(body: &[u8]) -> Result<Self, SessionError> {
        Self::decode_fields_and_indexes(body, false).map(|(request, _, _)| request)
    }

    fn decode_fields_and_indexes(
        body: &[u8],
        allow_ack: bool,
    ) -> Result<(Self, Vec<[u8; 16]>, u64), SessionError> {
        let mut c = Cursor::new(body);
        let expected_term = c.u64()?;
        let expected_blob_b3 = c.fixed()?;
        let blob_len = c.u32()? as usize;
        if blob_len == 0 || blob_len > crate::cloud::token::MAX_TOKEN_BLOB_BYTES {
            return Err(SessionError::Malformed);
        }
        let new_blob = TokenBlob::decode(c.bytes_exact(blob_len)?).map_err(SessionError::Token)?;
        let header_len = c.u32()? as usize;
        if header_len == 0 || header_len > crate::cloud::token::MAX_HEADER_BYTES {
            return Err(SessionError::Malformed);
        }
        let ancestry_header =
            AncestryHeader::decode(c.bytes_exact(header_len)?).map_err(SessionError::Token)?;
        let fold_marker = match c.u8()? {
            0 => None,
            1 => Some(decode_fold_marker(&mut c)?),
            _ => return Err(SessionError::Malformed),
        };
        let union_count = c.u32()? as usize;
        if union_count > MAX_PROTECTED_UNION {
            return Err(SessionError::Token(TokenError::OverCap));
        }
        let mut protected_union = Vec::with_capacity(union_count);
        for _ in 0..union_count {
            protected_union.push(c.fixed()?);
        }
        validate_protected_union(&protected_union)?;
        let index_count = c.u32()? as usize;
        if index_count > MAX_PROTECTED_UNION {
            return Err(SessionError::Token(TokenError::OverCap));
        }
        let mut index_ids = Vec::with_capacity(index_count);
        for _ in 0..index_count {
            index_ids.push(c.fixed()?);
        }
        validate_protected_union(&index_ids)?;
        // Length-delimited fields determine one canonical boundary. Only an
        // eight-byte acknowledgement may follow it, so no trial decoding of
        // the full encrypted token or alternate truncations is necessary.
        let ack = if c.done() {
            0
        } else if allow_ack && c.bytes.len() - c.at == 8 {
            c.u64()?
        } else {
            return Err(SessionError::Malformed);
        };
        Ok((
            Self {
                expected_term,
                expected_blob_b3,
                new_blob,
                ancestry_header,
                fold_marker,
                protected_union,
            },
            index_ids,
            ack,
        ))
    }

    pub fn decode(body: &[u8]) -> Result<Self, SessionError> {
        if body.first() != Some(&(TokenHeadCasSubtype::TokenCas as u8)) {
            return Err(SessionError::Malformed);
        }
        Self::decode_fields(&body[1..])
    }

    /// Decode a TokenHeadCas token-CAS body with or without its signer
    /// acknowledgement trailer: the form the session object keeps in its
    /// settlement outbox.
    pub fn decode_with_optional_ack(body: &[u8]) -> Result<Self, SessionError> {
        Self::decode_with_indexes_and_optional_ack(body).map(|(request, _)| request)
    }

    /// Read the authenticated index list with or without a signer acknowledgement.
    pub fn index_ids_with_optional_ack(body: &[u8]) -> Result<Vec<[u8; 16]>, SessionError> {
        Self::decode_with_indexes_and_optional_ack(body).map(|(_, ids)| ids)
    }

    fn decode_with_indexes_and_optional_ack(
        body: &[u8],
    ) -> Result<(Self, Vec<[u8; 16]>), SessionError> {
        if body.first() != Some(&(TokenHeadCasSubtype::TokenCas as u8)) {
            return Err(SessionError::Malformed);
        }
        Self::decode_fields_and_indexes(&body[1..], true).map(|(request, ids, _)| (request, ids))
    }
}

fn decode_fold_marker(c: &mut Cursor<'_>) -> Result<FoldMarker, SessionError> {
    const OBJECT_REFERENCE_BYTES: usize = 16 + 32 + 1 + 4 + 8 + 8 + 32;
    let start = c.at;
    c.bytes_exact(OBJECT_REFERENCE_BYTES)?;
    let count = c.u32()? as usize;
    if count == 0 || count > MAX_CUMULATIVE_ARCHIVES {
        return Err(SessionError::Token(TokenError::OverCap));
    }
    c.bytes_exact(count * OBJECT_REFERENCE_BYTES)?;
    FoldMarker::decode(&c.bytes[start..c.at]).map_err(SessionError::Token)
}

fn validate_protected_union(union: &[[u8; 16]]) -> Result<(), SessionError> {
    if union.len() > MAX_PROTECTED_UNION || union.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err(SessionError::Token(TokenError::OverCap));
    }
    Ok(())
}

fn put_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

/// Cursor errors stay local to the request codec so truncated request framing
/// remains SessionError::Malformed rather than a token-content failure.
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
    fn bytes_exact(&mut self, len: usize) -> Result<&'a [u8], SessionError> {
        let end = self.at.checked_add(len).ok_or(SessionError::Malformed)?;
        let value = self
            .bytes
            .get(self.at..end)
            .ok_or(SessionError::Malformed)?;
        self.at = end;
        Ok(value)
    }
    fn u8(&mut self) -> Result<u8, SessionError> {
        Ok(self.bytes_exact(1)?[0])
    }
    fn u32(&mut self) -> Result<u32, SessionError> {
        Ok(u32::from_le_bytes(self.bytes_exact(4)?.try_into().unwrap()))
    }
    fn u64(&mut self) -> Result<u64, SessionError> {
        Ok(u64::from_le_bytes(self.bytes_exact(8)?.try_into().unwrap()))
    }
    fn fixed<const N: usize>(&mut self) -> Result<[u8; N], SessionError> {
        self.bytes_exact(N)?
            .try_into()
            .map_err(|_| SessionError::Malformed)
    }
}
