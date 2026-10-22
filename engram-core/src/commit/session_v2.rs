//! Retention-aware session formats. Legacy types remain strict ESC1/ESI1;
//! these types require an explicit cloud-plane capability for every write.

use super::*;
use crate::session_index::{RunningSha256, STREAM_LABEL_MAX};
use crate::session_plane::require_session_retention_plane;
use std::collections::BTreeSet;

pub const SESSION_STREAM_SLOTS: usize = 32;
pub const SESSION_CUT_RESERVATIONS: usize = 16;
const COMMIT_MAGIC: [u8; 4] = *b"ESC2";
const INDEX_MAGIC: [u8; 4] = *b"ESI2";
const CTX_COMMIT_V2: &str = "engram/v2/session-commit";

/// A slot's identity is its position, not the lexical order of its label.
/// The hash parts represent the prefix ending at `floor`, not at `end`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionStream {
    pub label: String,
    pub floor: u64,
    pub sha_chaining: [u8; 32],
    pub sha_tail: Vec<u8>,
    pub end: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionCutReservation {
    pub cut_id: [u8; 16],
}

/// The stream vector is append-only across commits. A publisher must call
/// `validate_successor` against the authenticated previous commit before the
/// head's compare-and-swap publication.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionCommitV2 {
    pub history: SessionCommit,
    pub streams: Vec<SessionStream>,
    pub reservations: Vec<SessionCutReservation>,
}

impl SessionCommitV2 {
    fn validate(&self) -> Result<(), &'static str> {
        if self.history.closed_super_indexes.len() > SESSION_SUPER_SLOTS {
            return Err("session_index_slots_exhausted");
        }
        if self.streams.len() > SESSION_STREAM_SLOTS {
            return Err("stream_table_full");
        }
        if self.reservations.len() > SESSION_CUT_RESERVATIONS {
            return Err("cut_reservations_full");
        }
        let mut labels = BTreeSet::new();
        for stream in &self.streams {
            if stream.label.is_empty() || stream.label.len() > STREAM_LABEL_MAX {
                return Err("session_stream_label_invalid");
            }
            if !labels.insert(&stream.label) {
                return Err("session_stream_duplicate");
            }
            if stream.floor > stream.end
                || RunningSha256::from_parts(stream.sha_chaining, &stream.sha_tail, stream.floor)
                    .is_none()
                || (stream.floor == 0
                    && stream.sha_chaining != RunningSha256::new().chaining_value())
            {
                return Err("session_stream_state_invalid");
            }
        }
        let mut cuts = BTreeSet::new();
        for reservation in &self.reservations {
            if !cuts.insert(reservation.cut_id) {
                return Err("session_cut_reservation_duplicate");
            }
        }
        Ok(())
    }

    /// Slots cannot disappear or change labels, and authenticated offsets cannot
    /// retreat. A fixed floor also has a fixed prefix hash state.
    pub fn validate_successor(&self, previous: &Self) -> Result<(), &'static str> {
        self.validate()?;
        previous.validate()?;
        if self.streams.len() < previous.streams.len() {
            return Err("session_stream_table_not_append_only");
        }
        for (old, new) in previous.streams.iter().zip(&self.streams) {
            if old.label != new.label {
                return Err("session_stream_table_not_append_only");
            }
            if new.floor < old.floor
                || new.end < old.end
                || (new.floor == old.floor
                    && (new.sha_chaining != old.sha_chaining || new.sha_tail != old.sha_tail))
            {
                return Err("session_stream_state_regressed");
            }
        }
        Ok(())
    }

    pub fn encode(&self, plane_version: u64) -> Result<Vec<u8>, &'static str> {
        require_session_retention_plane(plane_version)?;
        self.canonical_bytes()
    }

    fn canonical_bytes(&self) -> Result<Vec<u8>, &'static str> {
        self.validate()?;
        let mut e = Enc::default();
        e.bytes_fixed(&COMMIT_MAGIC);
        self.history.encode_fields(&mut e);
        e.u32(self.streams.len() as u32);
        for stream in &self.streams {
            e.bytes(stream.label.as_bytes());
            e.u64(stream.floor);
            e.bytes_fixed(&stream.sha_chaining);
            e.bytes(&stream.sha_tail);
            e.u64(stream.end);
        }
        e.u32(self.reservations.len() as u32);
        for reservation in &self.reservations {
            e.bytes_fixed(&reservation.cut_id);
        }
        Ok(e.0)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, &'static str> {
        let malformed = "session_commit_malformed";
        let mut c = decode::Cursor::new(bytes);
        if c.fixed::<4>() != Some(COMMIT_MAGIC) {
            return Err(malformed);
        }
        let history = SessionCommit::decode_fields(&mut c)?;
        let count = c.u32().ok_or(malformed)? as usize;
        if count > SESSION_STREAM_SLOTS {
            return Err("stream_table_full");
        }
        let mut streams = Vec::with_capacity(count);
        for _ in 0..count {
            let label = c.bytes().ok_or(malformed)?;
            if label.is_empty() || label.len() > STREAM_LABEL_MAX {
                return Err("session_stream_label_invalid");
            }
            let label = std::str::from_utf8(label)
                .map_err(|_| malformed)?
                .to_owned();
            streams.push(SessionStream {
                label,
                floor: c.u64().ok_or(malformed)?,
                sha_chaining: c.fixed().ok_or(malformed)?,
                sha_tail: {
                    let tail = c.bytes().ok_or(malformed)?;
                    if tail.len() >= 64 {
                        return Err("session_stream_state_invalid");
                    }
                    tail.to_vec()
                },
                end: c.u64().ok_or(malformed)?,
            });
        }
        let count = c.u32().ok_or(malformed)? as usize;
        if count > SESSION_CUT_RESERVATIONS {
            return Err("cut_reservations_full");
        }
        let mut reservations = Vec::with_capacity(count);
        for _ in 0..count {
            reservations.push(SessionCutReservation {
                cut_id: c.fixed().ok_or(malformed)?,
            });
        }
        if !c.done() {
            return Err(malformed);
        }
        let body = Self {
            history,
            streams,
            reservations,
        };
        body.validate()?;
        Ok(body)
    }
}

/// Signatures cover the complete ESC2 body, including both bounded tables.
/// Decoding is not authentication: verify with the authorized writer's key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedSessionCommitV2 {
    pub body: SessionCommitV2,
    pub sig: [u8; 64],
}

impl SignedSessionCommitV2 {
    pub fn build(
        body: SessionCommitV2,
        key: &SigningKey,
        plane_version: u64,
    ) -> Result<Self, &'static str> {
        require_session_retention_plane(plane_version)?;
        let digest = ctx_hash(CTX_COMMIT_V2, &body.canonical_bytes()?);
        Ok(Self {
            body,
            sig: key.sign(&digest).to_bytes(),
        })
    }

    pub fn commit_hash(&self) -> Result<[u8; 32], &'static str> {
        Ok(ctx_hash(CTX_COMMIT_V2, &self.body.canonical_bytes()?))
    }

    pub fn verify(&self, key: &VerifyingKey) -> bool {
        let Ok(digest) = self.commit_hash() else {
            return false;
        };
        key.verify_strict(&digest, &Signature::from_bytes(&self.sig))
            .is_ok()
    }

    pub fn to_plaintext(&self, plane_version: u64) -> Result<Vec<u8>, &'static str> {
        let mut bytes = self.body.encode(plane_version)?;
        bytes.extend_from_slice(&self.sig);
        Ok(bytes)
    }

    pub fn decode_plaintext(bytes: &[u8]) -> Result<Self, &'static str> {
        let split = bytes
            .len()
            .checked_sub(64)
            .ok_or("session_commit_malformed")?;
        let body = SessionCommitV2::decode(&bytes[..split])?;
        let sig = bytes[split..]
            .try_into()
            .map_err(|_| "session_commit_malformed")?;
        Ok(Self { body, sig })
    }
}

/// A reader can accept both generations while legacy writers continue using
/// `SignedSessionCommit`. Verification never requires enabling retention writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodedSessionCommit {
    V1(SignedSessionCommit),
    V2(SignedSessionCommitV2),
}

impl DecodedSessionCommit {
    pub fn decode_plaintext(bytes: &[u8]) -> Result<Self, &'static str> {
        match bytes.get(..4) {
            Some(b"ESC1") => SignedSessionCommit::decode_plaintext(bytes).map(Self::V1),
            Some(b"ESC2") => SignedSessionCommitV2::decode_plaintext(bytes).map(Self::V2),
            _ => Err("session_commit_malformed"),
        }
    }

    pub fn verify(&self, key: &VerifyingKey) -> bool {
        match self {
            Self::V1(commit) => commit.verify(key),
            Self::V2(commit) => commit.verify(key),
        }
    }

    pub fn history(&self) -> &SessionCommit {
        match self {
            Self::V1(commit) => &commit.body,
            Self::V2(commit) => &commit.body.history,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionStreamRange {
    pub stream_slot: u8,
    pub start: u64,
    pub end: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionSlabSummary {
    pub first_seq: u64,
    pub last_seq: u64,
    pub ranges: Vec<SessionStreamRange>,
}

impl SessionSlabSummary {
    fn validate(&self) -> Result<(), &'static str> {
        if self.first_seq == 0 || self.last_seq < self.first_seq {
            return Err("session_index_sequence_invalid");
        }
        if self.ranges.len() > SESSION_STREAM_SLOTS {
            return Err("session_index_ranges_exceeded");
        }
        let mut seen = BTreeSet::new();
        for range in &self.ranges {
            if range.stream_slot as usize >= SESSION_STREAM_SLOTS || range.start >= range.end {
                return Err("session_index_range_invalid");
            }
            if !seen.insert(range.stream_slot) {
                return Err("session_index_stream_duplicate");
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionIndexEntryV2 {
    pub kind: SessionIndexChildKind,
    pub obj: ObjRef,
    pub summary: Option<SessionSlabSummary>,
}

/// Entries, including summary-less slabs and header archives, retain their
/// original position. Only slab entries can carry a record summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionIndexV2 {
    pub level: SessionIndexLevel,
    pub entries: Vec<SessionIndexEntryV2>,
}

impl From<SessionIndex> for SessionIndexV2 {
    fn from(index: SessionIndex) -> Self {
        Self {
            level: index.level,
            entries: index
                .entries
                .into_iter()
                .map(|entry| SessionIndexEntryV2 {
                    kind: entry.kind,
                    obj: entry.obj,
                    summary: None,
                })
                .collect(),
        }
    }
}

impl SessionIndexV2 {
    pub fn encode(&self, plane_version: u64) -> Result<Vec<u8>, &'static str> {
        require_session_retention_plane(plane_version)?;
        if self.entries.len() > SESSION_INDEX_FANOUT {
            return Err("session_index_fanout_exceeded");
        }
        let mut e = Enc::default();
        e.bytes_fixed(&INDEX_MAGIC);
        e.u8(self.level as u8);
        e.u32(self.entries.len() as u32);
        for entry in &self.entries {
            if !self.level.allows(entry.kind) {
                return Err("session_index_child_kind_invalid");
            }
            e.u8(entry.kind as u8);
            enc_objref(&mut e, &entry.obj);
            e.u8(u8::from(entry.summary.is_some()));
            if let Some(summary) = &entry.summary {
                if entry.kind != SessionIndexChildKind::Slab {
                    return Err("session_index_summary_kind_invalid");
                }
                summary.validate()?;
                e.u64(summary.first_seq);
                e.u64(summary.last_seq);
                e.u32(summary.ranges.len() as u32);
                for range in &summary.ranges {
                    e.u8(range.stream_slot);
                    e.u64(range.start);
                    e.u64(range.end);
                }
            }
        }
        Ok(e.0)
    }

    /// Read either index generation without losing legacy entries or order.
    /// Re-encoding this representation explicitly upgrades it to ESI2.
    pub fn decode(bytes: &[u8]) -> Result<Self, &'static str> {
        if bytes.starts_with(&SESSION_INDEX_MAGIC) {
            return SessionIndex::decode(bytes).map(Self::from);
        }
        let malformed = "session_index_malformed";
        let mut c = decode::Cursor::new(bytes);
        if c.fixed::<4>() != Some(INDEX_MAGIC) {
            return Err(malformed);
        }
        let level = match c.u8() {
            Some(0) => SessionIndexLevel::Leaf,
            Some(1) => SessionIndexLevel::Super,
            _ => return Err("session_index_level_unknown"),
        };
        let count = c.u32().ok_or(malformed)? as usize;
        if count > SESSION_INDEX_FANOUT {
            return Err("session_index_fanout_exceeded");
        }
        let mut entries = Vec::with_capacity(count);
        for _ in 0..count {
            let kind = match c.u8() {
                Some(0) => SessionIndexChildKind::Slab,
                Some(1) => SessionIndexChildKind::HeaderArchive,
                Some(2) => SessionIndexChildKind::LeafIndex,
                _ => return Err("session_index_child_kind_unknown"),
            };
            if !level.allows(kind) {
                return Err("session_index_child_kind_invalid");
            }
            let obj = decode::objref(&mut c).ok_or(malformed)?;
            let summary = match c.u8() {
                Some(0) => None,
                Some(1) => {
                    if kind != SessionIndexChildKind::Slab {
                        return Err("session_index_summary_kind_invalid");
                    }
                    let first_seq = c.u64().ok_or(malformed)?;
                    let last_seq = c.u64().ok_or(malformed)?;
                    let count = c.u32().ok_or(malformed)? as usize;
                    if count > SESSION_STREAM_SLOTS {
                        return Err("session_index_ranges_exceeded");
                    }
                    let mut ranges = Vec::with_capacity(count);
                    for _ in 0..count {
                        ranges.push(SessionStreamRange {
                            stream_slot: c.u8().ok_or(malformed)?,
                            start: c.u64().ok_or(malformed)?,
                            end: c.u64().ok_or(malformed)?,
                        });
                    }
                    let summary = SessionSlabSummary {
                        first_seq,
                        last_seq,
                        ranges,
                    };
                    summary.validate()?;
                    Some(summary)
                }
                _ => return Err(malformed),
            };
            entries.push(SessionIndexEntryV2 { kind, obj, summary });
        }
        if !c.done() {
            return Err(malformed);
        }
        Ok(Self { level, entries })
    }
}

#[cfg(test)]
mod tests;
