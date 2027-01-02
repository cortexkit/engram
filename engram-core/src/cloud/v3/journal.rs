//! Signed ESJ1 plaintext for a zstd-encoded Slab. The envelope supplies
//! encryption and compression; the journal binds each record range to its copy.

use super::{codec::Reader, Id};
use crate::session_index::{parse_record_frame_prefix, RunningSha256, STREAM_LABEL_MAX};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_ENTRIES: usize = 64;
pub const MAX_ENTRY_BYTES: usize = 256 * 1024;
pub const MAX_PLAINTEXT_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_WIRE_BYTES: u64 = 5 * 1024 * 1024;
const DOMAIN: &[u8] = b"engram/v1/session-journal";
const MAGIC: &[u8; 4] = b"ESJ1";
const SIGNATURE_LEN: usize = 64;
const MIN_STREAM_BYTES: usize = 2 + 2 * (8 + 32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid session journal")]
pub struct InvalidJournal;

impl From<super::codec::Invalid> for InvalidJournal {
    fn from(_: super::codec::Invalid) -> Self {
        Self
    }
}

type Result<T> = std::result::Result<T, InvalidJournal>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JournalHeader {
    pub account: Id,
    pub device: Id,
    pub term: u64,
    pub instance: Id,
    pub account_generation: u32,
    pub control_head: [u8; 32],
    pub time_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BaseHead {
    Empty,
    Saved {
        seq: u64,
        token_object_id: Id,
        header_hash: [u8; 32],
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Endpoint {
    pub offset: u64,
    pub digest: [u8; 32],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamSpan {
    pub before: Endpoint,
    pub after: Endpoint,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EntryBase {
    pub session_ref: Id,
    pub copy_id: Option<Id>,
    pub head: BaseHead,
    pub last_seq: u64,
}

/// An encoder input with the entry identity and the packed write-ahead log records.
pub struct EntryDraft<'a> {
    pub base: EntryBase,
    pub first_seq: u64,
    pub last_seq: u64,
    pub streams: BTreeMap<String, StreamSpan>,
    pub records: &'a [u8],
}

/// Running states come from the verified head, not from claims in the journal.
pub struct TrustedBase<'a> {
    pub base: EntryBase,
    pub streams: &'a BTreeMap<String, RunningSha256>,
}

/// A signature checked with the supplied key. The caller must establish that
/// this key was active at the header's control head for this account/device.
#[derive(Debug)]
pub struct SignedJournal<'a> {
    header: JournalHeader,
    entries: BTreeMap<Id, &'a [u8]>,
}

/// This entry's framing was checked, but its base and prefix digests have not
/// been compared with authenticated history. Records are not exposed yet.
#[derive(Debug)]
pub struct ParsedEntry<'a> {
    base: EntryBase,
    first_seq: u64,
    last_seq: u64,
    streams: BTreeMap<&'a str, StreamSpan>,
    records: &'a [u8],
}

#[derive(Debug)]
pub struct VerifiedEntry<'a>(ParsedEntry<'a>);

fn endpoint(reader: &mut Reader<'_>) -> Result<Endpoint> {
    Ok(Endpoint {
        offset: reader.u64()?,
        digest: reader.array()?,
    })
}

impl<'a> ParsedEntry<'a> {
    fn decode(bytes: &'a [u8]) -> Result<Self> {
        if bytes.len() > MAX_ENTRY_BYTES {
            return Err(InvalidJournal);
        }
        let mut r = Reader(bytes);
        let session_ref = r.array()?;
        let copy_id = match r.u8()? {
            0 => None,
            1 => Some(r.array()?),
            _ => return Err(InvalidJournal),
        };
        let head = match r.u8()? {
            0 => BaseHead::Empty,
            1 => BaseHead::Saved {
                seq: r.u64()?,
                token_object_id: r.array()?,
                header_hash: r.array()?,
            },
            _ => return Err(InvalidJournal),
        };
        let base = EntryBase {
            session_ref,
            copy_id,
            head,
            last_seq: r.u64()?,
        };
        let first_seq = r.u64()?;
        let last_seq = r.u64()?;
        let stream_count = u16::from_le_bytes(r.array()?) as usize;
        if stream_count == 0 || stream_count > r.0.len() / MIN_STREAM_BYTES {
            return Err(InvalidJournal);
        }
        let mut streams = BTreeMap::new();
        for _ in 0..stream_count {
            let len = r.u8()? as usize;
            if !(1..=STREAM_LABEL_MAX).contains(&len) {
                return Err(InvalidJournal);
            }
            let label = std::str::from_utf8(r.take(len)?).map_err(|_| InvalidJournal)?;
            if streams
                .last_key_value()
                .is_some_and(|(previous, _)| *previous >= label)
            {
                return Err(InvalidJournal);
            }
            streams.insert(
                label,
                StreamSpan {
                    before: endpoint(&mut r)?,
                    after: endpoint(&mut r)?,
                },
            );
        }
        let entry = Self {
            base,
            first_seq,
            last_seq,
            streams,
            records: r.0,
        };
        entry.check_records(None)?;
        Ok(entry)
    }

    pub fn base(&self) -> EntryBase {
        self.base
    }

    /// Validate the claimed base, stream offsets and digests before exposing
    /// any packed records. A stream missing from the head starts empty.
    pub fn verify(self, trusted: &TrustedBase<'_>) -> Result<VerifiedEntry<'a>> {
        if self.base != trusted.base {
            return Err(InvalidJournal);
        }
        self.check_records(Some(trusted.streams))?;
        Ok(VerifiedEntry(self))
    }

    /// Validate a remaining tail from a newer checked head. The caller must
    /// establish ancestry and compare the still-readable overlapping frames.
    /// Each running state is at that stream's end in the newer head.
    pub fn verify_from_boundary(self, trusted: &TrustedBase<'_>) -> Result<VerifiedEntry<'a>> {
        let BaseHead::Saved { seq: head_seq, .. } = trusted.base.head else {
            return Err(InvalidJournal);
        };
        let base_seq = match self.base.head {
            BaseHead::Empty => 0,
            BaseHead::Saved { seq, .. } => seq,
        };
        if self.base.session_ref != trusted.base.session_ref
            || self.base.copy_id != trusted.base.copy_id
            || base_seq >= head_seq
            || self.base.last_seq > trusted.base.last_seq
            || trusted.base.last_seq >= self.last_seq
        {
            return Err(InvalidJournal);
        }

        let mut running = BTreeMap::new();
        for (&label, span) in &self.streams {
            let state = trusted.streams.get(label).cloned().unwrap_or_default();
            if !(span.before.offset..=span.after.offset).contains(&state.len()) {
                return Err(InvalidJournal);
            }
            running.insert(label, state);
        }
        let mut records = self.records;
        let mut seq = self.first_seq;
        while !records.is_empty() {
            let (record, rest) = parse_record_frame_prefix(records).map_err(|_| InvalidJournal)?;
            let state = running.get_mut(record.stream).ok_or(InvalidJournal)?;
            let end = record.offset + record.payload.len() as u64;
            if seq <= trusted.base.last_seq {
                if end > state.len() {
                    return Err(InvalidJournal);
                }
            } else {
                if record.offset != state.len() {
                    return Err(InvalidJournal);
                }
                state.update(record.payload);
            }
            records = rest;
            seq = seq.saturating_add(1);
        }
        for (label, state) in running {
            let after = self.streams[label].after;
            if state.len() != after.offset || state.finish() != after.digest {
                return Err(InvalidJournal);
            }
        }
        Ok(VerifiedEntry(self))
    }

    fn check_records(&self, trusted: Option<&BTreeMap<String, RunningSha256>>) -> Result<()> {
        match self.base.head {
            BaseHead::Empty if self.base.last_seq != 0 => return Err(InvalidJournal),
            BaseHead::Saved { seq: 0, .. } => return Err(InvalidJournal),
            _ => (),
        }
        if self.base.last_seq.checked_add(1) != Some(self.first_seq)
            || self.first_seq > self.last_seq
        {
            return Err(InvalidJournal);
        }
        let mut cursors = BTreeMap::new();
        for (&label, span) in &self.streams {
            let state = match trusted {
                Some(states) => Some(states.get(label).cloned().unwrap_or_default()),
                None if span.before.offset == 0 => Some(RunningSha256::new()),
                None => None,
            };
            if state
                .as_ref()
                .is_some_and(|s| s.len() != span.before.offset || s.finish() != span.before.digest)
            {
                return Err(InvalidJournal);
            }
            cursors.insert(label, (span.before.offset, state, false));
        }
        let mut records = self.records;
        let mut count = 0;
        while !records.is_empty() {
            let (record, rest) = parse_record_frame_prefix(records).map_err(|_| InvalidJournal)?;
            let (offset, state, seen) = cursors.get_mut(record.stream).ok_or(InvalidJournal)?;
            if record.offset != *offset {
                return Err(InvalidJournal);
            }
            *offset = offset
                .checked_add(record.payload.len() as u64)
                .ok_or(InvalidJournal)?;
            if let Some(state) = state {
                state.update(record.payload);
            }
            *seen = true;
            count += 1;
            records = rest;
        }
        if count != self.last_seq - self.first_seq + 1 {
            return Err(InvalidJournal);
        }
        for (label, (offset, state, seen)) in cursors {
            let span = self.streams[label];
            if !seen
                || offset != span.after.offset
                || state.is_some_and(|s| s.finish() != span.after.digest)
            {
                return Err(InvalidJournal);
            }
        }
        Ok(())
    }
}

impl<'a> VerifiedEntry<'a> {
    pub fn first_seq(&self) -> u64 {
        self.0.first_seq
    }
    pub fn last_seq(&self) -> u64 {
        self.0.last_seq
    }
    pub fn streams(&self) -> &BTreeMap<&'a str, StreamSpan> {
        &self.0.streams
    }
    pub fn records(&self) -> &'a [u8] {
        self.0.records
    }
}

impl JournalHeader {
    fn write(self, out: &mut Vec<u8>) {
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&self.account);
        out.extend_from_slice(&self.device);
        out.extend_from_slice(&self.term.to_le_bytes());
        out.extend_from_slice(&self.instance);
        out.extend_from_slice(&self.account_generation.to_le_bytes());
        out.extend_from_slice(&self.control_head);
        out.extend_from_slice(&self.time_ms.to_le_bytes());
    }

    fn read(r: &mut Reader<'_>) -> Result<Self> {
        if r.take(MAGIC.len())? != MAGIC {
            return Err(InvalidJournal);
        }
        Ok(Self {
            account: r.array()?,
            device: r.array()?,
            term: r.u64()?,
            instance: r.array()?,
            account_generation: r.u32()?,
            control_head: r.array()?,
            time_ms: r.u64()?,
        })
    }

    /// Read enough to locate a candidate verification key, not to authenticate
    /// any account, device or time. Use `SignedJournal::decode` before trusting it.
    pub fn peek_unverified(bytes: &[u8]) -> Result<Self> {
        let (unsigned, _) = split_signature(bytes)?;
        Self::read(&mut Reader(unsigned))
    }
}

fn split_signature(bytes: &[u8]) -> Result<(&[u8], Signature)> {
    if bytes.len() > MAX_PLAINTEXT_BYTES {
        return Err(InvalidJournal);
    }
    let (unsigned, signature) = bytes.split_at(
        bytes
            .len()
            .checked_sub(SIGNATURE_LEN)
            .ok_or(InvalidJournal)?,
    );
    Ok((
        unsigned,
        Signature::from_bytes(signature.try_into().map_err(|_| InvalidJournal)?),
    ))
}

impl<'a> SignedJournal<'a> {
    pub fn decode(bytes: &'a [u8], key: &VerifyingKey) -> Result<Self> {
        let (unsigned, signature) = split_signature(bytes)?;
        let mut r = Reader(unsigned);
        let header = JournalHeader::read(&mut r)?;
        let count = r.u8()? as usize;
        if !(1..=MAX_ENTRIES).contains(&count) {
            return Err(InvalidJournal);
        }
        let mut entries = BTreeMap::new();
        for _ in 0..count {
            let len = r.u32()? as usize;
            if !(16..=MAX_ENTRY_BYTES).contains(&len) {
                return Err(InvalidJournal);
            }
            let bytes = r.take(len)?;
            let session = bytes[..16].try_into().map_err(|_| InvalidJournal)?;
            if entries.insert(session, bytes).is_some() {
                return Err(InvalidJournal);
            }
        }
        r.done()?;
        let mut message = Vec::with_capacity(DOMAIN.len() + unsigned.len());
        message.extend_from_slice(DOMAIN);
        message.extend_from_slice(unsigned);
        key.verify_strict(&message, &signature)
            .map_err(|_| InvalidJournal)?;
        Ok(Self { header, entries })
    }

    pub fn header(&self) -> &JournalHeader {
        &self.header
    }

    /// Framing and signature bind every entry, but only the chosen chat's
    /// stream metadata and record frames need to be parsed.
    pub fn entry(&self, session_ref: Id) -> Result<Option<ParsedEntry<'a>>> {
        self.entries
            .get(&session_ref)
            .map(|bytes| ParsedEntry::decode(bytes))
            .transpose()
    }
}

impl EntryDraft<'_> {
    fn write(&self, out: &mut Vec<u8>) -> Result<()> {
        if self.records.len() > MAX_ENTRY_BYTES
            || self.streams.len() > MAX_ENTRY_BYTES / MIN_STREAM_BYTES
        {
            return Err(InvalidJournal);
        }
        out.extend_from_slice(&self.base.session_ref);
        if let Some(copy_id) = self.base.copy_id {
            out.push(1);
            out.extend_from_slice(&copy_id);
        } else {
            out.push(0);
        }
        match self.base.head {
            BaseHead::Empty => out.push(0),
            BaseHead::Saved {
                seq,
                token_object_id,
                header_hash,
            } => {
                out.push(1);
                out.extend_from_slice(&seq.to_le_bytes());
                out.extend_from_slice(&token_object_id);
                out.extend_from_slice(&header_hash);
            }
        }
        for seq in [self.base.last_seq, self.first_seq, self.last_seq] {
            out.extend_from_slice(&seq.to_le_bytes());
        }
        let streams = u16::try_from(self.streams.len()).map_err(|_| InvalidJournal)?;
        out.extend_from_slice(&streams.to_le_bytes());
        for (label, span) in &self.streams {
            if !(1..=STREAM_LABEL_MAX).contains(&label.len()) {
                return Err(InvalidJournal);
            }
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
            for position in [span.before, span.after] {
                out.extend_from_slice(&position.offset.to_le_bytes());
                out.extend_from_slice(&position.digest);
            }
        }
        out.extend_from_slice(self.records);
        Ok(())
    }
}

pub fn encode_signed(
    header: JournalHeader,
    entries: &[(&EntryDraft<'_>, &TrustedBase<'_>)],
    key: &SigningKey,
) -> Result<Vec<u8>> {
    if !(1..=MAX_ENTRIES).contains(&entries.len()) {
        return Err(InvalidJournal);
    }
    let mut message = DOMAIN.to_vec();
    header.write(&mut message);
    message.push(entries.len() as u8);
    let mut seen = BTreeSet::new();
    let mut encoded = Vec::new();
    for (entry, trusted) in entries {
        if !seen.insert(entry.base.session_ref) {
            return Err(InvalidJournal);
        }
        encoded.clear();
        entry.write(&mut encoded)?;
        ParsedEntry::decode(&encoded)?.verify(trusted)?;
        if message.len() - DOMAIN.len() + 4 + encoded.len() + SIGNATURE_LEN > MAX_PLAINTEXT_BYTES {
            return Err(InvalidJournal);
        }
        message.extend_from_slice(&(encoded.len() as u32).to_le_bytes());
        message.extend_from_slice(&encoded);
    }
    let signature = key.sign(&message);
    let mut bytes = message.split_off(DOMAIN.len());
    bytes.extend_from_slice(&signature.to_bytes());
    Ok(bytes)
}

#[cfg(test)]
mod tests;
