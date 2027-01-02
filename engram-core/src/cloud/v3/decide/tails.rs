//! Admission decisions for a journal and the binding that may write its tails.

use super::{
    active_deletion, batch_effect, device_fence, empty_head, event, finish_named_batches, name,
    uploaded, Receipts, UploadProof,
};
use crate::cloud::v3::refusal::Refusal;
use crate::cloud::v3::{
    claim,
    journal::{MAX_ENTRIES, MAX_WIRE_BYTES},
    journal_wire::{AppendEntry, JournalObject, TailOptions, TailView},
    session::{Hex, Uploaded},
    store::*,
    Id,
};
use crate::{
    client_ops::PublishClaim,
    envelope::{self, Encoding, ObjectType},
};
use std::collections::{BTreeMap, BTreeSet};

#[cfg(test)]
mod model_tests;

pub fn valid_claims(claims: &[PublishClaim]) -> bool {
    let [claim] = claims else {
        return false;
    };
    claim.object_type == ObjectType::Slab as u8
        && claim.wire_len <= MAX_WIRE_BYTES
        && envelope::check_upload_wire_length(claim.object_type, claim.wire_len).is_ok()
}

impl ChatTail {
    pub fn empty(copy_id: Option<Id>) -> Self {
        Self {
            view: TailView {
                copy_id: copy_id.map(Hex),
                object: None,
                last_seq: 0,
            },
            unread_bind_gen: None,
        }
    }

    fn without_object(self) -> Self {
        Self::empty(self.view.copy_id.map(|id| id.0))
    }
}

/// A legacy request implies an empty tail only where comparison is mandatory.
pub fn compare(tail: Option<ChatTail>, expected: Option<Option<Hex<16>>>) -> Result<()> {
    if tail.and_then(|t| t.view.object_id()).map(Hex) != expected.flatten() {
        return Err(Refusal::TailChanged);
    }
    Ok(())
}

/// Return an update only when an acquisition changes the tail. Giving up an
/// unreadable object leaves the copy identity in place but ends its reachability.
pub fn after_acquire(
    tail: Option<ChatTail>,
    bind_gen: u64,
    options: TailOptions,
) -> Result<Option<ChatTail>> {
    if let Some(given_up) = options.tail_given_up {
        compare(tail, Some(Some(given_up)))?;
        return Ok(tail.map(ChatTail::without_object));
    }
    Ok(tail
        .filter(|t| {
            options.with_tail && t.view.object.is_some() && t.unread_bind_gen != Some(bind_gen)
        })
        .map(|t| ChatTail {
            unread_bind_gen: Some(bind_gen),
            ..t
        }))
}

/// The object itself is the reader's acknowledgment. An acknowledgement never
/// clears a newer object's fence, even if a writer's device lease is the same.
pub fn acknowledge(
    tail: Option<ChatTail>,
    bind_gen: u64,
    read: Option<Hex<16>>,
) -> Result<Option<ChatTail>> {
    if let Some(read) = read {
        compare(tail, Some(Some(read)))?;
    }
    let Some(tail) = tail.filter(|t| t.unread_bind_gen == Some(bind_gen)) else {
        return Ok(None);
    };
    if read.is_none() {
        return Err(Refusal::TailUnread);
    }
    Ok(Some(ChatTail {
        unread_bind_gen: None,
        ..tail
    }))
}

/// `last_seq` comes from the verified signed header, not its token sequence.
pub fn after_save(
    tail: Option<ChatTail>,
    bind_gen: u64,
    read: Option<Hex<16>>,
    last_seq: u64,
) -> Result<Option<ChatTail>> {
    let acknowledged = acknowledge(tail, bind_gen, read)?;
    if let Some(tail) = tail.filter(|t| t.view.object.is_some() && last_seq >= t.view.last_seq) {
        Ok(Some(tail.without_object()))
    } else {
        Ok(acknowledged)
    }
}

pub struct Append<'a> {
    pub writer: Writer,
    pub object: JournalObject,
    pub receipt: Uploaded,
    pub entries: &'a [AppendEntry],
}

pub struct Appended {
    pub accepted: Vec<Hex<16>>,
    pub effects: Vec<Effect>,
}

pub fn append(
    s: &impl Store,
    req: Append<'_>,
    receipts: Receipts<'_>,
    now: u64,
) -> Result<Appended> {
    device_fence(s, req.writer, now)?;
    let binding = req.object.binding();
    if req.object.encoding != Encoding::Zstd as u8
        || !valid_claims(std::slice::from_ref(&binding))
        || req.entries.is_empty()
        || req.entries.len() > MAX_ENTRIES
        || req.object.object_id != req.receipt.object_id
    {
        return Err(Refusal::InvalidInput);
    }
    let mut seen = BTreeSet::new();
    if !req.entries.iter().all(|e| {
        e.last_seq <= i64::MAX as u64
            && e.base_last_seq <= i64::MAX as u64
            && seen.insert(e.session_ref.0)
    }) {
        return Err(Refusal::InvalidInput);
    }
    let id = req.object.object_id.0;
    let batch_id = req.receipt.batch_id.0;
    let mut key = None;
    // A live proof can name only a Journal batch of this device. The directory
    // is bounded and retains resolving batches, which cannot name objects.
    for candidate in s.open_batches()? {
        let batch = s.batch_snapshot(candidate)?.ok_or(Refusal::SetCorrupt)?;
        if batch.batch_id == batch_id {
            if candidate.domain != Domain::Journal
                || candidate.owner != req.writer.device
                || batch.device != req.writer.device
            {
                return Err(Refusal::AdditionWithoutClaim);
            }
            key = Some(candidate);
            break;
        }
    }
    let Some(key) = key else {
        // A named batch can already have been pruned by cleanup. Its old
        // receipt can read current coverage but cannot install a pointer.
        if !claim::verify_upload(
            &receipts.keys.upload,
            receipts.account,
            batch_id,
            &binding,
            &req.receipt.receipt.0,
        ) {
            return Err(Refusal::ReceiptInvalid);
        }
        let mut accepted = Vec::new();
        for entry in req.entries {
            if s.chat_tail(entry.session_ref.0)?
                .and_then(|tail| tail.view.object_id())
                == Some(id)
            {
                accepted.push(entry.session_ref);
            }
        }
        return Ok(Appended {
            accepted,
            effects: vec![],
        });
    };
    let proof = UploadProof {
        key,
        batch_id,
        object_id: id,
        receipt: req.receipt.receipt.0,
    };
    let (batch, pos) = uploaded(s, &proof, receipts, now)?;
    if batch.key != key || batch.device != req.writer.device || batch.claims.as_slice() != [binding]
    {
        return Err(Refusal::ReceiptInvalid);
    }
    let mut accepted = Vec::new();
    let mut effects = Vec::new();
    for entry in req.entries {
        let session = entry.session_ref.0;
        let Some(container) = s.journal_container(session)? else {
            continue;
        };
        if container.holder_device != req.writer.device
            || container.holder_term != req.writer.term
            || container.released
            || container.handoff_to.is_some()
            || container.head != entry.head
            || container.bind_gen != entry.bind_gen
            || entry.last_seq <= entry.base_last_seq
            || (container.head == empty_head() && entry.base_last_seq != 0)
            || s.has_set_aside(session)?
        {
            continue;
        }
        let tail = s
            .chat_tail(session)?
            .unwrap_or_else(|| ChatTail::empty(None));
        if entry.copy_id != tail.view.copy_id
            || entry.previous.map(|o| o.0) != tail.view.object_id()
            || entry.last_seq <= tail.view.last_seq
            || acknowledge(Some(tail), container.bind_gen, entry.tail_read).is_err()
        {
            continue;
        }
        accepted.push(entry.session_ref);
        effects.push(Effect::ChatTail(
            session,
            ChatTail {
                view: TailView {
                    copy_id: tail.view.copy_id,
                    object: Some(req.object),
                    last_seq: entry.last_seq,
                },
                unread_bind_gen: None,
            },
        ));
    }
    if !accepted.is_empty() {
        if active_deletion(s, id)? {
            return Err(Refusal::ObjectBeingDeleted);
        }
        let mut registers = s.registers()?;
        let seq = event(&mut registers)?;
        let mut batches = BTreeMap::new();
        name(&mut batches, batch, pos, seq, &mut registers)?;
        finish_named_batches(&mut batches);
        effects.push(batch_effect(s, batches.into_values().collect(), vec![])?);
        effects.push(Effect::Registers(registers));
        effects.push(Effect::NamedUploads { count: 1, at: now });
    }
    Ok(Appended { accepted, effects })
}
