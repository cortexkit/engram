//! Authenticate a journal against the selected copy and its checked session head.

use super::{
    fold::verified_session_headers_cached,
    signers::{SignerError, Signers},
    token::VerifiedSessionHead,
};
use crate::{cloud::CloudTarget, keystore::Keystore, session, ObjectReadCaller};
use engram_core::{
    cloud::v3::{
        journal::{
            BaseHead, EntryBase, JournalHeader, SignedJournal, TrustedBase, VerifiedEntry,
            MAX_ENTRY_BYTES,
        },
        journal_wire::TailView,
    },
    commit::DecodedSessionCommit,
    envelope::{self, Encoding, ObjectContext, ObjectType},
    session_index::{parse_record_frame_prefix, RunningSha256},
};
use std::{cell::RefCell, collections::BTreeMap};

const MISSING_JOURNAL_WAIT_MS: u64 = 24 * 60 * 60 * 1000;

#[derive(Debug, thiserror::Error)]
pub(super) enum TailReadError {
    #[error("{0}")]
    Unavailable(String),
    #[error("the journal object is absent")]
    Missing,
    /// The stored object had the named hash when it was uploaded, so something
    /// on the way here may have changed it.
    #[error("the journal's bytes aren't those that the cloud names")]
    Altered,
    #[error("{0}")]
    Unauthenticated(&'static str),
    #[error("{0}")]
    Fork(&'static str),
}

pub(super) struct ReadTail {
    pub(super) records: Vec<(u64, session::records::Record)>,
    pub(super) stream_ends: BTreeMap<String, u64>,
    pub(super) from_own_note: bool,
}

pub(super) fn recover(
    target: &CloudTarget,
    keystore: &Keystore,
    store: &engram_store::EngramStore,
    session: [u8; 16],
    checked: &mut VerifiedSessionHead,
    cache: &session::read_cache::ReadCache,
) -> Result<Option<ReadTail>, TailReadError> {
    use engram_store::{JournalLoss, JournalLossReason};
    use TailReadError::{Altered, Missing, Unauthenticated, Unavailable};
    let store_error = |error: engram_store::EngramStoreError| Unavailable(error.to_string());
    let row: Option<TailView> = serde_json::from_value(checked.status["tail"].clone())
        .map_err(|error| Unavailable(format!("invalid cloud tail row: {error}")))?;
    let head_hash = checked.status["currentHeaderHash"]
        .as_str()
        .and_then(crate::hex_to_32);
    let Some((row, object)) = row.and_then(|row| row.object_id().map(|object| (row, object)))
    else {
        store
            .forget_session_cloud_tails(session, None)
            .map_err(store_error)?;
        if let Some(loss) = store.pending_journal_loss(session).map_err(store_error)? {
            // A save that covers the tail advances the head; discard and
            // recreation change the copy ID. An unchanged copy and head with
            // no tail is how a successful give-up is read back after a crash.
            if row.is_some_and(|row| row.copy_id.map(|copy| copy.0) == loss.copy_id)
                && head_hash == loss.head_hash
                && checked.status["holder"].as_str().and_then(crate::hex_to_16)
                    == Some(keystore.device_pseudonym)
            {
                confirm_loss(store, session, &loss)?;
            }
        }
        store
            .clear_journal_observation(session, None)
            .map_err(store_error)?;
        return Ok(None);
    };
    if let Some(note) = store
        .own_session_cloud_tail(session, row)
        .map_err(store_error)?
    {
        let saved = checked
            .token
            .as_ref()
            .map_or(0, |(_, token)| token.body.last_seq);
        if store
            .holds_session_cloud_tail(session, saved, note.last_seq)
            .map_err(store_error)?
        {
            return Ok(Some(ReadTail {
                records: Vec::new(),
                stream_ends: note.stream_ends,
                from_own_note: true,
            }));
        }
    }
    store
        .forget_session_cloud_tails(session, None)
        .map_err(store_error)?;
    store
        .clear_journal_observation(session, Some(object))
        .map_err(store_error)?;
    let outcome = read(
        target,
        keystore,
        Some(store),
        session,
        row,
        checked,
        Some(cache),
        ObjectReadCaller::LeaseVerify,
    );
    // What can pass has to be seen again a day later.
    let (reason, can_pass) = match outcome {
        Ok(read) => {
            store
                .clear_journal_observation(session, None)
                .map_err(store_error)?;
            return Ok(read);
        }
        Err(Missing) => (JournalLossReason::Missing, true),
        Err(Altered) => (JournalLossReason::Unauthenticated, true),
        Err(Unauthenticated(_)) => (JournalLossReason::Unauthenticated, false),
        Err(error) => return Err(error),
    };
    let now = checked.status["nowDoMs"]
        .as_u64()
        .ok_or_else(|| Unavailable("the cloud did not report its time".into()))?;
    if can_pass {
        // Use the cloud time *after* the first such reply, and the time
        // *before* a later request. Even a slow GET cannot shorten the wait.
        let after = target
            .session_status(keystore.account_id, session)
            .map_err(|error| {
                Unavailable(format!(
                    "journal observation could not be fenced: {error:?}"
                ))
            })?;
        if ["tail", "currentHeaderHash", "bindGen", "term"]
            .into_iter()
            .any(|field| after[field] != checked.status[field])
        {
            return Err(Unavailable(
                "the binding changed while the journal couldn't be read".into(),
            ));
        }
        let observed_at = after["nowDoMs"]
            .as_u64()
            .ok_or_else(|| Unavailable("the cloud did not report its time".into()))?;
        let first = store
            .first_missing_journal_observation(session, object, observed_at)
            .map_err(store_error)?;
        if now.saturating_sub(first) < MISSING_JOURNAL_WAIT_MS {
            return Err(if reason == JournalLossReason::Missing {
                Missing
            } else {
                Altered
            });
        }
    }
    let loss = JournalLoss {
        copy_id: row.copy_id.map(|copy| copy.0),
        object_id: object,
        head_hash,
        first_seq: checked
            .token
            .as_ref()
            .map_or(1, |(_, token)| token.body.last_seq.saturating_add(1)),
        last_seq: row.last_seq,
        reason,
        time_ms: now,
    };
    let head = super::container_replacement::head_in_status(&checked.status)
        .ok_or_else(|| Unavailable("the tail no longer names a checked head".into()))?;
    let bind_gen = checked.status["bindGen"]
        .as_u64()
        .ok_or_else(|| Unavailable("the tail no longer names a binding".into()))?;
    store
        .stage_journal_loss(session, &loss)
        .map_err(store_error)?;
    let remaining = session::device_lease::tails::give_up(
        target,
        keystore.account_id,
        session,
        head,
        bind_gen,
        object,
    )
    .map_err(|error| Unavailable(format!("journal give-up failed: {error:?}")))?;
    if !remaining.is_some_and(|row| row.copy_id.map(|copy| copy.0) == loss.copy_id) {
        return Err(Unavailable(
            "the acknowledged loss names a different copy".into(),
        ));
    }
    confirm_loss(store, session, &loss)?;
    checked.status["tail"] = serde_json::json!(remaining);
    Ok(None)
}

fn confirm_loss(
    store: &engram_store::EngramStore,
    session: [u8; 16],
    loss: &engram_store::JournalLoss,
) -> Result<(), TailReadError> {
    if store
        .confirm_journal_loss(session, loss.object_id)
        .map_err(|error| TailReadError::Unavailable(error.to_string()))?
    {
        tracing::warn!(
            session = %crate::hex16(&session),
            object = %crate::hex16(&loss.object_id),
            first_seq = loss.first_seq,
            last_seq = loss.last_seq,
            lost_records = loss.last_seq - loss.first_seq + 1,
            reason = ?loss.reason,
            "gave up an irrecoverable cloud journal tail"
        );
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(super) fn read(
    target: &CloudTarget,
    keystore: &Keystore,
    store: Option<&engram_store::EngramStore>,
    session_ref: [u8; 16],
    row: TailView,
    head: &VerifiedSessionHead,
    cache: Option<&session::read_cache::ReadCache>,
    caller: ObjectReadCaller,
) -> Result<Option<ReadTail>, TailReadError> {
    use TailReadError::{Altered, Fork, Missing, Unauthenticated, Unavailable};
    let Some(object) = row.object else {
        return Ok(None);
    };
    let wire = target
        .get_journal_object(&object.object_id.0, caller)
        .map_err(|error| Unavailable(format!("journal fetch failed: {error:?}")))?
        .ok_or(Missing)?;
    if wire.len() as u64 != object.wire_len {
        return Err(Unavailable(
            "journal fetch returned the wrong length".into(),
        ));
    }
    if blake3::hash(&wire).as_bytes() != &object.wire_b3.0 {
        return Err(Altered);
    }
    let key = keystore
        .bmk_for_epoch(object.key_epoch)
        .ok_or_else(|| Unavailable("journal key epoch is unavailable".into()))?;
    if object.encoding != Encoding::Zstd as u8 {
        return Err(Unauthenticated("journal row has the wrong encoding"));
    }
    let context = ObjectContext {
        account_id: keystore.account_id,
        keyset_id: keystore.keyset_id,
        object_id: object.object_id.0,
        object_type: ObjectType::Slab,
        key_epoch: object.key_epoch,
        encoding: Encoding::Zstd,
    };
    let plaintext = envelope::open(&key, &context, &wire)
        .map_err(|_| Unauthenticated("journal could not be opened"))?;
    let header = JournalHeader::peek_unverified(&plaintext)
        .map_err(|_| Unauthenticated("journal header is malformed"))?;
    if header.account != keystore.account_id {
        return Err(Unauthenticated("journal names a different account"));
    }
    let signers = Signers::new(target, keystore);
    let signed = RefCell::new(None);
    signers
        .check_continuation(header.device, header.control_head, None, |key| {
            let verified = SignedJournal::decode(&plaintext, key).ok();
            let valid = verified.is_some();
            *signed.borrow_mut() = verified;
            valid
        })
        .map_err(signer_error)?;
    let signed = signed
        .into_inner()
        .ok_or(Unauthenticated("invalid journal signature"))?;
    let entry = signed
        .entry(session_ref)
        .map_err(|_| Unauthenticated("journal entry is malformed"))?
        .ok_or(Unauthenticated("journal has no entry for the session"))?;
    let base = entry.base();
    if base.copy_id != row.copy_id.map(|copy| copy.0) {
        return Err(Unauthenticated("journal entry names a different copy"));
    }
    let saved = head.status["currentHeaderHash"]
        .as_str()
        .and_then(crate::hex_to_32);
    let checked = EntryBase {
        session_ref,
        copy_id: row.copy_id.map(|copy| copy.0),
        head: match &head.token {
            None => BaseHead::Empty,
            Some((blob, token)) => BaseHead::Saved {
                seq: token.body.token_seq,
                token_object_id: blob.object_id,
                header_hash: saved.ok_or(Fork("checked head has no ancestry hash"))?,
            },
        },
        last_seq: head
            .token
            .as_ref()
            .map_or(0, |(_, token)| token.body.last_seq),
    };
    if base.last_seq > checked.last_seq {
        return Err(Fork("journal base is ahead of the checked head"));
    }
    let base_control = match base.head {
        BaseHead::Empty => None,
        _ if base.head == checked.head => head
            .token
            .as_ref()
            .map(|(_, token)| token.body.control_head),
        BaseHead::Saved {
            seq, header_hash, ..
        } => {
            let ancestors;
            let find = |headers: &[engram_core::cloud::token::AncestryHeader]| {
                headers
                    .iter()
                    .find(|ancestor| ancestor.body.token_seq == seq)
                    .map(|ancestor| {
                        (
                            ancestor.hash().ok(),
                            ancestor.body.last_seq,
                            ancestor.body.control_head,
                        )
                    })
            };
            let named = match find(&head.ancestry) {
                Some(named) => Some(named),
                None => {
                    ancestors = verified_session_headers_cached(
                        target,
                        keystore,
                        session_ref,
                        &head.status,
                        Some(header_hash),
                        cache,
                        caller,
                    )
                    .map_err(Unavailable)?;
                    find(&ancestors)
                }
            };
            let Some((Some(hash), last_seq, control_head)) = named else {
                return Err(Fork("journal base is not an ancestor of the checked head"));
            };
            if hash != header_hash || last_seq != base.last_seq {
                return Err(Fork("journal base disagrees with checked ancestry"));
            }
            Some(control_head)
        }
    };
    if base_control.is_some() {
        // The signature was checked above, before using any entry fields to
        // select an archive or a position in the control chain.
        signers
            .check_continuation(header.device, header.control_head, base_control, |_| true)
            .map_err(signer_error)?;
    }
    let mut checked_records = CheckedRecords::default();
    if let Some((_, token)) = &head.token {
        checked_records.replay(target, keystore, &token.body, base.last_seq, cache, caller)?;
    }
    let trusted = TrustedBase {
        base: checked,
        streams: &checked_records.running,
    };
    let verified = if base.head == checked.head {
        entry
            .verify(&trusted)
            .map_err(|_| Fork("journal entry does not extend the checked base"))?
    } else {
        entry
            .verify_from_boundary(&trusted)
            .map_err(|_| Fork("journal disagrees with the surviving head"))?
    };
    if verified.last_seq() != row.last_seq {
        return Err(Unauthenticated(
            "journal sequence differs from the cloud row",
        ));
    }
    compare_records(
        verified,
        checked_records,
        store,
        session_ref,
        checked.last_seq,
    )
    .map(Some)
}

fn signer_error(error: SignerError) -> TailReadError {
    match error {
        SignerError::Unread(message) => TailReadError::Unavailable(message),
        SignerError::Refused(message) => TailReadError::Unauthenticated(message),
    }
}

#[derive(Default)]
struct CheckedRecords {
    running: BTreeMap<String, RunningSha256>,
    floors: BTreeMap<String, u64>,
    overlap: BTreeMap<u64, session::records::Record>,
}

impl CheckedRecords {
    fn replay(
        &mut self,
        target: &CloudTarget,
        keystore: &Keystore,
        token: &engram_core::cloud::token::TokenBody,
        journal_base_seq: u64,
        cache: Option<&session::read_cache::ReadCache>,
        caller: ObjectReadCaller,
    ) -> Result<(), TailReadError> {
        use TailReadError::{Fork, Unavailable};
        if let Some(reference) = &token.folded_commit {
            let commit = session::state::read_authenticated_commit(
                target, keystore, reference, cache, caller,
            )
            .map_err(|error| Unavailable(error.to_string()))?;
            if let DecodedSessionCommit::V2(commit) = commit {
                for stream in commit.body.streams {
                    let state = RunningSha256::from_parts(
                        stream.sha_chaining,
                        &stream.sha_tail,
                        stream.floor,
                    )
                    .ok_or(Fork("checked stream floor has an invalid running state"))?;
                    self.floors.insert(stream.label.clone(), stream.floor);
                    self.running.insert(stream.label, state);
                }
            }
        }
        let mut overlap_bytes = 0usize;
        let mut overlap_too_large = false;
        session::state::visit_records(target, keystore, token, cache, caller, |seq, record| {
            let running = self.running.entry(record.stream.clone()).or_default();
            if running.len() != record.offset {
                return Err("checked cloud stream has a gap".into());
            }
            running.update(&record.bytes);
            if seq > journal_base_seq {
                overlap_bytes += 17 + record.stream.len() + record.bytes.len();
                if overlap_bytes > MAX_ENTRY_BYTES {
                    overlap_too_large = true;
                    return Err("journal cannot contain the checked head's overlap".into());
                }
                self.overlap.insert(seq, record);
            }
            Ok(())
        })
        .map_err(|error| {
            if overlap_too_large {
                Fork("journal cannot contain the checked head's overlap")
            } else {
                Unavailable(error)
            }
        })?;
        Ok(())
    }
}

fn compare_records(
    entry: VerifiedEntry<'_>,
    mut checked: CheckedRecords,
    store: Option<&engram_store::EngramStore>,
    session_ref: [u8; 16],
    head_seq: u64,
) -> Result<ReadTail, TailReadError> {
    use TailReadError::{Fork, Unauthenticated, Unavailable};
    let local_error = |error: engram_store::EngramStoreError| Unavailable(error.to_string());
    let local_ends = store
        .map(|store| store.session_stream_arrived_ends(session_ref))
        .transpose()
        .map_err(local_error)?
        .unwrap_or_default();
    let mut local_floors = BTreeMap::new();
    if let Some(store) = store {
        for label in local_ends.keys() {
            if let Some((floor, _)) = store
                .session_stream_read_floor(session_ref, label)
                .map_err(local_error)?
            {
                local_floors.insert(label.as_str(), floor);
            }
        }
    }
    let mut missing = Vec::new();
    let mut seq = entry.first_seq();
    let mut packed = entry.records();
    while !packed.is_empty() {
        let (record, rest) = parse_record_frame_prefix(packed)
            .map_err(|_| Unauthenticated("journal record frame is invalid"))?;
        let frame = &packed[..packed.len() - rest.len()];
        let cloud_floor = checked.floors.get(record.stream).copied().unwrap_or(0);
        let local_floor = local_floors.get(record.stream).copied().unwrap_or(0);
        if let Some(overlap) = checked.overlap.remove(&seq) {
            if overlap.stream != record.stream
                || overlap.offset != record.offset
                || overlap.bytes != record.payload
            {
                return Err(Fork("journal record disagrees with checked cloud history"));
            }
        } else if seq <= head_seq && record.offset >= cloud_floor {
            return Err(Fork(
                "journal record is absent from the checked cloud history",
            ));
        }

        if record.offset >= cloud_floor && record.offset >= local_floor {
            let mut already_local = false;
            if let Some(store) = store {
                let local = store
                    .session_wal_page(session_ref, seq, 1)
                    .map_err(local_error)?;
                if let Some((_, bytes)) = local.first().filter(|(saved_seq, _)| *saved_seq == seq) {
                    if bytes != frame {
                        return Err(Fork("journal record disagrees with the local log"));
                    }
                    already_local = true;
                } else if seq > head_seq
                    && local_ends
                        .get(record.stream)
                        .is_some_and(|end| *end > record.offset)
                {
                    let state = checked.running.entry(record.stream.to_owned()).or_default();
                    let mut after = state.clone();
                    after.update(record.payload);
                    if !store
                        .session_record_index_matches(
                            session_ref,
                            seq,
                            record.stream,
                            record.offset,
                            &after,
                        )
                        .map_err(local_error)?
                    {
                        return Err(Fork("journal record disagrees with the local index"));
                    }
                    // This matches the record's index, not its payload. The
                    // ordinary writer still needs its text above the head.
                }
            }
            if seq > head_seq && !already_local {
                missing.push((
                    seq,
                    session::records::Record {
                        stream: record.stream.to_owned(),
                        offset: record.offset,
                        bytes: record.payload.to_vec(),
                    },
                ));
            }
        }
        if seq > head_seq {
            checked
                .running
                .entry(record.stream.to_owned())
                .or_default()
                .update(record.payload);
        }
        packed = rest;
        seq = seq.saturating_add(1);
    }
    if !checked.overlap.is_empty() {
        return Err(Fork("journal is missing an overlapping record"));
    }
    Ok(ReadTail {
        from_own_note: false,
        records: missing,
        stream_ends: checked
            .running
            .into_iter()
            .map(|(stream, state)| (stream, state.len()))
            .collect(),
    })
}
