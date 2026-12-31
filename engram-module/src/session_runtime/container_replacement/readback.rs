use super::*;
use engram_core::commit::DecodedSessionCommit;
use engram_core::session_index::RunningSha256;
use std::collections::BTreeMap;

pub(super) enum Readback {
    Matches,
    Differs(String),
    NoAnswer,
    /// There is nothing to diagnose: the candidate changed or work was stopped.
    Deferred,
}

impl From<session::state::FoldReadError> for Readback {
    fn from(error: session::state::FoldReadError) -> Self {
        use session::state::FoldReadError;
        match error {
            FoldReadError::Gone(reason) | FoldReadError::Mismatch(reason) => Self::Differs(reason),
            FoldReadError::Unavailable(_) => Self::NoAnswer,
        }
    }
}

impl From<super::super::token::TokenReadError> for Readback {
    fn from(error: super::super::token::TokenReadError) -> Self {
        use super::super::token::TokenReadError;
        match error {
            TokenReadError::Gone(reason) | TokenReadError::Untrusted(reason) => {
                Self::Differs(reason)
            }
            TokenReadError::Unavailable(_) => Self::NoAnswer,
        }
    }
}

impl From<engram_store::EngramStoreError> for Readback {
    fn from(_: engram_store::EngramStoreError) -> Self {
        // A failed disk read doesn't establish anything about the cloud copy.
        Self::NoAnswer
    }
}

/// Verify everything reachable from the fenced head, independently of the
/// writer. The visitor checks cloud continuity; local bytes and index states
/// check that the continuous history is the one on this disk.
pub(super) fn check(
    target: &cloud::CloudTarget,
    ks: &keystore::Keystore,
    store: &engram_store::EngramStore,
    session: [u8; 16],
    fence: &ReplacementFence,
    minimum_seq: u64,
    stopped: &impl Fn() -> bool,
) -> Readback {
    match walk(target, ks, store, session, fence, minimum_seq, stopped) {
        _ if stopped() => Readback::Deferred,
        Ok(()) => Readback::Matches,
        Err(outcome) => outcome,
    }
}

fn walk(
    target: &cloud::CloudTarget,
    ks: &keystore::Keystore,
    store: &engram_store::EngramStore,
    session: [u8; 16],
    fence: &ReplacementFence,
    minimum_seq: u64,
    stopped: &impl Fn() -> bool,
) -> Result<(), Readback> {
    use Readback::{Deferred, Differs};
    let caller = ObjectReadCaller::ReplacementReadback;
    let head =
        super::super::token::read_verified_session_head(target, ks, session, None, None, caller)?;
    if super::lifecycle::head_in_status(&head.status).as_ref() != Some(&fence.head) {
        return Err(Deferred);
    }
    let (_, token) = head.token.ok_or(Deferred)?;
    let covered = token.body.last_seq;
    if covered < minimum_seq || stopped() {
        return Err(Deferred);
    }
    let mut floors = BTreeMap::new();
    if let Some(reference) = &token.body.folded_commit {
        let commit = session::state::read_commit_classified(target, ks, reference, None, caller)?;
        if let DecodedSessionCommit::V2(commit) = commit {
            if !commit.body.reservations.is_empty() {
                return Err(Differs("replacement has a cut reservation".into()));
            }
            for stream in commit.body.streams {
                let sha =
                    RunningSha256::from_parts(stream.sha_chaining, &stream.sha_tail, stream.floor)
                        .ok_or_else(|| Differs("replacement has an invalid stream floor".into()))?;
                floors.insert(stream.label, sha);
            }
        }
    }
    let mut expected = BTreeMap::new();
    for label in store.session_stream_offsets(session)?.into_keys() {
        let local = store.session_stream_read_floor(session, &label)?;
        let local_floor = local.as_ref().map_or(0, |(floor, _)| *floor);
        let cloud = floors.get(&label);
        if cloud.map_or(0, RunningSha256::len) != local_floor
            || local.is_some_and(|(_, local)| {
                let empty = RunningSha256::default();
                let sha = cloud.unwrap_or(&empty);
                local.sha_chaining != sha.chaining_value() || local.sha_tail != sha.tail()
            })
        {
            return Err(Differs(
                "replacement stream floor differs from local history".into(),
            ));
        }
        let end = store
            .session_stream_indexed_offset(session, &label, covered)?
            .unwrap_or(0)
            .max(local_floor);
        if end > 0 || cloud.is_some() {
            expected.insert(label, end);
        }
    }
    let received = session::state::visit_records_classified(
        target,
        ks,
        &token.body,
        None,
        caller,
        |seq, record| {
            if stopped() {
                return Err(Deferred);
            }
            let held = store.read_held_session_wal(session, seq)?;
            let raw = session::records::encode(&record).map_err(Differs)?;
            let running = floors.entry(record.stream.clone()).or_default();
            running.update(&record.bytes);
            if held.as_deref() != Some(raw.as_slice())
                || !store.session_record_index_matches(
                    session,
                    seq,
                    &record.stream,
                    record.offset,
                    running,
                )?
            {
                return Err(Differs(
                    "replacement record or running hash differs from local history".into(),
                ));
            }
            Ok(())
        },
    )?;
    if received != expected {
        return Err(Differs(
            "replacement stream ends differ from local history".into(),
        ));
    }
    Ok(())
}
