//! Incremental session folds and integrity-checked depth-two replay.
//!
//! Only the open slab and the new WAL suffix are repacked. Closed indexes and
//! their record-bearing children are carried by reference, never downloaded by
//! the planner. Publication and WAL pruning belong to the lease driver.

use super::writer::{TailUpload, TailUploader, WalSource, WriterLoop, TAIL_BYTE_BUDGET};
use crate::{
    cloud::{object_read_metrics::ObjectReadCaller, CloudTarget},
    keystore::Keystore,
    session_runtime::signers::{SignerError, Signers},
};
use engram_core::commit::{
    CommitRef, DecodedSessionCommit, ObjRef, SessionCommit, SessionIndex,
    SessionIndexChildKind as ChildKind, SessionIndexEntry, SessionIndexLevel as Level,
    SignedSessionCommit, SESSION_INDEX_FANOUT, SESSION_SUPER_SLOTS,
};
use engram_core::envelope::{self, Encoding, ObjectContext, ObjectType};

pub const SESSION_ARCHIVE_OBJECT_TYPE: ObjectType = ObjectType::TokenHeaderArchive;

mod folded_range;
mod replay;
mod stream_range;
pub(crate) use folded_range::FoldedRange;
pub(crate) use stream_range::visit_stream_range;
// Some planner items are used only by tests.
#[allow(dead_code)]
pub mod retention;

fn object_error(code: &str, id: &[u8; 16]) -> String {
    let id: String = id.iter().map(|byte| format!("{byte:02x}")).collect();
    format!("{code}: {id}")
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum FoldReadError {
    #[error("{0}")]
    Gone(String),
    #[error("{0}")]
    Mismatch(String),
    #[error("{0}")]
    Unavailable(String),
}

fn open_object(
    target: &CloudTarget,
    ks: &Keystore,
    id: [u8; 16],
    (epoch, encoding): (u32, u8),
    kind: ObjectType,
    cache: Option<&super::read_cache::ReadCache>,
    caller: ObjectReadCaller,
) -> Result<(Vec<u8>, Vec<u8>), FoldReadError> {
    let use_cache = !caller.bypass_session_caches();
    let writer_cache = use_cache.then(super::read_cache::writer_cache).flatten();
    let cache = cache.or(writer_cache.as_ref()).filter(|_| use_cache);
    let cached = cache
        .map(|cache| cache.get(id))
        .transpose()
        .map_err(FoldReadError::Unavailable)?
        .flatten();
    let was_cached = cached.is_some();
    if was_cached {
        target.object_read_metrics().cache_hit(caller);
    }
    let wire = match cached.or_else(|| {
        use_cache
            .then(|| target.uploaded_session_metadata(ks.account_id, id))
            .flatten()
    }) {
        Some(wire) => wire,
        None => target
            .read_session_history_object(&id, caller)
            .map_err(|error| {
                FoldReadError::Unavailable(format!(
                    "{}: {error:?}",
                    object_error("session_object_fetch_failed", &id)
                ))
            })?
            .ok_or_else(|| FoldReadError::Gone(object_error("session_object_missing", &id)))?,
    };
    let bmk = ks.bmk_for_epoch(epoch).ok_or_else(|| {
        FoldReadError::Unavailable(object_error("session_key_epoch_unavailable", &id))
    })?;
    let context = ObjectContext {
        account_id: ks.account_id,
        keyset_id: ks.keyset_id,
        object_id: id,
        object_type: kind,
        key_epoch: epoch,
        encoding: Encoding::from_u8(encoding).ok_or_else(|| {
            FoldReadError::Mismatch(object_error("session_encoding_invalid", &id))
        })?,
    };
    let raw = envelope::open(&bmk, &context, &wire)
        .map_err(|_| FoldReadError::Mismatch(object_error("session_object_corrupt", &id)))?;
    if !was_cached {
        if let Some(cache) = cache {
            cache.put(id, &wire).map_err(FoldReadError::Unavailable)?;
        }
    }
    Ok((raw, wire))
}

pub fn read_reference(
    target: &CloudTarget,
    ks: &Keystore,
    reference: &ObjRef,
    kind: ObjectType,
    caller: ObjectReadCaller,
) -> Result<Vec<u8>, String> {
    read_reference_cached(target, ks, reference, kind, None, caller)
}

pub(crate) fn read_reference_cached(
    target: &CloudTarget,
    ks: &Keystore,
    reference: &ObjRef,
    kind: ObjectType,
    cache: Option<&super::read_cache::ReadCache>,
    caller: ObjectReadCaller,
) -> Result<Vec<u8>, String> {
    read_reference_classified(target, ks, reference, kind, cache, caller)
        .map_err(|error| error.to_string())
}

pub(crate) fn read_reference_classified(
    target: &CloudTarget,
    ks: &Keystore,
    reference: &ObjRef,
    kind: ObjectType,
    cache: Option<&super::read_cache::ReadCache>,
    caller: ObjectReadCaller,
) -> Result<Vec<u8>, FoldReadError> {
    let (raw, wire) = open_object(
        target,
        ks,
        reference.object_id,
        (reference.key_epoch, reference.encoding_id),
        kind,
        cache,
        caller,
    )?;
    if raw.len() as u64 != reference.raw_len
        || *blake3::hash(&raw).as_bytes() != reference.digest
        || wire.len() as u64 != reference.wire_len
        || *blake3::hash(&wire).as_bytes() != reference.wire_b3
    {
        return Err(FoldReadError::Mismatch(object_error(
            "session_object_corrupt",
            &reference.object_id,
        )));
    }
    Ok(raw)
}

pub fn read_commit(
    target: &CloudTarget,
    ks: &Keystore,
    reference: &CommitRef,
    caller: ObjectReadCaller,
) -> Result<SessionCommit, String> {
    read_commit_cached(target, ks, reference, None, caller)
}

fn read_commit_cached(
    target: &CloudTarget,
    ks: &Keystore,
    reference: &CommitRef,
    cache: Option<&super::read_cache::ReadCache>,
    caller: ObjectReadCaller,
) -> Result<SessionCommit, String> {
    Ok(
        read_authenticated_commit(target, ks, reference, cache, caller)?
            .history()
            .clone(),
    )
}

/// Authenticate either commit generation without discarding signed stream state.
pub fn read_authenticated_commit(
    target: &CloudTarget,
    ks: &Keystore,
    reference: &CommitRef,
    cache: Option<&super::read_cache::ReadCache>,
    caller: ObjectReadCaller,
) -> Result<DecodedSessionCommit, String> {
    read_commit_classified(target, ks, reference, cache, caller).map_err(|error| error.to_string())
}

pub(crate) fn read_commit_classified(
    target: &CloudTarget,
    ks: &Keystore,
    reference: &CommitRef,
    cache: Option<&super::read_cache::ReadCache>,
    caller: ObjectReadCaller,
) -> Result<DecodedSessionCommit, FoldReadError> {
    let (raw, _) = open_object(
        target,
        ks,
        reference.object_id,
        (reference.key_epoch, reference.encoding_id),
        ObjectType::Slab,
        cache,
        caller,
    )?;
    let commit = DecodedSessionCommit::decode_plaintext(&raw).map_err(|_| {
        FoldReadError::Mismatch(object_error(
            "session_commit_malformed",
            &reference.object_id,
        ))
    })?;
    let hash = match &commit {
        DecodedSessionCommit::V1(commit) => commit.commit_hash(),
        DecodedSessionCommit::V2(commit) => commit.commit_hash(),
    }
    .map_err(|error| FoldReadError::Mismatch(error.to_owned()))?;
    const REFUSAL: &str = "session_commit_signature_invalid";
    let refused = |code: &str| FoldReadError::Mismatch(object_error(code, &reference.object_id));
    if hash != reference.commit_hash {
        return Err(refused(REFUSAL));
    }
    // A verified token or header named this exact commit.
    Signers::new(target, ks)
        .check_named(|key| commit.verify(key), REFUSAL)
        .map_err(|error| match error {
            SignerError::Unread(message) => FoldReadError::Unavailable(message),
            SignerError::Refused(code) => refused(code),
        })?;
    Ok(commit)
}

pub fn read_index(
    target: &CloudTarget,
    ks: &Keystore,
    reference: &ObjRef,
    level: Level,
    caller: ObjectReadCaller,
) -> Result<SessionIndex, String> {
    read_index_cached(target, ks, reference, level, None, caller)
}

/// Reconstruct the finalized index graph from authenticated encrypted objects.
/// The same graph feeds the shared closure function used by the account.
pub fn v3_indexes(
    target: &CloudTarget,
    ks: &Keystore,
    commit: Option<&engram_core::commit::CommitRef>,
    session_ref: [u8; 16],
    caller: ObjectReadCaller,
) -> Result<std::collections::BTreeMap<[u8; 16], engram_core::cloud::v3::closure::Index>, String> {
    use engram_core::cloud::v3::closure::{Index, IndexKind};
    let mut out = std::collections::BTreeMap::new();
    let Some(commit) = commit else { return Ok(out) };
    let state = read_authenticated_commit(target, ks, commit, None, caller)?;
    let history = state.history();
    let mut pending: Vec<_> = history
        .closed_super_indexes
        .iter()
        .chain(history.open_super_index.iter())
        .cloned()
        .map(|r| (r, Level::Super))
        .collect();
    pending.extend(history.open_leaf.iter().cloned().map(|r| (r, Level::Leaf)));
    while let Some((reference, level)) = pending.pop() {
        if out.contains_key(&reference.object_id) {
            continue;
        }
        let index = read_index(target, ks, &reference, level, caller)?;
        if level == Level::Super {
            pending.extend(index.entries.iter().map(|e| (e.obj.clone(), Level::Leaf)));
        }
        let mut members: Vec<_> = index.entries.iter().map(|e| e.obj.object_id).collect();
        members.sort_unstable();
        members.dedup();
        out.insert(
            reference.object_id,
            Index {
                session_ref,
                kind: if level == Level::Leaf {
                    IndexKind::Leaf
                } else {
                    IndexKind::Super
                },
                finalized: true,
                members,
            },
        );
    }
    Ok(out)
}

fn read_index_cached(
    target: &CloudTarget,
    ks: &Keystore,
    reference: &ObjRef,
    level: Level,
    cache: Option<&super::read_cache::ReadCache>,
    caller: ObjectReadCaller,
) -> Result<SessionIndex, String> {
    Ok(retention::membership(&read_index_with_summaries(
        target, ks, reference, level, cache, caller,
    )?))
}

fn read_index_with_summaries(
    target: &CloudTarget,
    ks: &Keystore,
    reference: &ObjRef,
    level: Level,
    cache: Option<&super::read_cache::ReadCache>,
    caller: ObjectReadCaller,
) -> Result<engram_core::commit::SessionIndexV2, String> {
    read_index_classified(target, ks, reference, level, cache, caller)
        .map_err(|error| error.to_string())
}

fn read_index_classified(
    target: &CloudTarget,
    ks: &Keystore,
    reference: &ObjRef,
    level: Level,
    cache: Option<&super::read_cache::ReadCache>,
    caller: ObjectReadCaller,
) -> Result<engram_core::commit::SessionIndexV2, FoldReadError> {
    let raw = read_reference_classified(target, ks, reference, ObjectType::Slab, cache, caller)?;
    let index = engram_core::commit::SessionIndexV2::decode(&raw).map_err(|_| {
        FoldReadError::Mismatch(object_error(
            "session_index_malformed",
            &reference.object_id,
        ))
    })?;
    if index.level != level {
        return Err(FoldReadError::Mismatch(object_error(
            "session_index_level_invalid",
            &reference.object_id,
        )));
    }
    Ok(index)
}

fn visit_fold_index<E: From<FoldReadError>>(
    target: &CloudTarget,
    ks: &Keystore,
    commit: &SessionCommit,
    cache: Option<&super::read_cache::ReadCache>,
    caller: ObjectReadCaller,
    mut visit: impl FnMut(engram_core::commit::SessionIndexEntryV2) -> Result<(), E>,
) -> Result<(), E> {
    for reference in commit
        .closed_super_indexes
        .iter()
        .chain(&commit.open_super_index)
    {
        for leaf in
            read_index_classified(target, ks, reference, Level::Super, cache, caller)?.entries
        {
            for entry in
                read_index_classified(target, ks, &leaf.obj, Level::Leaf, cache, caller)?.entries
            {
                visit(entry)?;
            }
        }
    }
    if let Some(reference) = &commit.open_leaf {
        for entry in
            read_index_classified(target, ks, reference, Level::Leaf, cache, caller)?.entries
        {
            visit(entry)?;
        }
    }
    Ok(())
}

impl From<FoldReadError> for String {
    fn from(error: FoldReadError) -> Self {
        error.to_string()
    }
}

/// References for the token's protected union. The account protects slab
/// children through finalized index membership, so expanding all children here
/// would waste the union's bounded number of slots.
pub fn commit_roots(commit: &SessionCommit) -> Vec<ObjRef> {
    commit
        .closed_super_indexes
        .iter()
        .chain(commit.open_super_index.iter())
        .chain(commit.open_leaf.iter())
        .chain(commit.open_slab.iter())
        .cloned()
        .collect()
}

pub fn fold_refs(
    target: &CloudTarget,
    ks: &Keystore,
    reference: &CommitRef,
    caller: ObjectReadCaller,
) -> Result<Vec<ObjRef>, String> {
    Ok(commit_roots(&read_commit(target, ks, reference, caller)?))
}

pub fn fold_refs_cached(
    target: &CloudTarget,
    ks: &Keystore,
    reference: &CommitRef,
    cache: &super::read_cache::ReadCache,
    caller: ObjectReadCaller,
) -> Result<Vec<ObjRef>, String> {
    Ok(commit_roots(&read_commit_cached(
        target,
        ks,
        reference,
        Some(cache),
        caller,
    )?))
}

#[cfg(test)]
fn history_entries(
    target: &CloudTarget,
    ks: &Keystore,
    commit: &SessionCommit,
    visit: impl FnMut(SessionIndexEntry) -> Result<(), String>,
) -> Result<(), String> {
    history_entries_cached(target, ks, commit, None, ObjectReadCaller::Other, visit)
}

#[cfg(test)]
fn history_entries_cached(
    target: &CloudTarget,
    ks: &Keystore,
    commit: &SessionCommit,
    cache: Option<&super::read_cache::ReadCache>,
    caller: ObjectReadCaller,
    mut visit: impl FnMut(SessionIndexEntry) -> Result<(), String>,
) -> Result<(), String> {
    for reference in commit
        .closed_super_indexes
        .iter()
        .chain(commit.open_super_index.iter())
    {
        for leaf in read_index_cached(target, ks, reference, Level::Super, cache, caller)?.entries {
            for entry in
                read_index_cached(target, ks, &leaf.obj, Level::Leaf, cache, caller)?.entries
            {
                visit(entry)?;
            }
        }
    }
    if let Some(reference) = &commit.open_leaf {
        for entry in read_index_cached(target, ks, reference, Level::Leaf, cache, caller)?.entries {
            visit(entry)?;
        }
    }
    Ok(())
}

/// Find archived signed token headers for checking publication ancestry.
/// Walking index metadata suffices; record-bearing slabs are not downloaded.
pub fn archive_refs(
    target: &CloudTarget,
    ks: &Keystore,
    reference: &CommitRef,
    caller: ObjectReadCaller,
) -> Result<Vec<ObjRef>, String> {
    archive_refs_classified(target, ks, reference, None, caller).map_err(Into::into)
}

pub(crate) fn archive_refs_classified(
    target: &CloudTarget,
    ks: &Keystore,
    reference: &CommitRef,
    cache: Option<&super::read_cache::ReadCache>,
    caller: ObjectReadCaller,
) -> Result<Vec<ObjRef>, FoldReadError> {
    let mut archives = Vec::new();
    visit_fold_index(
        target,
        ks,
        read_commit_classified(target, ks, reference, cache, caller)?.history(),
        cache,
        caller,
        |entry| -> Result<(), FoldReadError> {
            if entry.kind == ChildKind::HeaderArchive {
                archives.push(entry.obj);
            }
            Ok(())
        },
    )?;
    Ok(archives)
}

pub fn read_records(
    target: &CloudTarget,
    ks: &Keystore,
    body: &engram_core::cloud::token::TokenBody,
    caller: ObjectReadCaller,
) -> Result<
    (
        Vec<super::records::Record>,
        std::collections::BTreeMap<String, u64>,
    ),
    String,
> {
    let mut records = Vec::new();
    let offsets = visit_records(target, ks, body, None, caller, |_, record| {
        records.push(record);
        Ok(())
    })?;
    Ok((records, offsets))
}

/// Walk authenticated slabs in index order with at most one slab in memory.
/// Takeover import uses this path, and a byte-range read of history whose index
/// can't show where the range is.
pub fn visit_records(
    target: &CloudTarget,
    ks: &Keystore,
    body: &engram_core::cloud::token::TokenBody,
    cache: Option<&super::read_cache::ReadCache>,
    caller: ObjectReadCaller,
    visit: impl FnMut(u64, super::records::Record) -> Result<(), String>,
) -> Result<std::collections::BTreeMap<String, u64>, String> {
    replay::visit_records(target, ks, body, cache, caller, visit)
}

pub(crate) use replay::visit_records as visit_records_classified;

#[derive(Debug)]
pub enum FoldError {
    Invalid(String),
}
impl From<String> for FoldError {
    fn from(error: String) -> Self {
        Self::Invalid(error)
    }
}
impl From<&str> for FoldError {
    fn from(error: &str) -> Self {
        Self::Invalid(error.into())
    }
}
impl From<crate::cloud::CloudError> for FoldError {
    fn from(error: crate::cloud::CloudError) -> Self {
        Self::from(super::lease_driver::upload_cloud_error(error))
    }
}
impl From<super::writer::UploadError> for FoldError {
    fn from(error: super::writer::UploadError) -> Self {
        match error {
            super::writer::UploadError::StorageCeiling => Self::Invalid(format!(
                "fold upload: {}",
                engram_core::cloud::rows::STORAGE_CEILING_MESSAGE
            )),
            other => Self::Invalid(format!("fold upload: {other:?}")),
        }
    }
}

/// Exact wire objects and memberships, ready for the publication driver to
/// persist together with the token and header before the first upload.
#[derive(Debug)]
pub struct IncrementalFoldPlan {
    pub previous_folded_seq: u64,
    pub state: SessionCommit,
    pub commit_ref: CommitRef,
    pub uploads: Vec<TailUpload>,
    pub indexes: Vec<(ObjRef, SessionIndex)>,
    /// Verified fallback bytes in sequence order, including the retained open
    /// slab. Saving these in the WAL makes a resumed fallback download-free.
    pub input_first_seq: u64,
    pub input_records: Vec<super::records::Record>,
    pub sparse_sequences: Option<Vec<u64>>,
}

/// Layout limits are explicit so small fixtures exercise the same packing and
/// rollover code. The publication driver always uses the fixed protocol limits;
/// these are not configuration supplied by a client or the environment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FoldLimits {
    pub tail_byte_budget: usize,
    pub fanout: usize,
    pub slots: usize,
}

impl FoldLimits {
    pub const fn production() -> Self {
        Self {
            tail_byte_budget: TAIL_BYTE_BUDGET,
            fanout: SESSION_INDEX_FANOUT,
            slots: SESSION_SUPER_SLOTS,
        }
    }
}

fn repack(
    records: &[super::records::Record],
    sequences: impl Iterator<Item = u64>,
    budget: usize,
) -> Result<Vec<PackedSlab>, String> {
    let mut slabs: Vec<PackedSlab> = Vec::new();
    for (at, (seq, record)) in sequences.zip(records).enumerate() {
        let encoded = super::records::encode(record)?;
        if encoded.len() > budget {
            return Err("session_record_exceeds_slab_budget".into());
        }
        if slabs.last().is_none_or(|slab| {
            slab.last.checked_add(1) != Some(seq) || slab.raw.len() + encoded.len() > budget
        }) {
            slabs.push(PackedSlab {
                first: seq,
                last: seq,
                start: at,
                raw: Vec::new(),
            });
        }
        let slab = slabs.last_mut().unwrap();
        slab.last = seq;
        slab.raw.extend(encoded);
    }
    Ok(slabs)
}

struct PackedSlab {
    first: u64,
    last: u64,
    start: usize,
    raw: Vec<u8>,
}

fn empty_state() -> SessionCommit {
    SessionCommit {
        closed_super_indexes: vec![],
        open_super_index: None,
        open_leaf: None,
        open_slab: None,
        folded_seq: 0,
        retention_floor: 1,
    }
}

/// How many of the newest tails `raw` ends with, and where the first of them
/// starts in it. `raw` holds whole records up to the last tail's end, maybe
/// without the oldest ones.
fn local_tails(raw: &[u8], tails: &[ObjRef]) -> (usize, usize) {
    let mut end = raw.len();
    let mut count = 0;
    for reference in tails.iter().rev() {
        let Some(start) = usize::try_from(reference.raw_len)
            .ok()
            .and_then(|len| end.checked_sub(len))
        else {
            break;
        };
        if *blake3::hash(&raw[start..end]).as_bytes() != reference.digest {
            break;
        }
        end = start;
        count += 1;
    }
    (count, end)
}

/// Close the old leaf as it stands if the new children do not fit. Closing a
/// full super carries it into a slot; no already-closed index is rewritten.
fn rollover(
    state: &mut SessionCommit,
    leaf: &mut SessionIndex,
    super_index: &mut SessionIndex,
    added: usize,
    fanout: usize,
    slots: usize,
) -> Result<bool, FoldError> {
    if added > fanout {
        return Err("session_fold_input_exceeded".into());
    }
    if leaf.entries.len() + added <= fanout {
        return Ok(false);
    }
    let closed_leaf = state.open_leaf.clone().ok_or("session_open_leaf_missing")?;
    if super_index.entries.len() == fanout {
        if state.closed_super_indexes.len() == slots {
            return Err("session_index_slots_exhausted".into());
        }
        state.closed_super_indexes.push(
            state
                .open_super_index
                .clone()
                .ok_or("session_open_super_missing")?,
        );
        super_index.entries.clear();
    }
    super_index.entries.push(SessionIndexEntry {
        kind: ChildKind::LeafIndex,
        obj: closed_leaf,
    });
    leaf.entries.clear();
    Ok(true)
}

pub enum FoldInput {
    UploadedTails,
    /// Preflighted durable records with no cloud copy to fall back to.
    LocalBacklog(super::writer::SealedIncrement),
    /// Copy the retained WAL through the enrollment watermark in bounded
    /// prefixes. Sequences below authenticated stream floors need no payloads.
    FirstCopy {
        through: u64,
    },
}

/// Preserve the existing fold result and also carry authenticated stream floors,
/// ends and reservations for the driver to persist alongside the confirmed head.
#[derive(Debug)]
pub struct RetentionFoldPlan {
    pub fold: IncrementalFoldPlan,
    #[allow(dead_code)]
    pub retention: Option<engram_core::commit::SessionCommitV2>,
}

impl std::ops::Deref for RetentionFoldPlan {
    type Target = IncrementalFoldPlan;
    fn deref(&self) -> &Self::Target {
        &self.fold
    }
}

/// Plan over the local open slab and records after the previous commit's
/// folded sequence through the input token's last sequence. On an empty or
/// partial WAL only the open slab and current tails are fetched; immutable
/// carried slabs are never part of this input. This fixed plane-2 form is kept
/// for fixtures; the writer passes the probed plane to the function below.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub fn plan_incremental_fold<W: WalSource, U: TailUploader>(
    target: &CloudTarget,
    ks: &Keystore,
    body: &engram_core::cloud::token::TokenBody,
    writer: &mut WriterLoop<W, U>,
    store: &engram_store::EngramStore,
    archives: &[ObjRef],
    limits: FoldLimits,
    source: FoldInput,
) -> Result<IncrementalFoldPlan, FoldError> {
    plan_incremental_fold_with_plane(target, ks, body, writer, store, archives, limits, source, 2)
        .map(|plan| plan.fold)
}

/// The writer supplies the probed cloud-plane version; below the retention
/// plane this writes the legacy ESC1/ESI1 formats.
#[allow(clippy::too_many_arguments)]
pub fn plan_incremental_fold_with_plane<W: WalSource, U: TailUploader>(
    target: &CloudTarget,
    ks: &Keystore,
    body: &engram_core::cloud::token::TokenBody,
    writer: &mut WriterLoop<W, U>,
    store: &engram_store::EngramStore,
    archives: &[ObjRef],
    limits: FoldLimits,
    source: FoldInput,
    plane_version: u64,
) -> Result<RetentionFoldPlan, FoldError> {
    if body.tails.len() > engram_core::cloud::token::MAX_TOKEN_TAILS || archives.len() > 1 {
        return Err("session_fold_input_exceeded".into());
    }
    let previous = body
        .folded_commit
        .as_ref()
        .map(|reference| {
            read_authenticated_commit(
                target,
                ks,
                reference,
                None,
                ObjectReadCaller::WriterCommitIndex,
            )
        })
        .transpose()?;
    let mut state = previous
        .as_ref()
        .map(|c| c.history().clone())
        .unwrap_or_else(empty_state);
    let previous_folded_seq = state.folded_seq;
    let first_copy_through = match source {
        FoldInput::FirstCopy { through } => Some(through),
        _ => None,
    };
    let seeds_local_floors = first_copy_through.is_some() && previous.is_none();
    let mut sparse = None;
    let bounded_body;
    let body = if let Some(through) = first_copy_through {
        if engram_core::session_plane::require_session_retention_plane(plane_version).is_err() {
            return Err("first_copy_floor_plane_version_unsupported".into());
        }
        let previous = match previous.as_ref() {
            None => None,
            Some(DecodedSessionCommit::V2(commit)) if state.open_slab.is_none() => {
                Some(&commit.body)
            }
            _ => return Err("first_copy_floor_unexpected_cloud_head".into()),
        };
        if !body.tails.is_empty() || state.folded_seq != body.last_seq || through < body.last_seq {
            return Err("first_copy_floor_unexpected_cloud_head".into());
        }
        let (last_seq, records) = retention::first_copy_records(
            store,
            body.session_ref,
            previous,
            through,
            limits.tail_byte_budget,
        )?;
        sparse = Some(records);
        bounded_body = engram_core::cloud::token::TokenBody {
            last_seq,
            ..body.clone()
        };
        &bounded_body
    } else {
        body
    };
    if state.folded_seq > body.last_seq {
        return Err("session_fold_sequence_invalid".into());
    }
    let leaf_v2 = state
        .open_leaf
        .as_ref()
        .map(|reference| {
            read_index_with_summaries(
                target,
                ks,
                reference,
                Level::Leaf,
                None,
                ObjectReadCaller::WriterCommitIndex,
            )
        })
        .transpose()?
        .unwrap_or(engram_core::commit::SessionIndexV2 {
            level: Level::Leaf,
            entries: vec![],
        });
    let mut summaries = leaf_v2
        .entries
        .iter()
        .filter_map(|e| e.summary.clone().map(|s| (e.obj.object_id, s)))
        .collect::<std::collections::BTreeMap<_, _>>();
    let mut leaf = retention::membership(&leaf_v2);
    let mut super_index = state
        .open_super_index
        .as_ref()
        .map(|reference| {
            read_index(
                target,
                ks,
                reference,
                Level::Super,
                ObjectReadCaller::WriterCommitIndex,
            )
        })
        .transpose()?
        .unwrap_or(SessionIndex {
            level: Level::Super,
            entries: vec![],
        });
    let first_seq = if state.open_slab.is_some() {
        state.retention_floor
    } else {
        state
            .folded_seq
            .checked_add(1)
            .ok_or("session_sequence_overflow")?
    };
    let mut input = Vec::new();
    if let Some(reference) = &state.open_slab {
        let raw = store
            .read_session_wal(body.session_ref, first_seq, state.folded_seq)
            .ok()
            .filter(|raw| {
                raw.len() as u64 == reference.raw_len
                    && *blake3::hash(raw).as_bytes() == reference.digest
            });
        input.extend(match raw {
            Some(raw) => raw,
            None => read_reference(
                target,
                ks,
                reference,
                ObjectType::Slab,
                ObjectReadCaller::Writer,
            )?,
        });
    }
    if state.folded_seq < body.last_seq {
        match source {
            FoldInput::LocalBacklog(increment) => {
                if !body.tails.is_empty()
                    || increment.first_seq != state.folded_seq + 1
                    || increment.last_seq != body.last_seq
                {
                    return Err("session_fold_sequence_invalid".into());
                }
                if input.is_empty() {
                    input = increment.bytes;
                } else {
                    input.extend(increment.bytes);
                }
            }
            FoldInput::FirstCopy { .. } => {}
            FoldInput::UploadedTails => {
                // Another computer's tails may be only in the cloud, for example
                // before the start of a history that arrived shortened. This
                // pass's own tails may be only here: a tail that the fold
                // replaces at once is never uploaded. So decide for each tail.
                let first_local = store
                    .session_wal_held_range(body.session_ref)
                    .ok()
                    .flatten()
                    .map_or(state.folded_seq + 1, |(first, _)| {
                        first.max(state.folded_seq + 1)
                    });
                let raw = store
                    .read_session_wal(body.session_ref, first_local, body.last_seq)
                    .unwrap_or_default();
                let (local, start) = local_tails(&raw, &body.tails);
                for reference in &body.tails[..body.tails.len() - local] {
                    input.extend(read_reference(
                        target,
                        ks,
                        reference,
                        ObjectType::Slab,
                        ObjectReadCaller::Writer,
                    )?);
                }
                if input.is_empty() && start == 0 {
                    input = raw;
                } else {
                    input.extend_from_slice(&raw[start..]);
                }
            }
        }
    } else if !body.tails.is_empty() {
        return Err("session_fold_sequence_invalid".into());
    }
    let (sequences, records): (Option<Vec<_>>, Vec<_>) = if let Some(sparse) = sparse {
        let (sequences, records): (Vec<_>, Vec<_>) = sparse.into_iter().unzip();
        if sequences.first() == Some(&0)
            || sequences.last().is_some_and(|seq| *seq > body.last_seq)
            || sequences.windows(2).any(|pair| pair[0] >= pair[1])
        {
            return Err("first_copy_floor_sequence_invalid".into());
        }
        (Some(sequences), records)
    } else {
        let records = super::records::decode(&input)?;
        drop(input);
        let expected_count = body
            .last_seq
            .checked_add(1)
            .and_then(|end| end.checked_sub(first_seq))
            .ok_or("session_fold_sequence_invalid")?;
        if records.len() as u64 != expected_count {
            return Err("session_fold_record_count_invalid".into());
        }
        (None, records)
    };
    let mut retention = retention::fold_state(
        store,
        body,
        previous.as_ref(),
        &records,
        first_seq,
        plane_version,
        seeds_local_floors,
    )?;
    let seqs = sequences.iter().flatten().copied();
    let slabs = if first_copy_through.is_some() {
        repack(&records, seqs, limits.tail_byte_budget)?
    } else {
        repack(&records, first_seq..=body.last_seq, limits.tail_byte_budget)?
    };
    if slabs.len() > engram_core::cloud::token::MAX_FOLD_RECORD_OBJECTS {
        return Err("session_fold_input_exceeded".into());
    }
    // Close all slabs in a partial first copy: the next sparse pass starts
    // at the signed head and does not have to read or repack any of them.
    // A trailing sequence gap also prevents leaving an open slab.
    let has_open = first_copy_through.is_none_or(|through| body.last_seq == through)
        && slabs.last().is_some_and(|slab| slab.last == body.last_seq);
    let full_count = slabs.len() - usize::from(has_open);
    // Refuse an exhausted super-slot budget before any side effects, leaving
    // the last published head and all its protection unchanged.
    let changed_super = rollover(
        &mut state,
        &mut leaf,
        &mut super_index,
        full_count + archives.len(),
        limits.fanout,
        limits.slots,
    )?;
    let (epoch, bmk) = ks.write_key().ok_or("session write key is unavailable")?;
    let mut uploads = Vec::new();
    let mut seal = |raw: &[u8],
                    first: u64,
                    last: u64,
                    domain: &[u8],
                    encoding: Encoding|
     -> Result<ObjRef, FoldError> {
        let seq = writer.consume_claim_seq();
        let mut material = body.session_ref.to_vec();
        material.extend_from_slice(&seq.to_le_bytes());
        material.extend_from_slice(domain);
        let id = super::writer::fresh_object_id();
        let context = ObjectContext {
            account_id: ks.account_id,
            keyset_id: ks.keyset_id,
            object_id: id,
            object_type: ObjectType::Slab,
            key_epoch: epoch,
            encoding,
        };
        let nonce = super::content_nonce(domain, &material, raw);
        let wire = envelope::seal(&bmk, &context, &nonce, raw)
            .map_err(|error| format!("fold seal: {error:?}"))?;
        let reference = ObjRef {
            object_id: id,
            digest: *blake3::hash(raw).as_bytes(),
            encoding_id: encoding as u8,
            key_epoch: epoch,
            raw_len: raw.len() as u64,
            wire_len: wire.len() as u64,
            wire_b3: *blake3::hash(&wire).as_bytes(),
        };
        uploads.push(TailUpload {
            object_id: id,
            session_ref: body.session_ref,
            claim_seq: seq,
            first_seq: first,
            last_seq: last,
            bytes: wire,
        });
        Ok(reference)
    };
    state.open_slab = None;
    state.retention_floor = body
        .last_seq
        .checked_add(1)
        .ok_or("session_sequence_overflow")?;
    let slab_count = slabs.len();
    for (
        at,
        PackedSlab {
            first,
            last,
            start,
            raw,
        },
    ) in slabs.into_iter().enumerate()
    {
        let reference = seal(&raw, first, last, b"engram/fold-slab", Encoding::Raw)?;
        if has_open && at + 1 == slab_count {
            state.open_slab = Some(reference);
            state.retention_floor = first;
        } else {
            if let Some(state) = &retention {
                let end = start + (last - first + 1) as usize;
                summaries.insert(
                    reference.object_id,
                    retention::summarize(&records[start..end], first, &state.streams)?,
                );
            }
            leaf.entries.push(SessionIndexEntry {
                kind: ChildKind::Slab,
                obj: reference,
            });
        }
    }
    for reference in archives {
        leaf.entries.push(SessionIndexEntry {
            kind: ChildKind::HeaderArchive,
            obj: reference.clone(),
        });
    }
    let mut indexes = Vec::new();
    let leaf_ref = seal(
        &retention::encode_index(&leaf, &summaries, retention.is_some(), plane_version)?,
        0,
        body.last_seq,
        b"engram/fold-leaf",
        Encoding::Raw,
    )?;
    state.open_leaf = Some(leaf_ref.clone());
    indexes.push((leaf_ref, leaf));
    if changed_super {
        let super_ref = seal(
            &retention::encode_index(&super_index, &summaries, retention.is_some(), plane_version)?,
            0,
            body.last_seq,
            b"engram/fold-super",
            Encoding::Raw,
        )?;
        state.open_super_index = Some(super_ref.clone());
        indexes.push((super_ref, super_index));
    }
    state.folded_seq = body.last_seq;
    if let Some(retention) = &mut retention {
        retention.history = state.clone();
    }
    let (plaintext, commit_hash) =
        retention::sign_commit(&state, retention.as_ref(), ks, plane_version)?;
    let reference = seal(
        &plaintext,
        0,
        body.last_seq,
        b"engram/fold-commit",
        Encoding::Raw,
    )?;
    let commit_ref = CommitRef {
        object_id: reference.object_id,
        commit_hash,
        key_epoch: epoch,
        encoding_id: Encoding::Raw as u8,
    };
    // No object leaves this planner until the complete allocation is durable.
    // A crash during sealing can reuse these unused sequences, but a returned
    // plan must never reuse an identity that could already have reached cloud.
    writer
        .persist_claim_seq(store)
        .map_err(|error| error.to_string())?;
    Ok(RetentionFoldPlan {
        retention,
        fold: IncrementalFoldPlan {
            previous_folded_seq,
            state,
            commit_ref,
            uploads,
            indexes,
            input_first_seq: first_seq,
            sparse_sequences: sequences,
            input_records: records,
        },
    })
}

/// Upload the immutable objects, then declare and finalize their complete
/// memberships, leaves before supers. Only after success may
/// the caller compare-and-swap a token head that protects these indexes.
#[cfg(test)]
pub fn upload_fold_plan(
    target: &CloudTarget,
    ks: &Keystore,
    session_ref: [u8; 16],
    generation: u32,
    plan: &IncrementalFoldPlan,
) -> Result<(), FoldError> {
    target.put_session_fold_batch(ks.account_id, generation, &plan.uploads)?;
    for (reference, index) in &plan.indexes {
        target.publish_session_index(ks, session_ref, reference.object_id, index)?;
    }
    // Planner tests treat this as publication completion. Later reads must use
    // backing storage, not metadata held for an in-flight CAS.
    target
        .session_runtime(ks.account_id)?
        .lock()
        .expect("device lease")
        .clear_upload_metadata(session_ref);
    Ok(())
}

#[cfg(test)]
pub fn compact<W: WalSource, U: TailUploader>(
    target: &CloudTarget,
    ks: &Keystore,
    body: &mut engram_core::cloud::token::TokenBody,
    writer: &mut WriterLoop<W, U>,
    store: &engram_store::EngramStore,
) -> Result<Vec<[u8; 16]>, FoldError> {
    let plan = plan_incremental_fold(
        target,
        ks,
        body,
        writer,
        store,
        &[],
        FoldLimits::production(),
        FoldInput::UploadedTails,
    )?;
    upload_fold_plan(target, ks, body.session_ref, body.account_generation, &plan)?;
    let ids = commit_roots(&plan.state)
        .iter()
        .map(|reference| reference.object_id)
        .collect();
    body.folded_commit = Some(plan.commit_ref);
    body.tails.clear();
    Ok(ids)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::super::writer::{StoreWalSource, UploadError};
    use super::*;
    use crate::cloud::object_test_server::Server;
    use cortexkit_store_types::{Isolation, StorageBackend, StorageDescriptor};

    pub(crate) fn keystore() -> Keystore {
        let key = ed25519_dalek::SigningKey::from_bytes(&[4; 32]);
        Keystore {
            account_id: [1; 16],
            keyset_id: [2; 16],
            device_pseudonym: [3; 16],
            device_seed: [4; 32],
            pending_device_seed: None,
            bmks: vec![(0, [9; 32])],
            wrapper_locator: [0; 32],
            control_head: [0; 32],
            control_seq: 0,
            verified_key_epoch: None,
            account_generation: 1,
            cloud_quota_bytes: None,
            cloud_account: false,
            genesis_wire: vec![],
            wrapper_wire: vec![],
            roster_devices: vec![(key.verifying_key().to_bytes(), [3; 16])],
            cloud_purged: false,
            genesis_recovery_confirmed: true,
            unknown: Default::default(),
        }
    }
    pub(crate) struct NoUpload;
    impl TailUploader for NoUpload {
        fn put_tail(&mut self, _: TailUpload) -> Result<(), UploadError> {
            panic!("folds must use the batched uploader")
        }
    }
    pub(crate) fn store() -> (crate::session::TestDirectory, engram_store::EngramStore) {
        static NEXT_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "engram-fold-{}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            NEXT_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let store = engram_store::EngramStore::open(&StorageDescriptor {
            module_id: dir.to_string_lossy().into(),
            storage_namespace: "engram".into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: dir.join("wal.db").to_string_lossy().into(),
            },
        })
        .unwrap();
        (crate::session::TestDirectory(dir), store)
    }
    pub(crate) fn body() -> engram_core::cloud::token::TokenBody {
        use engram_core::cloud::token::{TokenBody, TokenHints, TOKEN_FMT};
        TokenBody {
            fmt: TOKEN_FMT,
            account_id: [1; 16],
            session_ref: [5; 16],
            term: 1,
            account_generation: 1,
            holder: [3; 16],
            token_seq: 1,
            predecessor_token_hash: [0; 32],
            control_head: [0; 32],
            lineage_id: [6; 16],
            last_seq: 0,
            fence_epoch: 0,
            folded_commit: None,
            tails: vec![],
            hints: TokenHints {
                segment_id: [0; 16],
                end_offset: 0,
                end_hash: [0; 32],
            },
        }
    }
    fn object_path(id: &[u8; 16]) -> String {
        format!(
            "/o/{}",
            id.iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        )
    }

    #[test]
    fn fold_refuses_local_records_that_disagree_with_authenticated_tails() {
        let server = Server::new();
        let ks = keystore();
        let (dir, store) = store();
        let mut body = body();
        let raw = super::super::records::encode(&super::super::records::Record {
            stream: "host".into(),
            offset: 0,
            bytes: b"local".to_vec(),
        })
        .unwrap();
        body.last_seq = store.append_session_wal(body.session_ref, &raw).unwrap();
        body.tails.push(ObjRef {
            digest: [42; 32],
            raw_len: raw.len() as u64,
            ..reference(88)
        });
        let mut writer = WriterLoop::new(
            body.session_ref,
            StoreWalSource::new(&store, body.session_ref),
            NoUpload,
            std::time::Instant::now(),
        );
        assert!(plan_incremental_fold(
            &server.target,
            &ks,
            &body,
            &mut writer,
            &store,
            &[],
            FoldLimits::production(),
            FoldInput::UploadedTails,
        )
        .is_err());
        assert_eq!(store.writer_claim_seq(body.session_ref).unwrap(), None);
        drop(writer);
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn returned_fold_plan_has_reserved_every_upload_identity_durably() {
        let server = Server::new();
        let ks = keystore();
        let (dir, store) = store();
        let mut body = body();
        let mut records = Vec::new();
        for _ in 0..4 {
            append(&store, &mut body, &mut records, 900_000);
        }
        let mut writer = WriterLoop::new(
            body.session_ref,
            StoreWalSource::new(&store, body.session_ref),
            NoUpload,
            std::time::Instant::now(),
        );
        let plan = plan_incremental_fold(
            &server.target,
            &ks,
            &body,
            &mut writer,
            &store,
            &[],
            FoldLimits::production(),
            FoldInput::UploadedTails,
        )
        .unwrap();
        let last = plan
            .uploads
            .iter()
            .map(|upload| upload.claim_seq)
            .max()
            .unwrap();
        assert_eq!(
            store.writer_claim_seq(body.session_ref).unwrap(),
            Some(last)
        );
        assert_eq!(writer.last_claim_seq(), last);
        assert!(!server
            .requests
            .lock()
            .unwrap()
            .iter()
            .any(|(method, _, _)| method == "PUT"));
        drop(writer);
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }
    fn append(
        store: &engram_store::EngramStore,
        body: &mut engram_core::cloud::token::TokenBody,
        records: &mut Vec<super::super::records::Record>,
        size: usize,
    ) {
        let record = super::super::records::Record {
            stream: "host".into(),
            offset: records.iter().map(|record| record.bytes.len() as u64).sum(),
            bytes: vec![records.len() as u8; size],
        };
        let raw = super::super::records::encode(&record).unwrap();
        body.last_seq = store.append_session_wal(body.session_ref, &raw).unwrap();
        body.tails.push(ObjRef {
            raw_len: raw.len() as u64,
            digest: *blake3::hash(&raw).as_bytes(),
            ..reference(body.last_seq as u8)
        });
        records.push(record);
    }

    #[test]
    fn incremental_fold_transfer_uses_wal_and_never_gets_carried_or_written_slabs() {
        let server = Server::new();
        let ks = keystore();
        let (dir, store) = store();
        let mut body = body();
        let mut records = Vec::new();
        let mut writer = WriterLoop::new(
            body.session_ref,
            StoreWalSource::new(&store, body.session_ref),
            NoUpload,
            std::time::Instant::now(),
        );
        for _ in 0..8 {
            append(&store, &mut body, &mut records, 900_000);
        }
        compact(&server.target, &ks, &mut body, &mut writer, &store).unwrap();
        let old = read_commit(
            &server.target,
            &ks,
            body.folded_commit.as_ref().unwrap(),
            crate::ObjectReadCaller::Other,
        )
        .unwrap();
        let mut carried = Vec::new();
        history_entries(&server.target, &ks, &old, |entry| {
            carried.push(entry);
            Ok(())
        })
        .unwrap();
        assert!(carried.iter().any(|entry| entry.kind == ChildKind::Slab));
        append(&store, &mut body, &mut records, 200_000);
        server.requests.lock().unwrap().clear();
        let plan = plan_incremental_fold(
            &server.target,
            &ks,
            &body,
            &mut writer,
            &store,
            &[],
            FoldLimits::production(),
            FoldInput::UploadedTails,
        )
        .unwrap();
        assert_eq!(plan.previous_folded_seq, 8);
        assert_eq!(plan.input_first_seq, old.retention_floor);
        assert_eq!(
            plan.input_records.len() as u64,
            body.last_seq - old.retention_floor + 1
        );
        upload_fold_plan(&server.target, &ks, body.session_ref, 1, &plan).unwrap();
        {
            let requests = server.requests.lock().unwrap();
            let gets: Vec<_> = requests
                .iter()
                .filter(|(method, _, _)| method == "GET")
                .collect();
            assert_eq!(
                gets.len(),
                2,
                "transfer must fetch only the commit and open leaf"
            );
            for entry in &carried {
                assert!(!gets
                    .iter()
                    .any(|(_, path, _)| *path == object_path(&entry.obj.object_id)));
            }
            for upload in &plan.uploads {
                assert!(!gets
                    .iter()
                    .any(|(_, path, _)| *path == object_path(&upload.object_id)));
            }
            assert!(!gets.iter().any(
                |(_, path, _)| *path == object_path(&old.open_slab.as_ref().unwrap().object_id)
            ));
            let operation = |body: &[u8]| {
                serde_json::from_slice::<serde_json::Value>(body)
                    .ok()
                    .and_then(|v| v["operation"].as_str().map(str::to_owned))
            };
            assert_eq!(
                requests
                    .iter()
                    .filter(
                        |(_, _, body)| operation(body).as_deref() == Some("v3.session_claim_batch")
                    )
                    .count(),
                1
            );
            let first_put = requests
                .iter()
                .position(|(method, _, _)| method == "PUT")
                .unwrap();
            let last_put = requests
                .iter()
                .rposition(|(method, _, _)| method == "PUT")
                .unwrap();
            assert!(requests[..first_put]
                .iter()
                .any(|(_, _, body)| operation(body).as_deref() == Some("v3.session_claim_batch")));
            let declared = requests
                .iter()
                .position(|(_, _, body)| operation(body).as_deref() == Some("v3.index_declare"))
                .unwrap();
            assert!(
                declared > last_put,
                "native declaration requires the index upload receipt"
            );
            // Each index costs three requests here, and none that only asks
            // whether the index is finished already.
            let index_requests: Vec<_> = requests
                .iter()
                .filter_map(|(_, _, body)| operation(body))
                .filter(|operation| operation.starts_with("v3.index_"))
                .collect();
            assert_eq!(
                index_requests,
                ["v3.index_declare", "v3.index_chunk", "v3.index_finalize"]
                    .repeat(plan.indexes.len())
            );
        }
        body.folded_commit = Some(plan.commit_ref);
        body.tails.clear();
        assert_eq!(
            read_records(&server.target, &ks, &body, crate::ObjectReadCaller::Other)
                .unwrap()
                .0,
            records
        );
        drop(writer);
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn fallback_fetches_only_open_slab_and_tails_and_replay_refuses_corruption() {
        let server = Server::new();
        let ks = keystore();
        let (dir, store) = store();
        let (empty_dir, empty_store) = self::store();
        let mut body = body();
        let mut records = Vec::new();
        let mut writer = WriterLoop::new(
            body.session_ref,
            StoreWalSource::new(&store, body.session_ref),
            NoUpload,
            std::time::Instant::now(),
        );
        for _ in 0..8 {
            append(&store, &mut body, &mut records, 900_000);
        }
        compact(&server.target, &ks, &mut body, &mut writer, &store).unwrap();
        let old = read_commit(
            &server.target,
            &ks,
            body.folded_commit.as_ref().unwrap(),
            crate::ObjectReadCaller::Other,
        )
        .unwrap();
        let record = super::super::records::Record {
            stream: "host".into(),
            offset: 7_200_000,
            bytes: vec![42; 100],
        };
        let raw = super::super::records::encode(&record).unwrap();
        let id = [88; 16];
        let context = ObjectContext {
            account_id: ks.account_id,
            keyset_id: ks.keyset_id,
            object_id: id,
            object_type: ObjectType::Slab,
            key_epoch: 0,
            encoding: Encoding::Raw,
        };
        let wire = envelope::seal(&[9; 32], &context, &[0; 24], &raw).unwrap();
        let tail = ObjRef {
            object_id: id,
            digest: *blake3::hash(&raw).as_bytes(),
            encoding_id: Encoding::Raw as u8,
            key_epoch: 0,
            raw_len: raw.len() as u64,
            wire_len: wire.len() as u64,
            wire_b3: *blake3::hash(&wire).as_bytes(),
        };
        server
            .objects
            .lock()
            .unwrap()
            .insert(object_path(&id), wire);
        body.tails.push(tail);
        body.last_seq = 9;
        records.push(record);
        let mut other = WriterLoop::new_with_claim_seq(
            body.session_ref,
            StoreWalSource::new(&empty_store, body.session_ref),
            NoUpload,
            std::time::Instant::now(),
            writer.last_claim_seq(),
        );
        server.requests.lock().unwrap().clear();
        let plan = plan_incremental_fold(
            &server.target,
            &ks,
            &body,
            &mut other,
            &empty_store,
            &[],
            FoldLimits::production(),
            FoldInput::UploadedTails,
        )
        .unwrap();
        assert_eq!(
            server
                .requests
                .lock()
                .unwrap()
                .iter()
                .filter(|(method, _, _)| method == "GET")
                .count(),
            4
        );
        upload_fold_plan(&server.target, &ks, body.session_ref, 1, &plan).unwrap();
        body.folded_commit = Some(plan.commit_ref);
        body.tails.clear();
        assert_eq!(
            read_records(&server.target, &ks, &body, crate::ObjectReadCaller::Other)
                .unwrap()
                .0,
            records
        );
        let mut carried = Vec::new();
        history_entries(&server.target, &ks, &old, |entry| {
            carried.push(entry);
            Ok(())
        })
        .unwrap();
        let slab = carried
            .into_iter()
            .find(|entry| entry.kind == ChildKind::Slab)
            .unwrap()
            .obj;
        let path = object_path(&slab.object_id);
        let original = server.objects.lock().unwrap().remove(&path).unwrap();
        assert_eq!(
            read_records(&server.target, &ks, &body, crate::ObjectReadCaller::Other).unwrap_err(),
            object_error("session_object_missing", &slab.object_id)
        );
        let mut corrupt = original.clone();
        *corrupt.last_mut().unwrap() ^= 1;
        server.objects.lock().unwrap().insert(path.clone(), corrupt);
        assert_eq!(
            read_records(&server.target, &ks, &body, crate::ObjectReadCaller::Other).unwrap_err(),
            object_error("session_object_corrupt", &slab.object_id)
        );
        server.objects.lock().unwrap().insert(path, original);
        let mut wrong = slab.clone();
        wrong.wire_len += 1;
        assert_eq!(
            read_reference(
                &server.target,
                &ks,
                &wrong,
                ObjectType::Slab,
                crate::ObjectReadCaller::Other
            )
            .unwrap_err(),
            object_error("session_object_corrupt", &slab.object_id)
        );
        drop(writer);
        drop(other);
        drop(store);
        drop(empty_store);
        std::fs::remove_dir_all(dir).unwrap();
        std::fs::remove_dir_all(empty_dir).unwrap();
    }

    fn reference(id: u8) -> ObjRef {
        ObjRef {
            object_id: [id; 16],
            digest: [0; 32],
            encoding_id: 0,
            key_epoch: 0,
            raw_len: 0,
            wire_len: 0,
            wire_b3: [0; 32],
        }
    }
    #[test]
    fn scaled_rollover_closes_leaves_and_supers_and_exhaustion_keeps_last_head() {
        let mut state = empty_state();
        state.open_leaf = Some(reference(1));
        state.open_super_index = Some(reference(2));
        let mut leaf = SessionIndex {
            level: Level::Leaf,
            entries: vec![
                SessionIndexEntry {
                    kind: ChildKind::HeaderArchive,
                    obj: reference(3)
                };
                3
            ],
        };
        let mut super_index = SessionIndex {
            level: Level::Super,
            entries: vec![
                SessionIndexEntry {
                    kind: ChildKind::LeafIndex,
                    obj: reference(4)
                };
                3
            ],
        };
        assert!(rollover(&mut state, &mut leaf, &mut super_index, 1, 3, 1).unwrap());
        assert_eq!(state.closed_super_indexes, vec![reference(2)]);
        assert!(leaf.entries.is_empty());
        assert_eq!(super_index.entries.len(), 1);
        leaf.entries = vec![
            SessionIndexEntry {
                kind: ChildKind::Slab,
                obj: reference(5)
            };
            3
        ];
        super_index.entries = vec![
            SessionIndexEntry {
                kind: ChildKind::LeafIndex,
                obj: reference(6)
            };
            3
        ];
        let before = (state.clone(), leaf.clone(), super_index.clone());
        assert!(
            matches!(rollover(&mut state, &mut leaf, &mut super_index, 1, 3, 1), Err(FoldError::Invalid(code)) if code == "session_index_slots_exhausted")
        );
        assert_eq!((state, leaf, super_index), before);
    }

    #[test]
    fn slab_repacking_respects_near_limit_budget_and_retention_sequence() {
        use super::super::records::{encode, Record};
        let overhead = encode(&Record {
            stream: "s".into(),
            offset: 0,
            bytes: vec![],
        })
        .unwrap()
        .len();
        let records = vec![
            Record {
                stream: "s".into(),
                offset: 0,
                bytes: vec![0; TAIL_BYTE_BUDGET - overhead],
            },
            Record {
                stream: "s".into(),
                offset: (TAIL_BYTE_BUDGET - overhead) as u64,
                bytes: vec![1],
            },
        ];
        let slabs = repack(&records, 71.., TAIL_BYTE_BUDGET).unwrap();
        assert_eq!(slabs.len(), 2);
        assert_eq!(slabs[0].raw.len(), TAIL_BYTE_BUDGET);
        assert_eq!((slabs[1].first, slabs[1].last), (72, 72));
        assert_eq!(
            slabs[0].raw,
            super::super::records::encode(&records[0]).unwrap()
        );
        assert_eq!(
            slabs[1].raw,
            super::super::records::encode(&records[1]).unwrap()
        );
        let context = ObjectContext {
            account_id: [1; 16],
            keyset_id: [2; 16],
            object_id: [3; 16],
            object_type: ObjectType::Slab,
            key_epoch: 0,
            encoding: Encoding::Raw,
        };
        let sealed = envelope::seal(&[9; 32], &context, &[0; 24], &slabs[0].raw).unwrap();
        assert!(sealed.len() <= 3_407_915);
    }
}
