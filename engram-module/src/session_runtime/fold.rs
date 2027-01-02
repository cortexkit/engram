use crate::session_runtime::signers::{Signer, Signers};
use crate::*;

pub(crate) struct ConfirmedSessionWal<'a> {
    pub(crate) local: session::writer::StoreWalSource<'a>,
    pub(crate) confirmed_through: u64,
}

impl session::writer::WalSource for ConfirmedSessionWal<'_> {
    type Error = engram_store::EngramStoreError;
    fn fsync_watermark(&mut self) -> Result<u64, Self::Error> {
        // Pruning or a metadata-only restart can leave no local rows even
        // though the published token already covers a durable prefix.
        Ok(self.local.fsync_watermark()?.max(self.confirmed_through))
    }
    fn read_packed(
        &self,
        from: u64,
        through: u64,
        budget: usize,
    ) -> Result<session::writer::SealedIncrement, Self::Error> {
        self.local.read_packed(from, through, budget)
    }
    fn read_sealed(
        &self,
        from: u64,
        through: u64,
    ) -> Result<session::writer::SealedIncrement, Self::Error> {
        self.local.read_sealed(from, through)
    }
}

// Persisted in the store's `fold_recovery_journal`. Indexed archives replaced
// the old flat archive list; this journal keeps the exact CAS bytes and the
// claims awaiting settlement, which must outlive the pending plan's WAL pruning.
#[derive(Default, serde::Serialize, serde::Deserialize)]
pub(crate) struct FoldRecoveryJournal {
    #[serde(default)]
    pub(crate) replan_pending: bool,
    #[serde(default)]
    pub(crate) cycle_started_unix_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) outside_container_since_unix_ms: Option<u64>,
    /// The last record there was when that time began.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) outside_container_through: Option<u64>,
    #[serde(default)]
    pub(crate) flush_requested: bool,
    #[serde(default)]
    pub(crate) flush_backlog: bool,
    /// The last record that the running flush has to upload. Records admitted
    /// after the flush began wait for the next one. Without this limit, a
    /// conversation that keeps writing would upload without a pause, because
    /// each pass would find something new. Older binaries ignore it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) flush_through_seq: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) checkpoint_batch: Option<super::checkpoint::CheckpointBatch>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) fold_claim: Option<([u8; 32], cloud::SessionUploadBatch)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) writer_retry: Option<WriterRetry>,
    pub(crate) publications: Vec<FoldPublication>,
    pub(crate) expiries: Vec<([u8; 16], u64)>,
    pub(crate) history_unrepairable: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) writer_stop_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) stale_cas_header: Option<[u8; 32]>,
    #[serde(default)]
    pub(crate) confirmed_last_seq: u64,
    /// Keep a partial enrollment copy on the sparse path through its original WAL end.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) first_copy_through: Option<u64>,
    #[serde(default)]
    pub(crate) idle_observation: Option<IdleSessionObservation>,
    #[serde(default)]
    pub(crate) idle_release_term: Option<u64>,
    /// When the idle release recorded in `idle_release_term` may next be
    /// attempted after a failure. Without it, a release whose request and
    /// readback keep failing was retried as soon as its upload job finished,
    /// hundreds of times a second. Cleared by a successful release and by
    /// anything that clears `idle_release_term`. Older binaries ignore it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) idle_release_retry: Option<WriterRetry>,
}

// Packaged versions name the build commit even while the Cargo version stays the same.
pub(super) const WRITER_STOP_VERSION: &str = match option_env!("ENGRAM_BUILD_REV") {
    Some(revision) => revision,
    None => env!("CARGO_PKG_VERSION"),
};

impl FoldRecoveryJournal {
    pub(crate) fn writer_stop(&self) -> Option<&str> {
        (self.writer_stop_version.as_deref() == Some(WRITER_STOP_VERSION))
            .then_some(self.history_unrepairable.as_deref())
            .flatten()
    }
}

#[derive(Clone, Copy, serde::Serialize, serde::Deserialize)]
pub(crate) struct WriterRetry {
    pub(crate) not_before_unix_ms: u64,
    pub(crate) force_fold: bool,
    pub(crate) consecutive_failures: u8,
}

impl WriterRetry {
    /// The retry after another failure: the writer cadence, doubled for each
    /// earlier consecutive failure, capped at five minutes.
    pub(crate) fn after_failure(previous: Option<Self>, force_fold: bool, now: u64) -> Self {
        let failures = previous.map_or(0, |retry| retry.consecutive_failures);
        let delay = SESSION_WRITER_INTERVAL
            .saturating_mul(2u32.saturating_pow(failures.into()))
            .min(LONGEST_WRITER_WAIT);
        Self {
            not_before_unix_ms: now.saturating_add(delay.as_millis() as u64),
            force_fold,
            consecutive_failures: failures.saturating_add(1),
        }
    }
}

pub(crate) static SESSION_WRITER_WAKE: tokio::sync::Notify = tokio::sync::Notify::const_new();

pub(crate) fn request_session_flush(state: &EngramState, session: [u8; 16]) -> Result<(), String> {
    if state.enrollment().is_none() {
        return Ok(());
    }
    let store = state.store.as_ref().ok_or("session store unavailable")?;
    let _guard = FOLD_RECOVERY_LANE.lock().map_err(|e| e.to_string())?;
    let mut journal = read_fold_journal(store, session)?;
    journal.flush_requested = true;
    write_fold_journal(store, session, &journal)?;
    SESSION_WRITER_WAKE.notify_one();
    Ok(())
}

/// The longest wait that the writer saves for a conversation, whether after a
/// failure or because the cloud asked for one.
const LONGEST_WRITER_WAIT: std::time::Duration = std::time::Duration::from_secs(5 * 60);

/// Whether a saved wait that ends at `until` is still running. A longer wait
/// than there is means that the clock was put back, and waiting for the old time
/// could take days.
pub(crate) fn writer_wait_running(until: u64, now: u64) -> bool {
    (1..=LONGEST_WRITER_WAIT.as_millis() as u64).contains(&until.saturating_sub(now))
}

/// A cycle that began in the future counts as over, for the same reason.
pub(crate) fn session_flush_due(journal: &FoldRecoveryJournal, pending: bool, now: u64) -> bool {
    journal.flush_requested
        || journal.flush_backlog
        || (pending
            && journal
                .cycle_started_unix_ms
                .and_then(|last| now.checked_sub(last))
                .is_none_or(|elapsed| elapsed >= 5 * 60 * 1000))
}

impl FoldRecoveryJournal {
    pub(crate) fn start_container_clock(&mut self, since: u64, through: u64) {
        self.outside_container_since_unix_ms = Some(since);
        self.outside_container_through = Some(through);
    }

    /// Records that arrived during a save are younger than it and get their own
    /// two hours. If they kept the old time, a chat that is written to without a
    /// break would save its container again and again.
    pub(crate) fn restart_container_clock_if_saved(&mut self) {
        if self
            .outside_container_through
            .is_none_or(|through| through <= self.confirmed_last_seq)
        {
            self.outside_container_since_unix_ms = None;
            self.outside_container_through = None;
        }
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
pub(crate) struct IdleSessionObservation {
    pub(crate) term: u64,
    pub(crate) last_seq: u64,
    pub(crate) since_unix_ms: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum IdleSessionRelease {
    NotReady,
    Deferred,
    Released,
}

pub(crate) fn confirm_session_coverage(
    store: &engram_store::EngramStore,
    session_ref: [u8; 16],
    last_seq: u64,
) -> Result<(), String> {
    let _lane = FOLD_RECOVERY_LANE.lock().map_err(|e| e.to_string())?;
    let mut journal = read_fold_journal(store, session_ref)?;
    journal.confirmed_last_seq = journal.confirmed_last_seq.max(last_seq);
    journal.restart_container_clock_if_saved();
    if journal
        .first_copy_through
        .is_some_and(|through| last_seq >= through)
    {
        journal.first_copy_through = None;
    }
    write_fold_journal(store, session_ref, &journal)?;
    store
        .clear_session_cloud_tail_covered(session_ref, last_seq)
        .map_err(|error| error.to_string())
}

#[derive(serde::Serialize, serde::Deserialize)]
pub(crate) struct FoldPublication {
    pub(crate) plan: engram_store::WriterFoldPlan,
    pub(crate) cas_payload: Vec<u8>,
}

// Renewal has its own lane, so serialize journal read/modify/write operations
// without holding this lock during record uploads or token publication.
pub(crate) static FOLD_RECOVERY_LANE: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
thread_local! {
    pub(crate) static WRITER_FOLD_CRASH: std::cell::Cell<Option<&'static str>> = const { std::cell::Cell::new(None) };
}

pub(crate) fn writer_fold_crash_point(point: &str) -> Result<(), (String, String)> {
    #[cfg(test)]
    if WRITER_FOLD_CRASH.with(|crash| crash.get() == Some(point)) {
        return Err(("injected_crash".into(), point.into()));
    }
    let _ = point;
    Ok(())
}

#[cfg(test)]
thread_local! {
    /// Runs on the handoff's thread inside `session_handoff_in_store`, after
    /// it has read the local WAL end under the handoff fence and before it
    /// compares that end with cloud coverage and releases the lease.
    pub(crate) static HANDOFF_FENCE_TEST_HOOK: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
pub(crate) fn handoff_fence_test_point() {
    if let Some(hook) = HANDOFF_FENCE_TEST_HOOK.with(|hook| hook.borrow_mut().take()) {
        hook();
    }
}

/// True only for a lease this device released because the session went idle
/// (`release_idle_session`): `Inactive`, with the release term persisted in the
/// fold journal. Such a session's bytes are all in the cloud, and its next
/// write re-takes the lease without force. A lease that is `Inactive` for any
/// other reason, such as a container handed off to another device, is not
/// idle-released and must keep its own refusals.
pub(crate) fn idle_released(
    store: &engram_store::EngramStore,
    row: &engram_store::LeaseRow,
) -> Result<bool, String> {
    Ok(row.state == engram_store::LeaseState::Inactive
        && read_fold_journal(store, row.session_ref)?
            .idle_release_term
            .is_some_and(|term| Some(term) == row.classification_term))
}

pub(crate) fn session_trim_pending(
    store: &engram_store::EngramStore,
    session: [u8; 16],
) -> Result<bool, String> {
    if store
        .session_prefix_note_refresh(session)
        .map_err(|e| e.to_string())?
        .is_some()
    {
        return Ok(true);
    }
    if store
        .compaction_cursor(session)
        .map_err(|e| e.to_string())?
        .is_some()
    {
        return Ok(true);
    }
    for stream in store
        .session_stream_offsets(session)
        .map_err(|e| e.to_string())?
        .keys()
    {
        let status = store
            .session_trim_status(session, stream)
            .map_err(|e| e.to_string())?;
        if status.requested_floor > status.committed_floor {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(test)]
thread_local! {
    pub(crate) static FOLD_JOURNAL_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

pub(crate) fn read_fold_journal(
    store: &engram_store::EngramStore,
    session_ref: [u8; 16],
) -> Result<FoldRecoveryJournal, String> {
    #[cfg(test)]
    FOLD_JOURNAL_READS.with(|reads| reads.set(reads.get() + 1));
    let bytes = store
        .writer_fold_recovery_journal(session_ref)
        .map_err(|e| e.to_string())?
        .unwrap_or_default();
    decode_fold_journal(&bytes)
}

pub(crate) fn decode_fold_journal(bytes: &[u8]) -> Result<FoldRecoveryJournal, String> {
    if bytes.is_empty() {
        return Ok(FoldRecoveryJournal::default());
    }
    serde_json::from_slice(bytes).map_err(|e| format!("fold recovery journal: {e}"))
}

pub(crate) fn write_fold_journal(
    store: &engram_store::EngramStore,
    session_ref: [u8; 16],
    journal: &FoldRecoveryJournal,
) -> Result<(), String> {
    store
        .put_writer_fold_recovery_journal(
            session_ref,
            &serde_json::to_vec(journal).map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())
}

pub(crate) type SequencedWalRecords = Vec<(u64, Vec<u8>)>;

pub(crate) fn persistable_writer_fold(
    ks: &keystore::Keystore,
    incremental: &session::state::IncrementalFoldPlan,
    archive: Option<&session::writer::TailUpload>,
    request: &engram_core::cloud::session_gateway::TokenCasRequest,
    token_claim_seq: u64,
) -> Result<(engram_store::WriterFoldPlan, SequencedWalRecords), String> {
    let header = &request.ancestry_header;
    let (objects, memberships) = persistable_publication(
        ks,
        incremental.uploads.iter().chain(archive),
        &incremental.indexes,
        request,
        token_claim_seq,
    )?;
    let fallback = incremental
        .input_records
        .iter()
        .enumerate()
        .map(|(at, record)| {
            Ok((
                incremental
                    .sparse_sequences
                    .as_ref()
                    .map_or(incremental.input_first_seq + at as u64, |seqs| seqs[at]),
                session::records::encode(record)?,
            ))
        })
        .collect::<Result<Vec<_>, String>>()?;
    Ok((
        engram_store::WriterFoldPlan {
            kind: engram_store::WriterFoldKind::Fold,
            plane_version: 2,
            confirmed_state: None,
            dropped_entries: Vec::new(),
            written_summaries: Vec::new(),
            bytes_verified: Default::default(),
            next_compaction_seq: None,
            covered_through: incremental.previous_folded_seq,
            last_seq: incremental.state.folded_seq,
            retention_floor: incremental.state.retention_floor,
            lease_term: header.body.term,
            account_generation: u64::from(header.body.account_generation),
            token_seq: header.body.token_seq,
            token_header_hash: header.hash().map_err(|e| format!("plan header: {e:?}"))?,
            signed_token_header: header
                .canonical_bytes()
                .map_err(|e| format!("plan header: {e:?}"))?,
            objects,
            memberships,
        },
        fallback,
    ))
}

/// The exact objects (with the token blob last) and index registration rows
/// a saved plan needs so that a resume publishes byte-identical requests.
pub(crate) fn persistable_publication<'a>(
    ks: &keystore::Keystore,
    uploads: impl Iterator<Item = &'a session::writer::TailUpload>,
    indexes: &[(
        engram_core::commit::ObjRef,
        engram_core::commit::SessionIndex,
    )],
    request: &engram_core::cloud::session_gateway::TokenCasRequest,
    token_claim_seq: u64,
) -> Result<
    (
        Vec<engram_store::WriterFoldObject>,
        Vec<engram_store::WriterFoldMembership>,
    ),
    String,
> {
    let header = &request.ancestry_header;
    let token_upload = session::writer::TailUpload {
        session_ref: header.body.session_ref,
        object_id: request.new_blob.object_id,
        claim_seq: token_claim_seq,
        first_seq: 0,
        last_seq: 0,
        bytes: request.new_blob.wire.clone(),
    };
    let mut objects = Vec::new();
    let mut all: Vec<&session::writer::TailUpload> = uploads.collect();
    all.push(&token_upload);
    for upload in all {
        let envelope_header = engram_core::envelope::parse_header(&upload.bytes)
            .map_err(|e| format!("plan envelope: {e:?}"))?;
        let context = engram_core::envelope::ObjectContext {
            account_id: ks.account_id,
            keyset_id: ks.keyset_id,
            object_id: upload.object_id,
            object_type: envelope_header.object_type,
            key_epoch: envelope_header.key_epoch,
            encoding: envelope_header.encoding,
        };
        let raw = engram_core::envelope::open(
            &ks.bmk_for_epoch(envelope_header.key_epoch)
                .ok_or("plan key unavailable")?,
            &context,
            &upload.bytes,
        )
        .map_err(|e| format!("plan open: {e:?}"))?;
        objects.push(engram_store::WriterFoldObject {
            object_id: upload.object_id,
            keyset_id: ks.keyset_id,
            object_type: envelope_header.object_type as u8,
            claim_seq: upload.claim_seq,
            first_seq: upload.first_seq,
            last_seq: upload.last_seq,
            wire_len: upload.bytes.len() as u64,
            wire_b3: *blake3::hash(&upload.bytes).as_bytes(),
            raw_len: raw.len() as u64,
            raw_b3: *blake3::hash(&raw).as_bytes(),
            key_epoch: u64::from(envelope_header.key_epoch),
            account_generation: u64::from(header.body.account_generation),
            sealed_metadata: (upload.first_seq == 0).then(|| upload.bytes.clone()),
        });
    }
    let mut memberships = Vec::new();
    for (reference, index) in indexes {
        let mut ids: Vec<_> = index.entries.iter().map(|e| e.obj.object_id).collect();
        ids.sort_unstable();
        let mut digest = blake3::Hasher::new();
        for id in ids {
            digest.update(&id);
        }
        let children: Vec<_> = index
            .entries
            .iter()
            .map(|entry| engram_core::cloud::rows::IndexChild {
                child_id: entry.obj.object_id,
                kind: match entry.kind {
                    engram_core::commit::SessionIndexChildKind::Slab => {
                        engram_core::cloud::rows::IndexChildKind::Slab
                    }
                    engram_core::commit::SessionIndexChildKind::HeaderArchive => {
                        engram_core::cloud::rows::IndexChildKind::HeaderArchive
                    }
                    engram_core::commit::SessionIndexChildKind::LeafIndex => {
                        engram_core::cloud::rows::IndexChildKind::LeafIndex
                    }
                },
            })
            .collect();
        // Persist the complete rows; the transport chunks them at the bind cap.
        let mut rows = Vec::new();
        for chunk in children.chunks(engram_core::cloud::rows::INDEX_ROWS_PER_CHUNK) {
            rows.extend(
                engram_core::cloud::rows::encode_index_chunk(chunk)
                    .map_err(|e| format!("index rows: {e:?}"))?,
            );
        }
        memberships.push(engram_store::WriterFoldMembership {
            index_id: reference.object_id,
            level: index.level as u8,
            child_count: children.len() as u64,
            set_digest: *digest.finalize().as_bytes(),
            rows,
        });
    }
    Ok((objects, memberships))
}

pub(crate) fn reproduce_fold_uploads(
    store: &engram_store::EngramStore,
    ks: &keystore::Keystore,
    session_ref: [u8; 16],
    plan: &engram_store::WriterFoldPlan,
) -> Result<Vec<session::writer::TailUpload>, String> {
    plan.objects
        .iter()
        .map(|object| {
            let bytes = match &object.sealed_metadata {
                Some(bytes) => bytes.clone(),
                None => {
                    let raw = store
                        .read_session_wal(session_ref, object.first_seq, object.last_seq)
                        .map_err(|e| e.to_string())?;
                    if raw.len() as u64 != object.raw_len
                        || *blake3::hash(&raw).as_bytes() != object.raw_b3
                    {
                        return Err(format!(
                            "fold WAL binding changed: {}",
                            hex16(&object.object_id)
                        ));
                    }
                    let epoch =
                        u32::try_from(object.key_epoch).map_err(|_| "fold epoch overflow")?;
                    let context = engram_core::envelope::ObjectContext {
                        account_id: ks.account_id,
                        keyset_id: object.keyset_id,
                        object_id: object.object_id,
                        object_type: engram_core::envelope::ObjectType::Slab,
                        key_epoch: epoch,
                        encoding: engram_core::envelope::Encoding::Raw,
                    };
                    let mut material = session_ref.to_vec();
                    material.extend_from_slice(&object.claim_seq.to_le_bytes());
                    material.extend_from_slice(b"engram/fold-slab");
                    let nonce = session::content_nonce(b"engram/fold-slab", &material, &raw);
                    engram_core::envelope::seal(
                        &ks.bmk_for_epoch(epoch).ok_or("fold key unavailable")?,
                        &context,
                        &nonce,
                        &raw,
                    )
                    .map_err(|e| format!("fold seal: {e:?}"))?
                }
            };
            // Refuse a plan whose saved wire bytes no longer match its recorded
            // bindings before any part of the publication is uploaded.
            if bytes.len() as u64 != object.wire_len
                || *blake3::hash(&bytes).as_bytes() != object.wire_b3
            {
                return Err(format!(
                    "fold wire binding changed: {}",
                    hex16(&object.object_id)
                ));
            }
            Ok(session::writer::TailUpload {
                object_id: object.object_id,
                session_ref,
                claim_seq: object.claim_seq,
                first_seq: object.first_seq,
                last_seq: object.last_seq,
                bytes,
            })
        })
        .collect()
}

pub(crate) fn fold_plan_indexes(
    ks: &keystore::Keystore,
    plan: &engram_store::WriterFoldPlan,
) -> Result<Vec<([u8; 16], engram_core::commit::SessionIndex)>, String> {
    let mut indexes = Vec::new();
    for membership in &plan.memberships {
        let object = plan
            .objects
            .iter()
            .find(|o| o.object_id == membership.index_id)
            .ok_or("plan index missing")?;
        let wire = object
            .sealed_metadata
            .as_ref()
            .ok_or("plan index bytes missing")?;
        let header = engram_core::envelope::parse_header(wire)
            .map_err(|e| format!("index envelope: {e:?}"))?;
        let context = engram_core::envelope::ObjectContext {
            account_id: ks.account_id,
            keyset_id: object.keyset_id,
            object_id: object.object_id,
            object_type: header.object_type,
            key_epoch: header.key_epoch,
            encoding: header.encoding,
        };
        let raw = engram_core::envelope::open(
            &ks.bmk_for_epoch(header.key_epoch)
                .ok_or("index key missing")?,
            &context,
            wire,
        )
        .map_err(|e| format!("index open: {e:?}"))?;
        // ESC2 folds and compactions write ESI2 indexes; registration only
        // concerns each child's id and kind, never the record summaries.
        let decoded = engram_core::commit::SessionIndexV2::decode(&raw).map_err(str::to_owned)?;
        let index = engram_core::commit::SessionIndex {
            level: decoded.level,
            entries: decoded
                .entries
                .into_iter()
                .map(|entry| engram_core::commit::SessionIndexEntry {
                    kind: entry.kind,
                    obj: entry.obj,
                })
                .collect(),
        };
        let mut ids: Vec<_> = index.entries.iter().map(|e| e.obj.object_id).collect();
        ids.sort_unstable();
        let mut digest = blake3::Hasher::new();
        for id in ids {
            digest.update(&id);
        }
        let mut rows = Vec::new();
        for entry in &index.entries {
            rows.extend_from_slice(&entry.obj.object_id);
            rows.push(entry.kind as u8);
        }
        if membership.level != index.level as u8
            || membership.child_count != index.entries.len() as u64
            || membership.set_digest != *digest.finalize().as_bytes()
            || membership.rows != rows
        {
            return Err("plan membership binding changed".into());
        }
        indexes.push((object.object_id, index));
    }
    Ok(indexes)
}

pub(crate) fn upload_prepared_tails_v3(
    store: &engram_store::EngramStore,
    target: &cloud::CloudTarget,
    ks: &keystore::Keystore,
    session: [u8; 16],
    head_last_seq: u64,
) -> Result<(), (String, String)> {
    let receipts = store
        .session_upload_receipts_v3(session)
        .map_err(store_error)?;
    let runtime = target
        .session_runtime(ks.account_id)
        .map_err(cloud_route_error)?;
    for proof in receipts {
        runtime
            .lock()
            .expect("device lease")
            .receipts
            .insert(session, proof);
    }
    let mut uploads = Vec::new();
    for tail in store.completed_tail_uploads(session).map_err(store_error)? {
        if tail.claim.last_seq <= head_last_seq
            || runtime
                .lock()
                .expect("device lease")
                .receipts
                .contains_key(&tail.claim.object_id)
        {
            continue;
        }
        uploads.push(super::checkpoint::seal_prepared_tail(
            store, target, ks, &tail,
        )?);
    }
    if uploads.is_empty() {
        return Ok(());
    }
    if let Err(error) =
        target.put_session_fold_batch(ks.account_id, ks.account_generation, &uploads)
    {
        let error = session::lease_driver::upload_cloud_error(error);
        if error.claim_needs_fresh_id() {
            for upload in &uploads {
                store
                    .clear_completed_tail_upload(session, upload.object_id)
                    .map_err(store_error)?;
                runtime
                    .lock()
                    .expect("device lease")
                    .receipts
                    .remove(&upload.object_id);
            }
        }
        return Err(session_upload_error(error, "writer_upload_failed"));
    }
    for upload in uploads {
        let proof = runtime
            .lock()
            .expect("device lease")
            .receipts
            .get(&upload.object_id)
            .cloned()
            .ok_or((
                "writer_upload_failed".into(),
                "tail upload receipt missing".into(),
            ))?;
        store
            .put_session_upload_receipt_v3(session, &proof)
            .map_err(store_error)?;
    }
    Ok(())
}

pub(crate) fn recover_expired_fold_v3(
    store: &engram_store::EngramStore,
    target: &cloud::CloudTarget,
    ks: &keystore::Keystore,
    session: [u8; 16],
    plan: &engram_store::WriterFoldPlan,
    refused_expired: bool,
) -> Result<bool, (String, String)> {
    let failed = |e| ("writer_fold_failed".into(), e);
    let expiry = read_fold_journal(store, session)
        .map_err(failed)?
        .expiries
        .iter()
        .filter(|(id, _)| plan.objects.iter().any(|o| o.object_id == *id))
        .map(|(_, expiry)| *expiry)
        .min();
    if expiry.is_none() && !refused_expired {
        return Ok(false);
    }
    let (now, current) =
        session::device_lease::read(target, ks.account_id, session).map_err(cloud_route_error)?;
    let Some(current) = current else {
        return Err(failed(
            "container disappeared during expired fold recovery".into(),
        ));
    };
    if current.head.header_hash.map(|h| h.0) == Some(plan.token_header_hash) {
        return Ok(false);
    }
    if !refused_expired && expiry.is_none_or(|expiry| now < expiry) {
        return Ok(false);
    }
    // Claim expiry fences even a delayed CAS. A matching head must finish
    // locally instead; an absent head permits fresh identities from retained WAL.
    replan_uncommitted_fold_v3(
        store,
        target,
        ks,
        session,
        plan,
        session_wall_now_ms().saturating_add(LONGEST_WRITER_WAIT.as_millis() as u64),
    )?;
    Ok(true)
}

fn replan_uncommitted_fold_v3(
    store: &engram_store::EngramStore,
    target: &cloud::CloudTarget,
    ks: &keystore::Keystore,
    session: [u8; 16],
    plan: &engram_store::WriterFoldPlan,
    retry_at: u64,
) -> Result<(), (String, String)> {
    let failed = |e| ("writer_fold_failed".into(), e);
    let _guard = FOLD_RECOVERY_LANE
        .lock()
        .map_err(|e| failed(e.to_string()))?;
    let mut journal = read_fold_journal(store, session).map_err(failed)?;
    journal
        .publications
        .retain(|p| p.plan.token_header_hash != plan.token_header_hash);
    journal
        .expiries
        .retain(|(id, _)| !plan.objects.iter().any(|o| o.object_id == *id));
    clear_fold_claim(&mut journal, plan.token_header_hash);
    journal.flush_requested = true;
    journal.flush_backlog = false;
    journal.replan_pending = true;
    if journal.stale_cas_header == Some(plan.token_header_hash) {
        journal.stale_cas_header = None;
    }
    let encoded = serde_json::to_vec(&journal).map_err(|e| failed(e.to_string()))?;
    store
        .replan_uncommitted_session_fold_v3(session, plan, &encoded, retry_at)
        .map_err(store_error)?;
    let runtime = target
        .session_runtime(ks.account_id)
        .map_err(cloud_route_error)?;
    let mut runtime = runtime.lock().expect("device lease");
    for object in &plan.objects {
        runtime.receipts.remove(&object.object_id);
        runtime.upload_metadata.remove(&object.object_id);
    }
    Ok(())
}

pub(crate) fn retire_unsent_fold_for_fresh_ids(
    store: &engram_store::EngramStore,
    target: &cloud::CloudTarget,
    ks: &keystore::Keystore,
    session: [u8; 16],
    plan: &engram_store::WriterFoldPlan,
) -> Result<bool, (String, String)> {
    if store.writer_fold_cas_sent(session).map_err(store_error)?
        || store
            .session_cas_intent_v3(session)
            .map_err(store_error)?
            .is_some()
    {
        return Ok(false);
    }
    let failed = |e| ("writer_fold_failed".into(), e);
    let mut journal = read_fold_journal(store, session).map_err(failed)?;
    let publication = journal
        .publications
        .iter()
        .find(|p| p.plan == *plan)
        .ok_or_else(|| failed("fold publication missing".into()))?;
    let request = engram_core::cloud::session_gateway::TokenCasRequest::decode_with_optional_ack(
        &publication.cas_payload,
    )
    .map_err(|e| failed(format!("saved CAS: {e:?}")))?;
    let (_, current) =
        session::device_lease::read(target, ks.account_id, session).map_err(cloud_route_error)?;
    let Some(current) = current else {
        return Ok(false);
    };
    if current.holder_device.0 != ks.device_pseudonym
        || current.holder_term != plan.lease_term
        || !current.holder_lease_unexpired
        || current.head.seq.checked_add(1) != Some(plan.token_seq)
        || current.head.token_digest.map_or([0; 32], |d| d.0) != request.expected_blob_b3
    {
        return Ok(false);
    }
    let _guard = FOLD_RECOVERY_LANE
        .lock()
        .map_err(|e| failed(e.to_string()))?;
    // With no CAS sent, a refused object or expired index can be replaced
    // without racing a publication. Keep the retained WAL while retiring the
    // old receipts and proposed publication bindings.
    if store.writer_fold_cas_sent(session).map_err(store_error)? {
        return Ok(false);
    };
    journal
        .publications
        .retain(|p| p.plan.token_header_hash != plan.token_header_hash);
    journal
        .expiries
        .retain(|(id, _)| !plan.objects.iter().any(|o| o.object_id == *id));
    clear_fold_claim(&mut journal, plan.token_header_hash);
    journal.flush_requested = true;
    journal.flush_backlog = false;
    journal.replan_pending = true;
    store
        .replan_uncommitted_session_fold_v3(
            session,
            plan,
            &serde_json::to_vec(&journal).map_err(|e| failed(e.to_string()))?,
            0,
        )
        .map_err(store_error)?;
    let runtime = target
        .session_runtime(ks.account_id)
        .map_err(cloud_route_error)?;
    let mut runtime = runtime.lock().expect("device lease");
    for object in &plan.objects {
        runtime.receipts.remove(&object.object_id);
        runtime.upload_metadata.remove(&object.object_id);
    }
    Ok(true)
}

fn fold_replan_refusal(plan: &engram_store::WriterFoldPlan) -> (String, String) {
    let code = if plan.kind == engram_store::WriterFoldKind::Compaction {
        "object_replan_compaction"
    } else {
        "object_replan_fold"
    };
    (
        code.into(),
        "refused immutable identities retired; replanning from retained input".into(),
    )
}

fn clear_fold_claim(journal: &mut FoldRecoveryJournal, header: [u8; 32]) {
    if journal
        .fold_claim
        .as_ref()
        .is_some_and(|(hash, _)| *hash == header)
    {
        journal.fold_claim = None;
    }
}

fn upload_fold_objects(
    store: &engram_store::EngramStore,
    target: &cloud::CloudTarget,
    ks: &keystore::Keystore,
    session: [u8; 16],
    plan: &engram_store::WriterFoldPlan,
    uploads: &[session::writer::TailUpload],
) -> Result<(), cloud::CloudError> {
    use cloud::CloudError;
    let saved = read_fold_journal(store, session).map_err(CloudError::Http)?;
    let grant = match saved.fold_claim {
        Some((hash, grant)) if hash == plan.token_header_hash => grant,
        _ => {
            let grant = target.claim_session_objects(ks.account_id, uploads)?;
            let _guard = FOLD_RECOVERY_LANE
                .lock()
                .map_err(|e| CloudError::Http(e.to_string()))?;
            let mut journal = read_fold_journal(store, session).map_err(CloudError::Http)?;
            for object in &plan.objects {
                journal.expiries.retain(|(id, _)| *id != object.object_id);
                journal.expiries.push((object.object_id, grant.expires_at));
            }
            journal.fold_claim = Some((plan.token_header_hash, grant.clone()));
            write_fold_journal(store, session, &journal).map_err(CloudError::Http)?;
            writer_fold_crash_point("after_v3_claim").map_err(|(_, e)| CloudError::Http(e))?;
            grant
        }
    };
    let proofs = store
        .session_upload_receipts_v3(session)
        .map_err(|e| CloudError::Http(e.to_string()))?;
    let mut ordered: Vec<_> = uploads.iter().collect();
    ordered.sort_unstable_by_key(|upload| upload.object_id);
    for upload in ordered {
        let proof = if let Some(proof) = proofs
            .iter()
            .find(|proof| proof.batch_id == grant.batch_id && proof.object_id.0 == upload.object_id)
        {
            proof.clone()
        } else {
            let proof = target.put_claimed_session_object(&grant, upload)?;
            store
                .put_session_upload_receipt_v3(session, &proof)
                .map_err(|e| CloudError::Http(e.to_string()))?;
            proof
        };
        target.remember_session_upload(ks.account_id, upload, proof)?;
    }
    Ok(())
}

pub(crate) fn resume_writer_fold(
    store: &engram_store::EngramStore,
    target: &cloud::CloudTarget,
    ks: &keystore::Keystore,
    session: [u8; 16],
    plan: &engram_store::WriterFoldPlan,
    caller: ObjectReadCaller,
) -> Result<(), (String, String)> {
    let store = &store.session_history_scope(session).map_err(store_error)?;
    let payload = read_fold_journal(store, session)
        .map_err(|e| ("writer_fold_failed".into(), e))?
        .publications
        .into_iter()
        .find(|p| p.plan == *plan)
        .ok_or((
            "writer_fold_failed".into(),
            "fold publication missing".into(),
        ))?
        .cas_payload;
    let request =
        engram_core::cloud::session_gateway::TokenCasRequest::decode_with_optional_ack(&payload)
            .map_err(|e| ("writer_fold_failed".into(), format!("saved CAS: {e:?}")))?;
    let uploads = reproduce_fold_uploads(store, ks, session, plan)
        .map_err(|e| ("writer_fold_failed".into(), e))?;
    if let Err(error) = upload_fold_objects(store, target, ks, session, plan, &uploads) {
        let expired = session::lease_driver::upload_cloud_error(error);
        if matches!(
            expired,
            session::writer::UploadError::ObjectExists
                | session::writer::UploadError::ObjectBeingDeleted
        ) && retire_unsent_fold_for_fresh_ids(store, target, ks, session, plan)?
        {
            return Err(fold_replan_refusal(plan));
        }
        if expired == session::writer::UploadError::ClaimExpired
            && recover_expired_fold_v3(store, target, ks, session, plan, true)?
        {
            return Err((
                "claim_replan".into(),
                "expired fold retired; a fresh publication is scheduled".into(),
            ));
        }
        return Err(session_upload_error(expired, "writer_fold_failed"));
    }
    writer_fold_crash_point("after_v3_uploads")?;
    let indexes = fold_plan_indexes(ks, plan).map_err(|e| ("writer_fold_failed".into(), e))?;
    for (id, index) in &indexes {
        if let Err(error) = target.publish_session_index(ks, session, *id, index) {
            if matches!(&error, cloud::CloudError::Rejected(status, body)
                if session::writer::UploadError::from_status_body(*status, body) == session::writer::UploadError::IndexExpired)
            {
                if retire_unsent_fold_for_fresh_ids(store, target, ks, session, plan)? {
                    return Err(fold_replan_refusal(plan));
                }
                return Err(session_upload_error(
                    session::writer::UploadError::IndexExpired,
                    "unavailable",
                ));
            }
            return Err(cloud_route_error(error));
        }
    }
    store
        .mark_writer_fold_cas_sent(session, plan.token_header_hash)
        .map_err(store_error)?;
    writer_fold_crash_point("after_cas_sent")?;
    let mut publisher = session::lease_driver::CloudTokenCasPublisher {
        object_read_caller: caller,
        keystore: ks,
        store,
        target: target.clone(),
        account_id: ks.account_id,
        session_ref: session,
        account_generation: ks.account_generation,
        token_claim_seq: store
            .writer_claim_seq(session)
            .map_err(store_error)?
            .unwrap_or(0),
    };
    session::writer::TokenCasPublisher::cas(&mut publisher, request)
        .map_err(|e| session_upload_error(e, "writer_fold_failed"))?;
    writer_fold_crash_point("after_v3_cas")?;
    let ancestry_caller = match caller {
        ObjectReadCaller::WriterCommitIndex => ObjectReadCaller::WriterAncestry,
        _ => caller,
    };
    reconcile_pending_fold_with_fence(store, target, ks, session, None, ancestry_caller)
        .map_err(|e| ("writer_fold_failed".into(), e))
}

pub(crate) fn verified_session_headers(
    target: &cloud::CloudTarget,
    ks: &keystore::Keystore,
    session_ref: [u8; 16],
    status: &serde_json::Value,
    through: Option<[u8; 32]>,
    caller: ObjectReadCaller,
) -> Result<Vec<engram_core::cloud::token::AncestryHeader>, String> {
    verified_session_headers_cached(target, ks, session_ref, status, through, None, caller)
}

pub(crate) fn verified_session_headers_cached(
    target: &cloud::CloudTarget,
    ks: &keystore::Keystore,
    session_ref: [u8; 16],
    status: &serde_json::Value,
    through: Option<[u8; 32]>,
    cache: Option<&session::read_cache::ReadCache>,
    caller: ObjectReadCaller,
) -> Result<Vec<engram_core::cloud::token::AncestryHeader>, String> {
    walk_session_headers(
        target,
        ks,
        session_ref,
        status,
        through.map(AncestryStop::Through),
        cache,
        caller,
    )
    .map_err(TokenReadError::into_message)
}

/// The session's signed headers from its head back to `anchor`, which a
/// verified-head receipt already proves, or to its first one.
pub(crate) fn verified_session_ancestry(
    target: &cloud::CloudTarget,
    ks: &keystore::Keystore,
    session_ref: [u8; 16],
    status: &serde_json::Value,
    anchor: Option<(u64, [u8; 32])>,
    cache: Option<&session::read_cache::ReadCache>,
    caller: ObjectReadCaller,
) -> Result<Vec<engram_core::cloud::token::AncestryHeader>, TokenReadError> {
    walk_session_headers(
        target,
        ks,
        session_ref,
        status,
        anchor.map(AncestryStop::Before),
        cache,
        caller,
    )
}

#[cfg(test)]
pub(crate) fn verified_session_head_header(
    target: &cloud::CloudTarget,
    ks: &keystore::Keystore,
    session_ref: [u8; 16],
    status: &serde_json::Value,
    anchor: Option<(u64, [u8; 32])>,
    cache: Option<&session::read_cache::ReadCache>,
    caller: ObjectReadCaller,
) -> Result<Option<engram_core::cloud::token::AncestryHeader>, TokenReadError> {
    verified_session_ancestry(target, ks, session_ref, status, anchor, cache, caller)
        .map(|headers| headers.into_iter().next())
}

enum AncestryStop {
    Through([u8; 32]),
    // A verified-head receipt already proves the anchor and its predecessors.
    // If the walk never reaches the anchor, verify all the way to genesis.
    Before((u64, [u8; 32])),
}

/// A decoded header and the signer whose signature was accepted.
type SignedHeader = (engram_core::cloud::token::AncestryHeader, Signer);

fn decode_session_header(
    bytes: &[u8],
    signers: Signers<'_>,
    account: [u8; 16],
    session_ref: [u8; 16],
) -> Result<SignedHeader, TokenReadError> {
    const REFUSAL: &str = "invalid ancestry signature or session binding";
    let header = engram_core::cloud::token::AncestryHeader::decode(bytes)
        .map_err(|e| TokenReadError::Untrusted(format!("ancestry header: {e:?}")))?;
    if header.body.account_id != account || header.body.session_ref != session_ref {
        return Err(TokenReadError::Untrusted(REFUSAL.into()));
    }
    let signer = signers.check(
        header.body.holder,
        header.body.control_head,
        |key| header.verify(key),
        REFUSAL,
    )?;
    Ok((header, signer))
}

pub(crate) fn verified_live_header_interval(
    target: &cloud::CloudTarget,
    status: &serde_json::Value,
    ks: &keystore::Keystore,
    session_ref: [u8; 16],
) -> Result<Vec<Vec<u8>>, String> {
    let interval = session_header_interval(status)?;
    let signers = Signers::new(target, ks);
    for bytes in &interval {
        decode_session_header(bytes, signers, ks.account_id, session_ref)
            .map_err(TokenReadError::into_message)?;
    }
    Ok(interval)
}

/// Read a session's signed headers from its head back to `stop`, or to its
/// first one. A header that contradicts its signature or its neighbours is
/// `Untrusted`, a part that the cloud doesn't list any more is `Gone`, and
/// everything that couldn't be read is `Unavailable`.
fn walk_session_headers(
    target: &cloud::CloudTarget,
    ks: &keystore::Keystore,
    session_ref: [u8; 16],
    status: &serde_json::Value,
    stop: Option<AncestryStop>,
    cache: Option<&session::read_cache::ReadCache>,
    caller: ObjectReadCaller,
) -> Result<Vec<engram_core::cloud::token::AncestryHeader>, TokenReadError> {
    use engram_core::cloud::token::{decode_header_archive, AncestryHeader};
    use TokenReadError::{Gone, Unavailable, Untrusted};
    let classify_archive = |error: session::state::FoldReadError| {
        if matches!(caller, ObjectReadCaller::ReplacementReadback) {
            error.into()
        } else {
            // Ordinary lease verification has always deferred on unreadable
            // archives. Replacement read-back needs the more precise verdict.
            Unavailable(error.to_string())
        }
    };
    let token_seq = status["tokenSeq"]
        .as_u64()
        .ok_or_else(|| Unavailable("session token sequence missing".into()))?;
    if token_seq == 0 {
        return Ok(Vec::new());
    }
    let signers = Signers::new(target, ks);
    let by_hash = |bytes: &[u8]| {
        let signed = decode_session_header(bytes, signers, ks.account_id, session_ref)?;
        let hash = signed
            .0
            .hash()
            .map_err(|e| Untrusted(format!("header hash: {e:?}")))?;
        Ok::<_, TokenReadError>((hash, signed))
    };
    let mut headers = std::collections::BTreeMap::new();
    // A concurrent fold can replace the live interval. Read it from the same
    // snapshot as the head and archive index we are about to authenticate.
    for bytes in session_header_interval(status).map_err(Unavailable)? {
        headers.extend([by_hash(&bytes)?]);
    }
    // The live interval normally proves an immediate publication. Resolve
    // indexes only when the walk reaches an archived predecessor, avoiding
    // readback of a fold's freshly written commit, indexes and archive.
    let mut archives_loaded = false;
    let mut hash = status["currentHeaderHash"]
        .as_str()
        .and_then(hex_to_32)
        .ok_or_else(|| Unavailable("head header hash missing".into()))?;
    let mut seq = token_seq;
    let mut chain: Vec<AncestryHeader> = Vec::new();
    // Set by a header whose signer isn't on the account's list any more: the
    // position in the account's history of the state it names. The header before
    // it may not name a later one. See `signers`.
    let mut not_after = None;
    let mut reached = false;
    while seq > 0 {
        let at_anchor = matches!(stop, Some(AncestryStop::Before(anchor)) if anchor == (seq, hash));
        if (reached || at_anchor) && not_after.is_none() {
            return Ok(chain);
        }
        if !headers.contains_key(&hash) && !archives_loaded {
            let mut archives = reconstruct_archive_index_cached(
                target,
                ks,
                &session_archive_ids(status).map_err(Unavailable)?,
                cache,
                caller,
            )
            .map_err(classify_archive)?;
            if let Some(reference) = chain
                .first()
                .and_then(|head| head.body.folded_commit.as_ref())
            {
                let index_caller = match caller {
                    ObjectReadCaller::WriterAncestry => ObjectReadCaller::WriterCommitIndex,
                    _ => caller,
                };
                archives.extend(
                    session::state::archive_refs_classified(
                        target,
                        ks,
                        reference,
                        cache,
                        index_caller,
                    )
                    .map_err(classify_archive)?,
                );
            }
            archives.sort_by_key(|r| r.object_id);
            archives.dedup_by_key(|r| r.object_id);
            let mut encoded = Vec::new();
            for reference in archives {
                let raw = session::state::read_reference_classified(
                    target,
                    ks,
                    &reference,
                    session::state::SESSION_ARCHIVE_OBJECT_TYPE,
                    cache,
                    caller,
                )
                .map_err(classify_archive)?;
                encoded.extend(
                    decode_header_archive(&raw)
                        .map_err(|e| Untrusted(format!("archive headers: {e:?}")))?,
                );
            }
            for bytes in encoded {
                headers.extend([by_hash(&bytes)?]);
            }
            archives_loaded = true;
        }
        let (header, signer) = headers
            .remove(&hash)
            .ok_or_else(|| Gone("signed header chain is incomplete".into()))?;
        if header.body.token_seq != seq {
            return Err(Untrusted("signed header sequence is discontinuous".into()));
        }
        if let Some(position) = not_after.take() {
            signers.require_order(header.body.control_head, position)?;
        }
        if reached || at_anchor {
            return Ok(chain);
        }
        if chain.is_empty()
            && Some(header.token_blob_b3) != status["currentBlobB3"].as_str().and_then(hex_to_32)
        {
            return Err(Untrusted(
                "signed header disagrees with current token".into(),
            ));
        }
        if let Signer::At(position) = signer {
            not_after = Some(position);
        }
        reached = matches!(stop, Some(AncestryStop::Through(end)) if end == hash);
        hash = header.body.predecessor_header_hash;
        chain.push(header);
        seq -= 1;
    }
    if !reached && hash != [0; 32] {
        return Err(Untrusted("signed header genesis mismatch".into()));
    }
    Ok(chain)
}

/// A reported version is evidence; a failed health read is not an old Worker.
pub(crate) fn session_plane_version(target: &cloud::CloudTarget) -> Result<u64, cloud::CloudError> {
    match target.ensure_cloud_plane_version() {
        Err(cloud::CloudError::CloudPlaneVersionMismatch {
            found: Some(version),
        }) => Ok(version),
        result => result,
    }
}

#[cfg(test)]
thread_local! {
    /// Small fold layouts let a test close index leaves in a few folds
    /// through the production writer path.
    pub(crate) static WRITER_FOLD_LIMITS: std::cell::Cell<Option<session::state::FoldLimits>> =
        const { std::cell::Cell::new(None) };
}

pub(crate) fn writer_fold_limits() -> session::state::FoldLimits {
    #[cfg(test)]
    if let Some(limits) = WRITER_FOLD_LIMITS.with(std::cell::Cell::get) {
        return limits;
    }
    session::state::FoldLimits::production()
}

pub(crate) fn confirmed_session_state(
    state: &engram_core::commit::SessionCommitV2,
    last_seq: u64,
) -> engram_store::SessionConfirmedState {
    engram_store::SessionConfirmedState {
        last_seq,
        streams: state.streams.clone(),
        reservations: state.reservations.iter().map(|r| r.cut_id).collect(),
    }
}

/// One bounded compaction step (at most four closed leaves under one super)
/// for a session whose confirmed head is ESC2 and that has a requested floor
/// above its committed floor or an unfinished sweep cursor. Steps are planned
/// only at the retention plane, with no reserving cut, and while the header
/// interval is below the limit, because a compaction CAS carries no fold
/// marker. A step that changes nothing it must sign advances the cursor
/// without a CAS.
pub(crate) fn writer_compaction_step<
    W: session::writer::WalSource,
    U: session::writer::TailUploader,
>(
    store: &engram_store::EngramStore,
    target: &cloud::CloudTarget,
    ks: &keystore::Keystore,
    session_ref: [u8; 16],
    writer: &mut session::writer::WriterLoop<W, U>,
    account_generation: u32,
) -> Result<(), (String, String)> {
    use session::state::retention::{plan_compaction_step, CompactionRequest, FloorProposal};
    let failed = |error: String| ("writer_compaction_failed".to_string(), error);
    let Some(mirror) = store
        .session_confirmed_state(session_ref)
        .map_err(store_error)?
    else {
        return Ok(());
    };
    let cursor = store.compaction_cursor(session_ref).map_err(store_error)?;
    let mut floors = Vec::new();
    let mut release_open = false;
    for stream in &mirror.streams {
        let requested = store
            .session_trim_status(session_ref, &stream.label)
            .map_err(store_error)?
            .requested_floor;
        let discard = store
            .session_cloud_discard_target(session_ref, &stream.label)
            .map_err(store_error)?;
        release_open |= discard.is_some_and(|target| target <= stream.end);
        let at_discard = discard == Some(requested);
        if requested <= stream.floor
            || requested > stream.end
            || (!at_discard && requested == stream.end)
        {
            continue;
        }
        let checkpoint_end = if at_discard {
            requested
        } else {
            let Some(end) = store
                .session_checkpoint_end(session_ref, &stream.label, requested)
                .map_err(store_error)?
            else {
                continue;
            };
            end
        };
        // A checkpoint ending above the signed stream end is covered only by
        // tails. Its floor waits until an ordinary fold signs that end, so
        // every signed floor stays at or below its signed end.
        if checkpoint_end > stream.end {
            continue;
        }
        let Some(midstate) = store
            .session_stream_midstate(session_ref, &stream.label, requested)
            .map_err(store_error)?
        else {
            continue;
        };
        floors.push(FloorProposal {
            stream: stream.label.clone(),
            floor: requested,
            checkpoint_end,
            sha_chaining: midstate.sha_chaining,
            sha_tail: midstate.sha_tail,
        });
    }
    if floors.is_empty() && cursor.is_none() {
        return Ok(());
    }
    if !store
        .session_reserving_cuts(session_ref)
        .map_err(store_error)?
        .is_empty()
    {
        return Ok(());
    }
    let Ok(plane_version) = session_plane_version(target) else {
        // Compaction is optional; the next writer pass can check again.
        return Ok(());
    };
    if engram_core::session_plane::require_session_retention_plane(plane_version).is_err() {
        return Ok(());
    }
    let status = target
        .session_status(ks.account_id, session_ref)
        .map_err(cloud_route_error)?;
    let header_interval = read_session_header_interval(target, ks.account_id, session_ref)
        .map_err(failed)?
        .len();
    // At the interval limit a CAS needs an ordinary fold marker naming the
    // uploaded header archive; that marker lets the account reset its interval.
    if header_interval >= engram_core::cloud::token::HEADER_INTERVAL_LIMIT {
        return Ok(());
    }
    let Some((blob, token)) = read_verified_session_head(
        target,
        ks,
        session_ref,
        Some(store),
        None,
        ObjectReadCaller::WriterCompactionHead,
    )
    .map_err(|error| failed(error.into_message()))?
    .token
    else {
        return Ok(());
    };
    let request = CompactionRequest {
        release_open,
        plane_version,
        header_interval,
        cursor,
        floors,
    };
    let Some(step) = plan_compaction_step(target, ks, &token.body, writer, store, &request)
        .map_err(session_fold_error)?
    else {
        return Ok(());
    };
    let Some(commit_ref) = step.commit_ref.clone() else {
        // Every decided entry already carried a summary and none was dropped.
        return match store.advance_compaction_cursor(session_ref, cursor, step.next_compaction_seq)
        {
            Ok(()) | Err(engram_store::EngramStoreError::Conflict(_)) => Ok(()),
            Err(error) => Err(store_error(error)),
        };
    };
    let term = status["term"].as_u64().ok_or((
        "writer_cloud_failed".into(),
        "session status has no term".into(),
    ))?;
    let predecessor_header_hash = status["currentHeaderHash"]
        .as_str()
        .and_then(hex_to_32)
        .ok_or((
            "writer_cloud_failed".into(),
            "session status has no current header hash".into(),
        ))?;
    let (key_epoch, bmk) = ks
        .write_key()
        .ok_or(("keystore_corrupt".into(), "no BMK".into()))?;
    // Tails and coverage are carried unchanged; only the folded commit moves.
    let mut body = token.body.clone();
    body.predecessor_token_hash = body
        .plaintext_hash()
        .map_err(|error| ("writer_token_failed".into(), format!("{error:?}")))?;
    body.token_seq = body.token_seq.saturating_add(1);
    body.term = term;
    body.account_generation = account_generation;
    body.holder = ks.device_pseudonym;
    body.control_head = ks.control_head;
    body.folded_commit = Some(commit_ref);
    let context = session::writer::TokenBuildContext {
        account_id: ks.account_id,
        keyset_id: ks.keyset_id,
        key_epoch,
        bmk,
        predecessor_header_hash,
    };
    let signer = ed25519_dalek::SigningKey::from_bytes(&ks.device_seed);
    let built = session::writer::build_checkpoint_token_v3(&context, body, &signer)
        .map_err(|error| ("writer_token_failed".into(), format!("{error:?}")))?;
    let mut union = engram_core::cloud::session_gateway::TokenCasRequest::protected_union_for(
        &built.body,
        None,
    )
    .map_err(|error| ("writer_token_failed".into(), format!("{error:?}")))?;
    union.extend(
        session::state::commit_roots(&step.state.history)
            .iter()
            .map(|reference| reference.object_id),
    );
    union.extend(session_archive_ids(&status).map_err(failed)?);
    union.push(built.blob.object_id);
    union.sort_unstable();
    union.dedup();
    let request = session::writer::token_cas_request(term, blob.object_b3(), built, None, union);
    let token_claim_seq = writer.consume_claim_seq();
    writer.persist_claim_seq(store).map_err(store_error)?;
    let (objects, memberships) = persistable_publication(
        ks,
        step.uploads.iter(),
        &step.indexes,
        &request,
        token_claim_seq,
    )
    .map_err(failed)?;
    // Every top-level index of the new commit is listed, so the account
    // requires each one to be registered and finalized.
    let payload = request
        .encode_with_index_ids(&step.index_ids)
        .map_err(|error| failed(format!("{error:?}")))?;
    let header = &request.ancestry_header;
    let plan = engram_store::WriterFoldPlan {
        kind: engram_store::WriterFoldKind::Compaction,
        plane_version,
        // Coverage is unchanged; only floors move. Reservations are empty
        // because a compaction is planned only with no reserving cut.
        confirmed_state: Some(engram_store::SessionConfirmedState {
            last_seq: mirror.last_seq,
            streams: step.state.streams.clone(),
            reservations: Vec::new(),
        }),
        dropped_entries: step.dropped_entries,
        written_summaries: step.written_summaries,
        bytes_verified: step.bytes_verified,
        next_compaction_seq: step.next_compaction_seq,
        covered_through: step.state.history.folded_seq,
        last_seq: step.state.history.folded_seq,
        retention_floor: step.state.history.retention_floor,
        lease_term: header.body.term,
        account_generation: u64::from(header.body.account_generation),
        token_seq: header.body.token_seq,
        token_header_hash: header
            .hash()
            .map_err(|error| failed(format!("plan header: {error:?}")))?,
        signed_token_header: header
            .canonical_bytes()
            .map_err(|error| failed(format!("plan header: {error:?}")))?,
        objects,
        memberships,
    };
    {
        let _guard = FOLD_RECOVERY_LANE.lock().unwrap();
        let mut journal = read_fold_journal(store, session_ref).map_err(failed)?;
        journal.publications.push(FoldPublication {
            plan: plan.clone(),
            cas_payload: payload,
        });
        let journal = serde_json::to_vec(&journal).map_err(|error| failed(error.to_string()))?;
        // One fenced transaction re-checks reservations, the lease, handoff
        // fences and every raised floor, then writes the publication and the
        // plan together. A refusal (for example a seal that won the race)
        // leaves neither behind.
        match store.put_writer_compaction_plan(session_ref, &plan, &journal) {
            Ok(()) => {}
            Err(engram_store::EngramStoreError::Conflict(_)) => return Ok(()),
            Err(error) => return Err(store_error(error)),
        }
    }
    writer_fold_crash_point("after_compaction_plan")?;
    resume_writer_fold(
        store,
        target,
        ks,
        session_ref,
        &plan,
        ObjectReadCaller::WriterCommitIndex,
    )
}

/// Drop a compaction plan and its journal publication in one store
/// transaction. Callers have proved the frozen request cannot land, or that it
/// was never sent and its serialized decision no longer holds.
pub(crate) fn discard_compaction_publication(
    store: &engram_store::EngramStore,
    session_ref: [u8; 16],
    plan: &engram_store::WriterFoldPlan,
    lease_lost: bool,
) -> Result<(), String> {
    let _guard = FOLD_RECOVERY_LANE.lock().unwrap();
    let mut journal = read_fold_journal(store, session_ref)?;
    journal
        .publications
        .retain(|p| p.plan.token_header_hash != plan.token_header_hash);
    clear_fold_claim(&mut journal, plan.token_header_hash);
    if lease_lost {
        // As for ordinary folds: a lost lease ends the wait for claim expiry.
    }
    let remaining = serde_json::to_vec(&journal).map_err(|e| e.to_string())?;
    store
        .discard_writer_compaction_plan(session_ref, plan.token_header_hash, &remaining)
        .map_err(|e| e.to_string())
}

/// Re-check a pending compaction's serialized decision (cut reservations,
/// lease, handoff fences and any floor it signs) before resuming it. Returns
/// whether the frozen request may be sent. A failed re-check discards a plan
/// that was never sent; a plan whose request may already be in flight is
/// kept unsent until reconciliation completes or supersedes it.
pub(crate) fn compaction_may_resume(
    store: &engram_store::EngramStore,
    session_ref: [u8; 16],
) -> Result<bool, String> {
    let Some(pending) = store
        .pending_writer_fold_plan(session_ref)
        .map_err(|e| e.to_string())?
    else {
        return Ok(true);
    };
    if pending.kind != engram_store::WriterFoldKind::Compaction {
        return Ok(true);
    }
    match store.recheck_writer_compaction_plan(session_ref) {
        Ok(()) => Ok(true),
        Err(engram_store::EngramStoreError::Conflict(_)) => {
            if !store
                .writer_fold_cas_sent(session_ref)
                .map_err(|e| e.to_string())?
            {
                discard_compaction_publication(store, session_ref, &pending, false)?;
            }
            Ok(false)
        }
        Err(error) => Err(error.to_string()),
    }
}

pub(crate) fn reconcile_pending_fold(
    store: &engram_store::EngramStore,
    target: &cloud::CloudTarget,
    ks: &keystore::Keystore,
    session_ref: [u8; 16],
) -> Result<(), String> {
    reconcile_pending_fold_with_fence(
        store,
        target,
        ks,
        session_ref,
        None,
        ObjectReadCaller::FrozenFoldRetry,
    )
}

pub(crate) fn reconcile_pending_fold_with_fence(
    store: &engram_store::EngramStore,
    target: &cloud::CloudTarget,
    ks: &keystore::Keystore,
    session_ref: [u8; 16],
    fenced_header: Option<[u8; 32]>,
    caller: ObjectReadCaller,
) -> Result<(), String> {
    let store = &store
        .session_history_scope(session_ref)
        .map_err(|error| error.to_string())?;
    let Some(pending) = store
        .pending_writer_fold_plan(session_ref)
        .map_err(|error| format!("pending fold read failed: {error:?}"))?
    else {
        return Ok(());
    };
    let status = target
        .session_status(ks.account_id, session_ref)
        .map_err(|error| format!("session status read failed: {error:?}"))?;
    let planned = engram_core::cloud::token::AncestryHeader::decode(&pending.signed_token_header)
        .map_err(|e| format!("planned header: {e:?}"))?;
    let chain = verified_session_headers(
        target,
        ks,
        session_ref,
        &status,
        Some(pending.token_header_hash),
        caller,
    )?;
    let found = chain.iter().any(|header| {
        header.hash().ok() == Some(pending.token_header_hash)
            && header.body.folded_commit.as_ref().map(|c| c.commit_hash)
                == planned.body.folded_commit.as_ref().map(|c| c.commit_hash)
    });
    if !found {
        if fenced_header == Some(pending.token_header_hash) {
            // The verified control append rules out a delayed CAS, and the
            // signed session ancestry rules out an earlier successful send.
            return replan_uncommitted_fold_v3(store, target, ks, session_ref, &pending, 0)
                .map_err(|(_, message)| message);
        }
        let held = status["term"].as_u64() == Some(pending.lease_term)
            && status["holder"].as_str().and_then(hex_to_16) == Some(ks.device_pseudonym)
            && status["expiryDoMs"]
                .as_u64()
                .zip(status["nowDoMs"].as_u64())
                .is_some_and(|(expiry, now)| expiry > now)
            && target
                .current_generation(&ks.account_id)
                .map_err(|e| format!("generation: {e:?}"))? as u64
                == pending.account_generation;
        let compaction = pending.kind == engram_store::WriterFoldKind::Compaction;
        // A compaction whose request may still be in flight is kept while the
        // lease is held: absence from the signed chain does not fence a
        // delayed request. It is dropped only once another header occupies
        // its sequence, because the request's expected sequence can then
        // never match.
        let superseded = compaction
            && status["tokenSeq"]
                .as_u64()
                .is_some_and(|seq| seq >= pending.token_seq);
        if (!held && compaction) || superseded {
            discard_compaction_publication(store, session_ref, &pending, !held)?;
        } else if !held {
            store
                .discard_writer_fold_plan(session_ref, pending.token_header_hash)
                .map_err(|e| e.to_string())?;
            let _guard = FOLD_RECOVERY_LANE.lock().unwrap();
            let mut journal = read_fold_journal(store, session_ref)?;
            journal
                .publications
                .retain(|p| p.plan.token_header_hash != pending.token_header_hash);
            write_fold_journal(store, session_ref, &journal)?;
        }
        return Ok(());
    }
    // Signed ancestry proves this CAS committed its closure atomically. Save
    // the exact local confirmation before clearing the frozen plan, so a crash
    // can retry completion without attestation or an outbox round trip.
    let encoded_request = {
        let _guard = FOLD_RECOVERY_LANE.lock().unwrap();
        let journal = read_fold_journal(store, session_ref)?;
        let publication = journal
            .publications
            .iter()
            .find(|publication| publication.plan == pending)
            .ok_or("fold publication missing")?;
        let request =
            engram_core::cloud::session_gateway::TokenCasRequest::decode_with_optional_ack(
                &publication.cas_payload,
            )
            .map_err(|error| format!("saved CAS: {error:?}"))?;
        let token_hash = verified_planned_token_hash(target, ks, &request.new_blob, &planned)?;
        let observed = store
            .session_protected_union(session_ref)
            .map_err(|error| error.to_string())?;
        if let Some(orphan) = observed.as_ref().filter(|row| {
            row.token_seq >= pending.token_seq && row.token_object_id != request.new_blob.object_id
        }) {
            // Older writers could discard a plan without removing its speculative
            // union. Authenticated ancestry, not that orphan's sequence, decides
            // which binding won; the store fences the snapshot and completing plan.
            store.restore_confirmed_fold_session_protected_union(
                orphan,
                &pending,
                request.new_blob.object_id,
                &request.protected_union,
            )
        } else {
            store.put_session_protected_union(
                session_ref,
                request.new_blob.object_id,
                pending.token_seq,
                &request.protected_union,
            )
        }
        .map_err(|error| error.to_string())?;
        if store
            .session_root(session_ref)
            .map_err(|e| e.to_string())?
            .is_none_or(|root| root.token_seq <= pending.token_seq)
        {
            store
                .put_session_root(&engram_store::SessionRootRow {
                    session_ref,
                    token_seq: pending.token_seq,
                    last_verified_token_hash: token_hash,
                })
                .map_err(|e| e.to_string())?;
        }
        request.encode().map_err(|e| format!("saved CAS: {e:?}"))?
    };
    confirm_session_coverage(store, session_ref, planned.body.last_seq)?;
    store
        .complete_writer_fold_plan(session_ref, pending.token_header_hash)
        .map_err(|e| e.to_string())?;
    store
        .clear_session_cas_intent_v3(session_ref, &encoded_request)
        .map_err(|e| e.to_string())?;
    // The native CAS already settled its uploads. Keep the store's floor,
    // retention-suffix and unreleased-cut fences when reclaiming local bytes.
    match store.prune_session_below_floors(session_ref, pending.token_seq) {
        Ok(_) | Err(engram_store::EngramStoreError::Conflict(_)) => {}
        Err(error) => return Err(error.to_string()),
    }
    target
        .session_runtime(ks.account_id)
        .map_err(|e| format!("{e:?}"))?
        .lock()
        .map_err(|e| e.to_string())?
        .clear_upload_metadata(session_ref);
    {
        let _guard = FOLD_RECOVERY_LANE.lock().map_err(|e| e.to_string())?;
        let mut journal = read_fold_journal(store, session_ref)?;
        journal
            .publications
            .retain(|p| p.plan.token_seq > pending.token_seq);
        journal.replan_pending = false;
        if journal.stale_cas_header == Some(pending.token_header_hash) {
            journal.stale_cas_header = None;
        }
        journal.expiries.clear();
        clear_fold_claim(&mut journal, pending.token_header_hash);
        write_fold_journal(store, session_ref, &journal)?;
    }
    if pending.kind == engram_store::WriterFoldKind::Compaction {
        // Completion counted this compaction toward the barrier count that
        // makes the next ordinary fold due, so it must not be reset here;
        // tails and the fold timer are untouched by a compaction.
        return Ok(());
    }
    for tail in store
        .completed_tail_uploads(session_ref)
        .map_err(|e| e.to_string())?
    {
        if tail.claim.last_seq <= pending.last_seq {
            store
                .clear_completed_tail_upload(session_ref, tail.claim.object_id)
                .map_err(|e| e.to_string())?;
        }
    }
    store
        .put_writer_fold_state(&engram_store::WriterFoldState {
            session_ref,
            barrier_count: 0,
            tail_bytes: 0,
            last_fold_unix_ms: session_wall_now_ms(),
        })
        .map_err(|error| format!("fold reconciliation state write failed: {error:?}"))?;
    Ok(())
}
