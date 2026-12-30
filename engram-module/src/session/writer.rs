//! Barrier-first writer loop for session tails and checkpoint tokens.

use crate::session_wall_now_ms as unix_now_ms;
use crate::writer_wait_running;
use std::time::{Duration, Instant};

use ed25519_dalek::SigningKey;
use engram_core::cloud::session_gateway::TokenCasRequest;
use engram_core::cloud::token::{AncestryHeader, FoldMarker, TokenBlob, TokenBody, TokenError};
use engram_core::envelope::{Encoding, ObjectContext, ObjectType};

/// Ceiling for one sealed tail slab's plaintext. Comfortably under the 4 MiB
/// slab wire cap after envelope framing and padding.
pub const TAIL_BYTE_BUDGET: usize = 3 * 1024 * 1024;
pub const MAX_RECORD_BYTES: usize = TAIL_BYTE_BUDGET;
pub const FOLD_BARRIERS: u64 = 64;
pub const FOLD_IDLE: Duration = Duration::from_secs(30 * 60);
pub const FOLD_TAIL_BYTES: u64 = 4 * 1024 * 1024;
// A direct fold holds decoded records and sealed objects for this suffix at
// the same time. Bound it independently of the number of slab slots.
pub(crate) const LOCAL_BACKLOG_FOLD_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PersistedFoldState {
    pub barrier_count: u64,
    pub tail_bytes: u64,
    pub last_fold_unix_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedIncrement {
    pub first_seq: u64,
    pub last_seq: u64,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BarrierResult {
    pub watermark: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TailUpload {
    pub object_id: [u8; 16],
    pub session_ref: [u8; 16],
    pub claim_seq: u64,
    pub first_seq: u64,
    pub last_seq: u64,
    pub bytes: Vec<u8>,
}

/// Metadata retained after a tail is uploaded. The plaintext is no longer
/// needed once its digest and length have been recorded for the token CAS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompletedTail {
    pub account_generation: u64,
    pub key_epoch: u32,
    pub object_id: [u8; 16],
    pub session_ref: [u8; 16],
    pub claim_seq: u64,
    pub first_seq: u64,
    pub last_seq: u64,
    pub len: u64,
    pub digest: [u8; 32],
    pub wire_len: u64,
    pub wire_b3: [u8; 32],
}

pub trait WalSource {
    type Error: std::fmt::Display;
    /// Fsync the WAL and return its authoritative watermark. This is the
    /// read-not-lookup boundary used by writerless sessions as well.
    fn fsync_watermark(&mut self) -> Result<u64, Self::Error>;
    /// Return records only through the supplied watermark.
    fn read_sealed(&self, from_seq: u64, through_seq: u64) -> Result<SealedIncrement, Self::Error>;
    fn read_packed(
        &self,
        from: u64,
        through: u64,
        budget: usize,
    ) -> Result<SealedIncrement, Self::Error> {
        let mut increment = self.read_sealed(from, from)?;
        while increment.last_seq < through {
            let next = self.read_sealed(increment.last_seq + 1, increment.last_seq + 1)?;
            if increment.bytes.len().saturating_add(next.bytes.len()) > budget {
                break;
            }
            increment.bytes.extend(next.bytes);
            increment.last_seq = next.last_seq;
        }
        Ok(increment)
    }
}

pub struct StoreWalSource<'a> {
    store: &'a engram_store::EngramStore,
    session_ref: [u8; 16],
}

impl<'a> StoreWalSource<'a> {
    pub fn new(store: &'a engram_store::EngramStore, session_ref: [u8; 16]) -> Self {
        Self { store, session_ref }
    }
}

impl WalSource for StoreWalSource<'_> {
    type Error = engram_store::EngramStoreError;
    fn read_packed(
        &self,
        from: u64,
        through: u64,
        budget: usize,
    ) -> Result<SealedIncrement, Self::Error> {
        let (last_seq, bytes) =
            self.store
                .read_session_wal_packed(self.session_ref, from, through, budget)?;
        Ok(SealedIncrement {
            first_seq: from,
            last_seq,
            bytes,
        })
    }

    fn fsync_watermark(&mut self) -> Result<u64, Self::Error> {
        self.store.session_wal_watermark(self.session_ref)
    }

    fn read_sealed(&self, from_seq: u64, through_seq: u64) -> Result<SealedIncrement, Self::Error> {
        Ok(SealedIncrement {
            first_seq: from_seq,
            last_seq: through_seq,
            bytes: self
                .store
                .read_session_wal(self.session_ref, from_seq, through_seq)?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UploadError {
    BatchFloor {
        retry_after_do_ms: u64,
    },
    DeviceLeaseNotActive,
    DeviceLeaseOtherInstance,
    ContainerNotBound,
    TakenOver,
    ContainerHandedOff,
    ObjectExists,
    ObjectBeingDeleted,
    ClaimExpired,
    SetDigestMismatch,
    ClosureDigestMismatch,
    AdditionWithoutClaim,
    ClaimBatchConflict,
    TooManyOpenClaims,
    StaleControlHead,
    StaleAccountGeneration,
    IndexExpired,
    /// The account refused the request as malformed (`invalid_input`). It
    /// carries the reply body so logs and callers still see the account's
    /// `invalid_input` error code.
    InvalidInput(String),
    CloudPlaneVersionMismatch,
    StorageCeiling,
    CreditExhausted(crate::backup_app::credit::Exhausted),
    /// Backups were paused or the network became metered during the upload.
    SteppedAside,
    /// The account refuses session writes until a backup wipe finishes
    /// (`backup_wipe_required` or `backup_wipe_in_progress`). A waiting
    /// state: the session's local write-ahead log keeps the records, and
    /// uploads resume after the wipe.
    BackupWipePending,
    Rejected(String),
}

impl UploadError {
    pub fn from_status_body(status: u16, body: &str) -> Self {
        let Ok(value) = serde_json::from_str::<serde_json::Value>(body) else {
            return Self::Rejected(body.to_owned());
        };
        let code = value.get("code").and_then(serde_json::Value::as_str);
        match (status, code) {
            (429, Some("batch_floor")) => value
                .get("retryAfterDoMs")
                .and_then(serde_json::Value::as_u64)
                .filter(|retry| *retry > 0)
                .map(|retry_after_do_ms| Self::BatchFloor { retry_after_do_ms })
                .unwrap_or_else(|| Self::Rejected(body.to_owned())),
            (409, Some("device_lease_not_active")) => Self::DeviceLeaseNotActive,
            (409, Some("device_lease_other_instance")) => Self::DeviceLeaseOtherInstance,
            (409, Some("container_not_bound")) => Self::ContainerNotBound,
            (409, Some("taken_over")) => Self::TakenOver,
            (409, Some("container_handed_off")) => Self::ContainerHandedOff,
            (409, Some("object_exists")) => Self::ObjectExists,
            (409, Some("object_being_deleted")) => Self::ObjectBeingDeleted,
            (409, Some("claim_expired")) => Self::ClaimExpired,
            (409, Some("set_digest_mismatch")) => Self::SetDigestMismatch,
            (409, Some("closure_digest_mismatch")) => Self::ClosureDigestMismatch,
            (409, Some("addition_without_claim")) => Self::AdditionWithoutClaim,
            (409, Some("claim_batch_conflict")) => Self::ClaimBatchConflict,
            (409, Some("too_many_open_claims")) => Self::TooManyOpenClaims,
            (409, Some("stale_control_head")) => Self::StaleControlHead,
            (409, Some("stale_account_generation")) => Self::StaleAccountGeneration,
            (409, Some("index_expired")) => Self::IndexExpired,
            (400, Some("invalid_input")) => Self::InvalidInput(body.to_owned()),
            (426, Some("cloud_plane_version_mismatch")) => Self::CloudPlaneVersionMismatch,
            // The account's storage safety ceiling refused the claim; nothing
            // was admitted, so the pending claim stays for a later retry. Both
            // codes count: a Worker deployed before the code was renamed from
            // `quota_exceeded` still sends the old one.
            (409, Some(code)) if engram_core::cloud::rows::is_storage_ceiling_code(code) => {
                Self::StorageCeiling
            }
            (409, Some("backup_wipe_required" | "backup_wipe_in_progress")) => {
                Self::BackupWipePending
            }
            (402, Some(crate::backup_app::credit::REFUSAL)) => {
                crate::backup_app::credit::Exhausted::parse(status, body)
                    .map(Self::CreditExhausted)
                    .unwrap_or_else(|| Self::Rejected(body.to_owned()))
            }
            _ => Self::Rejected(body.to_owned()),
        }
    }

    pub fn claim_needs_fresh_id(&self) -> bool {
        matches!(
            self,
            Self::ObjectExists | Self::ObjectBeingDeleted | Self::ClaimExpired
        )
    }

    pub fn stale_cas_context(&self) -> bool {
        matches!(self, Self::StaleControlHead | Self::StaleAccountGeneration)
    }

    pub fn writer_defect(&self) -> bool {
        matches!(
            self,
            Self::SetDigestMismatch
                | Self::ClosureDigestMismatch
                | Self::AdditionWithoutClaim
                | Self::ClaimBatchConflict
                | Self::InvalidInput(_)
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingTailClaim {
    pub session_ref: [u8; 16],
    pub claim_seq: u64,
    pub first_seq: u64,
    pub last_seq: u64,
    pub object_id: [u8; 16],
    pub wire_len: u64,
    pub wire_b3: [u8; 32],
    pub account_generation: u64,
    pub key_epoch: u64,
}

impl From<engram_store::PendingTailClaimRow> for PendingTailClaim {
    fn from(row: engram_store::PendingTailClaimRow) -> Self {
        Self {
            session_ref: row.session_ref,
            claim_seq: row.claim_seq,
            first_seq: row.first_seq,
            last_seq: row.last_seq,
            object_id: row.object_id,
            wire_len: row.wire_len,
            wire_b3: row.wire_b3,
            account_generation: row.account_generation,
            key_epoch: row.key_epoch,
        }
    }
}

impl From<&PendingTailClaim> for engram_store::PendingTailClaimRow {
    fn from(claim: &PendingTailClaim) -> Self {
        Self {
            session_ref: claim.session_ref,
            claim_seq: claim.claim_seq,
            first_seq: claim.first_seq,
            last_seq: claim.last_seq,
            object_id: claim.object_id,
            wire_len: claim.wire_len,
            wire_b3: claim.wire_b3,
            account_generation: claim.account_generation,
            key_epoch: claim.key_epoch,
        }
    }
}

pub trait TailUploader {
    fn put_tail(&mut self, upload: TailUpload) -> Result<(), UploadError>;
    fn claim_needs_fresh_id(&self, error: &UploadError) -> bool {
        error.claim_needs_fresh_id()
    }
    fn receipt(&self, _object: [u8; 16]) -> Option<engram_core::cloud::v3::session::Uploaded> {
        None
    }
    fn wire_metadata(&self, upload: &TailUpload) -> Result<(u64, [u8; 32]), UploadError> {
        Ok((
            upload.bytes.len() as u64,
            *blake3::hash(&upload.bytes).as_bytes(),
        ))
    }
    fn claim_context(&self) -> (u64, u64) {
        (0, 0)
    }
    /// Finalize the account-issued claim after the object PUT. The default
    /// keeps simple local transports source-compatible; cloud transports
    /// override it with the claim/finalize route.
    fn finalize_tail(
        &mut self,
        _session_ref: [u8; 16],
        _claim_seq: u64,
    ) -> Result<(), UploadError> {
        Ok(())
    }
}

pub trait TokenCasPublisher {
    fn cas(&mut self, request: TokenCasRequest) -> Result<(), UploadError>;
}

#[derive(Debug, thiserror::Error)]
pub enum WriterError {
    #[error("WAL: {0}")]
    Wal(String),
    #[error("upload: {0:?}")]
    Upload(UploadError),
    #[error("token publisher is backpressured until {0}ms")]
    Backpressure(u64),
}

pub struct WriterLoop<W, U> {
    wal: W,
    uploader: U,
    session_ref: [u8; 16],
    next_upload_seq: u64,
    durable_watermark: u64,
    completed_uploads: Vec<CompletedTail>,
    next_claim_seq: u64,
    barrier_count_since_fold: u64,
    tail_bytes_since_fold: u64,
    last_fold: Instant,
    idle_elapsed: Duration,
    last_fold_unix_ms: u64,
    debounce: Duration,
    retry_after: Option<Instant>,
    pending_tail: Option<PendingTailClaim>,
    term_initialized: bool,
    tail_count: usize,
    tail_byte_budget: usize,
    clock_start: Instant,
    clock_unix_ms: u64,
}

impl<W: WalSource, U: TailUploader> WriterLoop<W, U> {
    #[cfg(test)]
    pub fn new(session_ref: [u8; 16], wal: W, uploader: U, now: Instant) -> Self {
        Self::new_with_claim_seq(session_ref, wal, uploader, now, 0)
    }

    /// Construct a writer after loading its last account-issued claim
    /// sequence. Claims are never reused after a process restart.
    #[cfg(test)]
    pub fn new_with_claim_seq(
        session_ref: [u8; 16],
        wal: W,
        uploader: U,
        now: Instant,
        last_claim_seq: u64,
    ) -> Self {
        Self::new_with_state(session_ref, wal, uploader, now, last_claim_seq, 0)
    }

    #[cfg(test)]
    pub fn new_with_state(
        session_ref: [u8; 16],
        wal: W,
        uploader: U,
        now: Instant,
        last_claim_seq: u64,
        uploaded_through: u64,
    ) -> Self {
        Self::new_with_fold_state(
            session_ref,
            wal,
            uploader,
            now,
            last_claim_seq,
            uploaded_through,
            PersistedFoldState {
                barrier_count: 0,
                tail_bytes: 0,
                last_fold_unix_ms: 0,
            },
            TAIL_BYTE_BUDGET,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_with_fold_state(
        session_ref: [u8; 16],
        wal: W,
        uploader: U,
        now: Instant,
        last_claim_seq: u64,
        uploaded_through: u64,
        fold_state: PersistedFoldState,
        tail_byte_budget: usize,
    ) -> Self {
        let elapsed =
            Duration::from_millis(unix_now_ms().saturating_sub(fold_state.last_fold_unix_ms));
        // Unix time elapsed since a fold can exceed monotonic-clock uptime
        // after a reboot. Keep that elapsed duration instead of subtracting
        // it from an Instant, which is not representable on every platform.
        Self {
            wal,
            uploader,
            session_ref,
            next_upload_seq: uploaded_through.saturating_add(1),
            durable_watermark: uploaded_through,
            completed_uploads: Vec::new(),
            next_claim_seq: last_claim_seq.saturating_add(1),
            barrier_count_since_fold: fold_state.barrier_count,
            tail_bytes_since_fold: fold_state.tail_bytes,
            last_fold: now,
            idle_elapsed: elapsed.min(FOLD_IDLE),
            last_fold_unix_ms: fold_state.last_fold_unix_ms,
            debounce: Duration::from_millis(250),
            retry_after: None,
            pending_tail: None,
            term_initialized: false,
            tail_count: 0,
            tail_byte_budget,
            clock_start: now,
            clock_unix_ms: unix_now_ms(),
        }
    }

    /// Rebuild the upload position once per lease from the published token.
    /// Retained WAL records may already be committed and must not be uploaded
    /// again. Reuse only gap-free completed tails from the same account
    /// generation; their recorded encryption epoch survives key rotation.
    pub fn begin_lease_term(
        &mut self,
        store: &engram_store::EngramStore,
        head_last_seq: u64,
        base_tail_count: usize,
    ) -> Result<(), WriterError> {
        let generation = self.uploader.claim_context().0;
        let mut next = head_last_seq.saturating_add(1);
        let mut completed = Vec::new();
        let mut gap = false;
        for row in store
            .completed_tail_uploads(self.session_ref)
            .map_err(|e| WriterError::Wal(e.to_string()))?
        {
            let claim = &row.claim;
            if !gap
                && claim.first_seq == next
                && claim.last_seq >= next
                && claim.account_generation == generation
                && base_tail_count + completed.len() < engram_core::cloud::token::MAX_TOKEN_TAILS
            {
                completed.push(CompletedTail {
                    account_generation: claim.account_generation,
                    key_epoch: u32::try_from(claim.key_epoch)
                        .map_err(|_| WriterError::Wal("tail epoch exceeds u32".into()))?,
                    object_id: claim.object_id,
                    session_ref: claim.session_ref,
                    claim_seq: claim.claim_seq,
                    first_seq: claim.first_seq,
                    last_seq: claim.last_seq,
                    len: row.raw_len,
                    digest: row.raw_b3,
                    wire_len: row.wire_len,
                    wire_b3: row.wire_b3,
                });
                next = claim.last_seq.saturating_add(1);
                self.next_claim_seq = self.next_claim_seq.max(claim.claim_seq.saturating_add(1));
            } else {
                if claim.last_seq > head_last_seq {
                    gap = true;
                }
                store
                    .clear_completed_tail_upload(self.session_ref, claim.object_id)
                    .map_err(|e| WriterError::Wal(e.to_string()))?;
            }
        }
        self.next_upload_seq = next;
        self.tail_count = base_tail_count + completed.len();
        self.completed_uploads = completed;
        self.term_initialized = true;
        Ok(())
    }

    /// Return the last uploaded sequence to include in a fold. Durable WAL
    /// records beyond this position wait for the next bounded upload pass.
    pub fn fold_last_seq(&self) -> u64 {
        self.uploaded_through()
    }

    /// Read a bounded prefix of the unpublished suffix without claiming tails. Reserve
    /// one slab slot for the previous fold's open slab; greedy packing of the
    /// concatenated records cannot need more slots than these packed chunks.
    /// Missing local rows leave the ordinary tail recovery path in charge.
    pub fn local_backlog(&self) -> Option<SealedIncrement> {
        if self.tail_count != 0 || self.pending_tail.is_some() {
            return None;
        }
        let first_seq = self.next_upload_seq;
        let mut last_seq = first_seq.checked_sub(1)?;
        let mut bytes = Vec::new();
        for _ in 0..engram_core::cloud::token::MAX_FOLD_RECORD_OBJECTS - 1 {
            let remaining = LOCAL_BACKLOG_FOLD_BYTES - bytes.len();
            if last_seq >= self.durable_watermark || remaining == 0 {
                break;
            }
            let increment = self
                .wal
                .read_packed(
                    last_seq + 1,
                    self.durable_watermark,
                    self.tail_byte_budget.min(remaining),
                )
                .ok()?;
            if increment.first_seq != last_seq + 1
                || increment.last_seq < increment.first_seq
                || increment.last_seq > self.durable_watermark
                || increment.bytes.len() > self.tail_byte_budget
            {
                return None;
            }
            // A packed read always returns at least its first whole record.
            // Leave that record for the next fold if it doesn't fit here.
            if increment.bytes.len() > remaining {
                break;
            }
            last_seq = increment.last_seq;
            bytes.extend(increment.bytes);
        }
        (bytes.len() as u64 >= FOLD_TAIL_BYTES).then_some(SealedIncrement {
            first_seq,
            last_seq,
            bytes,
        })
    }

    pub fn load_pending_tail_claim(
        store: &engram_store::EngramStore,
        session_ref: [u8; 16],
    ) -> Result<Option<PendingTailClaim>, engram_store::EngramStoreError> {
        store
            .pending_tail_claim(session_ref)
            .map(|claim| claim.map(Into::into))
    }

    #[cfg(test)]
    pub fn next_claim_seq(&self) -> u64 {
        self.next_claim_seq
    }

    pub fn last_claim_seq(&self) -> u64 {
        self.next_claim_seq.saturating_sub(1)
    }

    /// Reserve the current claim sequence for a non-tail session object. The
    /// caller persists it before network I/O. An archive retry additionally
    /// retains the archive's immutable identity in the pending-fold row.
    pub fn consume_claim_seq(&mut self) -> u64 {
        let claim_seq = self.next_claim_seq;
        self.next_claim_seq = self.next_claim_seq.saturating_add(1);
        claim_seq
    }

    pub fn load_claim_seq(
        store: &engram_store::EngramStore,
        session_ref: [u8; 16],
    ) -> Result<u64, engram_store::EngramStoreError> {
        Ok(store.writer_claim_seq(session_ref)?.unwrap_or(0))
    }

    pub fn persist_claim_seq(
        &self,
        store: &engram_store::EngramStore,
    ) -> Result<(), engram_store::EngramStoreError> {
        store.put_writer_claim_seq(self.session_ref, self.last_claim_seq())
    }

    pub fn load_uploaded_through(
        store: &engram_store::EngramStore,
        session_ref: [u8; 16],
    ) -> Result<u64, engram_store::EngramStoreError> {
        Ok(store.writer_uploaded_through(session_ref)?.unwrap_or(0))
    }

    pub fn load_fold_state(
        store: &engram_store::EngramStore,
        session_ref: [u8; 16],
    ) -> Result<PersistedFoldState, engram_store::EngramStoreError> {
        Ok(store
            .writer_fold_state(session_ref)?
            .map(|state| PersistedFoldState {
                barrier_count: state.barrier_count,
                tail_bytes: state.tail_bytes,
                last_fold_unix_ms: state.last_fold_unix_ms,
            })
            .unwrap_or(PersistedFoldState {
                barrier_count: 0,
                tail_bytes: 0,
                last_fold_unix_ms: 0,
            }))
    }

    pub fn persist_fold_state(
        &self,
        store: &engram_store::EngramStore,
    ) -> Result<(), engram_store::EngramStoreError> {
        store.put_writer_fold_state(&engram_store::WriterFoldState {
            session_ref: self.session_ref,
            barrier_count: self.barrier_count_since_fold,
            tail_bytes: self.tail_bytes_since_fold,
            last_fold_unix_ms: self.last_fold_unix_ms,
        })
    }

    pub fn uploaded_through(&self) -> u64 {
        self.next_upload_seq.saturating_sub(1)
    }

    pub fn persist_uploaded_through(
        &self,
        store: &engram_store::EngramStore,
    ) -> Result<(), engram_store::EngramStoreError> {
        store.put_writer_uploaded_through(self.session_ref, self.uploaded_through())
    }

    pub fn take_completed_uploads(&mut self) -> Vec<CompletedTail> {
        std::mem::take(&mut self.completed_uploads)
    }

    pub fn extend_checkpoint(
        &self,
        body: &mut TokenBody,
        completed: &[CompletedTail],
        _key_epoch: u32,
    ) {
        body.last_seq = self.uploaded_through();
        body.tails.extend(
            completed
                .iter()
                .map(|upload| engram_core::cloud::token::ObjRef {
                    object_id: upload.object_id,
                    digest: upload.digest,
                    encoding_id: Encoding::Raw as u8,
                    key_epoch: upload.key_epoch,
                    raw_len: upload.len,
                    wire_len: upload.wire_len,
                    wire_b3: upload.wire_b3,
                }),
        );
    }

    #[cfg(test)]
    pub fn durable_watermark(&self) -> u64 {
        self.durable_watermark
    }

    /// Persist the producer's locally durable position after its fsync read.
    /// The separate uploaded-through position may safely lag behind it.
    pub fn persist_watermark(
        &self,
        store: &engram_store::EngramStore,
    ) -> Result<(), engram_store::EngramStoreError> {
        store.put_durable_watermark(self.session_ref, self.durable_watermark)
    }
    #[cfg(test)]
    pub fn debounce(&self) -> Duration {
        self.debounce
    }
    fn local_now(&self, now: Instant) -> u64 {
        self.clock_unix_ms
            .saturating_add(now.saturating_duration_since(self.clock_start).as_millis() as u64)
    }

    fn persist_schedule(
        &self,
        store: &engram_store::EngramStore,
        now: Instant,
        delay: u64,
    ) -> Result<(), WriterError> {
        store
            .put_writer_schedule(
                self.session_ref,
                self.local_now(now).saturating_add(delay),
                self.debounce.as_millis() as u64,
            )
            .map_err(|error| WriterError::Wal(error.to_string()))
    }
    #[cfg(test)]
    pub fn into_parts(self) -> (W, U) {
        (self.wal, self.uploader)
    }

    /// The barrier has no network dependency. It only fsyncs and records the
    /// watermark; the uploader consumes one packed tail at a time.
    pub fn barrier(&mut self) -> Result<BarrierResult, WriterError> {
        let watermark = self
            .wal
            .fsync_watermark()
            .map_err(|e| WriterError::Wal(e.to_string()))?;
        if watermark < self.durable_watermark {
            return Err(WriterError::Wal("WAL watermark regressed".into()));
        }
        self.durable_watermark = watermark;
        self.barrier_count_since_fold = self.barrier_count_since_fold.saturating_add(1);
        Ok(BarrierResult { watermark })
    }

    /// Upload only fsynced data. The immutable claim is committed before the
    /// uploader can perform network I/O, so a crash retry cannot absorb newer
    /// WAL frames or reseal under a rotated key.
    pub fn upload_after_barrier(
        &mut self,
        store: &engram_store::EngramStore,
        now: Instant,
    ) -> Result<usize, WriterError> {
        if !self.term_initialized {
            self.begin_lease_term(store, self.uploaded_through(), 0)?;
        }
        if let Some((retry_at, debounce)) = store
            .writer_schedule(self.session_ref)
            .map_err(|error| WriterError::Wal(error.to_string()))?
        {
            self.debounce = Duration::from_millis(debounce);
            if writer_wait_running(retry_at, self.local_now(now)) {
                return Ok(0);
            }
        }
        if self.retry_after.is_some_and(|until| now < until) {
            return Ok(0);
        }
        if self.pending_tail.is_none() {
            self.pending_tail = Self::load_pending_tail_claim(store, self.session_ref)
                .map_err(|error| WriterError::Wal(error.to_string()))?;
        }

        if self
            .pending_tail
            .as_ref()
            .is_some_and(|claim| claim.last_seq < self.next_upload_seq)
        {
            // The confirmed token already includes these pending WAL records.
            // A crash after saving the token but before clearing its claim can
            // leave this stale upload intent behind; it is safe to clear now.
            store
                .clear_pending_tail_claim(self.session_ref)
                .map_err(|error| WriterError::Wal(error.to_string()))?;
            self.pending_tail = None;
        }
        let mut uploaded = 0;
        while self.next_upload_seq <= self.durable_watermark
            && self.tail_count < engram_core::cloud::token::MAX_TOKEN_TAILS
        {
            let (account_generation, key_epoch) = self.uploader.claim_context();
            let mut fresh_increment = None;
            let claim = if let Some(claim) = self.pending_tail.clone() {
                if claim.account_generation != account_generation || claim.key_epoch != key_epoch {
                    self.next_claim_seq =
                        self.next_claim_seq.max(claim.claim_seq.saturating_add(1));
                    self.persist_claim_seq(store)
                        .map_err(|error| WriterError::Wal(error.to_string()))?;
                    store
                        .clear_pending_tail_claim(self.session_ref)
                        .map_err(|error| WriterError::Wal(error.to_string()))?;
                    self.pending_tail = None;
                    return Err(WriterError::Upload(UploadError::ClaimExpired));
                }
                claim
            } else {
                // Pack forward seq-by-seq under the tail byte budget. Once this
                // boundary is durable, later fsynced frames wait for the next claim.
                let increment = self
                    .wal
                    .read_packed(
                        self.next_upload_seq,
                        self.durable_watermark,
                        self.tail_byte_budget,
                    )
                    .map_err(|error| WriterError::Wal(error.to_string()))?;
                if increment.bytes.len() > MAX_RECORD_BYTES {
                    return Err(WriterError::Wal(format!(
                        "session record {} exceeds the slab plaintext ceiling",
                        self.next_upload_seq
                    )));
                }
                let claim = PendingTailClaim {
                    session_ref: self.session_ref,
                    claim_seq: self.next_claim_seq,
                    first_seq: increment.first_seq,
                    last_seq: increment.last_seq,
                    object_id: fresh_object_id(),
                    wire_len: increment.bytes.len() as u64,
                    wire_b3: *blake3::hash(&increment.bytes).as_bytes(),
                    account_generation,
                    key_epoch,
                };
                store
                    .put_pending_tail_claim(&(&claim).into())
                    .map_err(|error| WriterError::Wal(error.to_string()))?;
                self.pending_tail = Some(claim.clone());
                fresh_increment = Some(increment);
                claim
            };

            let increment = match fresh_increment {
                Some(increment) => increment,
                None => self
                    .wal
                    .read_sealed(claim.first_seq, claim.last_seq)
                    .map_err(|error| WriterError::Wal(error.to_string()))?,
            };
            if increment.bytes.len() as u64 != claim.wire_len
                || *blake3::hash(&increment.bytes).as_bytes() != claim.wire_b3
            {
                return Err(WriterError::Wal(
                    "pending tail claim no longer matches durable WAL bytes".into(),
                ));
            }
            let upload = TailUpload {
                object_id: claim.object_id,
                session_ref: claim.session_ref,
                claim_seq: claim.claim_seq,
                first_seq: claim.first_seq,
                last_seq: claim.last_seq,
                bytes: increment.bytes,
            };
            let (wire_len, wire_b3) = self
                .uploader
                .wire_metadata(&upload)
                .map_err(WriterError::Upload)?;
            let completed = CompletedTail {
                account_generation: claim.account_generation,
                key_epoch: u32::try_from(claim.key_epoch)
                    .map_err(|_| WriterError::Wal("tail epoch exceeds u32".into()))?,
                object_id: claim.object_id,
                session_ref: claim.session_ref,
                claim_seq: claim.claim_seq,
                first_seq: claim.first_seq,
                last_seq: claim.last_seq,
                len: claim.wire_len,
                digest: claim.wire_b3,
                wire_len,
                wire_b3,
            };
            let result = self.uploader.put_tail(upload).and_then(|()| {
                self.uploader
                    .finalize_tail(self.session_ref, claim.claim_seq)
            });
            match result {
                Ok(()) => {
                    // Save plaintext and sealed-wire bindings before clearing
                    // the pending claim. Recovery can then reference the same
                    // uploaded object without resealing under a rotated key.
                    store
                        .complete_tail_upload_v3(
                            &engram_store::CompletedTailUploadRow {
                                claim: (&claim).into(),
                                raw_len: completed.len,
                                raw_b3: completed.digest,
                                wire_len: completed.wire_len,
                                wire_b3: completed.wire_b3,
                            },
                            self.uploader.receipt(claim.object_id).as_ref(),
                        )
                        .map_err(|error| WriterError::Wal(error.to_string()))?;
                    self.next_claim_seq =
                        self.next_claim_seq.max(claim.claim_seq.saturating_add(1));
                    self.persist_claim_seq(store)
                        .map_err(|error| WriterError::Wal(error.to_string()))?;
                    store
                        .clear_pending_tail_claim(self.session_ref)
                        .map_err(|error| WriterError::Wal(error.to_string()))?;
                    self.pending_tail = None;
                    self.next_upload_seq = completed.last_seq.saturating_add(1);
                    self.tail_bytes_since_fold =
                        self.tail_bytes_since_fold.saturating_add(completed.len);
                    self.completed_uploads.push(completed);
                    self.tail_count += 1;
                    self.retry_after = None;
                    self.debounce = Duration::from_millis(250);
                    self.persist_schedule(store, now, 0)?;
                    uploaded += 1;
                }
                Err(UploadError::BatchFloor { retry_after_do_ms }) => {
                    self.debounce = (self.debounce * 2).min(Duration::from_secs(30));
                    self.retry_after =
                        Some(now + Duration::from_millis(retry_after_do_ms.min(30_000)));
                    self.persist_schedule(
                        store,
                        now.max(Instant::now()),
                        retry_after_do_ms.min(30_000),
                    )?;
                    return if uploaded == 0 {
                        Err(WriterError::Backpressure(retry_after_do_ms))
                    } else {
                        Ok(uploaded)
                    };
                }
                Err(error) if self.uploader.claim_needs_fresh_id(&error) => {
                    self.next_claim_seq =
                        self.next_claim_seq.max(claim.claim_seq.saturating_add(1));
                    self.persist_claim_seq(store)
                        .map_err(|error| WriterError::Wal(error.to_string()))?;
                    store
                        .clear_pending_tail_claim(self.session_ref)
                        .map_err(|store_error| WriterError::Wal(store_error.to_string()))?;
                    self.pending_tail = None;
                    return Err(WriterError::Upload(error));
                }
                Err(error) => return Err(WriterError::Upload(error)),
            }
        }
        Ok(uploaded)
    }

    /// Submit a normal token CAS after the barrier uploader. Batch-floor
    /// rejections are backpressure, not lease ambiguity.
    pub fn cas_token<P: TokenCasPublisher>(
        &mut self,
        store: &engram_store::EngramStore,
        publisher: &mut P,
        request: TokenCasRequest,
        now: Instant,
    ) -> Result<(), WriterError> {
        if let Some((retry_at, debounce)) = store
            .writer_schedule(self.session_ref)
            .map_err(|error| WriterError::Wal(error.to_string()))?
        {
            self.debounce = Duration::from_millis(debounce);
            if writer_wait_running(retry_at, self.local_now(now)) {
                return Err(WriterError::Backpressure(retry_at - self.local_now(now)));
            }
        }
        match publisher.cas(request) {
            Ok(()) => {
                self.retry_after = None;
                self.debounce = Duration::from_millis(250);
                self.persist_schedule(store, now, 0)?;
                Ok(())
            }
            Err(UploadError::BatchFloor { retry_after_do_ms }) => {
                self.debounce = (self.debounce * 2).min(Duration::from_secs(30));
                self.retry_after = Some(now + Duration::from_millis(retry_after_do_ms.min(30_000)));
                self.persist_schedule(
                    store,
                    now.max(Instant::now()),
                    retry_after_do_ms.min(30_000),
                )?;
                Err(WriterError::Backpressure(retry_after_do_ms))
            }
            Err(error) => Err(WriterError::Upload(error)),
        }
    }

    pub fn fold_due(&self, now: Instant) -> bool {
        self.tail_count >= engram_core::cloud::token::MAX_TOKEN_TAILS
            || self.barrier_count_since_fold >= FOLD_BARRIERS
            || self
                .idle_elapsed
                .saturating_add(now.saturating_duration_since(self.last_fold))
                >= FOLD_IDLE
            || self.tail_bytes_since_fold >= FOLD_TAIL_BYTES
    }

    #[cfg(test)]
    pub fn mark_fold_published(&mut self, now: Instant) {
        self.tail_count = 0;
        self.barrier_count_since_fold = 0;
        self.tail_bytes_since_fold = 0;
        self.last_fold = now;
        self.idle_elapsed = Duration::ZERO;
        self.last_fold_unix_ms = unix_now_ms();
    }
}

/// Allocate once, then persist the identity in the pending claim or fold plan.
/// Local claim counters can restart on another device and are not a cloud
/// object namespace; newly sealed objects need fresh ids, while retries use the
/// persisted plan rather than allocating again.
pub(crate) fn fresh_object_id() -> [u8; 16] {
    let mut id = [0; 16];
    getrandom::getrandom(&mut id).expect("OS CSPRNG");
    id
}

/// The idempotency key of a session claim batch. The account replays the
/// batch already stored under this key instead of opening a new one, and it
/// refuses a new batch that claims an object an open batch already holds.
///
/// The key names the session, this device and the exact claims, so two
/// devices or two sessions never share a batch. It deliberately leaves out the
/// lease term and the daemon process: a daemon restarted after the edge stored
/// an object, but before it saved the upload receipt, claims the same objects
/// again under a new term and process, and must replay its own open batch.
/// A new batch would be refused with `ObjectExists`, and even once the old
/// batch closed, the stored object stays bound to it.
pub(crate) fn session_claim_client_key(
    session_ref: [u8; 16],
    device: [u8; 16],
    claims: &[engram_core::client_ops::PublishClaim],
) -> [u8; 16] {
    let mut key = blake3::Hasher::new();
    key.update(b"engram/session-batch/v4");
    key.update(&session_ref);
    key.update(&device);
    for claim in claims {
        key.update(&claim.object_id);
        key.update(&claim.wire_b3);
    }
    key.finalize().as_bytes()[..16].try_into().unwrap()
}

#[derive(Debug, Clone, Copy)]
pub struct TokenBuildContext {
    pub account_id: [u8; 16],
    pub keyset_id: [u8; 16],
    pub key_epoch: u32,
    pub bmk: [u8; 32],
    /// Durable header-chain state from the previously published token.
    /// Genesis uses the all-zero value.
    pub predecessor_header_hash: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuiltToken {
    pub body: TokenBody,
    pub blob: TokenBlob,
    pub ancestry_header: AncestryHeader,
}

pub fn build_checkpoint_token_v3(
    context: &TokenBuildContext,
    body: TokenBody,
    holder_key: &SigningKey,
) -> Result<BuiltToken, TokenError> {
    build_fold_token_v3(context, body, holder_key, None)
}

pub fn build_fold_token_v3(
    context: &TokenBuildContext,
    body: TokenBody,
    holder_key: &SigningKey,
    fold_marker: Option<&FoldMarker>,
) -> Result<BuiltToken, TokenError> {
    let signed = body.sign(holder_key)?;
    let mut object_id = [0u8; 16];
    getrandom::getrandom(&mut object_id).expect("OS CSPRNG");
    let object_context = ObjectContext {
        account_id: context.account_id,
        keyset_id: context.keyset_id,
        object_id,
        object_type: ObjectType::Token,
        key_epoch: context.key_epoch,
        encoding: Encoding::Zstd,
    };
    let mut nonce = [0u8; 24];
    getrandom::getrandom(&mut nonce).expect("OS CSPRNG");
    let blob = TokenBlob::seal(object_id, &context.bmk, &object_context, &nonce, &signed)?;
    let ancestry_header = AncestryHeader::sign(
        body.header_body_with_predecessor_hash(context.predecessor_header_hash)?,
        blob.object_b3(),
        fold_marker,
        holder_key,
    )?;
    Ok(BuiltToken {
        body,
        blob,
        ancestry_header,
    })
}

pub fn token_cas_request(
    expected_term: u64,
    expected_blob_b3: [u8; 32],
    token: BuiltToken,
    fold_marker: Option<FoldMarker>,
    protected_union: Vec<[u8; 16]>,
) -> TokenCasRequest {
    TokenCasRequest {
        expected_term,
        expected_blob_b3,
        new_blob: token.blob,
        ancestry_header: token.ancestry_header,
        fold_marker,
        protected_union,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cortexkit_store_types::{Isolation, StorageBackend, StorageDescriptor};
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};

    /// The claim batch key is the same in every process and lease term, so a
    /// restarted daemon replays its own batch, but never the same for another
    /// device or session, so no other writer can replay it.
    #[test]
    fn session_claim_client_key_is_scoped_to_device_and_session_only() {
        let claims = [engram_core::client_ops::PublishClaim {
            object_id: [1; 16],
            object_type: engram_core::envelope::ObjectType::Slab as u8,
            wire_len: 64,
            wire_b3: [2; 32],
        }];
        let key = session_claim_client_key([3; 16], [4; 16], &claims);
        assert_eq!(key, session_claim_client_key([3; 16], [4; 16], &claims));
        assert_ne!(key, session_claim_client_key([3; 16], [5; 16], &claims));
        assert_ne!(key, session_claim_client_key([6; 16], [4; 16], &claims));
        let mut other = claims;
        other[0].wire_b3 = [7; 32];
        assert_ne!(key, session_claim_client_key([3; 16], [4; 16], &other));
    }

    struct Wal {
        watermark: u64,
    }
    impl WalSource for Wal {
        type Error = String;
        fn fsync_watermark(&mut self) -> Result<u64, Self::Error> {
            Ok(self.watermark)
        }
        fn read_sealed(&self, from: u64, through: u64) -> Result<SealedIncrement, Self::Error> {
            // The instrumentation is the test: callers may not read beyond through.
            assert!(through <= self.watermark);
            Ok(SealedIncrement {
                first_seq: from,
                last_seq: through,
                bytes: vec![1; (through - from + 1) as usize],
            })
        }
    }
    struct SizedWal {
        watermark: u64,
        record_bytes: usize,
    }

    impl WalSource for SizedWal {
        type Error = String;

        fn fsync_watermark(&mut self) -> Result<u64, Self::Error> {
            Ok(self.watermark)
        }

        fn read_sealed(&self, from: u64, through: u64) -> Result<SealedIncrement, Self::Error> {
            assert_eq!(from, through);
            assert!(through <= self.watermark);
            Ok(SealedIncrement {
                first_seq: from,
                last_seq: through,
                bytes: vec![1; self.record_bytes],
            })
        }
    }

    #[test]
    fn direct_fold_input_stops_at_the_byte_cap() {
        let mut writer = WriterLoop::new(
            [1; 16],
            SizedWal {
                watermark: 70,
                record_bytes: 1024 * 1024,
            },
            Upload {
                calls: 0,
                floor: false,
            },
            Instant::now(),
        );
        writer.barrier().unwrap();
        let input = writer.local_backlog().unwrap();
        assert!(
            input.bytes.len() <= LOCAL_BACKLOG_FOLD_BYTES,
            "direct fold input was {} bytes, above the {} byte cap",
            input.bytes.len(),
            LOCAL_BACKLOG_FOLD_BYTES,
        );
        assert_eq!((input.first_seq, input.last_seq), (1, 64));
        assert_eq!(input.bytes.len(), LOCAL_BACKLOG_FOLD_BYTES);
        assert_eq!(writer.uploaded_through(), 0);
    }

    #[test]
    fn local_backlog_bounds_slabs_and_leaves_upload_cursor_for_completion() {
        let mut writer = WriterLoop::new_with_fold_state(
            [1; 16],
            SizedWal {
                watermark: 600,
                record_bytes: 16 * 1024,
            },
            Upload {
                calls: 0,
                floor: false,
            },
            Instant::now(),
            0,
            0,
            PersistedFoldState {
                barrier_count: 0,
                tail_bytes: 0,
                last_fold_unix_ms: 0,
            },
            16 * 1024,
        );
        writer.barrier().unwrap();
        let input = writer.local_backlog().unwrap();
        assert_eq!((input.first_seq, input.last_seq), (1, 256));
        assert_eq!(input.bytes.len(), FOLD_TAIL_BYTES as usize);
        assert_eq!(writer.uploaded_through(), 0);
        writer.tail_count = 1;
        assert!(
            writer.local_backlog().is_none(),
            "completed tails must be reused"
        );
    }

    #[test]
    fn local_backlog_missing_rows_falls_back_before_any_claim() {
        let (_dir, store) = test_store();
        let id = [0xBC; 16];
        for _ in 0..3 {
            store
                .append_session_record(id, "events", None, 2 * 1024 * 1024, |offset| {
                    super::super::records::encode(&super::super::records::Record {
                        stream: "events".into(),
                        offset,
                        bytes: vec![1; 2 * 1024 * 1024],
                    })
                })
                .unwrap();
        }
        let mut writer = WriterLoop::new(
            id,
            StoreWalSource::new(&store, id),
            Upload {
                calls: 0,
                floor: false,
            },
            Instant::now(),
        );
        writer.barrier().unwrap();
        assert!(writer.local_backlog().is_some());
        rusqlite::Connection::open(_dir.0.join("writer.db"))
            .unwrap()
            .execute(
                &format!(
                    "DELETE FROM {records} WHERE session_ref=?1 AND seq=2",
                    records = engram_store::test_history_tables().records
                ),
                [id],
            )
            .unwrap();
        assert!(writer.local_backlog().is_none());
        assert!(store.pending_tail_claim(id).unwrap().is_none());
        assert_eq!(writer.uploader.calls, 0);
    }

    struct Upload {
        calls: usize,
        floor: bool,
    }
    impl TailUploader for Upload {
        fn put_tail(&mut self, _: TailUpload) -> Result<(), UploadError> {
            self.calls += 1;
            if self.floor {
                Err(UploadError::BatchFloor {
                    retry_after_do_ms: 20,
                })
            } else {
                Ok(())
            }
        }
    }
    struct FloorOnceUpload {
        calls: usize,
        floor_on_call: usize,
        attempts: Vec<(u64, u64)>,
    }

    impl TailUploader for FloorOnceUpload {
        fn put_tail(&mut self, upload: TailUpload) -> Result<(), UploadError> {
            self.calls += 1;
            self.attempts.push((upload.first_seq, upload.last_seq));
            if self.calls == self.floor_on_call {
                Err(UploadError::BatchFloor {
                    retry_after_do_ms: 20,
                })
            } else {
                Ok(())
            }
        }
    }

    #[derive(Clone)]
    struct RecordingUpload {
        events: Arc<Mutex<Vec<String>>>,
        uploads: Arc<Mutex<Vec<TailUpload>>>,
    }
    impl TailUploader for RecordingUpload {
        fn put_tail(&mut self, upload: TailUpload) -> Result<(), UploadError> {
            self.events
                .lock()
                .unwrap()
                .push(format!("put:{}", upload.claim_seq));
            self.uploads.lock().unwrap().push(upload);
            Ok(())
        }
        fn finalize_tail(&mut self, _: [u8; 16], claim_seq: u64) -> Result<(), UploadError> {
            self.events
                .lock()
                .unwrap()
                .push(format!("finalize:{claim_seq}"));
            Ok(())
        }
    }
    struct RecordingPublisher {
        events: Arc<Mutex<Vec<String>>>,
    }
    impl TokenCasPublisher for RecordingPublisher {
        fn cas(&mut self, _: TokenCasRequest) -> Result<(), UploadError> {
            self.events.lock().unwrap().push("token-cas".into());
            Ok(())
        }
    }
    fn test_store() -> (crate::session::TestDirectory, engram_store::EngramStore) {
        static NEXT_STORE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let unique = format!(
            "writer-{}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            NEXT_STORE.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        );
        let dir = std::env::temp_dir().join(format!("engram-{unique}"));
        std::fs::create_dir_all(&dir).unwrap();
        let store = engram_store::EngramStore::open(&StorageDescriptor {
            module_id: unique,
            storage_namespace: "engram".into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: dir.join("writer.db").to_string_lossy().into(),
            },
        })
        .unwrap();
        (crate::session::TestDirectory(dir), store)
    }
    fn test_token_request(seq: u64, upload: &CompletedTail) -> TokenCasRequest {
        use engram_core::cloud::token::{ObjRef, TokenHints, TOKEN_FMT};
        let key = SigningKey::from_bytes(&[7; 32]);
        let body = TokenBody {
            fmt: TOKEN_FMT,
            account_id: [1; 16],
            session_ref: upload.session_ref,
            term: 1,
            account_generation: 1,
            holder: [2; 16],
            token_seq: seq,
            predecessor_token_hash: [0; 32],
            control_head: [3; 32],
            lineage_id: [4; 16],
            last_seq: upload.last_seq,
            fence_epoch: 1,
            folded_commit: None,
            tails: vec![ObjRef {
                object_id: upload.object_id,
                digest: upload.digest,
                encoding_id: Encoding::Raw as u8,
                key_epoch: 1,
                raw_len: upload.len,
                wire_len: upload.len,
                wire_b3: upload.digest,
            }],
            hints: TokenHints {
                segment_id: upload.object_id,
                end_offset: upload.last_seq,
                end_hash: upload.digest,
            },
        };
        let token = build_checkpoint_token_v3(
            &TokenBuildContext {
                account_id: [1; 16],
                keyset_id: [5; 16],
                key_epoch: 1,
                bmk: [6; 32],
                predecessor_header_hash: [0; 32],
            },
            body,
            &key,
        )
        .unwrap();
        token_cas_request(1, [0; 32], token, None, vec![upload.object_id])
    }

    #[test]
    fn store_backed_writer_pipeline_resumes_claim_seq_after_restart() {
        let (_dir, store) = test_store();
        let session_ref = [9; 16];
        store.append_session_wal(session_ref, b"first").unwrap();
        let events = Arc::new(Mutex::new(Vec::new()));
        let uploads = Arc::new(Mutex::new(Vec::new()));
        let now = Instant::now();

        let last_claim =
            WriterLoop::<StoreWalSource<'_>, RecordingUpload>::load_claim_seq(&store, session_ref)
                .unwrap();
        let uploaded_through =
            WriterLoop::<StoreWalSource<'_>, RecordingUpload>::load_uploaded_through(
                &store,
                session_ref,
            )
            .unwrap();
        let mut writer = WriterLoop::new_with_state(
            session_ref,
            StoreWalSource::new(&store, session_ref),
            RecordingUpload {
                events: Arc::clone(&events),
                uploads: Arc::clone(&uploads),
            },
            now,
            last_claim,
            uploaded_through,
        );
        writer.barrier().unwrap();
        writer.persist_watermark(&store).unwrap();
        assert_eq!(writer.upload_after_barrier(&store, now).unwrap(), 1);
        let first = writer.take_completed_uploads().pop().unwrap();
        writer
            .cas_token(
                &store,
                &mut RecordingPublisher {
                    events: Arc::clone(&events),
                },
                test_token_request(1, &first),
                now,
            )
            .unwrap();
        writer.persist_claim_seq(&store).unwrap();
        writer.persist_uploaded_through(&store).unwrap();
        drop(writer);

        assert_eq!(store.writer_claim_seq(session_ref).unwrap(), Some(1));
        assert_eq!(store.writer_uploaded_through(session_ref).unwrap(), Some(1));
        store.append_session_wal(session_ref, b"second").unwrap();
        let last_claim =
            WriterLoop::<StoreWalSource<'_>, RecordingUpload>::load_claim_seq(&store, session_ref)
                .unwrap();
        let uploaded_through =
            WriterLoop::<StoreWalSource<'_>, RecordingUpload>::load_uploaded_through(
                &store,
                session_ref,
            )
            .unwrap();
        let mut restarted = WriterLoop::new_with_state(
            session_ref,
            StoreWalSource::new(&store, session_ref),
            RecordingUpload {
                events: Arc::clone(&events),
                uploads,
            },
            now,
            last_claim,
            uploaded_through,
        );
        assert_eq!(restarted.next_claim_seq(), 2);
        restarted.barrier().unwrap();
        assert_eq!(restarted.upload_after_barrier(&store, now).unwrap(), 1);
        let second = restarted.take_completed_uploads().pop().unwrap();
        restarted
            .cas_token(
                &store,
                &mut RecordingPublisher {
                    events: Arc::clone(&events),
                },
                test_token_request(2, &second),
                now,
            )
            .unwrap();

        assert_eq!(first.digest, *blake3::hash(b"first").as_bytes());
        assert_eq!(second.digest, *blake3::hash(b"second").as_bytes());
        assert_eq!(
            *events.lock().unwrap(),
            vec![
                "put:1",
                "finalize:1",
                "token-cas",
                "put:2",
                "finalize:2",
                "token-cas",
            ]
        );
    }

    struct EpochUpload(u64, u64);
    impl TailUploader for EpochUpload {
        fn put_tail(&mut self, _: TailUpload) -> Result<(), UploadError> {
            Ok(())
        }
        fn claim_context(&self) -> (u64, u64) {
            (self.0, self.1)
        }
        fn wire_metadata(&self, upload: &TailUpload) -> Result<(u64, [u8; 32]), UploadError> {
            Ok((upload.bytes.len() as u64 + 43, [self.1 as u8; 32]))
        }
    }

    #[test]
    fn production_writer_constructors_keep_three_mib_tail_budget() {
        let now = Instant::now();
        for writer in [
            WriterLoop::new([3; 16], Wal { watermark: 0 }, EpochUpload(1, 0), now),
            WriterLoop::new_with_claim_seq(
                [3; 16],
                Wal { watermark: 0 },
                EpochUpload(1, 0),
                now,
                0,
            ),
            WriterLoop::new_with_state([3; 16], Wal { watermark: 0 }, EpochUpload(1, 0), now, 0, 0),
            WriterLoop::new_with_fold_state(
                [3; 16],
                Wal { watermark: 0 },
                EpochUpload(1, 0),
                now,
                0,
                0,
                PersistedFoldState {
                    barrier_count: 0,
                    tail_bytes: 0,
                    last_fold_unix_ms: 0,
                },
                crate::session::state::FoldLimits::production().tail_byte_budget,
            ),
        ] {
            assert_eq!(writer.tail_byte_budget, 3 * 1024 * 1024);
        }
    }

    #[test]
    fn crash_after_tail_upload_records_binding_and_cursor() {
        let (_dir, store) = test_store();
        let now = Instant::now();
        let mut writer = WriterLoop::new([3; 16], Wal { watermark: 1 }, EpochUpload(1, 7), now);
        writer.barrier().unwrap();
        writer.upload_after_barrier(&store, now).unwrap();
        assert!(store.pending_tail_claim([3; 16]).unwrap().is_none());
        let tails = store.completed_tail_uploads([3; 16]).unwrap();
        assert_eq!(tails.len(), 1);
        assert_eq!(tails[0].wire_b3, [7; 32]);
        let mut restarted = WriterLoop::new([3; 16], Wal { watermark: 2 }, EpochUpload(1, 8), now);
        restarted.barrier().unwrap();
        assert_eq!(restarted.upload_after_barrier(&store, now).unwrap(), 1);
        let completed = restarted.take_completed_uploads();
        assert_eq!(completed.len(), 2);
        assert_eq!((completed[0].first_seq, completed[1].first_seq), (1, 2));
        assert_eq!(completed[0].object_id, tails[0].claim.object_id);
        assert_eq!(completed[0].wire_b3, [7; 32]);
    }

    #[test]
    fn completed_tail_epoch_survives_rotation() {
        let (_dir, store) = test_store();
        let now = Instant::now();
        let mut writer = WriterLoop::new([3; 16], Wal { watermark: 1 }, EpochUpload(1, 7), now);
        writer.barrier().unwrap();
        writer.upload_after_barrier(&store, now).unwrap();
        let mut restarted = WriterLoop::new([3; 16], Wal { watermark: 1 }, EpochUpload(1, 8), now);
        restarted.begin_lease_term(&store, 0, 0).unwrap();
        let completed = restarted.take_completed_uploads();
        let request = test_token_request(1, &completed[0]);
        let mut body = request
            .new_blob
            .open(
                &[6; 32],
                &ObjectContext {
                    account_id: [1; 16],
                    keyset_id: [5; 16],
                    object_id: request.new_blob.object_id,
                    object_type: ObjectType::Token,
                    key_epoch: 1,
                    encoding: Encoding::Zstd,
                },
            )
            .unwrap()
            .body;
        body.tails.clear();
        restarted.extend_checkpoint(&mut body, &completed, 8);
        assert_eq!(body.tails[0].key_epoch, 7);
        assert_eq!(body.tails[0].wire_b3, [7; 32]);
    }

    #[test]
    fn upload_cursor_never_rewinds_with_retained_wal() {
        let (_dir, store) = test_store();
        let now = Instant::now();
        let mut writer = WriterLoop::new([3; 16], Wal { watermark: 1 }, EpochUpload(1, 1), now);
        writer.barrier().unwrap();
        writer.upload_after_barrier(&store, now).unwrap();
        writer.take_completed_uploads();
        writer.wal.watermark = 2;
        writer.barrier().unwrap();
        writer.upload_after_barrier(&store, now).unwrap();
        let suffix = writer.take_completed_uploads();
        assert_eq!(suffix.len(), 1);
        assert_eq!(suffix[0].first_seq, 2);
        writer.mark_fold_published(now);
        writer.wal.watermark = 3;
        writer.barrier().unwrap();
        writer.upload_after_barrier(&store, now).unwrap();
        assert_eq!(writer.take_completed_uploads()[0].first_seq, 3);
    }

    #[test]
    fn abandoned_plan_keeps_completed_tails() {
        let (_dir, store) = test_store();
        let now = Instant::now();
        let mut writer = WriterLoop::new([3; 16], Wal { watermark: 1 }, EpochUpload(1, 1), now);
        writer.barrier().unwrap();
        writer.upload_after_barrier(&store, now).unwrap();
        // Taking the inputs for a plan is not evidence that it was published.
        writer.take_completed_uploads();
        assert_eq!(store.completed_tail_uploads([3; 16]).unwrap().len(), 1);
        writer.begin_lease_term(&store, 0, 0).unwrap();
        assert_eq!(writer.uploaded_through(), 1);
        assert_eq!(writer.take_completed_uploads().len(), 1);
        writer.uploader.0 = 2;
        writer.begin_lease_term(&store, 0, 0).unwrap();
        assert_eq!(writer.uploaded_through(), 0);
        assert!(store.completed_tail_uploads([3; 16]).unwrap().is_empty());
    }

    #[test]
    fn lease_term_keeps_only_contiguous_uncovered_rows() {
        let (_dir, store) = test_store();
        let now = Instant::now();
        let mut writer = WriterLoop::new([3; 16], Wal { watermark: 1 }, EpochUpload(1, 1), now);
        for seq in 1..=4 {
            writer.wal.watermark = seq;
            writer.barrier().unwrap();
            writer.upload_after_barrier(&store, now).unwrap();
        }
        let rows = store.completed_tail_uploads([3; 16]).unwrap();
        store
            .clear_completed_tail_upload([3; 16], rows[2].claim.object_id)
            .unwrap();
        writer.begin_lease_term(&store, 1, 1).unwrap();
        assert_eq!(writer.uploaded_through(), 2);
        assert_eq!(store.completed_tail_uploads([3; 16]).unwrap().len(), 1);
        assert_eq!(writer.take_completed_uploads()[0].first_seq, 2);
    }

    #[test]
    fn fold_input_bound_stops_at_256_and_drains_successive_rounds() {
        let (_dir, store) = test_store();
        let now = Instant::now();
        let mut writer = WriterLoop::new(
            [3; 16],
            SizedWal {
                watermark: 450,
                record_bytes: TAIL_BYTE_BUDGET,
            },
            EpochUpload(1, 1),
            now,
        );
        // Seed 255 published tails; the remaining slot limits the fold's
        // last included sequence to 256 despite the larger durable backlog.
        writer.begin_lease_term(&store, 255, 255).unwrap();
        writer.barrier().unwrap();
        assert_eq!(writer.upload_after_barrier(&store, now).unwrap(), 1);
        assert_eq!(writer.fold_last_seq(), 256);
        assert!(writer.fold_due(now));
        assert_eq!(writer.upload_after_barrier(&store, now).unwrap(), 0);
        writer.mark_fold_published(now);
        assert_eq!(writer.upload_after_barrier(&store, now).unwrap(), 194);
        assert_eq!(writer.fold_last_seq(), 450);
    }

    #[test]
    fn session_upload_refusals_keep_the_closed_typed_contract() {
        for (status, body, expected) in [
            (
                429,
                serde_json::json!({"code": "batch_floor", "retryAfterDoMs": 5}),
                UploadError::BatchFloor {
                    retry_after_do_ms: 5,
                },
            ),
            (
                409,
                serde_json::json!({"code": "object_exists"}),
                UploadError::ObjectExists,
            ),
            (
                409,
                serde_json::json!({"code": "object_being_deleted"}),
                UploadError::ObjectBeingDeleted,
            ),
            (
                409,
                serde_json::json!({"code": "claim_expired"}),
                UploadError::ClaimExpired,
            ),
            (
                409,
                serde_json::json!({"code": "claim_batch_conflict"}),
                UploadError::ClaimBatchConflict,
            ),
            (
                409,
                serde_json::json!({"code":"addition_without_claim"}),
                UploadError::AdditionWithoutClaim,
            ),
            (
                409,
                serde_json::json!({"code":"set_digest_mismatch"}),
                UploadError::SetDigestMismatch,
            ),
            (
                426,
                serde_json::json!({"code": "cloud_plane_version_mismatch"}),
                UploadError::CloudPlaneVersionMismatch,
            ),
            (
                409,
                serde_json::json!({"code": "storage_ceiling_exceeded"}),
                UploadError::StorageCeiling,
            ),
            (
                409,
                serde_json::json!({"code": "quota_exceeded"}),
                UploadError::StorageCeiling,
            ),
            (
                409,
                serde_json::json!({"code": "backup_wipe_required"}),
                UploadError::BackupWipePending,
            ),
            (
                409,
                serde_json::json!({"code": "backup_wipe_in_progress"}),
                UploadError::BackupWipePending,
            ),
        ] {
            assert_eq!(
                UploadError::from_status_body(status, &body.to_string()),
                expected
            );
        }
        for body in [
            serde_json::json!({"code": "claim_seq_conflict"}),
            serde_json::json!({"code": "claim_seq_conflict", "watermark": -1}),
            serde_json::json!({"code": "batch_floor", "retryAfterDoMs": 0}),
            serde_json::json!({"code": "unknown"}),
        ] {
            assert!(matches!(
                UploadError::from_status_body(409, &body.to_string()),
                UploadError::Rejected(_)
            ));
        }
        assert!(matches!(
            UploadError::from_status_body(503, r#"{"code":"session_root_delete_pending"}"#),
            UploadError::Rejected(_)
        ));
        assert!(UploadError::ClaimExpired.claim_needs_fresh_id());
        assert!(!UploadError::StorageCeiling.claim_needs_fresh_id());
    }

    #[test]
    fn documented_upload_refusal_pairs_match_the_decoder() {
        use engram_core::cloud::v3::refusal::Refusal;
        use std::collections::BTreeSet;

        let contract = include_str!("../../../SESSION_WRITER_CONTRACT.md");
        let table = contract
            .split_once("## Status, writer action and door mapping\n")
            .unwrap()
            .1
            .split("\n##")
            .next()
            .unwrap();
        let documented: BTreeSet<_> = table
            .lines()
            .filter_map(|line| {
                let mut cells = line.strip_prefix("| `")?.split('|');
                let status = cells.next()?.split('`').next()?.parse::<u16>().unwrap();
                Some(
                    cells
                        .next()
                        .unwrap()
                        .split(" or ")
                        .map(move |part| (status, part.split('`').nth(1).unwrap())),
                )
            })
            .flatten()
            .collect();

        // Pacing and the two gateway aliases are not in the core v3 enum.
        let decoded: BTreeSet<_> = Refusal::ALL
            .iter()
            .map(|code| (code.http_status(), code.code()))
            .chain([
                (429, "batch_floor"),
                (409, "quota_exceeded"),
                (409, "backup_wipe_in_progress"),
            ])
            .filter(|&(status, code)| {
                let body = serde_json::json!({"code": code, "retryAfterDoMs": 1}).to_string();
                assert!(matches!(
                    UploadError::from_status_body(200, &body),
                    UploadError::Rejected(_)
                ));
                !matches!(
                    UploadError::from_status_body(status, &body),
                    UploadError::Rejected(_)
                )
            })
            .collect();
        assert_eq!(documented, decoded);
    }
    #[test]
    fn never_folded_and_rebooted_sessions_are_idle_due() {
        let now = Instant::now();
        let mut writer = WriterLoop::new(
            [1; 16],
            Wal { watermark: 0 },
            Upload {
                calls: 0,
                floor: false,
            },
            now,
        );
        assert!(writer.fold_due(now));
        writer.mark_fold_published(now);
        assert!(!writer.fold_due(now));
    }

    struct HugeFloor;
    impl TailUploader for HugeFloor {
        fn put_tail(&mut self, _: TailUpload) -> Result<(), UploadError> {
            Err(UploadError::BatchFloor {
                retry_after_do_ms: u64::MAX,
            })
        }
    }
    #[test]
    fn extreme_retry_delay_is_bounded_without_instant_overflow() {
        let (_dir, store) = test_store();
        let now = Instant::now();
        let mut writer = WriterLoop::new([1; 16], Wal { watermark: 1 }, HugeFloor, now);
        writer.barrier().unwrap();
        assert!(matches!(
            writer.upload_after_barrier(&store, now),
            Err(WriterError::Backpressure(u64::MAX))
        ));
        assert_eq!(writer.retry_after, Some(now + Duration::from_secs(30)));
    }

    struct RefusingUpload;
    impl TailUploader for RefusingUpload {
        fn put_tail(&mut self, _: TailUpload) -> Result<(), UploadError> {
            Err(UploadError::ObjectExists)
        }
    }

    #[test]
    fn terminal_claim_refusal_consumes_sequence_durably() {
        let (_dir, store) = test_store();
        let now = Instant::now();
        let session_ref = [0x70; 16];
        let mut writer = WriterLoop::new(session_ref, Wal { watermark: 1 }, RefusingUpload, now);
        writer.barrier().unwrap();
        assert!(matches!(
            writer.upload_after_barrier(&store, now),
            Err(WriterError::Upload(UploadError::ObjectExists))
        ));
        assert_eq!(store.writer_claim_seq(session_ref).unwrap(), Some(1));
        assert!(store.pending_tail_claim(session_ref).unwrap().is_none());
    }

    #[test]
    fn open_claim_cap_waits_with_the_same_pending_tail() {
        #[derive(Default)]
        struct WaitOnce(Vec<[u8; 16]>);
        impl TailUploader for WaitOnce {
            fn put_tail(&mut self, upload: TailUpload) -> Result<(), UploadError> {
                self.0.push(upload.object_id);
                if self.0.len() == 1 {
                    Err(UploadError::from_status_body(
                        409,
                        r#"{"code":"too_many_open_claims"}"#,
                    ))
                } else {
                    Ok(())
                }
            }
        }
        let (_dir, store) = test_store();
        let now = Instant::now();
        let session = [0x70; 16];
        let mut writer = WriterLoop::new(session, Wal { watermark: 1 }, WaitOnce::default(), now);
        writer.barrier().unwrap();
        let Err(WriterError::Upload(error)) = writer.upload_after_barrier(&store, now) else {
            panic!("the first claim should be refused");
        };
        let pending = store.pending_tail_claim(session).unwrap().unwrap();
        assert_eq!((pending.first_seq, pending.last_seq), (1, 1));
        assert_eq!(store.writer_uploaded_through(session).unwrap(), None);
        writer
            .upload_after_barrier(&store, now + Duration::from_secs(1))
            .unwrap();
        let (_, uploader) = writer.into_parts();
        assert_eq!(uploader.0, [pending.object_id; 2]);
        assert_eq!(format!("{error:?}"), "TooManyOpenClaims");
    }

    #[test]
    fn tail_refusals_remint_colliding_or_expired_object_ids() {
        struct Once {
            error: UploadError,
            ids: Vec<[u8; 16]>,
        }
        impl TailUploader for Once {
            fn put_tail(&mut self, upload: TailUpload) -> Result<(), UploadError> {
                self.ids.push(upload.object_id);
                if self.ids.len() == 1 {
                    Err(self.error.clone())
                } else {
                    Ok(())
                }
            }
        }
        for error in [
            UploadError::ObjectExists,
            UploadError::ObjectBeingDeleted,
            UploadError::ClaimExpired,
        ] {
            let (_dir, store) = test_store();
            let now = Instant::now();
            let mut writer = WriterLoop::new(
                [0xe1; 16],
                Wal { watermark: 1 },
                Once {
                    error: error.clone(),
                    ids: vec![],
                },
                now,
            );
            writer.barrier().unwrap();
            assert!(
                matches!(writer.upload_after_barrier(&store, now), Err(WriterError::Upload(e)) if e == error)
            );
            writer
                .upload_after_barrier(&store, now + Duration::from_secs(1))
                .unwrap();
            let (_, uploader) = writer.into_parts();
            assert_eq!(uploader.ids.len(), 2);
            assert_ne!(uploader.ids[0], uploader.ids[1], "{error:?}");
        }
    }

    #[test]
    fn uploaded_claim_sequence_survives_before_token_cas() {
        let (_dir, store) = test_store();
        let now = Instant::now();
        let session_ref = [0x71; 16];
        let mut writer = WriterLoop::new(
            session_ref,
            Wal { watermark: 1 },
            Upload {
                calls: 0,
                floor: false,
            },
            now,
        );
        writer.barrier().unwrap();
        writer.upload_after_barrier(&store, now).unwrap();
        assert_eq!(store.writer_claim_seq(session_ref).unwrap(), Some(1));
        // Do not advance the stored uploaded-through position until the
        // token replacement succeeds. A restart must upload these WAL records
        // again and include their objects in a confirmed token.
        assert_eq!(store.writer_uploaded_through(session_ref).unwrap(), None);
    }

    #[test]
    fn oversized_record_is_rejected_before_claim_or_network() {
        let (_dir, store) = test_store();
        let now = Instant::now();
        let session_ref = [0x72; 16];
        let mut writer = WriterLoop::new(
            session_ref,
            SizedWal {
                watermark: 1,
                record_bytes: MAX_RECORD_BYTES + 1,
            },
            Upload {
                calls: 0,
                floor: false,
            },
            now,
        );
        writer.barrier().unwrap();
        assert!(matches!(
            writer.upload_after_barrier(&store, now),
            Err(WriterError::Wal(_))
        ));
        assert!(store.pending_tail_claim(session_ref).unwrap().is_none());
        assert_eq!(writer.into_parts().1.calls, 0);
    }

    #[test]
    fn uploader_is_after_watermark_and_floor_retries_from_the_same_sequence() {
        let (_dir, store) = test_store();
        let now = Instant::now();
        let mut writer = WriterLoop::new(
            [1; 16],
            Wal { watermark: 3 },
            Upload {
                calls: 0,
                floor: true,
            },
            now,
        );
        writer.barrier().unwrap();
        assert!(matches!(
            writer.upload_after_barrier(&store, now),
            Err(WriterError::Backpressure(20))
        ));
        assert_eq!(writer.uploaded_through(), 0);
        assert!(writer.take_completed_uploads().is_empty());
        assert!(writer.debounce() > Duration::from_millis(250));
    }

    #[test]
    fn batch_floor_survives_writer_reconstruction() {
        let (dir, store) = test_store();
        let now = Instant::now();
        let mut writer = WriterLoop::new(
            [8; 16],
            Wal { watermark: 3 },
            Upload {
                calls: 0,
                floor: true,
            },
            now,
        );
        writer.barrier().unwrap();
        assert!(matches!(
            writer.upload_after_barrier(&store, now),
            Err(WriterError::Backpressure(20))
        ));
        drop(writer);
        let (retry_at, _) = store.writer_schedule([8; 16]).unwrap().unwrap();
        let mut restarted = WriterLoop::new(
            [8; 16],
            Wal { watermark: 3 },
            Upload {
                calls: 0,
                floor: false,
            },
            now,
        );
        // Reusing the Instant does not freeze the fresh Unix clock sample on
        // restart. Reconstruct just before the saved deadline, even if the
        // real clock has already passed it.
        restarted.clock_unix_ms = retry_at - 1;
        restarted.barrier().unwrap();
        assert_eq!(restarted.upload_after_barrier(&store, now).unwrap(), 0);
        assert_eq!(restarted.uploader.calls, 0);
        assert_eq!(
            restarted
                .upload_after_barrier(&store, now + Duration::from_millis(1))
                .unwrap(),
            1
        );
        assert_eq!(restarted.debounce(), Duration::from_millis(250));
        drop(restarted);
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn batch_floor_mid_backlog_retries_only_the_unuploaded_tail() {
        let (_dir, store) = test_store();
        let now = Instant::now();
        let mut writer = WriterLoop::new(
            [3; 16],
            SizedWal {
                watermark: 3,
                record_bytes: TAIL_BYTE_BUDGET,
            },
            FloorOnceUpload {
                calls: 0,
                floor_on_call: 2,
                attempts: Vec::new(),
            },
            now,
        );
        writer.barrier().unwrap();

        assert_eq!(writer.upload_after_barrier(&store, now).unwrap(), 1);
        assert_eq!(writer.uploaded_through(), 1);
        assert_eq!(writer.take_completed_uploads().len(), 1);
        // The delay starts when the refusal arrives, not before WAL sealing.
        let retry_at = store.writer_schedule([3; 16]).unwrap().unwrap().0;
        let retry = now + Duration::from_millis(retry_at - writer.local_now(now));
        assert_eq!(writer.upload_after_barrier(&store, retry).unwrap(), 2);
        let (_, uploader) = writer.into_parts();
        assert_eq!(uploader.attempts, vec![(1, 1), (2, 2), (2, 2), (3, 3)]);
    }

    #[test]
    fn encrypted_tail_checkpoint_refs_keep_plaintext_and_wire_metadata_separate() {
        let uploader = crate::session::lease_driver::CloudTailUploader {
            target: crate::cloud::CloudTarget::new(
                "http://localhost".into(),
                "unused".into(),
                None,
            ),
            account_id: [1; 16],
            account_generation: 1,
            keyset_id: [5; 16],
            key_epoch: 1,
            bmk: [6; 32],
        };
        let upload = TailUpload {
            object_id: [9; 16],
            session_ref: [3; 16],
            claim_seq: 1,
            first_seq: 1,
            last_seq: 1,
            bytes: b"record".to_vec(),
        };
        let wire = uploader.seal_tail(&upload).unwrap();
        let completed = CompletedTail {
            account_generation: 1,
            key_epoch: 1,
            object_id: upload.object_id,
            session_ref: upload.session_ref,
            claim_seq: 1,
            first_seq: 1,
            last_seq: 1,
            digest: *blake3::hash(b"record").as_bytes(),
            len: 6,
            wire_len: wire.len() as u64,
            wire_b3: *blake3::hash(&wire).as_bytes(),
        };
        let request = test_token_request(1, &completed);
        let mut body = request
            .new_blob
            .open(
                &[6; 32],
                &ObjectContext {
                    account_id: [1; 16],
                    keyset_id: [5; 16],
                    object_id: request.new_blob.object_id,
                    object_type: ObjectType::Token,
                    key_epoch: 1,
                    encoding: Encoding::Zstd,
                },
            )
            .unwrap()
            .body;
        body.tails.clear();
        let writer = WriterLoop::new_with_state(
            [3; 16],
            Wal { watermark: 1 },
            Upload {
                calls: 0,
                floor: false,
            },
            Instant::now(),
            1,
            1,
        );
        writer.extend_checkpoint(&mut body, &[completed], 1);
        let reference = &body.tails[0];
        assert_eq!(reference.raw_len, 6);
        assert_eq!(reference.digest, *blake3::hash(b"record").as_bytes());
        assert_eq!(reference.wire_len, wire.len() as u64);
        assert_eq!(reference.wire_b3, *blake3::hash(&wire).as_bytes());
        assert_ne!(reference.raw_len, reference.wire_len);
        assert_ne!(reference.digest, reference.wire_b3);
    }

    #[test]
    fn partial_upload_checkpoint_does_not_claim_unuploaded_records() {
        let (_dir, store) = test_store();
        let now = Instant::now();
        let mut writer = WriterLoop::new(
            [3; 16],
            SizedWal {
                watermark: 3,
                record_bytes: TAIL_BYTE_BUDGET,
            },
            FloorOnceUpload {
                calls: 0,
                floor_on_call: 2,
                attempts: vec![],
            },
            now,
        );
        writer.barrier().unwrap();
        assert_eq!(writer.upload_after_barrier(&store, now).unwrap(), 1);
        let completed = writer.take_completed_uploads();
        let request = test_token_request(1, &completed[0]);
        let mut body = request
            .new_blob
            .open(
                &[6; 32],
                &ObjectContext {
                    account_id: [1; 16],
                    keyset_id: [5; 16],
                    object_id: request.new_blob.object_id,
                    object_type: ObjectType::Token,
                    key_epoch: 1,
                    encoding: Encoding::Zstd,
                },
            )
            .unwrap()
            .body;
        body.tails.clear();
        writer.extend_checkpoint(&mut body, &completed, 1);
        assert_eq!(body.last_seq, 1, "only the first record reached the cloud");
        assert_eq!(body.tails.len(), 1);
        assert_eq!(writer.durable_watermark(), 3);
    }

    #[derive(Default)]
    struct ReadMeter {
        calls: usize,
        outstanding: BTreeMap<u64, usize>,
        max_outstanding_bytes: usize,
    }

    struct CountingWal {
        records: Vec<Vec<u8>>,
        meter: Arc<Mutex<ReadMeter>>,
    }

    impl WalSource for CountingWal {
        type Error = String;

        fn fsync_watermark(&mut self) -> Result<u64, Self::Error> {
            Ok(self.records.len() as u64)
        }

        fn read_sealed(&self, from: u64, through: u64) -> Result<SealedIncrement, Self::Error> {
            let bytes = self.records[(from - 1) as usize..through as usize]
                .iter()
                .flatten()
                .copied()
                .collect::<Vec<_>>();
            let mut meter = self.meter.lock().unwrap();
            meter.calls += 1;
            for seq in from..=through {
                meter
                    .outstanding
                    .entry(seq)
                    .or_insert(self.records[(seq - 1) as usize].len());
            }
            let outstanding_bytes = meter.outstanding.values().sum();
            meter.max_outstanding_bytes = meter.max_outstanding_bytes.max(outstanding_bytes);
            Ok(SealedIncrement {
                first_seq: from,
                last_seq: through,
                bytes,
            })
        }
    }

    struct CountingUpload {
        meter: Arc<Mutex<ReadMeter>>,
        tails: Arc<Mutex<Vec<(u64, u64, usize)>>>,
    }

    #[test]
    fn fresh_tail_upload_does_not_reread_its_packed_wal() {
        let (dir, store) = test_store();
        let meter = Arc::new(Mutex::new(ReadMeter::default()));
        let mut writer = WriterLoop::new(
            [9; 16],
            CountingWal {
                records: vec![vec![7]],
                meter: meter.clone(),
            },
            CountingUpload {
                meter: meter.clone(),
                tails: Default::default(),
            },
            Instant::now(),
        );
        writer.barrier().unwrap();
        writer.upload_after_barrier(&store, Instant::now()).unwrap();
        assert_eq!(meter.lock().unwrap().calls, 1);
        drop(writer);
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }

    impl TailUploader for CountingUpload {
        fn put_tail(&mut self, upload: TailUpload) -> Result<(), UploadError> {
            self.tails.lock().unwrap().push((
                upload.first_seq,
                upload.last_seq,
                upload.bytes.len(),
            ));
            let mut meter = self.meter.lock().unwrap();
            for seq in upload.first_seq..=upload.last_seq {
                meter.outstanding.remove(&seq);
            }
            Ok(())
        }
    }

    fn legacy_tail_layout(records: &[Vec<u8>]) -> Vec<(u64, u64, usize)> {
        let mut next = 0usize;
        let mut tails = Vec::new();
        while next < records.len() {
            let first = next;
            let mut len = records[next].len();
            next += 1;
            while next < records.len() && len + records[next].len() <= TAIL_BYTE_BUDGET {
                len += records[next].len();
                next += 1;
            }
            tails.push((first as u64 + 1, next as u64, len));
        }
        tails
    }

    #[test]
    fn writer_streams_large_backlog_without_prebuffering_or_changing_tail_layout() {
        let (_dir, store) = test_store();
        let sizes = [
            1024 * 1024,
            768 * 1024,
            2 * 1024 * 1024,
            512 * 1024,
            1536 * 1024,
            TAIL_BYTE_BUDGET - 64,
        ];
        let records = sizes
            .iter()
            .copied()
            .cycle()
            .take(20)
            .map(|size| vec![7; size])
            .collect::<Vec<_>>();
        let largest_record = records.iter().map(Vec::len).max().unwrap();
        let expected = legacy_tail_layout(&records);
        let meter = Arc::new(Mutex::new(ReadMeter::default()));
        let tails = Arc::new(Mutex::new(Vec::new()));
        let now = Instant::now();
        let mut writer = WriterLoop::new(
            [4; 16],
            CountingWal {
                records,
                meter: Arc::clone(&meter),
            },
            CountingUpload {
                meter: Arc::clone(&meter),
                tails: Arc::clone(&tails),
            },
            now,
        );

        writer.barrier().unwrap();
        assert_eq!(
            writer.upload_after_barrier(&store, now).unwrap(),
            expected.len()
        );
        assert_eq!(*tails.lock().unwrap(), expected);
        let completed = writer.take_completed_uploads();
        assert_eq!(
            completed
                .iter()
                .map(|tail| (tail.first_seq, tail.last_seq, tail.len as usize))
                .collect::<Vec<_>>(),
            expected
        );
        // The one-record lookahead can coexist with a full tail, but later
        // backlog tails must not accumulate before the first upload starts.
        assert!(meter.lock().unwrap().max_outstanding_bytes <= TAIL_BYTE_BUDGET + largest_record);
    }

    #[test]
    fn all_fold_thresholds_are_independent() {
        let now = Instant::now();
        let mut writer = WriterLoop::new(
            [1; 16],
            Wal { watermark: 0 },
            Upload {
                calls: 0,
                floor: false,
            },
            now,
        );
        for _ in 0..FOLD_BARRIERS {
            writer.barrier().unwrap();
        }
        assert!(writer.fold_due(now));
        writer.mark_fold_published(now);
        assert!(writer.fold_due(now + FOLD_IDLE));
    }
}
