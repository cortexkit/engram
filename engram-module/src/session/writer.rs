#![allow(dead_code)]

//! Barrier-first writer loop for session tails and checkpoint tokens.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use ed25519_dalek::SigningKey;
use engram_core::cloud::session_gateway::TokenCasRequest;
use engram_core::cloud::token::{AncestryHeader, FoldMarker, TokenBlob, TokenBody, TokenError};
use engram_core::envelope::{Encoding, ObjectContext, ObjectType};

/// Ceiling for one sealed tail slab's plaintext. Comfortably under the 4 MiB
/// slab wire cap after envelope framing and padding.
pub const TAIL_BYTE_BUDGET: usize = 3 * 1024 * 1024;
pub const FOLD_BARRIERS: u64 = 64;
pub const FOLD_IDLE: Duration = Duration::from_secs(30 * 60);
pub const FOLD_TAIL_BYTES: u64 = 4 * 1024 * 1024;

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
    pub queued_increments: usize,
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

pub trait WalSource {
    type Error: std::fmt::Display;
    /// Fsync the WAL and return its authoritative watermark. This is the
    /// read-not-lookup boundary used by writerless sessions as well.
    fn fsync_watermark(&mut self) -> Result<u64, Self::Error>;
    /// Return records only through the supplied watermark.
    fn read_sealed(&self, from_seq: u64, through_seq: u64) -> Result<SealedIncrement, Self::Error>;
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
    BatchFloor { retry_after_do_ms: u64 },
    Rejected(String),
}

pub trait TailUploader {
    fn put_tail(&mut self, upload: TailUpload) -> Result<(), UploadError>;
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
    /// Submit the CAS acknowledging `ack_through_seq`, returning the
    /// authorization sequence the DO minted for THIS operation — which the
    /// next CAS must in turn acknowledge (the §10 N8 unresolved-op loop).
    fn cas(&mut self, request: TokenCasRequest, ack_through_seq: u64) -> Result<u64, UploadError>;
}

#[derive(Debug, thiserror::Error)]
pub enum WriterError {
    #[error("WAL: {0}")]
    Wal(String),
    #[error("upload: {0:?}")]
    Upload(UploadError),
    #[error("token: {0:?}")]
    Token(TokenError),
    #[error("token publisher is backpressured until {0}ms")]
    Backpressure(u64),
}

pub struct WriterLoop<W, U> {
    wal: W,
    uploader: U,
    session_ref: [u8; 16],
    next_upload_seq: u64,
    durable_watermark: u64,
    pending: VecDeque<SealedIncrement>,
    completed_uploads: Vec<TailUpload>,
    next_claim_seq: u64,
    barrier_count_since_fold: u64,
    tail_bytes_since_fold: u64,
    last_fold: Instant,
    last_fold_unix_ms: u64,
    debounce: Duration,
    retry_after: Option<Instant>,
}

impl<W: WalSource, U: TailUploader> WriterLoop<W, U> {
    pub fn new(session_ref: [u8; 16], wal: W, uploader: U, now: Instant) -> Self {
        Self::new_with_claim_seq(session_ref, wal, uploader, now, 0)
    }

    /// Construct a writer after loading its last account-issued claim
    /// sequence. Claims are never reused after a process restart.
    pub fn new_with_claim_seq(
        session_ref: [u8; 16],
        wal: W,
        uploader: U,
        now: Instant,
        last_claim_seq: u64,
    ) -> Self {
        Self::new_with_state(session_ref, wal, uploader, now, last_claim_seq, 0)
    }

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
        )
    }

    pub fn new_with_fold_state(
        session_ref: [u8; 16],
        wal: W,
        uploader: U,
        now: Instant,
        last_claim_seq: u64,
        uploaded_through: u64,
        fold_state: PersistedFoldState,
    ) -> Self {
        let elapsed =
            Duration::from_millis(unix_now_ms().saturating_sub(fold_state.last_fold_unix_ms));
        let last_fold = now.checked_sub(elapsed).unwrap_or(now);
        Self {
            wal,
            uploader,
            session_ref,
            next_upload_seq: uploaded_through.saturating_add(1),
            durable_watermark: uploaded_through,
            pending: VecDeque::new(),
            completed_uploads: Vec::new(),
            next_claim_seq: last_claim_seq.saturating_add(1),
            barrier_count_since_fold: fold_state.barrier_count,
            tail_bytes_since_fold: fold_state.tail_bytes,
            last_fold,
            last_fold_unix_ms: fold_state.last_fold_unix_ms,
            debounce: Duration::from_millis(250),
            retry_after: None,
        }
    }

    pub fn next_claim_seq(&self) -> u64 {
        self.next_claim_seq
    }

    pub fn last_claim_seq(&self) -> u64 {
        self.next_claim_seq.saturating_sub(1)
    }

    /// Reserve the current claim sequence for a non-tail session object. The
    /// caller persists it only after the accompanying token CAS succeeds so a
    /// retry can reproduce the immutable object id.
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

    pub fn take_completed_uploads(&mut self) -> Vec<TailUpload> {
        std::mem::take(&mut self.completed_uploads)
    }

    pub fn durable_watermark(&self) -> u64 {
        self.durable_watermark
    }

    /// Persist the authoritative broca watermark after its fsync read. This
    /// is separate from the tail upload projection, which may lag safely.
    pub fn persist_watermark(
        &self,
        store: &engram_store::EngramStore,
    ) -> Result<(), engram_store::EngramStoreError> {
        store.put_durable_watermark(self.session_ref, self.durable_watermark)
    }
    pub fn pending(&self) -> &VecDeque<SealedIncrement> {
        &self.pending
    }
    pub fn debounce(&self) -> Duration {
        self.debounce
    }
    pub fn into_parts(self) -> (W, U) {
        (self.wal, self.uploader)
    }

    /// The barrier has no network dependency. It only fsyncs and records the
    /// bounded work item for the uploader to coalesce later.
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
        Ok(BarrierResult {
            watermark,
            queued_increments: self.pending.len(),
        })
    }

    /// Upload only fsynced data. A failed batch-floor response leaves the
    /// queue untouched and widens debounce; no tail is marked complete.
    pub fn upload_after_barrier(&mut self, now: Instant) -> Result<usize, WriterError> {
        if self.retry_after.is_some_and(|until| now < until) {
            return Ok(0);
        }
        while self.next_upload_seq <= self.durable_watermark {
            // Pack forward seq-by-seq under the tail byte budget. One
            // oversized read covering a long idle backlog would exceed the
            // slab seal cap and wedge the session permanently.
            let mut increment = self
                .wal
                .read_sealed(self.next_upload_seq, self.next_upload_seq)
                .map_err(|e| WriterError::Wal(e.to_string()))?;
            let mut through = self.next_upload_seq;
            while through < self.durable_watermark {
                let next = self
                    .wal
                    .read_sealed(through + 1, through + 1)
                    .map_err(|e| WriterError::Wal(e.to_string()))?;
                if increment.bytes.len() + next.bytes.len() > TAIL_BYTE_BUDGET {
                    break;
                }
                increment.bytes.extend_from_slice(&next.bytes);
                increment.last_seq = next.last_seq;
                through = next.last_seq;
            }
            self.next_upload_seq = increment.last_seq.saturating_add(1);
            self.pending.push_back(increment);
        }
        let mut uploaded = 0;
        while let Some(increment) = self.pending.front().cloned() {
            let claim_seq = self.next_claim_seq;
            let upload = TailUpload {
                object_id: tail_object_id(self.session_ref, claim_seq, &increment),
                session_ref: self.session_ref,
                claim_seq,
                first_seq: increment.first_seq,
                last_seq: increment.last_seq,
                bytes: increment.bytes.clone(),
            };
            match self.uploader.put_tail(upload.clone()) {
                Ok(()) => {
                    match self.uploader.finalize_tail(self.session_ref, claim_seq) {
                        Ok(()) => {}
                        Err(UploadError::BatchFloor { retry_after_do_ms }) => {
                            self.debounce = (self.debounce * 2).min(Duration::from_secs(30));
                            self.retry_after = Some(now + Duration::from_millis(retry_after_do_ms));
                            return if uploaded == 0 {
                                Err(WriterError::Backpressure(retry_after_do_ms))
                            } else {
                                Ok(uploaded)
                            };
                        }
                        Err(error) => return Err(WriterError::Upload(error)),
                    }
                    self.pending.pop_front();
                    self.completed_uploads.push(upload);
                    self.next_claim_seq = self.next_claim_seq.saturating_add(1);
                    self.tail_bytes_since_fold = self
                        .tail_bytes_since_fold
                        .saturating_add(increment.bytes.len() as u64);
                    uploaded += 1;
                    self.retry_after = None;
                }
                Err(UploadError::BatchFloor { retry_after_do_ms }) => {
                    self.debounce = (self.debounce * 2).min(Duration::from_secs(30));
                    self.retry_after = Some(now + Duration::from_millis(retry_after_do_ms));
                    return if uploaded == 0 {
                        Err(WriterError::Backpressure(retry_after_do_ms))
                    } else {
                        Ok(uploaded)
                    };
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
        publisher: &mut P,
        request: TokenCasRequest,
        ack_through_seq: u64,
        now: Instant,
    ) -> Result<u64, WriterError> {
        match publisher.cas(request, ack_through_seq) {
            Ok(authorization_seq) => {
                self.retry_after = None;
                Ok(authorization_seq)
            }
            Err(UploadError::BatchFloor { retry_after_do_ms }) => {
                self.debounce = (self.debounce * 2).min(Duration::from_secs(30));
                self.retry_after = Some(now + Duration::from_millis(retry_after_do_ms));
                Err(WriterError::Backpressure(retry_after_do_ms))
            }
            Err(error) => Err(WriterError::Upload(error)),
        }
    }

    pub fn fold_due(&self, now: Instant) -> bool {
        self.barrier_count_since_fold >= FOLD_BARRIERS
            || now.saturating_duration_since(self.last_fold) >= FOLD_IDLE
            || self.tail_bytes_since_fold >= FOLD_TAIL_BYTES
    }

    pub fn mark_fold_published(&mut self, now: Instant) {
        self.barrier_count_since_fold = 0;
        self.tail_bytes_since_fold = 0;
        self.last_fold = now;
        self.last_fold_unix_ms = unix_now_ms();
    }
}

fn unix_now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}

fn tail_object_id(session_ref: [u8; 16], claim_seq: u64, increment: &SealedIncrement) -> [u8; 16] {
    let mut material = Vec::with_capacity(16 + 8 + 16);
    material.extend_from_slice(b"engram/v1/tail");
    material.extend_from_slice(&session_ref);
    material.extend_from_slice(&claim_seq.to_le_bytes());
    material.extend_from_slice(&increment.first_seq.to_le_bytes());
    material.extend_from_slice(&increment.last_seq.to_le_bytes());
    let digest = blake3::hash(&material);
    digest.as_bytes()[..16].try_into().unwrap()
}

#[derive(Debug, Clone, Copy)]
pub struct TokenBuildContext {
    pub account_id: [u8; 16],
    pub session_ref: [u8; 16],
    pub keyset_id: [u8; 16],
    pub key_epoch: u32,
    pub bmk: [u8; 32],
    pub holder: [u8; 16],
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

/// Build the complete encrypted token and its separately signed header. The
/// header is signed only after the final blob bytes exist, so its binding is
/// not a caller-supplied hint.
pub fn build_checkpoint_token(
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
        blob.wire_b3(),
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
    token_cas_request_with_ack(
        expected_term,
        expected_blob_b3,
        token,
        fold_marker,
        protected_union,
        0,
    )
}

pub fn token_cas_request_with_ack(
    expected_term: u64,
    expected_blob_b3: [u8; 32],
    token: BuiltToken,
    fold_marker: Option<FoldMarker>,
    protected_union: Vec<[u8; 16]>,
    ack_through_seq: u64,
) -> TokenCasRequest {
    let _ = ack_through_seq;
    TokenCasRequest {
        expected_term,
        expected_blob_b3,
        new_blob: token.blob,
        ancestry_header: token.ancestry_header,
        fold_marker,
        protected_union,
    }
}

/// The acknowledgement is kept beside the request object so every caller
/// that obtains a handle must pass the same reconciled sequence to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizedOperation {
    pub ack_through_seq: u64,
    pub body: Vec<u8>,
}

impl AuthorizedOperation {
    pub fn new(body: Vec<u8>, ack_through_seq: u64) -> Self {
        Self {
            ack_through_seq,
            body,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cortexkit_store_types::{Isolation, StorageBackend, StorageDescriptor};
    use std::sync::{Arc, Mutex};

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
        fn cas(&mut self, _: TokenCasRequest, _: u64) -> Result<u64, UploadError> {
            self.events.lock().unwrap().push("token-cas".into());
            Ok(1)
        }
    }
    fn test_store() -> (std::path::PathBuf, engram_store::EngramStore) {
        let unique = format!(
            "writer-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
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
        (dir, store)
    }
    fn test_token_request(seq: u64, upload: &TailUpload) -> TokenCasRequest {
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
                digest: *blake3::hash(&upload.bytes).as_bytes(),
                encoding_id: Encoding::Raw as u8,
                key_epoch: 1,
                raw_len: upload.bytes.len() as u64,
            }],
            hints: TokenHints {
                segment_id: upload.object_id,
                end_offset: upload.last_seq,
                end_hash: *blake3::hash(&upload.bytes).as_bytes(),
            },
        };
        let token = build_checkpoint_token(
            &TokenBuildContext {
                account_id: [1; 16],
                session_ref: upload.session_ref,
                keyset_id: [5; 16],
                key_epoch: 1,
                bmk: [6; 32],
                holder: [2; 16],
                predecessor_header_hash: [0; 32],
            },
            body,
            &key,
            None,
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
        assert_eq!(writer.upload_after_barrier(now).unwrap(), 1);
        let first = writer.take_completed_uploads().pop().unwrap();
        writer
            .cas_token(
                &mut RecordingPublisher {
                    events: Arc::clone(&events),
                },
                test_token_request(1, &first),
                0,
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
        assert_eq!(restarted.upload_after_barrier(now).unwrap(), 1);
        let second = restarted.take_completed_uploads().pop().unwrap();
        restarted
            .cas_token(
                &mut RecordingPublisher {
                    events: Arc::clone(&events),
                },
                test_token_request(2, &second),
                1,
                now,
            )
            .unwrap();

        assert_eq!(first.bytes, b"first");
        assert_eq!(second.bytes, b"second");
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

    #[test]
    fn uploader_is_after_watermark_and_floor_keeps_queue() {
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
            writer.upload_after_barrier(now),
            Err(WriterError::Backpressure(20))
        ));
        assert_eq!(writer.pending().len(), 1); // increment is retained until the retry succeeds
        assert!(writer.debounce() > Duration::from_millis(250));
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
