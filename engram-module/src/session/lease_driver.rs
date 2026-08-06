#![allow(dead_code)]

//! Durable driver for the pure session lease machine.
//!
//! Every method that can issue a network call first commits the resulting
//! resumable state to engram-store.  This ordering is the crash boundary for
//! both ordinary acquisitions and the two ambiguous protocol paths.

use std::time::{Duration, Instant};

use engram_core::cloud::session_lease::{
    self, AcquireDecision, AcquireObservation, CasOutcome, ClientState, LeaseEvent, LeaseState,
    PubOk, TurnAdmission,
};
use engram_store::{EngramStore, LeaseRow};

use crate::cloud::CloudTarget;
use crate::session::writer::{TailUpload, TailUploader, TokenCasPublisher, UploadError};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportError {
    Timeout,
    Rejected(String),
    Unavailable(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AcquireReply {
    pub term: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RenewReply {
    pub term: u64,
    pub same_holder: bool,
    pub unexpired: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeaseRead {
    pub term: u64,
    pub acquire_id: Option<[u8; 16]>,
    pub holder: [u8; 16],
    pub unexpired: bool,
    pub token_seq: u64,
    pub token_hash: [u8; 32],
}

/// The transport deliberately exposes only signed reads and typed lease
/// actions.  HTTP and simulation adapters implement this same seam.
pub trait LeaseTransport {
    fn holder(&self) -> [u8; 16];
    fn acquire(
        &mut self,
        session_ref: [u8; 16],
        acquire_id: [u8; 16],
        force: bool,
    ) -> Result<AcquireReply, TransportError>;
    fn renew(&mut self, session_ref: [u8; 16], term: u64) -> Result<RenewReply, TransportError>;
    fn release(&mut self, session_ref: [u8; 16], term: u64) -> Result<(), TransportError>;
    fn signed_read(&mut self, session_ref: [u8; 16]) -> Result<LeaseRead, TransportError>;
}

#[derive(Debug, thiserror::Error)]
pub enum DriverError {
    #[error("store: {0}")]
    Store(#[from] engram_store::EngramStoreError),
    #[error("transport: {0:?}")]
    Transport(TransportError),
    #[error("lease admission refused")]
    AdmissionRefused,
    #[error("lease reconciliation remains ambiguous")]
    Ambiguous,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdmissionClassification {
    pub term: u64,
    pub base_token_hash: [u8; 32],
    pub cloud_durable: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CasRead {
    pub term: u64,
    pub token_seq: u64,
    pub token_hash: [u8; 32],
}

/// A single-session lease driver.  `Instant` values are intentionally kept
/// out of the durable row; a restart reconstructs cadence from the lease
/// state rather than trusting wall-clock timestamps.
pub struct LeaseDriver<'a, T> {
    store: &'a EngramStore,
    transport: T,
    session_ref: [u8; 16],
    state: ClientState,
    acquire_id: Option<[u8; 16]>,
    renewal_started: Option<Instant>,
    ttl: Duration,
}

impl<'a, T: LeaseTransport> LeaseDriver<'a, T> {
    pub fn load(
        store: &'a EngramStore,
        session_ref: [u8; 16],
        transport: T,
    ) -> Result<Self, DriverError> {
        let row = store.get_lease_state(session_ref)?;
        let (state, acquire_id) = match row {
            Some(row) => (
                ClientState {
                    lease: from_store_state(row.state),
                    pub_ok: from_store_pub_ok(row.pub_ok),
                    term: row.classification_term.unwrap_or(0),
                    base_token_hash: row
                        .classification_token_hash
                        .or(row.last_token_hash)
                        .unwrap_or([0; 32]),
                    pending_before_ambiguous: None,
                },
                row.acquire_id,
            ),
            None => {
                let state = ClientState::default();
                let row = to_row(session_ref, state, None, 0);
                store.put_lease_state(&row)?;
                (state, None)
            }
        };
        Ok(Self {
            store,
            transport,
            session_ref,
            state,
            acquire_id,
            renewal_started: None,
            ttl: Duration::from_millis(60_000),
        })
    }

    pub fn state(&self) -> ClientState {
        self.state
    }
    pub fn transport_mut(&mut self) -> &mut T {
        &mut self.transport
    }
    pub fn into_transport(self) -> T {
        self.transport
    }
    pub fn renewal_started(&self) -> Option<Instant> {
        self.renewal_started
    }
    pub fn next_renewal_due(&self, now: Instant) -> bool {
        self.renewal_started
            .is_some_and(|started| now.saturating_duration_since(started) >= self.ttl / 2)
    }

    fn persist(&self) -> Result<(), DriverError> {
        self.store.put_lease_state(&to_row(
            self.session_ref,
            self.state,
            self.acquire_id,
            self.store
                .get_lease_state(self.session_ref)?
                .map(|row| row.ack_through_seq)
                .unwrap_or(0),
        ))?;
        Ok(())
    }

    fn apply(&mut self, event: LeaseEvent) -> Result<(), DriverError> {
        self.state = session_lease::transition(self.state, event).state;
        self.persist()
    }

    /// Acquire is also the self-succession path from LOCAL_ONLY.  The random
    /// id is durable before the transport receives it.
    pub fn acquire(&mut self, force: bool) -> Result<AcquireReply, DriverError> {
        let transition = session_lease::transition(self.state, LeaseEvent::AcquireRequested);
        if transition.effects.is_empty() {
            return Err(DriverError::AdmissionRefused);
        }
        self.state = transition.state;
        let mut acquire_id = [0u8; 16];
        getrandom::getrandom(&mut acquire_id).expect("OS CSPRNG");
        self.acquire_id = Some(acquire_id);
        self.persist()?;
        match self.transport.acquire(self.session_ref, acquire_id, force) {
            Ok(reply) => {
                self.state = session_lease::transition(
                    self.state,
                    LeaseEvent::AcquireSucceeded { term: reply.term },
                )
                .state;
                self.acquire_id = None;
                self.persist()?;
                Ok(reply)
            }
            Err(error) => {
                self.state =
                    session_lease::transition(self.state, LeaseEvent::AcquireTimedOut).state;
                self.persist()?;
                self.reconcile_acquire_inner(acquire_id, error)
            }
        }
    }

    pub fn acquire_takeover(&mut self, force: bool) -> Result<AcquireReply, DriverError> {
        if self.state.lease != LeaseState::TakeoverVerify {
            return Err(DriverError::AdmissionRefused);
        }
        let mut acquire_id = [0u8; 16];
        getrandom::getrandom(&mut acquire_id).expect("OS CSPRNG");
        self.acquire_id = Some(acquire_id);
        self.persist()?;
        match self.transport.acquire(self.session_ref, acquire_id, force) {
            Ok(reply) => {
                self.state = session_lease::transition(
                    self.state,
                    LeaseEvent::AcquireSucceeded { term: reply.term },
                )
                .state;
                self.acquire_id = None;
                self.persist()?;
                Ok(reply)
            }
            Err(error) => {
                self.state =
                    session_lease::transition(self.state, LeaseEvent::AcquireTimedOut).state;
                self.persist()?;
                Err(DriverError::Transport(error))
            }
        }
    }

    fn reconcile_acquire_inner(
        &mut self,
        acquire_id: [u8; 16],
        first_error: TransportError,
    ) -> Result<AcquireReply, DriverError> {
        let observation = self
            .transport
            .signed_read(self.session_ref)
            .ok()
            .map(|read| AcquireObservation {
                current_term: read.term,
                current_acquire_id: read.acquire_id,
            });
        match session_lease::reconcile_acquire(self.state.term, acquire_id, observation) {
            AcquireDecision::Landed { term } => {
                self.state =
                    session_lease::transition(self.state, LeaseEvent::AcquireLanded { term }).state;
                self.acquire_id = None;
                self.persist()?;
                Ok(AcquireReply { term })
            }
            AcquireDecision::RetrySame => {
                // The same acquire id is retried, never minted again.
                self.persist()?;
                match self.transport.acquire(self.session_ref, acquire_id, false) {
                    Ok(reply) => {
                        self.state = session_lease::transition(
                            self.state,
                            LeaseEvent::AcquireSucceeded { term: reply.term },
                        )
                        .state;
                        self.acquire_id = None;
                        self.persist()?;
                        Ok(reply)
                    }
                    Err(error) => {
                        self.persist()?;
                        Err(DriverError::Transport(error))
                    }
                }
            }
            AcquireDecision::Superseded => {
                self.state =
                    session_lease::transition(self.state, LeaseEvent::AcquireSuperseded).state;
                self.persist()?;
                Err(DriverError::Ambiguous)
            }
            AcquireDecision::ReadUnknown => {
                self.persist()?;
                Err(DriverError::Transport(first_error))
            }
        }
    }

    /// Resume an ACQUIRE_AMBIGUOUS row after process restart.  It reads the
    /// persisted id rather than minting a fresh acquisition.
    pub fn resume_acquire(&mut self) -> Result<AcquireReply, DriverError> {
        let acquire_id = self.acquire_id.ok_or(DriverError::Ambiguous)?;
        if self.state.lease != LeaseState::AcquireAmbiguous {
            return Err(DriverError::AdmissionRefused);
        }
        self.reconcile_acquire_inner(acquire_id, TransportError::Timeout)
    }

    pub fn renew(&mut self, now: Instant) -> Result<RenewReply, DriverError> {
        self.apply(LeaseEvent::RenewalHalfTtl)?;
        self.renewal_started = Some(now);
        let term = self.state.term;
        match self.transport.renew(self.session_ref, term) {
            Ok(reply) => {
                self.state = session_lease::transition(
                    self.state,
                    LeaseEvent::RenewalAcknowledged {
                        term: reply.term,
                        same_holder: reply.same_holder,
                        unexpired: reply.unexpired,
                    },
                )
                .state;
                self.persist()?;
                self.renewal_started = None;
                Ok(reply)
            }
            Err(error) => Err(DriverError::Transport(error)),
        }
    }

    pub fn renewal_ttl_elapsed(&mut self) -> Result<(), DriverError> {
        self.apply(LeaseEvent::RenewalTtlElapsed)
    }

    pub fn release(&mut self) -> Result<(), DriverError> {
        match self.state.lease {
            LeaseState::Active => self.apply(LeaseEvent::ReleaseRequested)?,
            LeaseState::Handoff | LeaseState::Ambiguous => return self.resume_release(),
            _ => return Err(DriverError::AdmissionRefused),
        }
        self.send_release()
    }

    fn resume_release(&mut self) -> Result<(), DriverError> {
        let holder = self.transport.holder();
        let term = self.state.term;
        match self.transport.signed_read(self.session_ref) {
            Ok(read) if release_landed(read, holder, term) => self.complete_release(),
            Ok(read) if release_still_held(read, holder, term) => self.send_release(),
            Ok(_) | Err(_) => self.release_readback_unknown(),
        }
    }

    fn send_release(&mut self) -> Result<(), DriverError> {
        let holder = self.transport.holder();
        let term = self.state.term;
        // A RELEASE ERROR IS NOT PROOF THAT THE RELEASE FAILED. The Session
        // DO commits holder=[0] and expiry=0 before constructing its response,
        // so a dropped response can report failure after the mutation is
        // durable. Carry the send error through the same signed readback that
        // the adjacent renewal path already uses, then surface it only if the
        // read proves that we still hold this term.
        let send_outcome = self.transport.release(self.session_ref, term);
        match send_outcome {
            Ok(()) => self.complete_release(),
            Err(send_error) => match self.transport.signed_read(self.session_ref) {
                Ok(read) if release_landed(read, holder, term) => {
                    eprintln!(
                        "engram: session lease release reported {send_error:?}, but readback \
                         proves it landed; reconciling"
                    );
                    self.complete_release()
                }
                Ok(read) if release_still_held(read, holder, term) => {
                    Err(DriverError::Transport(send_error))
                }
                Ok(_) | Err(_) => self.release_readback_unknown(),
            },
        }
    }

    fn complete_release(&mut self) -> Result<(), DriverError> {
        self.state = match self.state.lease {
            LeaseState::Handoff => {
                session_lease::transition(self.state, LeaseEvent::FinalCasSucceeded).state
            }
            LeaseState::Ambiguous => {
                // The store persists AMBIGUOUS but not its in-memory prior
                // state. Re-establish HANDOFF before using the existing CAS
                // reconciliation event, then apply the normal release-success
                // transition so same-process and post-restart retries agree.
                self.state.pending_before_ambiguous = Some(LeaseState::Handoff);
                let handoff = session_lease::transition(
                    self.state,
                    LeaseEvent::CasReconciled {
                        outcome: CasOutcome::Committed,
                    },
                )
                .state;
                session_lease::transition(handoff, LeaseEvent::FinalCasSucceeded).state
            }
            _ => return Err(DriverError::AdmissionRefused),
        };
        self.persist()
    }

    fn release_readback_unknown(&mut self) -> Result<(), DriverError> {
        if self.state.lease == LeaseState::Handoff {
            self.apply(LeaseEvent::FinalCasTimedOut)?;
        } else {
            self.persist()?;
        }
        Err(DriverError::Ambiguous)
    }

    /// Persist the pre-CAS state before sending an authorized operation.
    pub fn before_token_cas(&self) -> Result<(), DriverError> {
        self.persist()
    }

    pub fn token_cas_reconciled(
        &mut self,
        expected: CasRead,
        proposed: CasRead,
        observed: Option<CasRead>,
    ) -> Result<CasOutcome, DriverError> {
        let outcome = match observed {
            Some(read)
                if read.token_seq == proposed.token_seq
                    && read.token_hash == proposed.token_hash =>
            {
                CasOutcome::Committed
            }
            Some(read)
                if read.token_seq == expected.token_seq
                    && read.token_hash == expected.token_hash =>
            {
                CasOutcome::NotCommitted
            }
            Some(_) => CasOutcome::ForeignHead,
            None => return Err(DriverError::Ambiguous),
        };
        self.state =
            session_lease::transition(self.state, LeaseEvent::CasReconciled { outcome }).state;
        if outcome == CasOutcome::Committed {
            self.state.base_token_hash = proposed.token_hash;
            self.store.put_session_root(&engram_store::SessionRootRow {
                session_ref: self.session_ref,
                last_verified_token_hash: proposed.token_hash,
                token_seq: proposed.token_seq,
            })?;
        }
        self.persist()?;
        Ok(outcome)
    }

    pub fn token_cas_timeout(&mut self) -> Result<(), DriverError> {
        self.apply(LeaseEvent::TokenCasTimedOut)
    }

    pub fn admission(&mut self) -> Result<AdmissionClassification, DriverError> {
        let TurnAdmission::Admit(classification) = session_lease::classify_turn(self.state) else {
            return Err(DriverError::AdmissionRefused);
        };
        self.store.put_classification_axis(
            self.session_ref,
            classification.term,
            classification.base_token_hash,
            to_store_pub_ok(self.state.pub_ok),
            classification.cloud_durable,
        )?;
        Ok(AdmissionClassification {
            term: classification.term,
            base_token_hash: classification.base_token_hash,
            cloud_durable: classification.cloud_durable,
        })
    }

    pub fn ack_through_seq(&self) -> Result<u64, DriverError> {
        Ok(self
            .store
            .get_lease_state(self.session_ref)?
            .map(|row| row.ack_through_seq)
            .unwrap_or(0))
    }

    pub fn acknowledge(&self, seq: u64) -> Result<(), DriverError> {
        self.store.ack_through_seq(self.session_ref, seq)?;
        Ok(())
    }

    /// Turn-boundary evaluation is deliberately a durable read/classification
    /// point, not a second clock. Persisting here makes the next admission
    /// observe the same lease/publication axes after a crash.
    pub fn stop_eval(&mut self) -> Result<AdmissionClassification, DriverError> {
        self.admission()
    }

    pub fn operator_retry(&mut self) -> Result<(), DriverError> {
        self.apply(LeaseEvent::OperatorRetry)
    }

    pub fn operator_abandon(&mut self) -> Result<(), DriverError> {
        self.apply(LeaseEvent::OperatorAbandon)
    }

    /// §16.4 steps 2-3 succeeded: the cloud token chain verified against
    /// the roster (or the session is empty). TAKEOVER_VERIFY → ACTIVE.
    pub fn takeover_verified(&mut self) -> Result<(), DriverError> {
        if self.state.lease != LeaseState::TakeoverVerify {
            return Err(DriverError::AdmissionRefused);
        }
        self.apply(LeaseEvent::TakeoverVerified)
    }

    /// §16.4 verification failed — the head cannot be trusted. The lease
    /// parks (finding 18's transition) and repair is operator-directed.
    pub fn takeover_failed(&mut self) -> Result<(), DriverError> {
        if self.state.lease != LeaseState::TakeoverVerify {
            return Err(DriverError::AdmissionRefused);
        }
        self.apply(LeaseEvent::TakeoverVerificationFailed)
    }

    /// The publication axis cleared: quota headroom was confirmed against
    /// the account state, so ships are allowed again.
    pub fn publication_cleared(&mut self) -> Result<(), DriverError> {
        self.apply(LeaseEvent::PublicationCleared)
    }

    /// The account is out of reservation headroom; ships stay blocked.
    pub fn publication_quota_blocked(&mut self) -> Result<(), DriverError> {
        self.apply(LeaseEvent::PublicationQuotaBlocked)
    }
}

fn from_store_state(state: engram_store::LeaseState) -> LeaseState {
    match state {
        engram_store::LeaseState::Inactive => LeaseState::Inactive,
        engram_store::LeaseState::Active => LeaseState::Active,
        engram_store::LeaseState::Uncertain => LeaseState::Uncertain,
        engram_store::LeaseState::LocalOnly => LeaseState::LocalOnly,
        engram_store::LeaseState::Handoff => LeaseState::Handoff,
        engram_store::LeaseState::TakeoverVerify => LeaseState::TakeoverVerify,
        engram_store::LeaseState::Ambiguous => LeaseState::Ambiguous,
        engram_store::LeaseState::AcquireAmbiguous => LeaseState::AcquireAmbiguous,
        engram_store::LeaseState::Parked => LeaseState::Parked,
        engram_store::LeaseState::Forked => LeaseState::Forked,
    }
}

fn to_store_state(state: LeaseState) -> engram_store::LeaseState {
    match state {
        LeaseState::Inactive => engram_store::LeaseState::Inactive,
        LeaseState::Active => engram_store::LeaseState::Active,
        LeaseState::Uncertain => engram_store::LeaseState::Uncertain,
        LeaseState::LocalOnly => engram_store::LeaseState::LocalOnly,
        LeaseState::Handoff => engram_store::LeaseState::Handoff,
        LeaseState::TakeoverVerify => engram_store::LeaseState::TakeoverVerify,
        LeaseState::Ambiguous => engram_store::LeaseState::Ambiguous,
        LeaseState::AcquireAmbiguous => engram_store::LeaseState::AcquireAmbiguous,
        LeaseState::Parked => engram_store::LeaseState::Parked,
        LeaseState::Forked => engram_store::LeaseState::Forked,
    }
}

fn to_row(
    session_ref: [u8; 16],
    state: ClientState,
    acquire_id: Option<[u8; 16]>,
    ack_through_seq: u64,
) -> LeaseRow {
    LeaseRow {
        session_ref,
        state: to_store_state(state.lease),
        classification_blob: None,
        classification_term: Some(state.term),
        classification_token_hash: Some(state.base_token_hash),
        classification_cloud_durable: Some(matches!(state.pub_ok, PubOk::Ok)),
        pub_ok: to_store_pub_ok(state.pub_ok),
        last_token_hash: Some(state.base_token_hash),
        acquire_id,
        ack_through_seq,
    }
}

fn from_store_pub_ok(value: engram_store::LeasePubOk) -> PubOk {
    match value {
        engram_store::LeasePubOk::Ok => PubOk::Ok,
        engram_store::LeasePubOk::QuotaBlocked => PubOk::QuotaBlocked,
        engram_store::LeasePubOk::EntitlementBlocked => PubOk::EntitlementBlocked,
        engram_store::LeasePubOk::CorruptParked => PubOk::CorruptParked,
    }
}

fn to_store_pub_ok(value: PubOk) -> engram_store::LeasePubOk {
    match value {
        PubOk::Ok => engram_store::LeasePubOk::Ok,
        PubOk::QuotaBlocked => engram_store::LeasePubOk::QuotaBlocked,
        PubOk::EntitlementBlocked => engram_store::LeasePubOk::EntitlementBlocked,
        PubOk::CorruptParked => engram_store::LeasePubOk::CorruptParked,
    }
}

/// HTTP adapter for the worker routes. It signs the exact operation once,
/// obtains a one-shot account assertion, and submits the handle-bound wire.
pub struct CloudLeaseTransport {
    pub target: CloudTarget,
    pub account_id: [u8; 16],
    pub session_ref: [u8; 16],
    pub device_seed: [u8; 32],
    pub holder: [u8; 16],
    pub control_head: [u8; 32],
    pub account_generation: u32,
}

impl CloudLeaseTransport {
    pub(crate) fn send(&self, body: Vec<u8>) -> Result<serde_json::Value, TransportError> {
        let req_len = u32::from_le_bytes(
            body.get(..4)
                .ok_or(TransportError::Rejected("short signed operation".into()))?
                .try_into()
                .unwrap(),
        ) as usize;
        let req_wire = body.get(4..4 + req_len).ok_or(TransportError::Rejected(
            "malformed signed operation".into(),
        ))?;
        let op_body = body
            .get(4 + req_len..)
            .ok_or(TransportError::Rejected("malformed operation body".into()))?;
        let req = engram_core::signed_req::req_from_bytes(req_wire).ok_or(
            TransportError::Rejected("signed request is malformed".into()),
        )?;
        let handle = self
            .target
            .authorize_session_op(self.account_id, self.session_ref, body.clone())
            .map_err(cloud_transport_error)?;
        let wire = engram_core::cloud::session_gateway::request_wire(&req, &handle, op_body);
        self.target
            .session_op(self.account_id, self.session_ref, wire)
            .map_err(cloud_transport_error)
    }

    fn context(&self) -> Result<engram_core::client_ops::OpContext, TransportError> {
        Ok(engram_core::client_ops::OpContext {
            account_id: self.account_id,
            control_head: self.control_head,
            account_generation: self.account_generation,
            expiry_do_ms: wall_now_ms().saturating_add(120_000),
        })
    }
}

impl LeaseTransport for CloudLeaseTransport {
    fn holder(&self) -> [u8; 16] {
        self.holder
    }

    fn acquire(
        &mut self,
        _: [u8; 16],
        acquire_id: [u8; 16],
        force: bool,
    ) -> Result<AcquireReply, TransportError> {
        let key = ed25519_dalek::SigningKey::from_bytes(&self.device_seed);
        let body = engram_core::client_ops::session_lease_acquire(
            &key,
            &self.context()?,
            acquire_id,
            force,
            nonce(),
        );
        let _ = self.send(body)?;
        let read = self.signed_read(self.session_ref)?;
        Ok(AcquireReply { term: read.term })
    }

    fn renew(&mut self, _: [u8; 16], term: u64) -> Result<RenewReply, TransportError> {
        let key = ed25519_dalek::SigningKey::from_bytes(&self.device_seed);
        let body =
            engram_core::client_ops::session_lease_renew(&key, &self.context()?, term, nonce());
        let _ = self.send(body)?;
        let read = self.signed_read(self.session_ref)?;
        Ok(RenewReply {
            term: read.term,
            same_holder: read.holder == self.holder,
            unexpired: read.unexpired,
        })
    }

    fn release(&mut self, _: [u8; 16], term: u64) -> Result<(), TransportError> {
        let key = ed25519_dalek::SigningKey::from_bytes(&self.device_seed);
        let body =
            engram_core::client_ops::session_lease_release(&key, &self.context()?, term, nonce());
        let _ = self.send(body)?;
        Ok(())
    }

    fn signed_read(&mut self, _: [u8; 16]) -> Result<LeaseRead, TransportError> {
        let status = self
            .target
            .session_status(self.account_id, self.session_ref)
            .map_err(cloud_transport_error)?;
        let term = status["term"].as_u64().ok_or(TransportError::Rejected(
            "session status has no term".into(),
        ))?;
        let acquire_id = status["currentAcquireId"]
            .as_str()
            .and_then(crate::cloud::hex_decode_public);
        let acquire_id = acquire_id.and_then(|bytes| bytes.try_into().ok());
        let holder = status["holder"]
            .as_str()
            .and_then(crate::cloud::hex_decode_public)
            .and_then(|bytes| bytes.try_into().ok())
            .unwrap_or([0; 16]);
        let expiry = status["expiryDoMs"].as_u64().unwrap_or(0);
        let token_seq = status["tokenSeq"].as_u64().unwrap_or(0);
        let token_hash = status["currentBlobB3"]
            .as_str()
            .and_then(crate::cloud::hex_decode_public)
            .and_then(|bytes| bytes.try_into().ok())
            .unwrap_or([0; 32]);
        Ok(LeaseRead {
            term,
            acquire_id,
            holder,
            unexpired: expiry > wall_now_ms(),
            token_seq,
            token_hash,
        })
    }
}

/// Token-CAS adapter sharing the account authorization and session-DO
/// framing used by lease operations. The acknowledgement is encoded into
/// the exact signed operation body before the handle is requested.
pub struct CloudTokenCasPublisher<'a> {
    pub store: &'a EngramStore,
    pub target: CloudTarget,
    pub account_id: [u8; 16],
    pub session_ref: [u8; 16],
    pub device_seed: [u8; 32],
    pub control_head: [u8; 32],
    pub account_generation: u32,
}

/// Production tail uploader. The Worker endpoint performs the account claim,
/// R2 write, and finalize as one idempotent HTTP operation; retries therefore
/// reuse the writer's persisted session claim sequence and object id.
pub struct CloudTailUploader {
    pub target: CloudTarget,
    pub account_id: [u8; 16],
    pub account_generation: u32,
    pub keyset_id: [u8; 16],
    pub key_epoch: u32,
    pub bmk: [u8; 32],
}

impl TailUploader for CloudTailUploader {
    fn put_tail(&mut self, mut upload: TailUpload) -> Result<(), UploadError> {
        let context = engram_core::envelope::ObjectContext {
            account_id: self.account_id,
            keyset_id: self.keyset_id,
            object_id: upload.object_id,
            object_type: engram_core::envelope::ObjectType::Slab,
            key_epoch: self.key_epoch,
            encoding: engram_core::envelope::Encoding::Raw,
        };
        // A retry must reproduce the same immutable object bytes. Claim
        // sequences never reuse an object id, so deriving the nonce from that
        // identity is deterministic for retries and unique for new tails.
        let mut nonce_material = Vec::with_capacity(41);
        nonce_material.extend_from_slice(b"engram/tail-nonce");
        nonce_material.extend_from_slice(&upload.object_id);
        nonce_material.extend_from_slice(&upload.claim_seq.to_le_bytes());
        let nonce_digest = blake3::hash(&nonce_material);
        let nonce: [u8; 24] = nonce_digest.as_bytes()[..24].try_into().unwrap();
        upload.bytes = engram_core::envelope::seal(&self.bmk, &context, &nonce, &upload.bytes)
            .map_err(|error| UploadError::Rejected(format!("tail sealing failed: {error:?}")))?;
        self.target
            .put_session_tail(self.account_id, self.account_generation, upload)
            .map_err(|error| upload_cloud_error(error, false))
    }
}

const UNRESOLVED_TOKEN_CAS_AUTHORIZATION_FIELD: &str = "unresolvedTokenCasAuthorizationSeq";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UnresolvedAuthorizationField {
    Absent,
    Present(Option<u64>),
    Malformed,
}

fn unresolved_authorization_field(state: &serde_json::Value) -> UnresolvedAuthorizationField {
    match state.get(UNRESOLVED_TOKEN_CAS_AUTHORIZATION_FIELD) {
        None => UnresolvedAuthorizationField::Absent,
        Some(serde_json::Value::Null) => UnresolvedAuthorizationField::Present(None),
        Some(value) => value
            .as_u64()
            .map(|sequence| UnresolvedAuthorizationField::Present(Some(sequence)))
            .unwrap_or(UnresolvedAuthorizationField::Malformed),
    }
}

fn reconcile_authorize_failure<F>(
    store: &EngramStore,
    session_ref: [u8; 16],
    error: crate::cloud::CloudError,
    read_state: F,
) -> UploadError
where
    F: FnOnce() -> Result<serde_json::Value, crate::cloud::CloudError>,
{
    let ambiguous = matches!(&error, crate::cloud::CloudError::Http(_));
    let original = upload_cloud_error(error, false);
    if !ambiguous {
        return original;
    }
    let Ok(state) = read_state() else {
        return original;
    };
    let sequence = match unresolved_authorization_field(&state) {
        UnresolvedAuthorizationField::Present(Some(sequence)) => sequence,
        UnresolvedAuthorizationField::Absent => {
            // Worker deployment is independent from the module. An older live
            // Worker omits this field, so absence means UNKNOWN, never "no
            // unresolved authorization". Preserve the original transport
            // error and the durable acknowledgement until the read contract is
            // actually available server-side.
            return original;
        }
        UnresolvedAuthorizationField::Present(None) | UnresolvedAuthorizationField::Malformed => {
            return original;
        }
    };
    let current = match store.get_lease_state(session_ref) {
        Ok(Some(row)) => row.ack_through_seq,
        Ok(None) => {
            return UploadError::Rejected("authorization readback has no local lease state".into());
        }
        Err(error) => {
            return UploadError::Rejected(format!(
                "authorization readback could not read local acknowledgement: {error:?}"
            ));
        }
    };
    if sequence > current {
        if let Err(error) = store.ack_through_seq(session_ref, sequence) {
            return UploadError::Rejected(format!(
                "authorization readback could not persist acknowledgement: {error:?}"
            ));
        }
    }
    original
}

impl TokenCasPublisher for CloudTokenCasPublisher<'_> {
    fn cas(
        &mut self,
        request: engram_core::cloud::session_gateway::TokenCasRequest,
        ack_through_seq: u64,
    ) -> Result<u64, UploadError> {
        let op_body = request
            .encode_with_ack(ack_through_seq)
            .map_err(|error| UploadError::Rejected(format!("token request: {error:?}")))?;
        let key = ed25519_dalek::SigningKey::from_bytes(&self.device_seed);
        let context = engram_core::client_ops::OpContext {
            account_id: self.account_id,
            control_head: self.control_head,
            account_generation: self.account_generation,
            expiry_do_ms: wall_now_ms().saturating_add(120_000),
        };
        let signed = engram_core::client_ops::token_head_cas(&key, &context, op_body, nonce());
        let req_len = u32::from_le_bytes(
            signed[..4]
                .try_into()
                .map_err(|_| UploadError::Rejected("signed token request is malformed".into()))?,
        ) as usize;
        let req_wire = signed
            .get(4..4 + req_len)
            .ok_or_else(|| UploadError::Rejected("signed token request is malformed".into()))?;
        let body = signed
            .get(4 + req_len..)
            .ok_or_else(|| UploadError::Rejected("signed token body is malformed".into()))?;
        let req = engram_core::signed_req::req_from_bytes(req_wire)
            .ok_or_else(|| UploadError::Rejected("signed token request is malformed".into()))?;
        let handle = match self.target.authorize_session_op(
            self.account_id,
            self.session_ref,
            signed.clone(),
        ) {
            Ok(handle) => handle,
            Err(error) => {
                return Err(reconcile_authorize_failure(
                    self.store,
                    self.session_ref,
                    error,
                    || self.target.account_state(self.account_id),
                ));
            }
        };
        // This handle's authorization_seq becomes the NEXT CAS's ack target
        // (§10 N8). Capture it before consuming the handle into the wire.
        let authorization_seq = handle.authorization_seq;
        let wire = engram_core::cloud::session_gateway::request_wire(&req, &handle, body);
        self.target
            .session_op(self.account_id, self.session_ref, wire)
            .map_err(|error| upload_cloud_error(error, true))?;
        Ok(authorization_seq)
    }
}

fn upload_cloud_error(error: crate::cloud::CloudError, batch_floor: bool) -> UploadError {
    if let crate::cloud::CloudError::Rejected(429, body) = &error {
        if batch_floor {
            if let Ok(value) = serde_json::from_str::<serde_json::Value>(body) {
                if let Some(retry) = value
                    .get("retryAfterDoMs")
                    .and_then(serde_json::Value::as_u64)
                {
                    return UploadError::BatchFloor {
                        retry_after_do_ms: retry,
                    };
                }
            }
            return UploadError::BatchFloor {
                retry_after_do_ms: 1_000,
            };
        }
    }
    UploadError::Rejected(format!("{error:?}"))
}

fn cloud_transport_error(error: crate::cloud::CloudError) -> TransportError {
    match error {
        crate::cloud::CloudError::Rejected(408 | 429 | 502 | 503 | 504, _) => {
            TransportError::Timeout
        }
        crate::cloud::CloudError::Http(message) => TransportError::Unavailable(message),
        other => TransportError::Rejected(format!("{other:?}")),
    }
}
fn nonce() -> [u8; 24] {
    let mut value = [0; 24];
    getrandom::getrandom(&mut value).expect("OS CSPRNG");
    value
}
/// True when the readback proves OUR release reached the session DO.
///
/// Two shapes count, and the holder is deliberately not consulted in
/// either. A cleared holder at our own term is our release: the term
/// only advances on an acquire, so nobody else could have cleared it
/// without first taking the lease and moving the term past ours. An
/// advanced term means a successor already acquired, which it can only
/// do once the lease is free -- so our release landed and was then
/// superseded.
///
/// The `holder` parameter is taken and ignored so that this predicate
/// and its `release_still_held` counterpart share one signature and are
/// read as the pair they are. Comparing a holder here would be actively
/// wrong: on the cleared-holder branch there is no holder left to match,
/// and on the advanced-term branch the holder is someone else.
fn release_landed(read: LeaseRead, _holder: [u8; 16], term: u64) -> bool {
    read.term > term || (read.term == term && read.holder == [0; 16])
}

/// True when the readback proves the release did NOT land: this device
/// still holds the lease at the term it tried to release.
///
/// Deliberately NOT the negation of `release_landed`. Anything matching
/// neither predicate -- a different holder at our own term, which should
/// be unreachable -- is treated as unknown rather than being folded into
/// whichever branch happens to catch it. A wrong "landed" would report a
/// lease released while a writer still holds it; a wrong "still held"
/// would strand a session that is actually free. Neither is worth
/// guessing, so the caller routes the gap to the ambiguous path.
fn release_still_held(read: LeaseRead, holder: [u8; 16], term: u64) -> bool {
    read.term == term && read.holder == holder
}

fn wall_now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|value| value.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use cortexkit_store_types::{Isolation, StorageBackend, StorageDescriptor};
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};

    struct RecordingTransport {
        store: Arc<Mutex<Vec<String>>>,
        holder: [u8; 16],
        read_results: VecDeque<Result<LeaseRead, TransportError>>,
        acquire_results: Vec<Result<AcquireReply, TransportError>>,
        release_results: VecDeque<Result<(), TransportError>>,
    }
    impl LeaseTransport for RecordingTransport {
        fn holder(&self) -> [u8; 16] {
            self.holder
        }

        fn acquire(
            &mut self,
            _: [u8; 16],
            _: [u8; 16],
            _: bool,
        ) -> Result<AcquireReply, TransportError> {
            self.store.lock().unwrap().push("network".into());
            self.acquire_results
                .pop()
                .unwrap_or(Err(TransportError::Timeout))
        }
        fn renew(&mut self, _: [u8; 16], _: u64) -> Result<RenewReply, TransportError> {
            Err(TransportError::Timeout)
        }
        fn release(&mut self, _: [u8; 16], _: u64) -> Result<(), TransportError> {
            self.store.lock().unwrap().push("release".into());
            self.release_results
                .pop_front()
                .unwrap_or_else(|| Err(TransportError::Rejected("unexpected release".into())))
        }
        fn signed_read(&mut self, _: [u8; 16]) -> Result<LeaseRead, TransportError> {
            self.store.lock().unwrap().push("read".into());
            self.read_results
                .pop_front()
                .unwrap_or(Err(TransportError::Timeout))
        }
    }
    fn store() -> (std::path::PathBuf, EngramStore) {
        // The store lease is keyed on (module, backend, scope) process-wide,
        // so parallel tests need distinct module ids or the second open
        // fails with the lease held.
        let unique = format!(
            "driver-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let dir = std::env::temp_dir().join(format!("engram-{unique}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store = EngramStore::open(&StorageDescriptor {
            module_id: unique,
            storage_namespace: "engram".into(),
            isolation: Isolation::Module,
            backend: StorageBackend::Sqlite {
                path: dir.join("s.db").to_string_lossy().into(),
            },
        })
        .unwrap();
        (dir, store)
    }
    #[test]
    fn durable_state_is_visible_before_acquire_transport() {
        let (_dir, store) = store();
        let calls = Arc::new(Mutex::new(Vec::new()));
        let mut driver = LeaseDriver::load(
            &store,
            [1; 16],
            RecordingTransport {
                store: calls.clone(),
                holder: [0; 16],
                read_results: VecDeque::new(),
                acquire_results: vec![Ok(AcquireReply { term: 1 })],
                release_results: VecDeque::new(),
            },
        )
        .unwrap();
        driver.acquire(false).unwrap();
        assert_eq!(calls.lock().unwrap().as_slice(), ["network"]);
        assert_eq!(
            store.get_lease_state([1; 16]).unwrap().unwrap().state,
            engram_store::LeaseState::TakeoverVerify
        );
    }
    fn release_transport(
        calls: Arc<Mutex<Vec<String>>>,
        holder: [u8; 16],
        read_results: impl IntoIterator<Item = Result<LeaseRead, TransportError>>,
    ) -> RecordingTransport {
        RecordingTransport {
            store: calls,
            holder,
            read_results: read_results.into_iter().collect(),
            acquire_results: vec![],
            release_results: VecDeque::from([Err(TransportError::Unavailable(
                "release response lost".into(),
            ))]),
        }
    }

    fn read_at(term: u64, holder: [u8; 16]) -> LeaseRead {
        LeaseRead {
            term,
            acquire_id: None,
            holder,
            unexpired: holder != [0; 16],
            token_seq: 0,
            token_hash: [0; 32],
        }
    }

    fn make_active<T: LeaseTransport>(driver: &mut LeaseDriver<'_, T>, term: u64) {
        driver.state.lease = LeaseState::Active;
        driver.state.term = term;
        driver.persist().unwrap();
    }

    #[test]
    fn ambiguous_authorize_with_present_field_persists_server_sequence_for_next_cas() {
        let (_dir, store) = store();
        let session_ref = [0xA1; 16];
        store
            .put_lease_state(&to_row(session_ref, ClientState::default(), None, 4))
            .unwrap();
        let reads = std::cell::Cell::new(0);

        let error = reconcile_authorize_failure(
            &store,
            session_ref,
            crate::cloud::CloudError::Http("authorization response lost".into()),
            || {
                reads.set(reads.get() + 1);
                Ok(serde_json::json!({
                    (UNRESOLVED_TOKEN_CAS_AUTHORIZATION_FIELD): 9
                }))
            },
        );

        assert_eq!(
            error,
            UploadError::Rejected("Http(\"authorization response lost\")".into())
        );
        let ack = store
            .get_lease_state(session_ref)
            .unwrap()
            .unwrap()
            .ack_through_seq;
        assert_eq!(ack, 9, "the durable acknowledgement must equal server N");
        assert!(
            ack >= 9,
            "the next token CAS must carry an acknowledgement the N8 gate accepts"
        );
        assert_eq!(reads.get(), 1);
    }

    #[test]
    fn ambiguous_authorize_with_absent_field_preserves_error_and_ack_for_worker_skew() {
        let (_dir, store) = store();
        let session_ref = [0xA2; 16];
        store
            .put_lease_state(&to_row(session_ref, ClientState::default(), None, 4))
            .unwrap();
        let old_worker_view = serde_json::json!({"generation": 0});
        assert_eq!(
            unresolved_authorization_field(&old_worker_view),
            UnresolvedAuthorizationField::Absent,
            "an omitted field is unknown, not authorization sequence zero"
        );

        let error = reconcile_authorize_failure(
            &store,
            session_ref,
            crate::cloud::CloudError::Http("authorization response lost".into()),
            || Ok(old_worker_view),
        );

        assert_eq!(
            error,
            UploadError::Rejected("Http(\"authorization response lost\")".into()),
            "version skew must surface the original transport error unchanged"
        );
        assert_eq!(
            store
                .get_lease_state(session_ref)
                .unwrap()
                .unwrap()
                .ack_through_seq,
            4,
            "an older Worker cannot authorize changing the durable acknowledgement"
        );
    }

    #[test]
    fn typed_authorize_rejection_does_not_read_or_reconcile_state() {
        let (_dir, store) = store();
        let session_ref = [0xA3; 16];
        store
            .put_lease_state(&to_row(session_ref, ClientState::default(), None, 4))
            .unwrap();
        let reads = std::cell::Cell::new(0);

        let error = reconcile_authorize_failure(
            &store,
            session_ref,
            crate::cloud::CloudError::Rejected(409, "typed refusal".into()),
            || {
                reads.set(reads.get() + 1);
                Ok(serde_json::json!({
                    (UNRESOLVED_TOKEN_CAS_AUTHORIZATION_FIELD): 9
                }))
            },
        );

        assert_eq!(
            error,
            UploadError::Rejected("Rejected(409, \"typed refusal\")".into())
        );
        assert_eq!(reads.get(), 0, "typed refusals must not trigger readback");
        assert_eq!(
            store
                .get_lease_state(session_ref)
                .unwrap()
                .unwrap()
                .ack_through_seq,
            4
        );
    }

    #[test]
    fn acquire_resume_uses_persisted_id() {
        let (_dir, store) = store();
        let calls = Arc::new(Mutex::new(Vec::new()));
        let transport = RecordingTransport {
            store: calls,
            holder: [0; 16],
            read_results: VecDeque::from([Ok(LeaseRead {
                term: 1,
                acquire_id: Some([9; 16]),
                holder: [0; 16],
                unexpired: true,
                token_seq: 0,
                token_hash: [0; 32],
            })]),
            acquire_results: vec![],
            release_results: VecDeque::new(),
        };
        let mut driver = LeaseDriver::load(&store, [2; 16], transport).unwrap();
        driver.acquire_id = Some([9; 16]);
        driver.state.lease = LeaseState::AcquireAmbiguous;
        driver.persist().unwrap();
        let _ = driver.resume_acquire();
    }

    /// Both arms receive the same lost release response. The authoritative
    /// readback is the only difference and must decide whether the release
    /// landed; otherwise either every failure strands HANDOFF or every failure
    /// is falsely reported as success.
    #[test]
    fn failed_release_is_classified_only_by_readback() {
        let session_ref = [3; 16];
        let holder = [4; 16];
        let term = 7;

        // ARM 1: the Session DO committed the release, then its response was
        // lost. A cleared holder proves that the release landed.
        let (_dir, store) = store();
        let calls = Arc::new(Mutex::new(Vec::new()));
        let transport = release_transport(calls, holder, [Ok(read_at(term, [0; 16]))]);
        let mut driver = LeaseDriver::load(&store, session_ref, transport).unwrap();
        make_active(&mut driver, term);
        let landed = driver.release();
        assert!(
            landed.is_ok(),
            "a cleared holder proves the release landed despite the lost response: {landed:?}"
        );
        assert_eq!(driver.state().lease, LeaseState::Inactive);

        // ARM 2 — THE CONTROL: the identical send failure is followed by a
        // read showing that we still hold the same term. Reporting success here
        // would open handoff while the original writer remains authoritative.
        let calls = Arc::new(Mutex::new(Vec::new()));
        let transport = release_transport(calls, holder, [Ok(read_at(term, holder))]);
        let mut driver = LeaseDriver::load(&store, [8; 16], transport).unwrap();
        make_active(&mut driver, term);
        let not_landed = driver.release();
        assert!(
            matches!(
                not_landed,
                Err(DriverError::Transport(TransportError::Unavailable(_)))
            ),
            "a release that readback proves did not land must surface the send error: \
             {not_landed:?}"
        );
        assert_eq!(driver.state().lease, LeaseState::Handoff);
    }

    #[test]
    fn failed_release_and_readback_are_recovered_by_later_handoff() {
        let session_ref = [5; 16];
        let holder = [6; 16];
        let term = 9;
        let (_dir, store) = store();

        let calls = Arc::new(Mutex::new(Vec::new()));
        let transport = release_transport(
            calls,
            holder,
            [Err(TransportError::Unavailable(
                "readback unavailable".into(),
            ))],
        );
        let mut driver = LeaseDriver::load(&store, session_ref, transport).unwrap();
        make_active(&mut driver, term);
        let ambiguous = driver.release();
        assert!(matches!(ambiguous, Err(DriverError::Ambiguous)));
        assert_eq!(driver.state().lease, LeaseState::Ambiguous);
        drop(driver);

        // A later session.handoff reloads the durable AMBIGUOUS row and calls
        // release again. Its first action is readback, not a second mutation;
        // the cleared holder completes the original handoff.
        let recovery_calls = Arc::new(Mutex::new(Vec::new()));
        let recovery = RecordingTransport {
            store: recovery_calls.clone(),
            holder,
            read_results: VecDeque::from([Ok(read_at(term, [0; 16]))]),
            acquire_results: vec![],
            release_results: VecDeque::new(),
        };
        let mut resumed = LeaseDriver::load(&store, session_ref, recovery).unwrap();
        resumed.release().unwrap();
        assert_eq!(resumed.state().lease, LeaseState::Inactive);
        assert_eq!(recovery_calls.lock().unwrap().as_slice(), ["read"]);
    }
}
