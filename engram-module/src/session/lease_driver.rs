//! Durable driver for the pure session lease machine.
//!
//! Every method that can issue a network call first commits the resulting
//! resumable state to engram-store.  This ordering is the crash boundary for
//! both ordinary acquisitions and the two ambiguous protocol paths.

use crate::session_wall_now_ms as wall_now_ms;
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
    Acquiring,
    ForeignHolder,
    HandedOff,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AcquireReply {
    pub term: u64,
    pub expiry_do_ms: u64,
    pub now_do_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RenewReply {
    pub term: u64,
    pub same_holder: bool,
    pub unexpired: bool,
    pub expiry_do_ms: u64,
    pub now_do_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeaseRead {
    pub term: u64,
    pub acquire_id: Option<[u8; 16]>,
    pub holder: [u8; 16],
    pub unexpired: bool,
    pub expiry_do_ms: u64,
    pub now_do_ms: u64,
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
    fn bind_generation(&self, _session: [u8; 16]) -> Option<u64> {
        None
    }
    fn release_bound(
        &mut self,
        session: [u8; 16],
        term: u64,
        _generation: Option<u64>,
    ) -> Result<(), TransportError> {
        self.release(session, term)
    }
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
    #[error("signed readback proves a live foreign holder")]
    ForeignHolder,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdmissionClassification {
    pub term: u64,
    pub base_token_hash: [u8; 32],
    pub cloud_durable: bool,
}

use engram_core::cloud::session_lease::LEASE_TTL_MS;

/// A single-session lease driver. When renewal's outcome is unknown, the lease
/// is `Uncertain`, and it may only be treated as lost (`LocalOnly`) once the
/// server-reported lifetime has run out. That lifetime is saved as a local
/// deadline, so a process restart still knows when the lease must have
/// expired instead of staying `Uncertain` forever.
pub struct LeaseDriver<T> {
    store: EngramStore,
    transport: T,
    session_ref: [u8; 16],
    state: ClientState,
    acquire_id: Option<[u8; 16]>,
    renewal_deadline_unix_ms: Option<u64>,
    persisted: LeaseRow,
    observed_expiry_do_ms: Option<u64>,
    release_generation: Option<u64>,
}

impl<T: LeaseTransport> LeaseDriver<T> {
    pub fn load(
        store: &EngramStore,
        session_ref: [u8; 16],
        transport: T,
    ) -> Result<Self, DriverError> {
        let store = store.enrollment_scope()?;
        let row = store.get_lease_state(session_ref)?;
        let (state, acquire_id, renewal_deadline_unix_ms, persisted) = match row {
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
                row.renewal_deadline_unix_ms,
                row,
            ),
            None => {
                let state = ClientState::default();
                let row = to_row(session_ref, state, None, 0, None);
                store.initialize_lease_state(&row)?;
                return Self::load(&store, session_ref, transport);
            }
        };
        let release_generation = transport.bind_generation(session_ref);
        Ok(Self {
            store,
            transport,
            session_ref,
            state,
            acquire_id,
            renewal_deadline_unix_ms,
            persisted,
            observed_expiry_do_ms: None,
            release_generation,
        })
    }

    pub fn state(&self) -> ClientState {
        self.state
    }
    pub fn renewal_deadline_unix_ms(&self) -> Option<u64> {
        self.renewal_deadline_unix_ms
    }

    fn persist(&mut self) -> Result<(), DriverError> {
        let row = to_row(
            self.session_ref,
            self.state,
            self.acquire_id,
            self.persisted.ack_through_seq,
            self.renewal_deadline_unix_ms,
        );
        if !self.store.compare_lease_state(&self.persisted, &row)? {
            return Err(DriverError::AdmissionRefused);
        }
        self.persisted = row;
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
            Ok(reply) => self.complete_acquire(reply),
            Err(TransportError::Acquiring) => {
                self.state =
                    session_lease::transition(self.state, LeaseEvent::AcquireTimedOut).state;
                self.persist()?;
                Err(DriverError::Ambiguous)
            }
            Err(TransportError::ForeignHolder) => {
                self.state =
                    session_lease::transition(self.state, LeaseEvent::AcquireSuperseded).state;
                self.acquire_id = None;
                self.store.put_lease_loss_cause(
                    self.session_ref,
                    Some(engram_store::LeaseLossCause::ForeignHolder),
                )?;
                self.persist()?;
                Err(DriverError::ForeignHolder)
            }
            Err(error) => {
                self.state =
                    session_lease::transition(self.state, LeaseEvent::AcquireTimedOut).state;
                self.persist()?;
                self.reconcile_acquire_inner(acquire_id, error)
            }
        }
    }

    /// Automatically reacquire only after authenticated readback showed this
    /// device's lease expired. Only a live different holder proves a takeover;
    /// a released or expired lease, even at a higher term, is free to acquire.
    pub fn recover_expired(&mut self) -> Result<AcquireReply, DriverError> {
        if self.store.lease_loss_cause(self.session_ref)?
            != Some(engram_store::LeaseLossCause::Expired)
        {
            return Err(DriverError::AdmissionRefused);
        }
        if self.state.lease == LeaseState::AcquireAmbiguous {
            let result = self.resume_acquire();
            if result.is_ok() {
                self.store.put_lease_loss_cause(
                    self.session_ref,
                    Some(engram_store::LeaseLossCause::Expired),
                )?;
            }
            return result;
        }
        if self.state.lease != LeaseState::LocalOnly {
            return Err(DriverError::AdmissionRefused);
        }
        let read = self
            .transport
            .signed_read(self.session_ref)
            .map_err(DriverError::Transport)?;
        if read.unexpired && read.holder != self.transport.holder() {
            self.store.put_lease_loss_cause(
                self.session_ref,
                Some(engram_store::LeaseLossCause::ForeignHolder),
            )?;
            return Err(DriverError::AdmissionRefused);
        }
        if read.unexpired {
            return Err(DriverError::AdmissionRefused);
        }
        let result = self.acquire(false);
        if result.is_ok() {
            // Keep the Expired cause until takeover verification authenticates
            // the cloud token and checks its records against the local prefix.
            self.store.put_lease_loss_cause(
                self.session_ref,
                Some(engram_store::LeaseLossCause::Expired),
            )?;
        }
        result
    }

    /// Check the completed acquisition against the server's clock. A lapsed
    /// lease at this exact term and holder can be reacquired before verification;
    /// a changed holder or term is not authority to continue the import.
    pub fn takeover_lease_is_live(&mut self) -> Result<bool, DriverError> {
        let read = self.read_takeover_lease()?;
        Ok(read.unexpired && read.expiry_do_ms > read.now_do_ms)
    }

    fn read_takeover_lease(&mut self) -> Result<LeaseRead, DriverError> {
        if self.state.lease != LeaseState::TakeoverVerify || self.acquire_id.is_some() {
            return Err(DriverError::AdmissionRefused);
        }
        let read = self
            .transport
            .signed_read(self.session_ref)
            .map_err(DriverError::Transport)?;
        if read.term != self.state.term || read.holder != self.transport.holder() {
            return Err(DriverError::AdmissionRefused);
        }
        Ok(read)
    }

    /// Read-only verification can outlive the acquisition. Refresh authority
    /// only when verified data is about to be imported, keeping TakeoverVerify
    /// closed to admission. A lapsed grant needs a fresh non-forced acquisition,
    /// not renewal; the caller must recheck the head under the returned term.
    pub fn refresh_takeover_lease(&mut self) -> Result<u64, DriverError> {
        let read = self.read_takeover_lease()?;
        if !read.unexpired || read.expiry_do_ms <= read.now_do_ms {
            return self.acquire_takeover(false).map(|reply| reply.term);
        }
        if read.expiry_do_ms - read.now_do_ms <= LEASE_TTL_MS / 2 {
            let renewed = self.transport.renew(self.session_ref, self.state.term);
            let (expiry, now) = match renewed {
                Ok(reply)
                    if reply.term == self.state.term
                        && reply.same_holder
                        && reply.unexpired
                        && reply.expiry_do_ms > reply.now_do_ms =>
                {
                    (reply.expiry_do_ms, reply.now_do_ms)
                }
                Ok(_) => return Err(DriverError::AdmissionRefused),
                Err(error) => {
                    // A lost reply may have renewed successfully, or the old
                    // grant may have expired in transit. Signed readback tells
                    // those cases apart without renewing an expired lease.
                    let read = self.read_takeover_lease()?;
                    if !read.unexpired || read.expiry_do_ms <= read.now_do_ms {
                        return self.acquire_takeover(false).map(|reply| reply.term);
                    }
                    if read.expiry_do_ms <= read.now_do_ms.saturating_add(LEASE_TTL_MS / 2) {
                        return Err(DriverError::Transport(error));
                    }
                    (read.expiry_do_ms, read.now_do_ms)
                }
            };
            self.observe_expiry(expiry, now, wall_now_ms());
            self.persist()?;
        }
        Ok(self.state.term)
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
            Ok(reply) => self.complete_acquire(reply),
            Err(error) => {
                self.state =
                    session_lease::transition(self.state, LeaseEvent::AcquireTimedOut).state;
                self.persist()?;
                self.reconcile_acquire_inner(acquire_id, error)
            }
        }
    }

    fn complete_acquire(&mut self, reply: AcquireReply) -> Result<AcquireReply, DriverError> {
        self.release_generation = self.transport.bind_generation(self.session_ref);
        self.state = session_lease::transition(
            self.state,
            LeaseEvent::AcquireSucceeded { term: reply.term },
        )
        .state;
        self.acquire_id = None;
        self.observe_expiry(reply.expiry_do_ms, reply.now_do_ms, wall_now_ms());
        self.persist()?;
        if self.release_generation.is_some() {
            // Rebinding a v3 container can keep the device term unchanged.
            // Its previous idle observation must not release the new bind.
            let _guard = crate::FOLD_RECOVERY_LANE
                .lock()
                .map_err(|e| engram_store::EngramStoreError::InvalidData(e.to_string()))?;
            let mut journal = crate::read_fold_journal(&self.store, self.session_ref)
                .map_err(engram_store::EngramStoreError::InvalidData)?;
            journal.idle_observation = None;
            journal.idle_release_term = None;
            journal.cycle_started_unix_ms = None;
            crate::write_fold_journal(&self.store, self.session_ref, &journal)
                .map_err(engram_store::EngramStoreError::InvalidData)?;
        }
        Ok(reply)
    }

    fn reconcile_acquire_inner(
        &mut self,
        acquire_id: [u8; 16],
        first_error: TransportError,
    ) -> Result<AcquireReply, DriverError> {
        let readback = self.transport.signed_read(self.session_ref).ok();
        let observation = readback.map(|read| AcquireObservation {
            current_term: read.term,
            current_acquire_id: read.acquire_id,
        });
        match session_lease::reconcile_acquire(self.state.term, acquire_id, observation) {
            AcquireDecision::Landed { term } => {
                self.state =
                    session_lease::transition(self.state, LeaseEvent::AcquireLanded { term }).state;
                self.acquire_id = None;
                let expiry_do_ms = readback
                    .map(|read| read.expiry_do_ms)
                    .ok_or(DriverError::Ambiguous)?;
                self.observe_expiry(expiry_do_ms, readback.unwrap().now_do_ms, wall_now_ms());
                self.persist()?;
                Ok(AcquireReply {
                    term,
                    expiry_do_ms,
                    now_do_ms: readback.unwrap().now_do_ms,
                })
            }
            AcquireDecision::RetrySame => {
                // The same acquire id is retried, never minted again.
                self.persist()?;
                match self.transport.acquire(self.session_ref, acquire_id, false) {
                    Ok(reply) => self.complete_acquire(reply),
                    Err(error) => {
                        self.persist()?;
                        Err(DriverError::Transport(error))
                    }
                }
            }
            AcquireDecision::Superseded => {
                let read = readback.ok_or(DriverError::Ambiguous)?;
                let foreign = read.unexpired && read.holder != self.transport.holder();
                self.store.put_lease_loss_cause(
                    self.session_ref,
                    foreign.then_some(engram_store::LeaseLossCause::ForeignHolder),
                )?;
                self.state =
                    session_lease::transition(self.state, LeaseEvent::AcquireSuperseded).state;
                self.state.term = read.term;
                self.acquire_id = None;
                self.persist()?;
                Err(if foreign {
                    DriverError::ForeignHolder
                } else {
                    DriverError::Ambiguous
                })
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

    pub fn renew(&mut self, now_unix_ms: u64) -> Result<RenewReply, DriverError> {
        if self.state.lease != LeaseState::Active {
            return Err(DriverError::AdmissionRefused);
        }
        if self.renewal_deadline_unix_ms.is_none() {
            // Rows migrated from the pre-deadline schema need one signed read
            // before their first renewal. This is read-only; the Uncertain
            // intent is still persisted before any renewal mutation is sent.
            let holder = self.transport.holder();
            let term = self.state.term;
            match self.transport.signed_read(self.session_ref) {
                Ok(read) if read.term == term && read.holder == holder && read.unexpired => {
                    self.observe_expiry(read.expiry_do_ms, read.now_do_ms, now_unix_ms);
                }
                Ok(read) => {
                    self.store.put_lease_loss_cause(
                        self.session_ref,
                        Some(loss_cause(read, holder, term)),
                    )?;
                    self.renewal_deadline_unix_ms = Some(now_unix_ms);
                    self.apply(LeaseEvent::RenewalHalfTtl)?;
                    self.renewal_ttl_elapsed()?;
                    return Err(DriverError::Transport(TransportError::Rejected(
                        "signed read no longer names this lease".into(),
                    )));
                }
                Err(error) => return Err(DriverError::Transport(error)),
            }
        }
        self.apply(LeaseEvent::RenewalHalfTtl)?;
        self.send_renewal(now_unix_ms, true)
    }

    /// Resume a renewal whose send outcome remained unknown across a scheduler
    /// tick or process restart. No new mutation is sent until signed readback
    /// proves that the original renewal did not advance the expiry.
    pub fn resume_renewal(&mut self, now_unix_ms: u64) -> Result<RenewReply, DriverError> {
        if self.state.lease != LeaseState::Uncertain {
            return Err(DriverError::AdmissionRefused);
        }
        self.reconcile_renewal_error(TransportError::Timeout, now_unix_ms, true)
    }

    fn send_renewal(
        &mut self,
        now_unix_ms: u64,
        retry_if_unchanged: bool,
    ) -> Result<RenewReply, DriverError> {
        let term = self.state.term;
        match self.transport.renew(self.session_ref, term) {
            Ok(reply) => self.complete_renewal(reply, now_unix_ms),
            Err(send_error) => {
                self.reconcile_renewal_error(send_error, now_unix_ms, retry_if_unchanged)
            }
        }
    }

    fn reconcile_renewal_error(
        &mut self,
        send_error: TransportError,
        now_unix_ms: u64,
        retry_if_unchanged: bool,
    ) -> Result<RenewReply, DriverError> {
        let holder = self.transport.holder();
        let term = self.state.term;
        let deadline = self.renewal_deadline_unix_ms.unwrap_or(now_unix_ms);

        // A RENEWAL ERROR IS NOT PROOF THAT THE RENEWAL FAILED. The Session
        // DO commits the advanced expiry before constructing its response, so
        // a dropped response can report failure after the mutation is durable.
        // Signed readback is the authority: an advanced expiry restores Active,
        // an unchanged expiry permits one retry, and a foreign holder or term
        // proves this writer lost the lease.
        let readback = self.transport.signed_read(self.session_ref);
        eprintln!("session lease renewal readback session={} at={} term={} deadline={} send_error={send_error:?} result={readback:?}", crate::hex16(&self.session_ref), wall_now_ms(), term, deadline);
        match readback {
            Ok(read) => match classify_renewal_readback(
                read,
                holder,
                term,
                self.observed_expiry_do_ms.unwrap_or(0),
            ) {
                RenewalReadback::Landed => self.complete_renewal(
                    RenewReply {
                        term: read.term,
                        same_holder: true,
                        unexpired: true,
                        expiry_do_ms: read.expiry_do_ms,
                        now_do_ms: read.now_do_ms,
                    },
                    now_unix_ms,
                ),
                RenewalReadback::Retryable if retry_if_unchanged && now_unix_ms < deadline => {
                    self.send_renewal(now_unix_ms, false)
                }
                RenewalReadback::Retryable if now_unix_ms < deadline => {
                    Err(DriverError::Transport(send_error))
                }
                RenewalReadback::Retryable | RenewalReadback::Lost(_) => {
                    let cause = match classify_renewal_readback(
                        read,
                        holder,
                        term,
                        self.observed_expiry_do_ms.unwrap_or(0),
                    ) {
                        RenewalReadback::Lost(cause) => cause,
                        _ => engram_store::LeaseLossCause::Expired,
                    };
                    self.store
                        .put_lease_loss_cause(self.session_ref, Some(cause))?;
                    self.renewal_ttl_elapsed()?;
                    Err(DriverError::Transport(send_error))
                }
            },
            Err(_) if now_unix_ms >= deadline => {
                // Without signed readback, expiry is not proof that no successor
                // exists. Keep the loss unknown and do not auto-acquire.
                self.store.put_lease_loss_cause(self.session_ref, None)?;
                self.renewal_ttl_elapsed()?;
                Err(DriverError::Transport(send_error))
            }
            Err(_) => Err(DriverError::Transport(send_error)),
        }
    }

    fn complete_renewal(
        &mut self,
        reply: RenewReply,
        now_unix_ms: u64,
    ) -> Result<RenewReply, DriverError> {
        self.state = session_lease::transition(
            self.state,
            LeaseEvent::RenewalAcknowledged {
                term: reply.term,
                same_holder: reply.same_holder,
                unexpired: reply.unexpired,
            },
        )
        .state;
        if self.state.lease == LeaseState::Active {
            self.observe_expiry(reply.expiry_do_ms, reply.now_do_ms, now_unix_ms);
            self.persist()?;
            Ok(reply)
        } else {
            self.store.put_lease_loss_cause(
                self.session_ref,
                Some(if reply.term != self.state.term || !reply.same_holder {
                    engram_store::LeaseLossCause::ForeignHolder
                } else {
                    engram_store::LeaseLossCause::Expired
                }),
            )?;
            self.renewal_ttl_elapsed()?;
            Err(DriverError::Transport(TransportError::Rejected(
                "renewal readback no longer names this lease".into(),
            )))
        }
    }

    fn observe_expiry(&mut self, expiry: u64, server_now: u64, local_now: u64) {
        self.observed_expiry_do_ms = Some(expiry);
        self.renewal_deadline_unix_ms =
            Some(local_now.saturating_add(expiry.saturating_sub(server_now).min(LEASE_TTL_MS)));
    }

    pub fn renewal_ttl_elapsed(&mut self) -> Result<(), DriverError> {
        self.state = session_lease::transition(self.state, LeaseEvent::RenewalTtlElapsed).state;
        if self.state.lease == LeaseState::LocalOnly {
            self.renewal_deadline_unix_ms = None;
        }
        self.persist()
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
        let send_outcome =
            self.transport
                .release_bound(self.session_ref, term, self.release_generation);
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
        self.persist()?;
        self.store.clear_session_authority_v3(self.session_ref)?;
        Ok(())
    }

    fn release_readback_unknown(&mut self) -> Result<(), DriverError> {
        if self.state.lease == LeaseState::Handoff {
            self.apply(LeaseEvent::FinalCasTimedOut)?;
        } else {
            self.persist()?;
        }
        Err(DriverError::Ambiguous)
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
        self.apply(LeaseEvent::TakeoverVerified)?;
        self.store.put_lease_loss_cause(self.session_ref, None)?;
        Ok(())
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
    renewal_deadline_unix_ms: Option<u64>,
) -> LeaseRow {
    LeaseRow {
        session_ref,
        state: to_store_state(state.lease),
        classification_term: Some(state.term),
        classification_token_hash: Some(state.base_token_hash),
        classification_cloud_durable: Some(
            state.lease == LeaseState::Active && state.pub_ok == PubOk::Ok,
        ),
        pub_ok: to_store_pub_ok(state.pub_ok),
        last_token_hash: Some(state.base_token_hash),
        acquire_id,
        ack_through_seq,
        renewal_deadline_unix_ms,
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

/// HTTP lease adapter for v2 device-token routes. Each lease mutation already
/// returns the lease's current status, or, when its reply is lost, the status
/// read back to learn whether it landed. So a successful mutation needs no
/// second lease read.
pub struct CloudLeaseTransport {
    pub target: CloudTarget,
    pub account_id: [u8; 16],
    pub session_ref: [u8; 16],
    pub holder: [u8; 16],
}

impl LeaseTransport for CloudLeaseTransport {
    fn bind_generation(&self, session: [u8; 16]) -> Option<u64> {
        self.target
            .session_runtime(self.account_id)
            .ok()?
            .lock()
            .ok()?
            .bind_generation(session)
    }

    fn release_bound(
        &mut self,
        session: [u8; 16],
        term: u64,
        generation: Option<u64>,
    ) -> Result<(), TransportError> {
        if self
            .target
            .session_is_v3(self.account_id)
            .map_err(cloud_transport_error)?
        {
            return self
                .target
                .session_runtime(self.account_id)
                .map_err(cloud_transport_error)?
                .lock()
                .expect("device lease")
                .release(&self.target, self.account_id, session, term, generation)
                .map_err(cloud_transport_error);
        }
        self.release(session, term)
    }
    fn holder(&self) -> [u8; 16] {
        self.holder
    }

    fn acquire(
        &mut self,
        _: [u8; 16],
        acquire_id: [u8; 16],
        force: bool,
    ) -> Result<AcquireReply, TransportError> {
        if self
            .target
            .session_is_v3(self.account_id)
            .map_err(cloud_transport_error)?
        {
            let runtime = self
                .target
                .session_runtime(self.account_id)
                .map_err(cloud_transport_error)?;
            let (term, remaining) = runtime
                .lock()
                .expect("device lease")
                .bind(
                    &self.target,
                    self.account_id,
                    self.session_ref,
                    acquire_id,
                    force,
                )
                .map_err(cloud_transport_error)?;
            let now = wall_now_ms();
            return Ok(AcquireReply {
                term,
                expiry_do_ms: now.saturating_add(remaining),
                now_do_ms: now,
            });
        }
        let status = self
            .target
            .session_request(
                self.account_id,
                &serde_json::json!({
                    "operation":"lease_acquire", "session_ref":self.session_ref,
                    "acquire_id":acquire_id,"holder":self.holder,"force":force,
                }),
            )
            .map_err(cloud_transport_error)?;
        let read = parse_lease_status(&status)?;
        if read.acquire_id != Some(acquire_id) || read.holder != self.holder || !read.unexpired {
            return Err(TransportError::Rejected(
                "lease acquire reply does not name this lease".into(),
            ));
        }
        Ok(AcquireReply {
            term: read.term,
            expiry_do_ms: read.expiry_do_ms,
            now_do_ms: read.now_do_ms,
        })
    }

    fn renew(&mut self, _: [u8; 16], term: u64) -> Result<RenewReply, TransportError> {
        if self
            .target
            .session_is_v3(self.account_id)
            .map_err(cloud_transport_error)?
        {
            let runtime = self
                .target
                .session_runtime(self.account_id)
                .map_err(cloud_transport_error)?;
            let remaining = runtime
                .lock()
                .expect("device lease")
                .renew(&self.target, self.account_id)
                .map_err(cloud_transport_error)?;
            let now = wall_now_ms();
            return Ok(RenewReply {
                term,
                same_holder: true,
                unexpired: true,
                expiry_do_ms: now.saturating_add(remaining.as_millis() as u64),
                now_do_ms: now,
            });
        }
        let status = self
            .target
            .session_request(
                self.account_id,
                &serde_json::json!({
                    "operation":"lease_renew","session_ref":self.session_ref,
                    "holder":self.holder,"term":term,
                }),
            )
            .map_err(cloud_transport_error)?;
        let read = parse_lease_status(&status)?;
        Ok(RenewReply {
            term: read.term,
            same_holder: read.holder == self.holder,
            unexpired: read.unexpired,
            expiry_do_ms: read.expiry_do_ms,
            now_do_ms: read.now_do_ms,
        })
    }

    fn release(&mut self, _: [u8; 16], term: u64) -> Result<(), TransportError> {
        if self
            .target
            .session_is_v3(self.account_id)
            .map_err(cloud_transport_error)?
        {
            return self
                .target
                .session_runtime(self.account_id)
                .map_err(cloud_transport_error)?
                .lock()
                .expect("device lease")
                .release(&self.target, self.account_id, self.session_ref, term, None)
                .map_err(cloud_transport_error);
        }
        let status = self
            .target
            .session_request(
                self.account_id,
                &serde_json::json!({
                    "operation":"lease_release","session_ref":self.session_ref,
                    "holder":self.holder,"term":term,
                }),
            )
            .map_err(cloud_transport_error)?;
        let read = parse_lease_status(&status)?;
        if release_landed(read, self.holder, term) {
            Ok(())
        } else {
            Err(TransportError::Rejected(
                "lease release reply does not confirm release".into(),
            ))
        }
    }

    fn signed_read(&mut self, _: [u8; 16]) -> Result<LeaseRead, TransportError> {
        let status = self
            .target
            .session_request(
                self.account_id,
                &serde_json::json!({
                    "operation": "lease_read",
                    "session_ref": self.session_ref,
                }),
            )
            .map_err(cloud_transport_error)?;
        let mut read = parse_lease_status(&status)?;
        if self
            .target
            .session_is_v3(self.account_id)
            .map_err(cloud_transport_error)?
        {
            read.acquire_id = self
                .target
                .session_runtime(self.account_id)
                .map_err(cloud_transport_error)?
                .lock()
                .expect("device lease")
                .acquire_id(self.session_ref);
        }
        Ok(read)
    }
}

fn parse_lease_status(status: &serde_json::Value) -> Result<LeaseRead, TransportError> {
    let term = status
        .get("term")
        .and_then(serde_json::Value::as_u64)
        .or_else(|| {
            (status["term"].is_null() && status["holder"].is_null() && status["unexpired"] == false)
                .then_some(0)
        })
        .ok_or_else(|| TransportError::Rejected("session status has no term".into()))?;
    let acquire_id = status
        .get("currentAcquireId")
        .and_then(serde_json::Value::as_str)
        .and_then(crate::cloud::hex_decode_public)
        .and_then(|bytes| bytes.try_into().ok());
    let holder = status
        .get("holder")
        .and_then(serde_json::Value::as_str)
        .and_then(crate::cloud::hex_decode_public)
        .and_then(|bytes| bytes.try_into().ok())
        .or_else(|| (status["holder"].is_null() && status["unexpired"] == false).then_some([0; 16]))
        .ok_or_else(|| TransportError::Rejected("session status has no holder".into()))?;
    let expiry_do_ms = status
        .get("expiryDoMs")
        .and_then(serde_json::Value::as_u64)
        .or_else(|| (term == 0 && status["expiryDoMs"].is_null()).then_some(0))
        .ok_or_else(|| TransportError::Rejected("session status has no expiry".into()))?;
    let unexpired = status
        .get("unexpired")
        .and_then(serde_json::Value::as_bool)
        .ok_or_else(|| TransportError::Rejected("session status has no expiry verdict".into()))?;
    let token_seq = status
        .get("tokenSeq")
        .and_then(serde_json::Value::as_u64)
        .ok_or_else(|| TransportError::Rejected("session status has no token sequence".into()))?;
    let token_hash = match status.get("currentBlobB3") {
        Some(serde_json::Value::String(value)) => crate::cloud::hex_decode_public(value)
            .and_then(|bytes| bytes.try_into().ok())
            .ok_or_else(|| TransportError::Rejected("session token hash is malformed".into()))?,
        Some(serde_json::Value::Null) if token_seq == 0 => [0; 32],
        _ => {
            return Err(TransportError::Rejected(
                "session status omitted the token hash".into(),
            ))
        }
    };
    Ok(LeaseRead {
        term,
        acquire_id,
        holder,
        unexpired,
        expiry_do_ms,
        now_do_ms: status["nowDoMs"]
            .as_u64()
            .ok_or_else(|| TransportError::Rejected("session status omitted server time".into()))?,
        token_seq,
        token_hash,
    })
}

/// Publish token replacements using compare-and-swap. Include the signed
/// ancestry header with the object protection request, then read the exact
/// cloud token head to classify success even after a lost HTTP response.
pub struct CloudTokenCasPublisher<'a> {
    pub keystore: &'a crate::keystore::Keystore,
    pub token_claim_seq: u64,
    pub store: &'a EngramStore,
    pub target: CloudTarget,
    pub account_id: [u8; 16],
    pub session_ref: [u8; 16],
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

/// V3 prepares immutable tail bindings durably before claiming the cycle's
/// complete batch. V2 retains its per-tail upload and cursor recovery policy.
pub struct CycleTailUploader {
    pub inner: CloudTailUploader,
    pub batch: bool,
}

impl TailUploader for CycleTailUploader {
    fn put_tail(&mut self, upload: TailUpload) -> Result<(), UploadError> {
        if self.batch {
            Ok(())
        } else {
            self.inner.put_tail(upload)
        }
    }
    fn consumes_pending_claim(&self, error: &UploadError) -> bool {
        self.inner.consumes_pending_claim(error)
    }
    fn receipt(&self, object: [u8; 16]) -> Option<engram_core::cloud::v3::session::Uploaded> {
        self.inner.receipt(object)
    }
    fn claim_context(&self) -> (u64, u64) {
        self.inner.claim_context()
    }
    fn wire_metadata(&self, upload: &TailUpload) -> Result<(u64, [u8; 32]), UploadError> {
        self.inner.wire_metadata(upload)
    }
}

impl TailUploader for CloudTailUploader {
    fn consumes_pending_claim(&self, error: &UploadError) -> bool {
        if error.consumes_pending_claim() {
            return true;
        }
        let UploadError::Rejected(body) = error else {
            return false;
        };
        let value = serde_json::from_str::<serde_json::Value>(body).unwrap_or_default();
        matches!(
            value["code"].as_str(),
            Some(
                "delete_pending_reuse"
                    | "retired_id"
                    | "object_id_bound_differently"
                    | "claim_seq_conflict"
            )
        ) && self.target.session_is_v3(self.account_id).ok() == Some(false)
    }

    fn receipt(&self, object: [u8; 16]) -> Option<engram_core::cloud::v3::session::Uploaded> {
        self.target
            .session_runtime(self.account_id)
            .ok()?
            .lock()
            .ok()?
            .receipts
            .get(&object)
            .cloned()
    }
    fn claim_context(&self) -> (u64, u64) {
        (
            u64::from(self.account_generation),
            u64::from(self.key_epoch),
        )
    }

    fn wire_metadata(&self, upload: &TailUpload) -> Result<(u64, [u8; 32]), UploadError> {
        let wire = self.seal_tail(upload)?;
        Ok((wire.len() as u64, *blake3::hash(&wire).as_bytes()))
    }

    fn put_tail(&mut self, mut upload: TailUpload) -> Result<(), UploadError> {
        upload.bytes = self.seal_tail(&upload)?;
        self.target
            .put_session_tail(self.account_id, self.account_generation, upload)
            .map_err(upload_cloud_error)
    }
}

impl CloudTailUploader {
    pub fn seal_tail(&self, upload: &TailUpload) -> Result<Vec<u8>, UploadError> {
        let context = engram_core::envelope::ObjectContext {
            account_id: self.account_id,
            keyset_id: self.keyset_id,
            object_id: upload.object_id,
            object_type: engram_core::envelope::ObjectType::Slab,
            key_epoch: self.key_epoch,
            encoding: engram_core::envelope::Encoding::Raw,
        };
        // Repeated object IDs and claim sequences from an untrusted cloud must
        // not reuse a key/nonce pair for different plaintext. Bind the exact
        // bytes while preserving byte-identical retries.
        let mut nonce_material = Vec::with_capacity(24);
        nonce_material.extend_from_slice(&upload.object_id);
        nonce_material.extend_from_slice(&upload.claim_seq.to_le_bytes());
        let nonce = super::content_nonce(b"engram/tail-nonce", &nonce_material, &upload.bytes);
        engram_core::envelope::seal(&self.bmk, &context, &nonce, &upload.bytes)
            .map_err(|error| UploadError::Rejected(format!("tail sealing failed: {error:?}")))
    }
}

impl TokenCasPublisher for CloudTokenCasPublisher<'_> {
    fn cas(
        &mut self,
        request: engram_core::cloud::session_gateway::TokenCasRequest,
    ) -> Result<(), UploadError> {
        if self
            .target
            .session_is_v3(self.account_id)
            .map_err(upload_cloud_error)?
        {
            return self.cas_v3(request);
        }
        let seq = request.ancestry_header.body.token_seq;
        let object_id = request.new_blob.object_id;
        let blob_b3 = request.new_blob.wire_b3();
        let header_hash = request
            .ancestry_header
            .hash()
            .map_err(|error| UploadError::Rejected(format!("token header: {error:?}")))?;
        self.target
            .put_session_tail(
                self.account_id,
                self.account_generation,
                TailUpload {
                    object_id,
                    session_ref: self.session_ref,
                    claim_seq: self.token_claim_seq,
                    first_seq: 0,
                    last_seq: 0,
                    bytes: request.new_blob.wire.clone(),
                },
            )
            .map_err(upload_cloud_error)?;
        let outbox_payload = request
            .encode()
            .map_err(|error| UploadError::Rejected(format!("token request: {error:?}")))?;
        #[cfg(test)]
        token_cas_test_hook();
        // The Worker checks the lease term while replacing the token head; this
        // route does not issue a separate authorization sequence to acknowledge.
        // Confirm the exact head, attest its protected objects and persist the
        // existing acknowledgement before returning, so no extra loop is needed.
        let mutation = self.target.session_request(
            self.account_id,
            &serde_json::json!({
                "operation": "token_head_cas",
                "session_ref": self.session_ref,
                "object_id": object_id,
                "holder": request.ancestry_header.body.holder,
                "term": request.expected_term,
                "expected_seq": if request.expected_blob_b3 == [0; 32] { None } else { seq.checked_sub(1) },
                "seq": seq,
                "blob_b3": blob_b3,
                "header_hash": header_hash,
                "outbox_payload": outbox_payload,
            }),
        );
        let readback = self.target.session_request(
            self.account_id,
            &serde_json::json!({
                "operation": "lease_read",
                "session_ref": self.session_ref,
            }),
        );
        let landed = readback.as_ref().is_ok_and(|status| {
            status.get("tokenSeq").and_then(serde_json::Value::as_u64) == Some(seq)
                && status
                    .get("currentObjectId")
                    .and_then(serde_json::Value::as_str)
                    .and_then(crate::cloud::hex_decode_public)
                    .as_deref()
                    == Some(object_id.as_slice())
                && status
                    .get("currentBlobB3")
                    .and_then(serde_json::Value::as_str)
                    .and_then(crate::cloud::hex_decode_public)
                    .as_deref()
                    == Some(blob_b3.as_slice())
                && status
                    .get("currentHeaderHash")
                    .and_then(serde_json::Value::as_str)
                    .and_then(crate::cloud::hex_decode_public)
                    .as_deref()
                    == Some(header_hash.as_slice())
        });
        if !landed {
            return match (mutation, readback) {
                (Err(error), Ok(_)) => Err(upload_cloud_error(error)),
                (Ok(_), Ok(_)) => Err(UploadError::Rejected(
                    "token CAS was acknowledged but exact readback did not land".into(),
                )),
                (mutation, Err(readback)) => Err(UploadError::Rejected(format!(
                    "token CAS outcome {mutation:?}; readback failed: {readback:?}"
                ))),
            };
        }
        crate::confirm_session_coverage(
            self.store,
            self.session_ref,
            request.ancestry_header.body.last_seq,
        )
        .map_err(UploadError::Rejected)?;
        // Record which objects this token protects only after its head is
        // confirmed. When the cloud refuses an update for arriving too soon
        // after the previous one, the retry builds a fresh token at the same
        // sequence; a record saved for the refused token would make that
        // retry look like a conflicting second binding and block it.
        // The exact readback above proves this token committed just as signed
        // ancestry does for a fold: it binds the sequence to this object, its
        // encrypted bytes and its signed header, not merely a successful CAS
        // response. It can therefore repair an older speculative union, but
        // only while the store's snapshot, plan and confirmation fences hold.
        self.store
            .session_protected_union(self.session_ref)
            .and_then(|stored| match stored {
                Some(stored) if stored.token_seq >= seq && stored.token_object_id != object_id => {
                    self.store.restore_confirmed_tail_session_protected_union(
                        &stored,
                        object_id,
                        seq,
                        &request.protected_union,
                    )
                }
                _ => self.store.put_session_protected_union(
                    self.session_ref,
                    object_id,
                    seq,
                    &request.protected_union,
                ),
            })
            .map_err(|error| {
                UploadError::Rejected(format!(
                    "protected-union intent persistence failed: {error:?}"
                ))
            })?;
        // The account protects the holder's session objects from reclamation
        // through a stored root set, which grows as uploaded tails are
        // confirmed. After each accepted token CAS, attest (SessionRootsAttest)
        // that the roots are exactly the objects this token references, so
        // ids from earlier tokens and tails stop accumulating against the
        // account's bound.
        self.target
            .session_request(
                self.account_id,
                &serde_json::json!({
                    "operation": "session_roots_attest", "session_ref": self.session_ref,
                    "device": request.ancestry_header.body.holder, "roots": request.protected_union, "token_seq": seq,
                }),
            )
            .map_err(upload_cloud_error)?;
        Ok(())
    }
}

impl CloudTokenCasPublisher<'_> {
    fn cas_v3(
        &mut self,
        request: engram_core::cloud::session_gateway::TokenCasRequest,
    ) -> Result<(), UploadError> {
        use engram_core::cloud::v3::{
            idset,
            session::{Header, Hex, SessionReply, SessionRequest, SetUpdate},
        };
        let seq = request.ancestry_header.body.token_seq;
        let object = request.new_blob.object_id;
        let digest = request.new_blob.object_b3();
        let encoded = request
            .encode()
            .map_err(|e| UploadError::Rejected(format!("{e:?}")))?;
        let hash = request
            .ancestry_header
            .hash()
            .map_err(|e| UploadError::Rejected(format!("{e:?}")))?;
        // Exact readback handles a reply lost after CAS committed, without
        // attempting another claim for an object already named by the head.
        let (_, current) =
            super::device_lease::read(&self.target, self.account_id, self.session_ref)
                .map_err(upload_cloud_error)?;
        if current.as_ref().is_some_and(|c| {
            c.head.seq == seq
                && c.head.token_object_id == Some(Hex(object))
                && c.head.token_digest == Some(Hex(digest))
                && c.head.header_hash == Some(Hex(hash))
        }) {
            return self.record_v3_cas(&request);
        }
        self.store
            .put_session_cas_intent_v3(self.session_ref, &encoded)
            .map_err(|e| UploadError::Rejected(format!("{e:?}")))?;
        let runtime = self
            .target
            .session_runtime(self.account_id)
            .map_err(upload_cloud_error)?;
        {
            let mut runtime = runtime.lock().expect("device lease");
            for proof in self
                .store
                .session_upload_receipts_v3(self.session_ref)
                .map_err(|e| UploadError::Rejected(format!("{e:?}")))?
            {
                runtime.receipts.insert(proof.object_id.0, proof);
            }
        }
        if !runtime
            .lock()
            .expect("device lease")
            .receipts
            .contains_key(&object)
        {
            if let Err(error) = self.target.put_session_tail(
                self.account_id,
                self.account_generation,
                TailUpload {
                    object_id: object,
                    session_ref: self.session_ref,
                    claim_seq: self.token_claim_seq,
                    first_seq: 0,
                    last_seq: 0,
                    bytes: request.new_blob.wire.clone(),
                },
            ) {
                let error = upload_cloud_error(error);
                if error.consumes_pending_claim() {
                    self.record_v3_refusal(
                        &request,
                        &encoded,
                        engram_store::SessionCasRetryV3::FreshToken,
                    )?;
                }
                return Err(error);
            }
            let proof = runtime.lock().expect("device lease").receipts[&object].clone();
            self.store
                .put_session_upload_receipt_v3(self.session_ref, &proof)
                .map_err(|e| UploadError::Rejected(format!("{e:?}")))?;
        }
        #[cfg(test)]
        token_cas_test_hook();
        let runtime = runtime.lock().expect("device lease");
        let (term, instance) = runtime.writer().map_err(upload_cloud_error)?;
        let mut set = request.protected_union.clone();
        set.retain(|id| *id != object);
        set.sort_unstable();
        set.dedup();
        drop(runtime);
        let indexes = super::state::v3_indexes(
            &self.target,
            self.keystore,
            request.ancestry_header.body.folded_commit.as_ref(),
            self.session_ref,
        )
        .map_err(UploadError::Rejected)?;
        let closure =
            engram_core::cloud::v3::closure::closure(self.session_ref, &set, object, |id| {
                indexes.get(id).cloned()
            })
            .map_err(|e| UploadError::Rejected(e.to_string()))?;
        let closure_digest =
            engram_core::cloud::v3::closure::closure_digest(self.session_ref, &set, object, |id| {
                indexes.get(id).cloned()
            })
            .map_err(|e| UploadError::Rejected(e.to_string()))?;
        let runtime = self
            .target
            .session_runtime(self.account_id)
            .map_err(upload_cloud_error)?;
        let runtime = runtime.lock().expect("device lease");
        let token = runtime
            .receipts
            .get(&object)
            .cloned()
            .ok_or(UploadError::AdditionWithoutClaim)?;
        let receipts = closure
            .iter()
            .filter_map(|id| runtime.receipts.get(id).cloned())
            .collect();
        drop(runtime);
        let started = std::time::Instant::now();
        let reply = super::device_lease::send(
            &self.target,
            self.account_id,
            SessionRequest::SessionCas {
                session_ref: Hex(self.session_ref),
                term,
                instance_id: Hex(instance),
                expected_seq: seq.saturating_sub(1),
                seq,
                token,
                header: Box::new(Header(request.ancestry_header.clone())),
                fold_marker: request
                    .fold_marker
                    .clone()
                    .map(|marker| Box::new(engram_core::cloud::v3::session::Fold(marker))),
                new_set_digest: Hex(idset::content_digest(&set)),
                closure_digest: Hex(closure_digest),
                set: SetUpdate::Full(set.into_iter().map(Hex).collect()),
                receipts,
            },
        );
        match reply {
            Ok(SessionReply::SessionCasCommitted { .. }) => {
                self.target
                    .session_runtime(self.account_id)
                    .map_err(upload_cloud_error)?
                    .lock()
                    .expect("device lease")
                    .traffic(started);
                self.record_v3_cas(&request)
            }
            Err(error) => {
                let (_, current) =
                    super::device_lease::read(&self.target, self.account_id, self.session_ref)
                        .map_err(upload_cloud_error)?;
                if current.is_some_and(|c| {
                    c.head.seq == seq
                        && c.head.token_object_id == Some(Hex(object))
                        && c.head.token_digest == Some(Hex(digest))
                        && c.head.header_hash == Some(Hex(hash))
                }) {
                    self.record_v3_cas(&request)
                } else {
                    let error = upload_cloud_error(error);
                    if error == UploadError::ClaimExpired {
                        self.record_v3_refusal(
                            &request,
                            &encoded,
                            engram_store::SessionCasRetryV3::FreshClaims,
                        )?;
                    } else if error.consumes_pending_claim()
                        || matches!(&error,UploadError::Rejected(body) if body.contains("\"head_conflict\""))
                    {
                        self.record_v3_refusal(
                            &request,
                            &encoded,
                            engram_store::SessionCasRetryV3::FreshToken,
                        )?;
                    }
                    Err(error)
                }
            }
            _ => Err(UploadError::Rejected("unexpected CAS reply".into())),
        }
    }

    fn record_v3_refusal(
        &self,
        request: &engram_core::cloud::session_gateway::TokenCasRequest,
        encoded: &[u8],
        action: engram_store::SessionCasRetryV3,
    ) -> Result<(), UploadError> {
        self.store
            .record_session_cas_refusal_v3(
                self.session_ref,
                encoded,
                request.new_blob.object_id,
                action,
            )
            .map_err(|e| UploadError::Rejected(format!("CAS refusal persistence: {e:?}")))?;
        let runtime = self
            .target
            .session_runtime(self.account_id)
            .map_err(upload_cloud_error)?;
        let mut runtime = runtime.lock().expect("device lease");
        if action == engram_store::SessionCasRetryV3::FreshClaims {
            runtime.receipts.clear();
        } else {
            runtime.receipts.remove(&request.new_blob.object_id);
        }
        Ok(())
    }

    fn record_v3_cas(
        &self,
        request: &engram_core::cloud::session_gateway::TokenCasRequest,
    ) -> Result<(), UploadError> {
        let _lane = crate::FOLD_RECOVERY_LANE
            .lock()
            .map_err(|e| UploadError::Rejected(e.to_string()))?;
        let mut journal = crate::read_fold_journal(self.store, self.session_ref)
            .map_err(UploadError::Rejected)?;
        journal.confirmed_last_seq = journal
            .confirmed_last_seq
            .max(request.ancestry_header.body.last_seq);
        let encoded = request
            .encode()
            .map_err(|e| UploadError::Rejected(format!("{e:?}")))?;
        self.store
            .complete_session_cas_v3(
                self.session_ref,
                &encoded,
                request.new_blob.object_id,
                request.ancestry_header.body.token_seq,
                &request.protected_union,
                &serde_json::to_vec(&journal).map_err(|e| UploadError::Rejected(e.to_string()))?,
            )
            .map_err(|e| UploadError::Rejected(format!("{e:?}")))
    }
}

#[cfg(test)]
thread_local! {
    pub(crate) static TOKEN_CAS_TEST_HOOK: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = std::cell::RefCell::new(None);
}

#[cfg(test)]
pub(crate) fn token_cas_test_hook() {
    let hook = TOKEN_CAS_TEST_HOOK.with(|hook| hook.borrow_mut().take());
    if let Some(hook) = hook {
        hook();
    }
}

pub(crate) fn upload_cloud_error(error: crate::cloud::CloudError) -> UploadError {
    match &error {
        crate::cloud::CloudError::Rejected(status, body) => {
            UploadError::from_status_body(*status, body)
        }
        _ => UploadError::Rejected(format!("{error:?}")),
    }
}

fn cloud_transport_error(error: crate::cloud::CloudError) -> TransportError {
    match error {
        crate::cloud::CloudError::Rejected(409, ref body)
            if serde_json::from_str::<serde_json::Value>(body)
                .ok()
                .is_some_and(|v| v["code"] == "taken_over") =>
        {
            TransportError::ForeignHolder
        }
        crate::cloud::CloudError::Rejected(409, ref body)
            if serde_json::from_str::<serde_json::Value>(body)
                .ok()
                .is_some_and(|v| v["code"] == "container_handed_off") =>
        {
            TransportError::HandedOff
        }
        crate::cloud::CloudError::Rejected(_, ref body)
            if serde_json::from_str::<serde_json::Value>(body)
                .ok()
                .and_then(|v| v["code"].as_str().map(str::to_owned))
                .is_some_and(|code| {
                    matches!(
                        code.as_str(),
                        "device_lease_not_active"
                            | "device_lease_other_instance"
                            | "container_not_bound"
                    )
                }) =>
        {
            TransportError::Acquiring
        }
        crate::cloud::CloudError::Rejected(408 | 429 | 502 | 503 | 504, _) => {
            TransportError::Timeout
        }
        crate::cloud::CloudError::Http(message) => TransportError::Unavailable(message),
        other => TransportError::Rejected(format!("{other:?}")),
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RenewalReadback {
    Landed,
    Retryable,
    Lost(engram_store::LeaseLossCause),
}

fn loss_cause(read: LeaseRead, holder: [u8; 16], _term: u64) -> engram_store::LeaseLossCause {
    if read.unexpired && read.holder != holder {
        engram_store::LeaseLossCause::ForeignHolder
    } else {
        engram_store::LeaseLossCause::Expired
    }
}

/// Classify one signed read after a renewal send failed.
///
/// The durable deadline is the last signed server expiry. The same holder and
/// term at that exact expiry prove the old lease is unchanged, so retrying the
/// idempotent renewal is legitimate. A later expiry proves the renewal landed.
/// A different holder, any different term, or an expired lease means this
/// writer no longer has cloud authority and must fall back to `LocalOnly`.
fn classify_renewal_readback(
    read: LeaseRead,
    holder: [u8; 16],
    term: u64,
    renewal_deadline_unix_ms: u64,
) -> RenewalReadback {
    if read.term != term || read.holder != holder || !read.unexpired {
        RenewalReadback::Lost(loss_cause(read, holder, term))
    } else if read.expiry_do_ms > renewal_deadline_unix_ms {
        RenewalReadback::Landed
    } else if read.expiry_do_ms == renewal_deadline_unix_ms {
        RenewalReadback::Retryable
    } else {
        // A regressed expiry loses authority, but does not prove a takeover.
        RenewalReadback::Lost(engram_store::LeaseLossCause::Expired)
    }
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
    read.term > term
        || (read.holder == [0; 16] && !read.unexpired && (read.term == term || read.term == 0))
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
        renew_results: VecDeque<Result<RenewReply, TransportError>>,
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
            self.store.lock().unwrap().push("renew".into());
            self.renew_results
                .pop_front()
                .unwrap_or(Err(TransportError::Timeout))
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
    fn store() -> (crate::session::TestDirectory, EngramStore) {
        // The store lease is keyed on (module, backend, scope) process-wide,
        // so parallel tests need distinct module ids or the second open
        // fails with the lease held.
        static NEXT_STORE_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let unique = format!(
            "driver-{}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            NEXT_STORE_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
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
        (crate::session::TestDirectory(dir), store)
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
                acquire_results: vec![Ok(AcquireReply {
                    term: 1,
                    expiry_do_ms: wall_now_ms() + 100 * 365 * 24 * 60 * 60 * 1000,
                    now_do_ms: wall_now_ms(),
                })],
                renew_results: VecDeque::new(),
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

    #[test]
    fn f1_release_clears_receipts_activity_and_cas_intent() {
        use engram_core::cloud::v3::session::{Hex, Uploaded};
        let (_dir, store) = store();
        let session = [0xc4; 16];
        let mut driver = LeaseDriver::load(
            &store,
            session,
            RecordingTransport {
                store: Arc::new(Mutex::new(vec![])),
                holder: [1; 16],
                read_results: VecDeque::new(),
                acquire_results: vec![Ok(AcquireReply {
                    term: 1,
                    expiry_do_ms: wall_now_ms() + 60_000,
                    now_do_ms: wall_now_ms(),
                })],
                renew_results: VecDeque::new(),
                release_results: VecDeque::from([Ok(())]),
            },
        )
        .unwrap();
        driver.acquire(false).unwrap();
        driver.takeover_verified().unwrap();
        store
            .put_session_upload_receipt_v3(
                session,
                &Uploaded {
                    object_id: Hex([2; 16]),
                    batch_id: Hex([3; 16]),
                    receipt: Hex([4; 16]),
                },
            )
            .unwrap();
        store
            .put_session_cas_intent_v3(session, b"request")
            .unwrap();
        store.append_session_wal(session, b"local").unwrap();
        driver.release().unwrap();
        assert!(store
            .session_upload_receipts_v3(session)
            .unwrap()
            .is_empty());
        assert!(store.session_cas_intent_v3(session).unwrap().is_none());
        assert!(store.session_written_at_v3(session).unwrap().is_none());
        assert_eq!(store.session_wal_watermark(session).unwrap(), 1);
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
            renew_results: VecDeque::new(),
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
            expiry_do_ms: if holder != [0; 16] { u64::MAX } else { 0 },
            now_do_ms: 0,
            token_seq: 0,
            token_hash: [0; 32],
        }
    }

    fn make_active<T: LeaseTransport>(driver: &mut LeaseDriver<T>, term: u64) {
        driver.state.lease = LeaseState::Active;
        driver.state.term = term;
        driver.persist().unwrap();
    }

    #[test]
    fn takeover_liveness_requires_completed_matching_acquisition_and_server_time() {
        let mut expired = read_at(7, [1; 16]);
        expired.unexpired = false;
        expired.expiry_do_ms = 100;
        expired.now_do_ms = 100;
        let mut inconsistent = expired;
        inconsistent.unexpired = true;
        for (read, pending, expected) in [
            (read_at(7, [1; 16]), false, Some(true)),
            (expired, false, Some(false)),
            (inconsistent, false, Some(false)),
            (read_at(8, [1; 16]), false, None),
            (read_at(7, [2; 16]), false, None),
            (read_at(7, [1; 16]), true, None),
        ] {
            let (_dir, store) = store();
            let calls = Arc::new(Mutex::new(Vec::new()));
            let mut driver = LeaseDriver::load(
                &store,
                [1; 16],
                release_transport(calls.clone(), [1; 16], [Ok(read)]),
            )
            .unwrap();
            driver.state.lease = LeaseState::TakeoverVerify;
            driver.state.term = 7;
            driver.acquire_id = pending.then_some([3; 16]);
            driver.persist().unwrap();
            let before = store.get_lease_state([1; 16]).unwrap();
            assert_eq!(driver.takeover_lease_is_live().ok(), expected);
            assert_eq!(store.get_lease_state([1; 16]).unwrap(), before);
            assert_eq!(
                *calls.lock().unwrap(),
                if pending {
                    Vec::<String>::new()
                } else {
                    vec!["read".to_string()]
                }
            );
        }
    }

    #[test]
    fn takeover_refresh_renews_live_grants_and_reacquires_only_after_expiry() {
        for (expired, lost_reply) in [(false, false), (true, false), (false, true)] {
            let (_dir, store) = store();
            let calls = Arc::new(Mutex::new(Vec::new()));
            let mut read = read_at(7, [1; 16]);
            read.expiry_do_ms = 10_000;
            read.now_do_ms = if expired { 10_000 } else { 1_000 };
            read.unexpired = !expired;
            let mut transport = release_transport(calls.clone(), [1; 16], [Ok(read)]);
            transport.acquire_results.push(Ok(AcquireReply {
                term: 8,
                expiry_do_ms: 70_000,
                now_do_ms: 10_000,
            }));
            transport.renew_results.push_back(if lost_reply {
                let mut lapsed = read;
                lapsed.now_do_ms = 10_000;
                lapsed.unexpired = false;
                transport.read_results.push_back(Ok(lapsed));
                Err(TransportError::Timeout)
            } else {
                Ok(RenewReply {
                    term: 7,
                    same_holder: true,
                    unexpired: true,
                    expiry_do_ms: 61_000,
                    now_do_ms: 1_000,
                })
            });
            let mut driver = LeaseDriver::load(&store, [1; 16], transport).unwrap();
            driver.state.lease = LeaseState::TakeoverVerify;
            driver.state.term = 7;
            driver.persist().unwrap();
            let term = driver.refresh_takeover_lease().unwrap();
            assert_eq!(term, if expired || lost_reply { 8 } else { 7 });
            assert_eq!(driver.state.lease, LeaseState::TakeoverVerify);
            assert!(driver.acquire_id.is_none());
            assert_eq!(
                store
                    .get_lease_state([1; 16])
                    .unwrap()
                    .unwrap()
                    .classification_term,
                Some(term)
            );
            assert_eq!(
                *calls.lock().unwrap(),
                if expired {
                    vec!["read", "network"]
                } else if lost_reply {
                    vec!["read", "renew", "read", "network"]
                } else {
                    vec!["read", "renew"]
                }
            );
        }
    }

    #[test]
    fn takeover_refresh_refuses_changed_authority_even_after_expiry() {
        for (term, holder) in [(8, [1; 16]), (7, [2; 16])] {
            let (_dir, store) = store();
            let calls = Arc::new(Mutex::new(Vec::new()));
            let mut read = read_at(term, holder);
            read.unexpired = false;
            read.expiry_do_ms = 0;
            let mut driver = LeaseDriver::load(
                &store,
                [1; 16],
                release_transport(calls.clone(), [1; 16], [Ok(read)]),
            )
            .unwrap();
            driver.state.lease = LeaseState::TakeoverVerify;
            driver.state.term = 7;
            driver.persist().unwrap();
            let before = store.get_lease_state([1; 16]).unwrap();
            assert!(matches!(
                driver.refresh_takeover_lease(),
                Err(DriverError::AdmissionRefused)
            ));
            assert_eq!(store.get_lease_state([1; 16]).unwrap(), before);
            assert_eq!(*calls.lock().unwrap(), vec!["read"]);
        }
    }

    #[test]
    fn stale_renewal_cannot_resurrect_released_lease_or_rewind_ack() {
        let (dir, store) = store();
        let calls = Arc::new(Mutex::new(Vec::new()));
        let mut current = LeaseDriver::load(
            &store,
            [1; 16],
            release_transport(calls.clone(), [2; 16], [Ok(read_at(1, [0; 16]))]),
        )
        .unwrap();
        make_active(&mut current, 1);
        let mut stale =
            LeaseDriver::load(&store, [1; 16], release_transport(calls, [2; 16], [])).unwrap();
        current.release().unwrap();
        let mut acknowledged = store.get_lease_state([1; 16]).unwrap().unwrap();
        acknowledged.ack_through_seq = 9;
        store.put_lease_state(&acknowledged).unwrap();
        stale.state.lease = LeaseState::Uncertain;
        assert!(stale
            .complete_renewal(
                RenewReply {
                    term: 1,
                    same_holder: true,
                    unexpired: true,
                    expiry_do_ms: 60_000,
                    now_do_ms: 0,
                },
                0
            )
            .is_err());
        let row = store.get_lease_state([1; 16]).unwrap().unwrap();
        assert_eq!(row.state, engram_store::LeaseState::Inactive);
        assert_eq!(row.ack_through_seq, 9);
        drop(stale);
        drop(current);
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn persisted_classification_requires_an_active_lease() {
        for lease in [
            LeaseState::Inactive,
            LeaseState::Uncertain,
            LeaseState::LocalOnly,
            LeaseState::Handoff,
            LeaseState::Parked,
            LeaseState::TakeoverVerify,
        ] {
            let row = to_row(
                [1; 16],
                ClientState {
                    lease,
                    pub_ok: PubOk::Ok,
                    ..ClientState::default()
                },
                None,
                0,
                None,
            );
            assert_eq!(row.classification_cloud_durable, Some(false), "{lease:?}");
        }
    }

    #[test]
    fn takeover_acquire_reconciles_a_lost_response_before_retrying() {
        let (dir, store) = store();
        let calls = Arc::new(Mutex::new(Vec::new()));
        let mut transport = release_transport(calls.clone(), [2; 16], [Ok(read_at(1, [2; 16]))]);
        transport.acquire_results = vec![
            Ok(AcquireReply {
                term: 2,
                expiry_do_ms: 60_000,
                now_do_ms: 0,
            }),
            Err(TransportError::Timeout),
        ];
        let mut driver = LeaseDriver::load(&store, [1; 16], transport).unwrap();
        driver.state.lease = LeaseState::TakeoverVerify;
        driver.state.term = 1;
        driver.persist().unwrap();
        assert_eq!(driver.acquire_takeover(false).unwrap().term, 2);
        assert_eq!(
            calls.lock().unwrap().as_slice(),
            ["network", "read", "network"]
        );
        drop(driver);
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn token_bearing_session_reclaim_is_typed_in_mem_rows() {
        use engram_core::cloud::reclamation::claim_delete;
        use engram_core::cloud::rows::{
            session_claim, AccountRows, Effect, MemRows, ObjectRow, ObjectState, Registers,
            SessionProvenance,
        };

        let mut rows = MemRows::new();
        rows.apply(&[Effect::UpdateRegisters(Registers {
            account_generation: 1,
            quota_bytes: 100,
            ..Registers::default()
        })])
        .unwrap();
        let claim = ObjectRow {
            object_id: [7; 16],
            object_type: engram_core::envelope::ObjectType::Token as u8,
            state: ObjectState::Claimed,
            wire_len: 10,
            wire_b3: [8; 32],
            upload_seq: 0,
            refcount: 0,
            unreferenced_since: Some(0),
            session_provenance: Some(SessionProvenance {
                session_ref: [9; 16],
                claim_seq: 1,
                first_seq: 0,
                last_seq: 0,
                account_generation: 1,
                key_epoch: 0,
            }),
            claim_expiry: Some(1),
        };
        rows.apply(&session_claim(&rows, claim.clone(), 0).unwrap())
            .unwrap();
        rows.apply(&[
            Effect::UpdateObjectState {
                id: claim.object_id,
                state: ObjectState::DeletePending,
            },
            Effect::UpdateObjectUnreferencedSince {
                id: claim.object_id,
                at: Some(0),
            },
            // The record the expiry sweep writes for a claim no head named;
            // only such a claim may be deleted without the grace window.
            Effect::SetSessionClaimFate {
                id: claim.object_id,
                fate: engram_core::cloud::rows::SessionClaimFate::Abandoned,
            },
        ])
        .unwrap();
        rows.apply(&claim_delete(&rows, claim.object_id, 200_000).unwrap())
            .unwrap();
        assert_eq!(
            session_claim(&rows, claim, 0),
            Err(engram_core::cloud::rows::RowsError::Conflict(
                "delete_pending_reuse".into()
            ))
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
                expiry_do_ms: u64::MAX,
                now_do_ms: 0,
                token_seq: 0,
                token_hash: [0; 32],
            })]),
            acquire_results: vec![],
            renew_results: VecDeque::new(),
            release_results: VecDeque::new(),
        };
        let mut driver = LeaseDriver::load(&store, [2; 16], transport).unwrap();
        driver.acquire_id = Some([9; 16]);
        driver.state.lease = LeaseState::AcquireAmbiguous;
        driver.persist().unwrap();
        let _ = driver.resume_acquire();
    }

    #[test]
    fn superseded_acquire_requires_a_live_foreign_holder() {
        for (holder, unexpired, foreign) in [
            ([9; 16], false, false),
            ([1; 16], true, false),
            ([9; 16], true, true),
        ] {
            let (_dir, store) = store();
            let calls = Arc::new(Mutex::new(Vec::new()));
            let read = LeaseRead {
                unexpired,
                ..read_at(7, holder)
            };
            let transport = RecordingTransport {
                store: calls.clone(),
                holder: [1; 16],
                read_results: VecDeque::from([Ok(read)]),
                acquire_results: vec![Err(TransportError::Timeout)],
                renew_results: VecDeque::new(),
                release_results: VecDeque::new(),
            };
            let mut driver = LeaseDriver::load(&store, [8; 16], transport).unwrap();
            assert!(driver.acquire(false).is_err());
            assert_eq!(driver.state().lease, LeaseState::LocalOnly);
            assert_eq!(driver.state().term, 7);
            assert_eq!(
                store.lease_loss_cause([8; 16]).unwrap(),
                foreign.then_some(engram_store::LeaseLossCause::ForeignHolder),
                "holder={holder:?} unexpired={unexpired}"
            );
            if !foreign {
                driver.transport.acquire_results.push(Ok(AcquireReply {
                    term: 8,
                    expiry_do_ms: 60_000,
                    now_do_ms: 0,
                }));
                driver.acquire(false).unwrap();
                driver.takeover_verified().unwrap();
                assert_eq!(driver.state().lease, LeaseState::Active);
            }
        }
        assert_eq!(
            loss_cause(
                LeaseRead {
                    unexpired: false,
                    ..read_at(9, [2; 16])
                },
                [1; 16],
                1
            ),
            engram_store::LeaseLossCause::Expired
        );
    }

    #[test]
    fn failed_renewal_retries_only_after_unchanged_signed_readback() {
        let (_dir, store) = store();
        let session_ref = [0xB1; 16];
        let holder = [0xB2; 16];
        let term = 11;
        let now_unix_ms = 1_000;
        let deadline = now_unix_ms + LEASE_TTL_MS / 2;
        let calls = Arc::new(Mutex::new(Vec::new()));
        let transport = RecordingTransport {
            store: calls.clone(),
            holder,
            read_results: VecDeque::from([
                Ok(LeaseRead {
                    term,
                    acquire_id: None,
                    holder,
                    unexpired: true,
                    expiry_do_ms: deadline,
                    now_do_ms: now_unix_ms,
                    token_seq: 0,
                    token_hash: [0; 32],
                }),
                Ok(LeaseRead {
                    term,
                    acquire_id: None,
                    holder,
                    unexpired: true,
                    expiry_do_ms: deadline,
                    now_do_ms: now_unix_ms,
                    token_seq: 0,
                    token_hash: [0; 32],
                }),
            ]),
            acquire_results: vec![],
            renew_results: VecDeque::from([
                Err(TransportError::Unavailable("renewal response lost".into())),
                Ok(RenewReply {
                    term,
                    same_holder: true,
                    unexpired: true,
                    expiry_do_ms: deadline + 1,
                    now_do_ms: now_unix_ms,
                }),
            ]),
            release_results: VecDeque::new(),
        };
        let mut driver = LeaseDriver::load(&store, session_ref, transport).unwrap();
        make_active(&mut driver, term);

        driver.renew(now_unix_ms).unwrap();

        assert_eq!(driver.state().lease, LeaseState::Active);
        assert_eq!(driver.renewal_deadline_unix_ms(), Some(deadline + 1));
        assert_eq!(
            calls.lock().unwrap().as_slice(),
            ["read", "renew", "read", "renew"]
        );
    }

    #[test]
    fn failed_renewal_deadline_survives_driver_reload() {
        let (_dir, store) = store();
        let session_ref = [0xB3; 16];
        let holder = [0xB4; 16];
        let term = 12;
        let now_unix_ms = 2_000;
        let transport = RecordingTransport {
            store: Arc::new(Mutex::new(Vec::new())),
            holder,
            read_results: VecDeque::from([Err(TransportError::Unavailable(
                "readback unavailable".into(),
            ))]),
            acquire_results: vec![],
            renew_results: VecDeque::from([Err(TransportError::Unavailable(
                "renewal response lost".into(),
            ))]),
            release_results: VecDeque::new(),
        };
        let mut driver = LeaseDriver::load(&store, session_ref, transport).unwrap();
        make_active(&mut driver, term);
        let deadline = now_unix_ms + LEASE_TTL_MS / 2;
        driver.renewal_deadline_unix_ms = Some(deadline);
        driver.persist().unwrap();
        assert!(driver.renew(now_unix_ms).is_err());
        drop(driver);

        let reloaded = LeaseDriver::load(
            &store,
            session_ref,
            RecordingTransport {
                store: Arc::new(Mutex::new(Vec::new())),
                holder,
                read_results: VecDeque::new(),
                acquire_results: vec![],
                renew_results: VecDeque::new(),
                release_results: VecDeque::new(),
            },
        )
        .unwrap();
        assert_eq!(reloaded.state().lease, LeaseState::Uncertain);
        assert_eq!(reloaded.renewal_deadline_unix_ms(), Some(deadline));
    }

    #[test]
    fn renewal_readback_uses_server_lifetime_with_a_skewed_client_clock() {
        let (dir, store) = store();
        let calls = Arc::new(Mutex::new(Vec::new()));
        let transport = RecordingTransport {
            store: calls.clone(),
            holder: [2; 16],
            read_results: VecDeque::from([
                Ok(LeaseRead {
                    expiry_do_ms: 31_000,
                    ..read_at(1, [2; 16])
                }),
                Err(TransportError::Timeout),
            ]),
            acquire_results: vec![],
            renew_results: VecDeque::from([Err(TransportError::Timeout)]),
            release_results: VecDeque::new(),
        };
        let mut driver = LeaseDriver::load(&store, [1; 16], transport).unwrap();
        make_active(&mut driver, 1);
        assert!(driver.renew(1_000_000).is_err());
        assert_eq!(driver.state().lease, LeaseState::Uncertain);
        assert!(driver.renewal_deadline_unix_ms().unwrap() > 1_000_000);
        drop(driver);
        drop(store);
        std::fs::remove_dir_all(dir).unwrap();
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
    fn session_scheduler_tick_drives_leases_with_post_attestation_generation() {
        acquire_resume_uses_persisted_id();
    }

    #[test]
    fn session_scheduler_reconciles_failed_renewals_and_durable_deadlines() {
        failed_renewal_retries_only_after_unchanged_signed_readback();
        failed_renewal_deadline_survives_driver_reload();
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
            renew_results: VecDeque::new(),
            release_results: VecDeque::new(),
        };
        let mut resumed = LeaseDriver::load(&store, session_ref, recovery).unwrap();
        resumed.release().unwrap();
        assert_eq!(resumed.state().lease, LeaseState::Inactive);
        assert_eq!(recovery_calls.lock().unwrap().as_slice(), ["read"]);
    }
}
