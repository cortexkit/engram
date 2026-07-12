//! The SESSION DO model (§16.1) and the client-side lease state machine
//! (§16.2) — the ten durable states, acquire_id idempotency, token CAS
//! with AMBIGUOUS reconciliation, and self-succession.
//!
//! The session DO stores token blobs it cannot read; the model carries
//! the token's protocol-visible fields (term, seq, predecessor hash)
//! directly since blob opacity is an envelope property proven elsewhere.

use std::collections::BTreeMap;

use super::types::*;

/// Protocol-visible view of a checkpoint token (§16.1 token_body).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Token {
    pub term: u64,
    pub token_seq: u64,
    pub holder: DeviceId,
    pub predecessor_hash: u64,
    pub last_seq: u64,
    /// Model hash: identity of this token (stands in for blob hash).
    pub hash: u64,
}

/// The session DO's durable state.
#[derive(Debug, Clone, Default)]
pub struct SessionDo {
    pub term: u64,
    pub holder: Option<DeviceId>,
    pub expiry: u64,
    pub current: Option<Token>,
    pub predecessor: Option<Token>,
    /// Complete token-header interval since last fold (closure finding 4).
    pub header_interval: Vec<Token>,
    pub clock: u64,
    /// acquire_id ledger (REQ-2A-27 applied to acquisition).
    pub acquire_ledger: BTreeMap<u64, AcquireResult>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcquireResult {
    Ok { term: u64 },
    HeldUnexpired,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CasResult {
    Ok,
    Conflict,
}

impl SessionDo {
    /// Acquisition (§16.4 step 1): rejected while the current term is
    /// unexpired and unreleased unless FORCE. Idempotent by acquire_id.
    pub fn acquire(
        &mut self,
        acquire_id: u64,
        device: DeviceId,
        force: bool,
    ) -> AcquireResult {
        if let Some(r) = self.acquire_ledger.get(&acquire_id) {
            return *r;
        }
        let held = self.holder.is_some() && self.expiry > self.clock;
        let result = if held && !force {
            AcquireResult::HeldUnexpired
        } else {
            self.term += 1;
            self.holder = Some(device);
            self.expiry = self.clock + 6; // TTL in model ticks
            AcquireResult::Ok { term: self.term }
        };
        self.acquire_ledger.insert(acquire_id, result);
        result
    }

    /// Token CAS (§16.3): expected = current token's hash (or None for
    /// the first token of a term).
    pub fn token_cas(
        &mut self,
        device: DeviceId,
        term: u64,
        expected_hash: Option<u64>,
        new: Token,
    ) -> CasResult {
        if self.holder != Some(device) || self.term != term {
            return CasResult::Conflict;
        }
        if self.current.map(|t| t.hash) != expected_hash {
            return CasResult::Conflict;
        }
        if let Some(cur) = self.current {
            self.header_interval.push(cur);
        }
        self.predecessor = self.current;
        self.current = Some(new);
        CasResult::Ok
    }

    /// FOLD (§16.6): the header interval since the last fold is
    /// published as a token-header archive; the DO's interval resets.
    /// Returns the archived headers (the model's archive object).
    pub fn fold(&mut self, device: DeviceId, term: u64) -> Option<Vec<Token>> {
        if self.holder != Some(device) || self.term != term {
            return None;
        }
        let archived = std::mem::take(&mut self.header_interval);
        Some(archived)
    }

    /// Descent verification for a device anchored at `anchor_hash`
    /// (§16.1, closure finding 4): walk archives + the DO-held interval
    /// + current/predecessor.
    ///
    /// Returns true iff a contiguous predecessor-hash chain connects
    /// the anchor to the current token.
    pub fn verify_descent(&self, anchor_hash: u64, archives: &[Vec<Token>]) -> bool {
        // Collect the full known chain in order: archives (oldest first),
        // then the live interval, then predecessor + current.
        let mut chain: Vec<Token> = Vec::new();
        for a in archives {
            chain.extend_from_slice(a);
        }
        chain.extend_from_slice(&self.header_interval);
        if let Some(p) = self.predecessor {
            if chain.last().map(|t| t.hash) != Some(p.hash) {
                chain.push(p);
            }
        }
        if let Some(c) = self.current {
            chain.push(c);
        }
        // Find the anchor, then require an unbroken hash chain to the end.
        let Some(start) = chain.iter().position(|t| t.hash == anchor_hash) else {
            return false;
        };
        chain[start..].windows(2).all(|w| w[1].predecessor_hash == w[0].hash)
    }

    pub fn heartbeat(&mut self, device: DeviceId, term: u64) -> bool {
        if self.holder == Some(device) && self.term == term && self.expiry > self.clock {
            self.expiry = self.clock + 6;
            true
        } else {
            false
        }
    }

    pub fn tick(&mut self, by: u64) {
        self.clock += by;
    }
}

/// Client-side lease states (§16.2, all ten durable).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeaseState {
    Inactive,
    Active,
    Uncertain,
    LocalOnly,
    Handoff,
    TakeoverVerify,
    Ambiguous,
    AcquireAmbiguous,
    Parked,
    Forked,
}

/// The client (holder-side) protocol driver. Every field is durable
/// (persisted before the network call it describes — §16.2).
#[derive(Debug, Clone)]
pub struct LeaseClient {
    pub device: DeviceId,
    pub state: LeaseState,
    pub term: u64,
    pub last_token: Option<Token>,
    /// Persisted BEFORE the acquire call (closure finding: crash-mid-
    /// acquire resumes ACQUIRE_AMBIGUOUS with this id).
    pub inflight_acquire: Option<u64>,
    /// Local WAL seq (the broca-side append cursor, modeled).
    pub local_seq: u64,
    /// Seq up to which the cloud has a durable checkpoint.
    pub published_seq: u64,
}

impl LeaseClient {
    pub fn new(device: DeviceId) -> Self {
        Self {
            device,
            state: LeaseState::Inactive,
            term: 0,
            last_token: None,
            inflight_acquire: None,
            local_seq: 0,
            published_seq: 0,
        }
    }

    /// Whether an unpublished local tail exists (fork material, §16.5).
    pub fn unpublished_tail(&self) -> bool {
        self.local_seq > self.published_seq
    }
}
