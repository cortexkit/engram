//! The ACCOUNT DO model (§12.1): head cells, quota ledger, reservations,
//! GC lease + quarantine + pin ledger, control-chain head, session
//! index, and the REQ-2A-7 authorization/execution ledger.
//!
//! Transition discipline: every public method is one atomic DO event.
//! The method computes the full effect, applies it, and records the
//! idempotency result IN THE SAME step — the explorer can lose the
//! RESPONSE but never observe a half-applied effect (that is what
//! Cloudflare DO storage transactions give the port).

use std::collections::{BTreeMap, BTreeSet};

use super::types::*;

/// §7 server-side reservation lifecycle (V18).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReservationState {
    Reserved,
    Uploading,
    Finalized,
    Aborted,
    Expired,
}

#[derive(Debug, Clone)]
pub struct Reservation {
    pub pub_id: PubId,
    pub attempt: u32,
    pub intent_digest: u64,
    pub bytes: u64,
    pub pins: BTreeSet<ObjectId>,
    pub state: ReservationState,
    /// Model clock tick at which this reservation expires.
    pub expires_at: u64,
}

/// One device head cell: a full CommitRef (gate-3 finding 7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeadCell(pub Option<CommitRef>);

/// Result of an idempotent operation replay (REQ-2A-27): the recorded
/// result is returned verbatim, the effect is not re-applied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpResult {
    HeadCasOk { new_head: CommitRef },
    HeadCasConflict { current: Option<CommitRef> },
    Reserved { ok: bool },
    Finalized,
    PinOk,
    PinRefused,
    Denied(u8),
}

/// The account DO. All fields are "durable storage" in the model.
#[derive(Debug, Clone, Default)]
pub struct AccountDo {
    pub generation: u64,
    pub control_head: u64,
    /// Roster: device -> revoked?
    pub roster: BTreeMap<DeviceId, bool>,
    pub heads: BTreeMap<DeviceId, HeadCell>,
    pub reservations: BTreeMap<(PubId, u32), Reservation>,
    /// Live object table: id -> (bytes, quarantined?, pin_count).
    pub objects: BTreeMap<ObjectId, ObjectRow>,
    pub quota_bytes: u64,
    pub used_bytes: u64,
    /// REQ-2A-7a executor idempotency ledger: idem -> recorded result.
    pub exec_ledger: BTreeMap<u64, OpResult>,
    pub next_authorization_seq: u64,
    /// Versioned restore-pin ledger (closure finding 10).
    pub pin_generation: u64,
    pub restore_pins: BTreeMap<u64, RestorePin>,
    /// Session index: ref -> registered generation.
    pub sessions: BTreeMap<SessionRef, u64>,
    pub retired_sessions: BTreeMap<SessionRef, u64 /* terminal token hash */>,
    pub clock: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObjectRow {
    pub bytes: u64,
    pub quarantined: bool,
    pub pin_count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestorePin {
    pub roots: BTreeSet<ObjectId>,
    pub expires_at: u64,
}

impl AccountDo {
    pub fn new(quota_bytes: u64) -> Self {
        Self { quota_bytes, ..Default::default() }
    }

    /// The single §2A authorization gate every mutating op passes
    /// (REQ-2A-4 core predicate + REQ-2A-26 generation fence). Bootstrap
    /// predicates (genesis/recovery/reseed) are separate typed entry
    /// points, not modeled in this slice.
    fn authorize(&mut self, env: &Envelope) -> Result<Authorized, Denied> {
        match self.roster.get(&env.device) {
            None => return Err(Denied::NotRosterMember),
            Some(true) => return Err(Denied::NotRosterMember),
            Some(false) => {}
        }
        if env.account_generation != self.generation {
            return Err(Denied::StaleGeneration);
        }
        let seq = self.next_authorization_seq;
        self.next_authorization_seq += 1;
        Ok(Authorized { authorization_seq: seq })
    }

    /// Idempotent replay check (REQ-2A-27): BEFORE effect.
    fn replay(&self, env: &Envelope) -> Option<OpResult> {
        self.exec_ledger.get(&env.idem).cloned()
    }

    fn record(&mut self, env: &Envelope, result: OpResult) -> OpResult {
        self.exec_ledger.insert(env.idem, result.clone());
        result
    }

    /// RESERVE (§7): admission is the ONLY entitlement/quota check.
    pub fn reserve(
        &mut self,
        env: &Envelope,
        pub_id: PubId,
        intent_digest: u64,
        bytes: u64,
        pins: &BTreeSet<ObjectId>,
    ) -> OpResult {
        if let Some(r) = self.replay(env) {
            return r;
        }
        if let Err(d) = self.authorize(env) {
            return self.record(env, OpResult::Denied(d as u8));
        }
        // Same pub_id, different intent → reject (V18 immutable binding).
        if let Some(prev) = self
            .reservations
            .values()
            .find(|r| r.pub_id == pub_id && r.intent_digest != intent_digest)
        {
            debug_assert!(prev.intent_digest != intent_digest);
            return self.record(env, OpResult::Reserved { ok: false });
        }
        // Pin-before-reference: every pinned object must be live and
        // unquarantined (§10.3: quarantined reuse is REFUSED).
        for oid in pins {
            match self.objects.get(oid) {
                Some(row) if !row.quarantined => {}
                _ => return self.record(env, OpResult::PinRefused),
            }
        }
        if self.used_bytes + bytes > self.quota_bytes {
            return self.record(env, OpResult::Denied(Denied::Quota as u8));
        }
        for oid in pins {
            self.objects.get_mut(oid).unwrap().pin_count += 1;
        }
        self.used_bytes += bytes;
        self.reservations.insert(
            (pub_id, env.attempt),
            Reservation {
                pub_id,
                attempt: env.attempt,
                intent_digest,
                bytes,
                pins: pins.clone(),
                state: ReservationState::Reserved,
                expires_at: self.clock + 24,
            },
        );
        self.record(env, OpResult::Reserved { ok: true })
    }

    /// Head CAS + reservation finalize, atomic (§7 PUBLISHING).
    pub fn head_cas(
        &mut self,
        env: &Envelope,
        pub_id: PubId,
        expected: Option<CommitRef>,
        new_head: CommitRef,
    ) -> OpResult {
        if let Some(r) = self.replay(env) {
            return r;
        }
        if let Err(d) = self.authorize(env) {
            return self.record(env, OpResult::Denied(d as u8));
        }
        let cell = self.heads.entry(env.device).or_insert(HeadCell(None));
        if cell.0 != expected {
            let current = cell.0;
            return self.record(env, OpResult::HeadCasConflict { current });
        }
        cell.0 = Some(new_head);
        // Finalize the reservation: reserved bytes become counted; pins
        // release. An admitted reservation ALWAYS may finalize (V18 one
        // rule) — no entitlement re-check here by design.
        if let Some(res) = self.reservations.get_mut(&(pub_id, env.attempt)) {
            res.state = ReservationState::Finalized;
            let pins = res.pins.clone();
            for oid in pins {
                if let Some(row) = self.objects.get_mut(&oid) {
                    row.pin_count = row.pin_count.saturating_sub(1);
                }
            }
        }
        self.record(env, OpResult::HeadCasOk { new_head })
    }

    /// Model clock advance: expires reservations (V18 EXPIRED exit).
    pub fn tick(&mut self, by: u64) {
        self.clock += by;
        let clock = self.clock;
        for res in self.reservations.values_mut() {
            if matches!(res.state, ReservationState::Reserved | ReservationState::Uploading)
                && res.expires_at <= clock
            {
                res.state = ReservationState::Expired;
                // Reserved bytes return; pins release.
                self.used_bytes = self.used_bytes.saturating_sub(res.bytes);
                for oid in res.pins.clone() {
                    if let Some(row) = self.objects.get_mut(&oid) {
                        row.pin_count = row.pin_count.saturating_sub(1);
                    }
                }
            }
        }
    }

    /// Test helper: put an object into the live table.
    pub fn put_object(&mut self, oid: ObjectId, bytes: u64) {
        self.objects.insert(oid, ObjectRow { bytes, quarantined: false, pin_count: 0 });
    }
}
