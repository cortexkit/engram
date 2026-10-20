//! Reduced-width account schedule model for publication and reclamation races.
//! This model is not a production persistence adapter; row-backed decisions
//! and Worker route tests define the deployed storage contract.

use std::collections::{BTreeMap, BTreeSet};

use super::types::*;

/// The model's grace, in its clock unit of hours, taken from the production
/// grace so the model cannot drift from the deployed policy.
pub const MODEL_GC_GRACE: u64 = super::reclamation::RECLAMATION_GRACE_DAYS * 24;
pub const MODEL_CHUNK: u8 = 0;
pub const MODEL_SLAB: u8 = 1;
pub const MODEL_MANIFEST: u8 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReservationState {
    Reserved,
    Finalized,
    Expired,
}

#[derive(Debug, Clone)]
pub struct Reservation {
    pub pub_id: PubId,
    pub attempt: u32,
    pub intent_digest: u64,
    pub bytes: u64,
    pub pins: BTreeSet<ObjectId>,
    pub upload_ids: BTreeSet<ObjectId>,
    pub state: ReservationState,
    pub expires_at: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeadCell(pub Option<CommitRef>);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpResult {
    HeadCasOk { new_head: CommitRef },
    HeadCasConflict { current: Option<CommitRef> },
    Reserved { ok: bool },
    PutClaimed,
    PutRegistered,
    DeletePending,
    DeleteConfirmed,
    PinOk,
    PinRefused,
    Denied(u8),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjectState {
    UploadPending,
    Live,
    Quarantined {
        plan_digest: u64,
        quarantined_at: u64,
    },
    DeletePending,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObjectRow {
    pub bytes: u64,
    pub pin_count: u32,
    pub object_type: u8,
    pub upload_seq: u64,
    pub wire_b3: u64,
    pub state: ObjectState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UploadBinding {
    pub pub_id: Option<PubId>,
    pub attempt: u32,
    pub object_type: u8,
    pub bytes: u64,
    pub wire_b3: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeleteEntry {
    pub account_generation: u64,
    pub delete_token: u64,
    pub object_type: u8,
    pub bytes: u64,
    pub wire_b3: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestorePin {
    pub roots: BTreeSet<ObjectId>,
    pub expires_at: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GcLease {
    pub lease_id: u64,
    pub owner: DeviceId,
    pub sweep_epoch: u64,
    pub inventory_cutoff: u64,
    pub expires_at: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActiveGcPlan {
    pub phase: u8,
    pub plan_digest: u64,
    pub signer: DeviceId,
    pub sweep_epoch: u64,
    pub inventory_cutoff: u64,
    pub q_plan_digest: Option<u64>,
}

#[derive(Debug, Clone, Default)]
pub struct AccountDo {
    pub generation: u64,
    pub control_head: u64,
    pub roster: BTreeMap<DeviceId, bool>,
    pub heads: BTreeMap<DeviceId, HeadCell>,
    pub reservations: BTreeMap<(PubId, u32), Reservation>,
    pub objects: BTreeMap<ObjectId, ObjectRow>,
    pub upload_bindings: BTreeMap<ObjectId, UploadBinding>,
    pub upload_seq_hi: u64,
    pub retired_ids: BTreeSet<ObjectId>,
    pub pending_r2_delete: BTreeMap<ObjectId, DeleteEntry>,
    pub sweep_epoch: u64,
    pub active_lease: Option<GcLease>,
    pub current_gc_plan: Option<ActiveGcPlan>,
    pub chain_committed_at: BTreeMap<u64, u64>,
    pub quota_bytes: u64,
    pub used_bytes: u64,
    pub exec_ledger: BTreeMap<u64, OpResult>,
    pub pin_generation: u64,
    pub gc_protection_generation: u64,
    pub restore_pins: BTreeMap<u64, RestorePin>,
    pub journal_intents: BTreeSet<ObjectId>,
    pub purging: bool,
    pub reseed_unconfirmed: Option<BTreeSet<DeviceId>>,
    pub reseed_inventory_pending: bool,
    pub clock: u64,
    pub last_do_ms: u64,
}

impl AccountDo {
    pub fn new(quota_bytes: u64) -> Self {
        Self {
            quota_bytes,
            ..Default::default()
        }
    }

    fn authorize(&mut self, env: &Envelope) -> Result<(), Denied> {
        match self.roster.get(&env.device) {
            Some(false) => {}
            _ => return Err(Denied::NotRosterMember),
        }
        if env.account_generation != self.generation {
            return Err(Denied::StaleGeneration);
        }
        Ok(())
    }

    fn replay(&self, env: &Envelope) -> Option<OpResult> {
        self.exec_ledger.get(&env.idem).cloned()
    }

    fn record(&mut self, env: &Envelope, result: OpResult) -> OpResult {
        self.exec_ledger.insert(env.idem, result.clone());
        result
    }

    fn bump_pin_protection(&mut self) {
        self.pin_generation += 1;
        self.gc_protection_generation += 1;
    }

    fn bump_gc_protection(&mut self) {
        self.gc_protection_generation += 1;
    }

    pub fn reserve(
        &mut self,
        env: &Envelope,
        pub_id: PubId,
        intent_digest: u64,
        bytes: u64,
        pins: &BTreeSet<ObjectId>,
    ) -> OpResult {
        self.reserve_with_uploads(env, pub_id, intent_digest, bytes, pins, &BTreeSet::new())
    }

    pub fn reserve_with_uploads(
        &mut self,
        env: &Envelope,
        pub_id: PubId,
        intent_digest: u64,
        bytes: u64,
        pins: &BTreeSet<ObjectId>,
        upload_ids: &BTreeSet<ObjectId>,
    ) -> OpResult {
        if let Some(result) = self.replay(env) {
            return result;
        }
        if let Err(denied) = self.authorize(env) {
            return self.record(env, OpResult::Denied(denied as u8));
        }
        if self
            .reservations
            .values()
            .any(|row| row.pub_id == pub_id && row.intent_digest != intent_digest)
        {
            return self.record(env, OpResult::Reserved { ok: false });
        }
        if let Some(existing) = self.reservations.get(&(pub_id, env.attempt)) {
            let ok = existing.intent_digest == intent_digest
                && existing.bytes == bytes
                && existing.pins == *pins
                && existing.upload_ids == *upload_ids
                && matches!(existing.state, ReservationState::Reserved);
            return self.record(env, OpResult::Reserved { ok });
        }
        for id in pins {
            match self.objects.get(id) {
                Some(ObjectRow {
                    state: ObjectState::Live,
                    ..
                }) => {}
                _ => return self.record(env, OpResult::PinRefused),
            }
        }
        if upload_ids.iter().any(|id| {
            self.retired_ids.contains(id)
                || matches!(
                    self.objects.get(id).map(|row| row.state),
                    Some(ObjectState::Quarantined { .. } | ObjectState::DeletePending)
                )
        }) {
            return self.record(env, OpResult::PinRefused);
        }
        if self
            .used_bytes
            .checked_add(bytes)
            .is_none_or(|used| used > self.quota_bytes)
        {
            return self.record(env, OpResult::Denied(Denied::Quota as u8));
        }
        for id in pins {
            self.objects.get_mut(id).unwrap().pin_count += 1;
        }
        if !pins.is_empty() {
            self.bump_pin_protection();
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
                upload_ids: upload_ids.clone(),
                state: ReservationState::Reserved,
                expires_at: self.clock + 24,
            },
        );
        self.record(env, OpResult::Reserved { ok: true })
    }

    pub fn put_claim(
        &mut self,
        env: &Envelope,
        object_id: ObjectId,
        binding: UploadBinding,
    ) -> OpResult {
        if let Some(result) = self.replay(env) {
            return result;
        }
        if let Err(denied) = self.authorize(env) {
            return self.record(env, OpResult::Denied(denied as u8));
        }
        if self.purging
            || self.reseed_inventory_pending
            || self.reseed_unconfirmed.is_some()
            || self.retired_ids.contains(&object_id)
        {
            return self.record(env, OpResult::Denied(Denied::PreconditionFailed as u8));
        }
        if let Some(existing) = self.upload_bindings.get(&object_id) {
            let retryable_state = matches!(
                self.objects.get(&object_id).map(|row| row.state),
                Some(ObjectState::UploadPending | ObjectState::Live)
            );
            let result = if *existing == binding && retryable_state {
                OpResult::PutClaimed
            } else {
                OpResult::Denied(Denied::PreconditionFailed as u8)
            };
            return self.record(env, result);
        }
        if let Some(pub_id) = binding.pub_id {
            let claimed_bytes: u64 = self
                .upload_bindings
                .values()
                .filter(|claimed| {
                    claimed.pub_id == Some(pub_id) && claimed.attempt == binding.attempt
                })
                .map(|claimed| claimed.bytes)
                .sum();
            let authorized = self
                .reservations
                .get(&(pub_id, binding.attempt))
                .is_some_and(|row| {
                    matches!(row.state, ReservationState::Reserved)
                        && row.expires_at > self.clock
                        && row.upload_ids.contains(&object_id)
                        && claimed_bytes
                            .checked_add(binding.bytes)
                            .is_some_and(|total| total <= row.bytes)
                });
            if !authorized {
                return self.record(env, OpResult::Denied(Denied::PreconditionFailed as u8));
            }
        }
        self.upload_bindings.insert(object_id, binding);
        self.objects.insert(
            object_id,
            ObjectRow {
                bytes: binding.bytes,
                pin_count: 0,
                object_type: binding.object_type,
                upload_seq: 0,
                wire_b3: binding.wire_b3,
                state: ObjectState::UploadPending,
            },
        );
        self.record(env, OpResult::PutClaimed)
    }

    pub fn put_finalize(
        &mut self,
        env: &Envelope,
        object_id: ObjectId,
        binding: UploadBinding,
    ) -> OpResult {
        if let Some(result) = self.replay(env) {
            return result;
        }
        if let Err(denied) = self.authorize(env) {
            return self.record(env, OpResult::Denied(denied as u8));
        }
        if self.upload_bindings.get(&object_id) != Some(&binding)
            || !matches!(
                self.objects.get(&object_id).map(|row| row.state),
                Some(ObjectState::UploadPending | ObjectState::Live)
            )
        {
            return self.record(env, OpResult::Denied(Denied::PreconditionFailed as u8));
        }
        // A publication upload spends the bytes its reservation charged
        // upfront; if that reservation already lapsed those bytes were
        // refunded, so refuse to move the object Live (mirrors the gateway
        // spend-point guard and head_cas's admissibility check here). Session
        // claims carry no reservation, and an already-Live re-finalize
        // re-spends nothing, so neither reaches this check.
        let is_pending = matches!(
            self.objects.get(&object_id).map(|row| row.state),
            Some(ObjectState::UploadPending)
        );
        if is_pending {
            if let Some(pub_id) = binding.pub_id {
                let admissible = self
                    .reservations
                    .get(&(pub_id, binding.attempt))
                    .is_some_and(|reservation| {
                        matches!(reservation.state, ReservationState::Reserved)
                            && reservation.expires_at > self.clock
                    });
                if !admissible {
                    return self.record(env, OpResult::Denied(Denied::PreconditionFailed as u8));
                }
            }
        }
        let row = self.objects.get_mut(&object_id).unwrap();
        if is_pending {
            self.upload_seq_hi += 1;
            row.upload_seq = self.upload_seq_hi;
            row.state = ObjectState::Live;
        }
        self.record(env, OpResult::PutRegistered)
    }

    pub fn head_cas(
        &mut self,
        env: &Envelope,
        pub_id: PubId,
        expected: Option<CommitRef>,
        new_head: CommitRef,
    ) -> OpResult {
        if let Some(result) = self.replay(env) {
            return result;
        }
        if let Err(denied) = self.authorize(env) {
            return self.record(env, OpResult::Denied(denied as u8));
        }
        if self.heads.get(&env.device).and_then(|cell| cell.0) != expected {
            let current = self.heads.get(&env.device).and_then(|cell| cell.0);
            return self.record(env, OpResult::HeadCasConflict { current });
        }
        let Some(reservation) = self.reservations.get(&(pub_id, env.attempt)) else {
            return self.record(env, OpResult::Denied(Denied::PreconditionFailed as u8));
        };
        if !matches!(reservation.state, ReservationState::Reserved)
            || reservation.expires_at <= self.clock
            || (!reservation.upload_ids.is_empty()
                && (!reservation.upload_ids.contains(&new_head.object_id)
                    || reservation.upload_ids.iter().any(|id| {
                        !matches!(
                            self.objects.get(id).map(|row| row.state),
                            Some(ObjectState::Live)
                        )
                    })))
            || reservation.pins.iter().any(|id| {
                !matches!(
                    self.objects.get(id),
                    Some(ObjectRow { state: ObjectState::Live, pin_count, .. }) if *pin_count > 0
                )
            })
        {
            return self.record(env, OpResult::Denied(Denied::PreconditionFailed as u8));
        }
        self.heads.insert(env.device, HeadCell(Some(new_head)));
        let reservation = self.reservations.get_mut(&(pub_id, env.attempt)).unwrap();
        reservation.state = ReservationState::Finalized;
        let pins = reservation.pins.clone();
        for id in &pins {
            self.objects.get_mut(id).unwrap().pin_count -= 1;
        }
        self.bump_gc_protection();
        if !pins.is_empty() {
            self.bump_pin_protection();
        }
        self.record(env, OpResult::HeadCasOk { new_head })
    }

    pub fn tick(&mut self, by: u64) {
        self.clock += by;
        self.last_do_ms = self.last_do_ms.max(self.clock);
        let mut released = Vec::new();
        let mut freed = 0;
        for reservation in self.reservations.values_mut() {
            if matches!(reservation.state, ReservationState::Reserved)
                && reservation.expires_at <= self.clock
            {
                reservation.state = ReservationState::Expired;
                // Finalized uploads remain charged until deletion. Only the
                // unspent allotment and uploads that never became Live refund.
                let live_bytes: u64 = self
                    .upload_bindings
                    .iter()
                    .filter(|(id, binding)| {
                        binding.pub_id == Some(reservation.pub_id)
                            && binding.attempt == reservation.attempt
                            && self
                                .objects
                                .get(id)
                                .is_some_and(|row| row.state != ObjectState::UploadPending)
                    })
                    .map(|(_, binding)| binding.bytes)
                    .sum();
                freed += reservation
                    .bytes
                    .checked_sub(live_bytes)
                    .expect("reservation overspent");
                released.extend(reservation.pins.iter().copied());
            }
        }
        self.used_bytes = self
            .used_bytes
            .checked_sub(freed)
            .expect("reservation refund underflow");
        for id in &released {
            if let Some(row) = self.objects.get_mut(id) {
                row.pin_count = row.pin_count.saturating_sub(1);
            }
        }
        if !released.is_empty() {
            self.bump_pin_protection();
        }
        let expired: Vec<u64> = self
            .restore_pins
            .iter()
            .filter(|(_, pin)| pin.expires_at <= self.clock)
            .map(|(id, _)| *id)
            .collect();
        for pin_id in &expired {
            let pin = self.restore_pins.remove(pin_id).unwrap();
            for id in pin.roots {
                if let Some(row) = self.objects.get_mut(&id) {
                    row.pin_count = row.pin_count.saturating_sub(1);
                }
            }
        }
        if !expired.is_empty() {
            self.bump_pin_protection();
        }
    }

    pub fn put_object(&mut self, object_id: ObjectId, bytes: u64) {
        self.upload_seq_hi += 1;
        self.objects.insert(
            object_id,
            ObjectRow {
                bytes,
                pin_count: 0,
                object_type: MODEL_CHUNK,
                upload_seq: self.upload_seq_hi,
                wire_b3: object_id,
                state: ObjectState::Live,
            },
        );
    }

    pub fn lease_acquire(&mut self, env: &Envelope, lease_id: u64) -> OpResult {
        if let Some(result) = self.replay(env) {
            return result;
        }
        if let Err(denied) = self.authorize(env) {
            return self.record(env, OpResult::Denied(denied as u8));
        }
        if self
            .active_lease
            .is_some_and(|lease| lease.expires_at > self.clock)
        {
            return self.record(env, OpResult::Denied(Denied::PreconditionFailed as u8));
        }
        self.sweep_epoch += 1;
        self.active_lease = Some(GcLease {
            lease_id,
            owner: env.device,
            sweep_epoch: self.sweep_epoch,
            inventory_cutoff: self.upload_seq_hi,
            expires_at: self.clock + 2,
        });
        self.record(env, OpResult::PinOk)
    }

    fn gc_snapshot_matches(
        &self,
        env: &Envelope,
        expected_heads: &BTreeMap<DeviceId, Option<CommitRef>>,
        expected_pin_generation: u64,
        expected_gc_protection_generation: u64,
    ) -> bool {
        let heads_match = expected_heads
            .iter()
            .all(|(device, expected)| self.heads.get(device).and_then(|cell| cell.0) == *expected)
            && self
                .heads
                .keys()
                .all(|device| expected_heads.contains_key(device));
        heads_match
            && self.pin_generation == expected_pin_generation
            && self.gc_protection_generation == expected_gc_protection_generation
            && self
                .active_lease
                .is_some_and(|lease| lease.owner == env.device && lease.expires_at > self.clock)
    }

    fn candidate_protected(&self, object_id: ObjectId, row: &ObjectRow, cutoff: u64) -> bool {
        !matches!(row.object_type, MODEL_CHUNK | MODEL_SLAB)
            || row.pin_count > 0
            || row.upload_seq == 0
            || row.upload_seq > cutoff
            || self
                .heads
                .values()
                .any(|cell| cell.0.is_some_and(|head| head.object_id == object_id))
            || self.reservations.values().any(|reservation| {
                matches!(reservation.state, ReservationState::Reserved)
                    && reservation.upload_ids.contains(&object_id)
            })
            || self
                .restore_pins
                .values()
                .any(|pin| pin.roots.contains(&object_id))
            || self.journal_intents.contains(&object_id)
    }

    pub fn gc_quarantine(
        &mut self,
        env: &Envelope,
        expected_heads: &BTreeMap<DeviceId, Option<CommitRef>>,
        expected_pin_generation: u64,
        expected_gc_protection_generation: u64,
        candidates: &BTreeSet<ObjectId>,
    ) -> OpResult {
        if let Some(result) = self.replay(env) {
            return result;
        }
        if let Err(denied) = self.authorize(env) {
            return self.record(env, OpResult::Denied(denied as u8));
        }
        if !self.gc_snapshot_matches(
            env,
            expected_heads,
            expected_pin_generation,
            expected_gc_protection_generation,
        ) {
            return self.record(env, OpResult::Denied(Denied::PreconditionFailed as u8));
        }
        let cutoff = self.active_lease.unwrap().inventory_cutoff;
        for id in candidates {
            match self.objects.get(id) {
                Some(row)
                    if matches!(row.state, ObjectState::Live)
                        && !self.candidate_protected(*id, row, cutoff) => {}
                _ => return self.record(env, OpResult::Denied(Denied::PreconditionFailed as u8)),
            }
        }
        for id in candidates {
            self.objects.get_mut(id).unwrap().state = ObjectState::Quarantined {
                plan_digest: env.idem,
                quarantined_at: self.clock,
            };
        }
        let lease = self.active_lease.take().unwrap();
        self.current_gc_plan = Some(ActiveGcPlan {
            phase: 1,
            plan_digest: env.idem,
            signer: env.device,
            sweep_epoch: lease.sweep_epoch,
            inventory_cutoff: lease.inventory_cutoff,
            q_plan_digest: None,
        });
        self.record(env, OpResult::PinOk)
    }

    pub fn gc_delete(
        &mut self,
        env: &Envelope,
        expected_heads: &BTreeMap<DeviceId, Option<CommitRef>>,
        expected_pin_generation: u64,
        expected_gc_protection_generation: u64,
        candidates: &BTreeSet<ObjectId>,
    ) -> OpResult {
        if let Some(result) = self.replay(env) {
            return result;
        }
        if let Err(denied) = self.authorize(env) {
            return self.record(env, OpResult::Denied(denied as u8));
        }
        if !self.gc_snapshot_matches(
            env,
            expected_heads,
            expected_pin_generation,
            expected_gc_protection_generation,
        ) {
            return self.record(env, OpResult::Denied(Denied::PreconditionFailed as u8));
        }
        let cutoff = self.active_lease.unwrap().inventory_cutoff;
        let mut q_plan_digest = None;
        for id in candidates {
            match self.objects.get(id) {
                Some(row)
                    if !self.candidate_protected(*id, row, cutoff)
                        && matches!(
                            row.state,
                            ObjectState::Quarantined { quarantined_at, .. }
                                if quarantined_at <= self.clock
                                    && self.clock - quarantined_at >= MODEL_GC_GRACE
                        ) =>
                {
                    let ObjectState::Quarantined { plan_digest, .. } = row.state else {
                        unreachable!()
                    };
                    if q_plan_digest.is_some_and(|digest| digest != plan_digest) {
                        return self
                            .record(env, OpResult::Denied(Denied::PreconditionFailed as u8));
                    }
                    q_plan_digest = Some(plan_digest);
                }
                _ => return self.record(env, OpResult::Denied(Denied::PreconditionFailed as u8)),
            }
        }
        for id in candidates {
            let row = self.objects.get_mut(id).unwrap();
            row.state = ObjectState::DeletePending;
            self.pending_r2_delete.insert(
                *id,
                DeleteEntry {
                    account_generation: self.generation,
                    delete_token: env.idem ^ *id,
                    object_type: row.object_type,
                    bytes: row.bytes,
                    wire_b3: row.wire_b3,
                },
            );
        }
        let lease = self.active_lease.take().unwrap();
        self.current_gc_plan = Some(ActiveGcPlan {
            phase: 2,
            plan_digest: env.idem,
            signer: env.device,
            sweep_epoch: lease.sweep_epoch,
            inventory_cutoff: lease.inventory_cutoff,
            q_plan_digest,
        });
        self.record(env, OpResult::DeletePending)
    }

    pub fn validate_delete_token(
        &self,
        account_generation: u64,
        object_id: ObjectId,
        entry: DeleteEntry,
    ) -> bool {
        account_generation == self.generation
            && self.pending_r2_delete.get(&object_id) == Some(&entry)
            && matches!(
                self.objects.get(&object_id).map(|row| row.state),
                Some(ObjectState::DeletePending)
            )
    }

    pub fn delete_confirm(
        &mut self,
        account_generation: u64,
        object_id: ObjectId,
        entry: DeleteEntry,
    ) -> OpResult {
        if self.retired_ids.contains(&object_id) {
            return OpResult::DeleteConfirmed;
        }
        if !self.validate_delete_token(account_generation, object_id, entry) {
            return OpResult::Denied(Denied::PreconditionFailed as u8);
        }
        let bytes = self.objects.get(&object_id).unwrap().bytes;
        let Some(used_bytes) = self.used_bytes.checked_sub(bytes) else {
            return OpResult::Denied(Denied::PreconditionFailed as u8);
        };
        self.objects.remove(&object_id);
        self.pending_r2_delete.remove(&object_id);
        self.upload_bindings.remove(&object_id);
        self.retired_ids.insert(object_id);
        self.used_bytes = used_bytes;
        OpResult::DeleteConfirmed
    }

    pub fn gc_unquarantine(&mut self, env: &Envelope, candidates: &BTreeSet<ObjectId>) -> OpResult {
        if let Some(result) = self.replay(env) {
            return result;
        }
        if let Err(denied) = self.authorize(env) {
            return self.record(env, OpResult::Denied(denied as u8));
        }
        if candidates.iter().any(|id| {
            !matches!(
                self.objects.get(id).map(|row| row.state),
                Some(ObjectState::Quarantined { .. })
            )
        }) {
            return self.record(env, OpResult::Denied(Denied::PreconditionFailed as u8));
        }
        for id in candidates {
            self.objects.get_mut(id).unwrap().state = ObjectState::Live;
        }
        self.bump_gc_protection();
        self.record(env, OpResult::PinOk)
    }

    pub fn restore_pin_set(
        &mut self,
        env: &Envelope,
        roots: &BTreeSet<ObjectId>,
        ttl: u64,
    ) -> OpResult {
        if let Some(result) = self.replay(env) {
            return result;
        }
        if let Err(denied) = self.authorize(env) {
            return self.record(env, OpResult::Denied(denied as u8));
        }
        if !self.pending_r2_delete.is_empty()
            || roots.iter().any(|id| {
                !matches!(
                    self.objects.get(id).map(|row| row.state),
                    Some(ObjectState::Live | ObjectState::Quarantined { .. })
                )
            })
        {
            return self.record(env, OpResult::PinRefused);
        }
        for id in roots {
            self.objects.get_mut(id).unwrap().pin_count += 1;
        }
        self.bump_pin_protection();
        self.restore_pins.insert(
            env.idem,
            RestorePin {
                roots: roots.clone(),
                expires_at: self.clock + ttl,
            },
        );
        self.record(env, OpResult::PinOk)
    }

    pub fn restore_pin_release(&mut self, env: &Envelope, pin_id: u64) -> OpResult {
        if let Some(result) = self.replay(env) {
            return result;
        }
        if let Err(denied) = self.authorize(env) {
            return self.record(env, OpResult::Denied(denied as u8));
        }
        let Some(pin) = self.restore_pins.remove(&pin_id) else {
            return self.record(env, OpResult::PinRefused);
        };
        for id in pin.roots {
            if let Some(row) = self.objects.get_mut(&id) {
                row.pin_count = row.pin_count.saturating_sub(1);
            }
        }
        self.bump_pin_protection();
        self.record(env, OpResult::PinOk)
    }
}
