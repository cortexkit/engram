//! Disaster reconstruction decisions after loss of an account Durable Object.
//!
//! Delete intents are replayed before payload inventory, reclamation remains
//! frozen through reattestation, and restored pins participate in the first
//! post-unfreeze delete-claim predicate.

use std::collections::{BTreeMap, BTreeSet};

use crate::cloud::rows::{
    AccountRows, Effect, EntryPseudonym, EntryState, GenerationEntryRow, GenerationState, IdSet,
    ObjectId, ObjectRow, ObjectState, PinId, PinRow, Pseudonym, RowsError, SupportRow, TaskKind,
    TaskRow,
};

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DeleteIntent {
    pub object_id: ObjectId,
    pub wire_b3: [u8; 32],
    pub episode_seq: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SurvivingPayload {
    pub object_id: ObjectId,
    pub object_type: u8,
    pub wire_len: u64,
    pub wire_b3: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RebuiltObject {
    pub payload: SurvivingPayload,
    pub state: ObjectState,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReconstructionError {
    IntentBindingMismatch,
    ReclamationFrozen,
    RestoredPin,
    ReattestationIncomplete,
    UnknownObject,
    Rows(RowsError),
}

impl From<RowsError> for ReconstructionError {
    fn from(error: RowsError) -> Self {
        Self::Rows(error)
    }
}

#[derive(Debug, Clone, Default)]
pub struct ReconstructionState {
    intents: BTreeMap<ObjectId, DeleteIntent>,
    objects: BTreeMap<ObjectId, RebuiltObject>,
    required_devices: BTreeSet<Pseudonym>,
    reattested_devices: BTreeSet<Pseudonym>,
    restored_pins: BTreeSet<ObjectId>,
    frozen: bool,
    used_bytes: u64,
}

impl ReconstructionState {
    pub fn begin(required_devices: impl IntoIterator<Item = Pseudonym>) -> Self {
        Self {
            required_devices: required_devices.into_iter().collect(),
            frozen: true,
            ..Self::default()
        }
    }

    pub fn replay_intent(&mut self, intent: DeleteIntent) {
        self.intents.insert(intent.object_id, intent);
    }

    pub fn admit_payload(
        &mut self,
        payload: SurvivingPayload,
    ) -> Result<ObjectState, ReconstructionError> {
        let state = match self.intents.get(&payload.object_id) {
            Some(intent) if intent.wire_b3 == payload.wire_b3 => ObjectState::DeletePending,
            Some(_) => return Err(ReconstructionError::IntentBindingMismatch),
            None => ObjectState::ProtectedUnknown,
        };
        self.used_bytes = self.used_bytes.saturating_add(payload.wire_len);
        self.objects
            .insert(payload.object_id, RebuiltObject { payload, state });
        Ok(state)
    }

    pub fn restore_pin(&mut self, object_id: ObjectId) -> Result<(), ReconstructionError> {
        if !self.objects.contains_key(&object_id) {
            return Err(ReconstructionError::UnknownObject);
        }
        self.restored_pins.insert(object_id);
        Ok(())
    }

    pub fn reattest_device(
        &mut self,
        device: Pseudonym,
        supported_objects: impl IntoIterator<Item = ObjectId>,
    ) -> Result<(), ReconstructionError> {
        for object_id in supported_objects {
            let object = self
                .objects
                .get_mut(&object_id)
                .ok_or(ReconstructionError::UnknownObject)?;
            if object.state == ObjectState::ProtectedUnknown {
                object.state = ObjectState::Live;
            }
        }
        if self.required_devices.contains(&device) {
            self.reattested_devices.insert(device);
        }
        Ok(())
    }

    pub fn unfreeze(&mut self) -> Result<(), ReconstructionError> {
        if self.reattested_devices != self.required_devices {
            return Err(ReconstructionError::ReattestationIncomplete);
        }
        self.frozen = false;
        Ok(())
    }

    pub fn reclaim_after_rebuild(
        &self,
        object_id: ObjectId,
    ) -> Result<&RebuiltObject, ReconstructionError> {
        if self.frozen {
            return Err(ReconstructionError::ReclamationFrozen);
        }
        if self.restored_pins.contains(&object_id) {
            return Err(ReconstructionError::RestoredPin);
        }
        self.objects
            .get(&object_id)
            .ok_or(ReconstructionError::UnknownObject)
    }

    pub fn object(&self, object_id: &ObjectId) -> Option<&RebuiltObject> {
        self.objects.get(object_id)
    }

    pub fn used_bytes(&self) -> u64 {
        self.used_bytes
    }

    pub fn frozen(&self) -> bool {
        self.frozen
    }
}

pub fn begin_reconstruction<S: AccountRows>(
    rows: &S,
    now_ms: u64,
) -> Result<Vec<Effect>, ReconstructionError> {
    crate::cloud::rows::require_sql_integer("now_ms", now_ms)?;
    // The freeze marks the whole recovery episode, including the interval after
    // its last device attests and before unfreeze. Payload retries must not
    // recreate the remaining-device cursor in either interval.
    if rows.task(TaskKind::Freeze)?.is_some() {
        return Ok(Vec::new());
    }
    let required_devices = rows.roster()?.devices;
    let remaining = serde_json::to_string(&required_devices)
        .map_err(|error| RowsError::InvalidInput(error.to_string()))?;
    Ok(vec![
        Effect::SetTask(TaskRow {
            kind: TaskKind::Freeze,
            cursor: None,
            deadline: now_ms,
        }),
        Effect::SetTask(TaskRow {
            kind: TaskKind::Reconstruction,
            cursor: Some(remaining),
            deadline: now_ms,
        }),
    ])
}

pub fn admit_reconstructed_payload<S: AccountRows>(
    rows: &S,
    payload: SurvivingPayload,
    intent: Option<&DeleteIntent>,
    now_ms: u64,
) -> Result<Vec<Effect>, ReconstructionError> {
    crate::cloud::rows::require_sql_integer("now_ms", now_ms)?;
    crate::cloud::rows::require_sql_integer("wire_len", payload.wire_len)?;
    if let Some(existing) = rows.object(&payload.object_id)? {
        if existing.object_type == payload.object_type
            && existing.wire_len == payload.wire_len
            && existing.wire_b3 == payload.wire_b3
        {
            return Ok(Vec::new());
        }
        return Err(ReconstructionError::IntentBindingMismatch);
    }
    let state = match intent {
        Some(intent)
            if intent.object_id == payload.object_id && intent.wire_b3 == payload.wire_b3 =>
        {
            ObjectState::DeletePending
        }
        Some(_) => return Err(ReconstructionError::IntentBindingMismatch),
        None => ObjectState::ProtectedUnknown,
    };
    let mut registers = rows.registers()?;
    registers.used_bytes = registers
        .used_bytes
        .checked_add(payload.wire_len)
        .filter(|value| *value <= crate::cloud::rows::MAX_SQL_INTEGER)
        .ok_or_else(|| RowsError::InvalidInput("reconstruction quota overflow".into()))?;
    Ok(vec![
        Effect::InsertObject(ObjectRow {
            object_id: payload.object_id,
            object_type: payload.object_type,
            state,
            wire_len: payload.wire_len,
            wire_b3: payload.wire_b3,
            upload_seq: intent.map_or(0, |row| row.episode_seq),
            refcount: 0,
            unreferenced_since: Some(now_ms),
            session_provenance: None,
            claim_expiry: None,
        }),
        Effect::UpdateRegisters(registers),
    ])
}

#[allow(clippy::too_many_arguments)]
pub fn reattest_with_restored_pin<S: AccountRows>(
    rows: &S,
    authenticated_device: Pseudonym,
    device: Pseudonym,
    rank: u64,
    entry: EntryPseudonym,
    object_id: ObjectId,
    pin_id: PinId,
    now_ms: u64,
    expires_at: u64,
) -> Result<Vec<Effect>, ReconstructionError> {
    crate::cloud::rows::require_sql_integer("now_ms", now_ms)?;
    crate::cloud::rows::require_sql_integer("rank", rank)?;
    crate::cloud::rows::require_sql_integer("expires_at", expires_at)?;
    if authenticated_device != device || !rows.roster()?.devices.contains(&device) {
        return Err(RowsError::Conflict("reattest_device_mismatch".into()).into());
    }
    if expires_at <= now_ms
        || expires_at
            > now_ms
                .saturating_add(crate::cloud::rows::MAX_SESSION_CLAIM_TTL_MS)
                .min(crate::cloud::rows::MAX_SQL_INTEGER)
    {
        return Err(RowsError::Conflict("restored_pin_expiry_invalid".into()).into());
    }
    if rows.task(TaskKind::Freeze)?.is_none() {
        return Err(ReconstructionError::ReclamationFrozen);
    }
    rows.object(&object_id)?
        .ok_or(ReconstructionError::UnknownObject)?;
    if rows.delete_claim(&object_id)?.is_some() {
        return Err(RowsError::Conflict("object_delete_in_progress".into()).into());
    }
    let mut effects = Vec::new();
    let generation = rows
        .generation(&device, rank)?
        .ok_or_else(|| RowsError::NotFound("reconstruction_generation_missing".into()))?;
    if generation.state != GenerationState::Retained {
        return Err(RowsError::Conflict("reconstruction_generation_not_retained".into()).into());
    }
    if rows.generation_has_delete_claim(&device, rank)? {
        return Err(RowsError::Conflict("generation_delete_in_progress".into()).into());
    }
    let entry_row = rows.generation_entry(&device, rank, &entry)?;
    if entry_row
        .as_ref()
        .is_some_and(|row| row.entry_state != EntryState::Retained)
    {
        return Err(RowsError::Conflict("reconstruction_entry_not_retained".into()).into());
    }
    if entry_row.is_none() {
        effects.push(Effect::InsertGenerationEntry(GenerationEntryRow {
            device,
            rank,
            entry_pseudonym: entry,
            disposition: 0,
            object_count: 1,
            entry_state: EntryState::Retained,
        }));
    }
    let ids = IdSet::new(vec![object_id])?;
    let support = rows.support(&device, rank, &ids)?.into_iter().next();
    if support.is_none() {
        effects.push(Effect::InsertSupport(SupportRow {
            device,
            rank,
            object_id,
            active_entries: 1,
        }));
        effects.push(Effect::UpdateObjectRefcount {
            id: object_id,
            delta: 1,
        });
    }
    let mut after = None;
    let linked = loop {
        let page = rows.entry_support(&device, rank, &entry, after)?;
        if page.rows.contains(&object_id) {
            break true;
        }
        match page.next {
            Some(next) => after = Some(next),
            None => break false,
        }
    };
    if !linked {
        if support.is_some() {
            effects.push(Effect::UpdateSupportActiveEntries {
                dev: device,
                rank,
                id: object_id,
                delta: 1,
            });
            if support.as_ref().is_some_and(|row| row.active_entries == 0) {
                effects.push(Effect::UpdateObjectRefcount {
                    id: object_id,
                    delta: 1,
                });
            }
        }
        // Each distinct restored edge grows the declared and observed totals
        // together; retries of an existing edge grow neither.
        if let Some(mut row) = entry_row {
            row.object_count = row
                .object_count
                .checked_add(1)
                .filter(|count| *count <= crate::cloud::rows::MAX_SQL_INTEGER)
                .ok_or_else(|| RowsError::Conflict("entry_object_count_exhausted".into()))?;
            // Replacing the row would reset edges_seen, and rebuilding that
            // counter from the declared count would hide missing old edges.
            // Preserve observed evidence and add only the newly attested edge.
            effects.push(Effect::SetEntryObjectCount {
                dev: device,
                rank,
                entry,
                count: row.object_count,
            });
        }
        effects.push(Effect::UpdateEntryEdgesSeen {
            dev: device,
            rank,
            entry,
            delta: 1,
        });
        effects.push(Effect::InsertEntrySupport {
            dev: device,
            rank,
            entry,
            id: object_id,
        });
    }
    let pin = rows.pin(&pin_id)?;
    if pin
        .as_ref()
        .is_some_and(|pin| pin.device != device || pin.rank != rank || pin.expires_at <= now_ms)
    {
        return Err(RowsError::Conflict("restored_pin_binding_mismatch".into()).into());
    }
    if pin.is_none() {
        effects.push(Effect::InsertPin(PinRow {
            pin_id,
            device,
            rank,
            created_at: now_ms,
            expires_at,
        }));
    }

    // All required devices have already attested, but the episode remains
    // frozen until unfreeze. Additional payloads and retries need no new cursor.
    let Some(task) = rows.task(TaskKind::Reconstruction)? else {
        return Ok(effects);
    };
    let mut remaining = task
        .cursor
        .as_deref()
        .map(serde_json::from_str::<Vec<Pseudonym>>)
        .transpose()
        .map_err(|error| RowsError::InvalidInput(error.to_string()))?
        .unwrap_or_default();
    remaining.retain(|candidate| *candidate != device);
    if remaining.is_empty() {
        effects.push(Effect::ClearTask(TaskKind::Reconstruction));
    } else {
        effects.push(Effect::SetTask(TaskRow {
            kind: TaskKind::Reconstruction,
            cursor: Some(
                serde_json::to_string(&remaining)
                    .map_err(|error| RowsError::InvalidInput(error.to_string()))?,
            ),
            deadline: task.deadline,
        }));
    }
    Ok(effects)
}

pub fn unfreeze_reconstruction<S: AccountRows>(
    rows: &S,
) -> Result<Vec<Effect>, ReconstructionError> {
    if rows.task(TaskKind::Reconstruction)?.is_some() {
        return Err(ReconstructionError::ReattestationIncomplete);
    }
    if rows.task(TaskKind::Freeze)?.is_none() {
        return Ok(Vec::new());
    }
    Ok(vec![Effect::ClearTask(TaskKind::Freeze)])
}

pub fn reclaim_after_reconstruction<S: AccountRows>(
    rows: &S,
    object_id: ObjectId,
    now_ms: u64,
) -> Result<Vec<Effect>, ReconstructionError> {
    if rows.task(TaskKind::Freeze)?.is_some() {
        return Err(ReconstructionError::ReclamationFrozen);
    }
    let object = rows
        .object(&object_id)?
        .ok_or(ReconstructionError::UnknownObject)?;
    let mut after = None;
    loop {
        let page = rows.object_generations(&object_id, after)?;
        for (device, rank) in page.rows {
            if crate::cloud::reclamation::generation_pinned(rows, &device, rank, now_ms)? {
                return Err(ReconstructionError::RestoredPin);
            }
        }
        let Some(next) = page.next else {
            break;
        };
        after = Some(next);
    }
    // After the account object is lost, devices re-attest only their published
    // backups and restore pins. Nothing rebuilds which objects a session's latest
    // accepted update still names, because those lists live in the separate
    // session objects. So a rebuilt object with no recovered session owner stays
    // protected even once no backup or pin needs it: that absence does not prove
    // that no session needs it.
    if object.state == ObjectState::ProtectedUnknown && object.session_provenance.is_none() {
        return Err(RowsError::Conflict("reconstruction_session_provenance_unknown".into()).into());
    }
    Ok(crate::cloud::reclamation::claim_delete(
        rows, object_id, now_ms,
    )?)
}
