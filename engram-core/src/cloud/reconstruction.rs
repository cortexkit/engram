//! Disaster reconstruction decisions after loss of an account Durable Object.
//!
//! Delete intents are replayed before payload inventory, reclamation remains
//! frozen through reattestation, and restored pins participate in the first
//! post-unfreeze delete-claim predicate.

use std::collections::{BTreeMap, BTreeSet};

use crate::cloud::rows::{ObjectId, ObjectState, Pseudonym};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeleteIntent {
    pub object_id: ObjectId,
    pub wire_b3: [u8; 32],
    pub episode_seq: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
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
