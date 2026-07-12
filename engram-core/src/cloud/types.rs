//! Shared identifiers and request/response shapes of the modeled cloud
//! plane. Kept deliberately small: what the state machines' correctness
//! depends on, nothing else.

/// 128-bit ids appear as u64 in the model — collision-free by
/// construction here; width is irrelevant to the transition logic.
pub type DeviceId = u64;
pub type ObjectId = u64;
pub type SessionRef = u64;
pub type PubId = u64;

/// A CommitRef in the model: object id + commit hash stand-in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CommitRef {
    pub object_id: ObjectId,
    pub commit_hash: u64,
}

/// §2A signed-request envelope, model view: the fields the DO's
/// authorization decision consumes (REQ-2A-4/-7/-26).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Envelope {
    pub device: DeviceId,
    pub account_generation: u64,
    /// Client-chosen idempotency key: {pub_id | acquire_id | op-unique}.
    pub idem: u64,
    /// Attempt number where the protocol defines one ({pub_id, attempt}).
    pub attempt: u32,
}

/// Authorization outcome recorded in the account DO's durable execution
/// ledger (REQ-2A-7). The `authorization_seq` is the linearization point.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Authorized {
    pub authorization_seq: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Denied {
    NotRosterMember,
    StaleGeneration,
    StaleControlHead,
    Entitlement,
    Quota,
    PreconditionFailed,
}
