//! The account-DO request gateway: pure state-in/state-out processing
//! of §2A mutating requests. The Cloudflare DO shell persists the
//! sealed state through its SQL adapter and forwards request bytes;
//! every authorization decision remains here and is natively testable.
//!
//! Wire contract (POST /account/:id/op body):
//!   req_len u32 | signed_req wire | op body bytes
//! The envelope's body_digest must match the op body (verify_req).
//!
//! State: the verified control chain (raw records — the roster state
//! machine replays it on load; no derived state is trusted from
//! storage), the nonce ledger, head cells, and the generation. The
//! chain IS the authorization ground truth (§2A.2); replaying it on
//! every load makes a storage-tampered roster unrepresentable — a
//! corrupted chain fails verification and the DO refuses to serve.
//!
//! v1 slice ops: GENESIS_CREATE (bootstrap predicate: first record,
//! attestation checked by the Worker edge before forwarding — REQ-2A-8
//! marker carried), CONTROL_HEAD_CAS (roster/rotation/gc records),
//! MANIFEST_HEAD_CAS (device head cells, descendant-only enforced
//! client-side, CAS enforced here). The remaining ops join as their
//! slices land; unknown-but-valid ops answer NotImplemented — typed,
//! never silent.

use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

use crate::envelope::ObjectType;

use crate::control::RosterState;
use crate::signed_req::{verify_req, Operation, ReqError, SignedReq};

/// Sealed durable state and its passive persistence journal.
///
/// The gateway module is the only code allowed to mutate the live
/// collections. Workers receive a snapshot and a prepared drain instead of
/// reaching through the gateway into its maps.
pub mod state {
    use super::{
        DeleteQueueEntry, HeadRef, IntentRow, IssuedToken, ObjectRow, ReservationRow,
        RestorePinRow, SessionIndexRow, SessionRootsAttestInfo, SessionTailLedgerRow, SweepState,
        UploadBinding,
    };
    use serde::{Deserialize, Serialize};
    use std::collections::{BTreeMap, BTreeSet};

    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
    pub struct UsageDelta {
        pub r2_class_a_ops: u64,
        pub r2_class_b_ops: u64,
        pub do_sql_rows_written: u64,
        pub do_sql_rows_read: u64,
        pub do_requests: u64,
        pub worker_requests: u64,
        pub egress_bytes: u64,
    }

    impl UsageDelta {
        pub fn is_zero(self) -> bool {
            self == Self::default()
        }

        pub fn add_assign(&mut self, other: Self) {
            self.r2_class_a_ops = self.r2_class_a_ops.saturating_add(other.r2_class_a_ops);
            self.r2_class_b_ops = self.r2_class_b_ops.saturating_add(other.r2_class_b_ops);
            self.do_sql_rows_written = self
                .do_sql_rows_written
                .saturating_add(other.do_sql_rows_written);
            self.do_sql_rows_read = self.do_sql_rows_read.saturating_add(other.do_sql_rows_read);
            self.do_requests = self.do_requests.saturating_add(other.do_requests);
            self.worker_requests = self.worker_requests.saturating_add(other.worker_requests);
            self.egress_bytes = self.egress_bytes.saturating_add(other.egress_bytes);
        }
    }

    #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
    pub struct DirtySet {
        pub objects: BTreeSet<[u8; 16]>,
        pub retired: BTreeSet<[u8; 16]>,
        pub heads: BTreeSet<[u8; 16]>,
        pub reservation_parents: BTreeSet<([u8; 16], u32)>,
        pub reservation_children: BTreeSet<([u8; 16], u32)>,
        pub intents: BTreeSet<([u8; 16], u64)>,
        pub chain_appended_from: Option<u64>,
        pub nonces_touched: BTreeSet<[u8; 24]>,
        pub delete_queue: BTreeSet<[u8; 16]>,
        pub pins: BTreeSet<[u8; 16]>,
        pub applied_plans: BTreeSet<[u8; 32]>,
        pub reseed_unconfirmed_touched: bool,
        pub bulk_reset: bool,
        pub registers: bool,
        pub session_index: BTreeSet<[u8; 16]>,
        pub session_tail_ledger: BTreeSet<[u8; 16]>,
        pub session_reseed_touched: bool,
        pub session_recovery_touched: bool,
        pub generation_registry: BTreeSet<([u8; 16], u64)>,
        pub delete_attribution: BTreeSet<[u8; 16]>,
        pub retire_receipts: BTreeSet<[u8; 32]>,
        pub rank_hi: BTreeSet<[u8; 16]>,
        /// Usage events generated while serving requests or applying gateway
        /// state transitions. They are included in the same finalized snapshot
        /// as data-row changes so both are drained together.
        pub usage: UsageDelta,
    }

    /// Durable state machine for one published generation. The Q and D
    /// retirement phases are represented by one entry state machine rather
    /// than by separate operation kinds.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    pub enum EntryState {
        ActiveRetained,
        RetirementEligible,
        Quarantined,
        DeletePending,
        RetiredMetadata,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct GenerationEntry {
        pub device: [u8; 16],
        pub rank: u64,
        pub manifest_id: [u8; 16],
        pub parent_manifest: [u8; 16],
        pub closure: BTreeSet<[u8; 16]>,
        pub closure_bytes: u64,
        pub state: EntryState,
        pub registered_at_ms: u64,
        pub quarantined_at_ms: Option<u64>,
        pub q_plan_digest: Option<[u8; 32]>,
        pub delete_completion: Option<u32>,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    pub struct RetireReceipt {
        pub phase: u8,
        pub candidate_count: u32,
        pub recorded_at_ms: u64,
    }

    /// The smallest durable attribution needed to finish a D transition after
    /// a restart. It is intentionally keyed by object id in the hydration.
    pub type DeleteAttribution = ([u8; 16], u64);

    /// A typed persistence row used by the worker drain. Keeping the row kinds
    /// explicit prevents new registry state from being silently omitted from
    /// a delta transaction.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    pub enum DirtyRow {
        Registers,
        GenerationRegistry { device: [u8; 16], rank: u64 },
        DeleteAttribution([u8; 16]),
        RetireReceipt([u8; 32]),
        RankHi([u8; 16]),
    }

    impl DirtySet {
        pub fn is_empty(&self) -> bool {
            !self.bulk_reset
                && !self.registers
                && self.objects.is_empty()
                && self.retired.is_empty()
                && self.heads.is_empty()
                && self.reservation_parents.is_empty()
                && self.reservation_children.is_empty()
                && self.intents.is_empty()
                && self.chain_appended_from.is_none()
                && self.nonces_touched.is_empty()
                && self.delete_queue.is_empty()
                && self.pins.is_empty()
                && self.applied_plans.is_empty()
                && !self.reseed_unconfirmed_touched
                && self.session_index.is_empty()
                && self.session_tail_ledger.is_empty()
                && !self.session_reseed_touched
                && !self.session_recovery_touched
                && self.generation_registry.is_empty()
                && self.delete_attribution.is_empty()
                && self.retire_receipts.is_empty()
                && self.rank_hi.is_empty()
                && self.usage.is_zero()
        }

        pub fn mark_chain(&mut self, seq: u64) {
            self.chain_appended_from =
                Some(self.chain_appended_from.map_or(seq, |old| old.min(seq)));
        }
    }

    /// Durable acknowledgement for an applied GC phase.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct ReconstructionCursor {
        pub generation: u32,
        pub session: [u8; 16],
        pub phase: u8,
        pub last_key: Option<[u8; 16]>,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct AppliedPlan {
        pub phase: u8,
        pub chain_seq: u64,
        pub affected_count: u32,
        pub applied_at_ms: u64,
    }

    #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
    pub struct Hydration {
        pub chain: Vec<Vec<u8>>,
        pub chain_committed_at: BTreeMap<u64, u64>,
        pub nonces: BTreeMap<[u8; 24], u64>,
        pub heads: BTreeMap<[u8; 16], HeadRef>,
        pub head_closures: BTreeMap<[u8; 16], BTreeSet<[u8; 16]>>,
        pub closure_incomplete: BTreeSet<[u8; 16]>,
        pub applied_plans: BTreeMap<[u8; 32], AppliedPlan>,
        pub reconstruction_cursor: Option<ReconstructionCursor>,
        pub account_generation: u32,
        pub reservations: BTreeMap<([u8; 16], u32), ReservationRow>,
        pub objects: BTreeMap<[u8; 16], ObjectRow>,
        pub upload_bindings: BTreeMap<[u8; 16], UploadBinding>,
        pub upload_seq_hi: u64,
        pub retired_ids: BTreeSet<[u8; 16]>,
        pub pending_r2_delete: BTreeMap<[u8; 16], DeleteQueueEntry>,
        pub sweep: SweepState,
        pub quota_bytes: u64,
        pub used_bytes: u64,
        pub pin_generation: u64,
        pub gc_protection_generation: u64,
        pub restore_pins: BTreeMap<[u8; 16], RestorePinRow>,
        pub journal_intents: BTreeMap<[u8; 16], Vec<IntentRow>>,
        pub last_do_ms: u64,
        pub purging: bool,
        pub reseed_unconfirmed: Option<BTreeSet<[u8; 16]>>,
        pub reseed_inventory_pending: bool,
        pub session_index: BTreeMap<[u8; 16], SessionIndexRow>,
        pub session_tail_ledger: BTreeMap<[u8; 16], SessionTailLedgerRow>,
        pub session_claim_seq_hi: BTreeMap<[u8; 16], u64>,
        pub handle_signing_key: [u8; 32],
        pub handle_key_generation: u32,
        pub authorization_seq_hi: u64,
        pub session_protection_generation: u64,
        pub session_reseed_unacked: BTreeSet<[u8; 16]>,
        pub session_recovery_records: Vec<SessionIndexRow>,
        pub session_index_incomplete: bool,
        pub generation_registry: BTreeMap<([u8; 16], u64), GenerationEntry>,
        pub delete_attribution: BTreeMap<[u8; 16], DeleteAttribution>,
        pub retire_receipts: BTreeMap<[u8; 32], RetireReceipt>,
        pub rank_hi: BTreeMap<[u8; 16], u64>,
        pub retention_n: u8,
        pub retention_migration_pending: bool,
        pub migration_pending_devices: BTreeSet<[u8; 16]>,
        /// Completeness frontier for each device whose retention migration is
        /// in progress. It starts at the last historical submission and advances
        /// to the current head only across persisted parent links.
        pub migration_registration_frontiers: BTreeMap<[u8; 16], [u8; 16]>,
        pub retention_registry_generation: BTreeMap<[u8; 16], u64>,
        /// Last successful ManifestRetire execution per target device. This
        /// durable timestamp gates publication while a registry is over cap.
        pub last_retire_executed_at_ms: BTreeMap<[u8; 16], u64>,
        pub registry_incomplete: BTreeSet<[u8; 16]>,
        pub session_roots_attested: BTreeMap<[u8; 16], BTreeSet<[u8; 16]>>,
        pub session_roots_attest_info: BTreeMap<[u8; 16], SessionRootsAttestInfo>,
        /// At most one account-issued authorization may remain unresolved for
        /// each signer and operation class. The next signed request must
        /// acknowledge it before another handle is minted.
        pub unresolved_authorizations: BTreeMap<([u8; 16], u8), u64>,
        /// Recently minted worker-token identifiers. The token itself is
        /// bearer-only and is never persisted.
        pub issued_tokens: Vec<IssuedToken>,
    }

    impl Hydration {
        /// Count objects currently held back from deletion in the legacy
        /// hydration projection.
        pub fn quarantine_count(&self) -> usize {
            self.objects
                .values()
                .filter(|row| {
                    matches!(
                        row.state,
                        super::ObjectState::Quarantined { .. } | super::ObjectState::DeletePending
                    )
                })
                .count()
        }
    }

    /// A snapshot plus its coalesced write intent. The worker consumes this
    /// value synchronously while constructing SQL statements.
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct PreparedDrain {
        /// On the normal path this contains only the rows named by `dirty`,
        /// plus the bounded register projection. `prepared_full_drain` is the
        /// sole accessor that returns a complete hydration for bulk reset.
        pub snapshot: Hydration,
        /// Sequence number represented by `snapshot.chain[0]` when this is a
        /// delta drain. A full drain leaves it unset.
        pub chain_start: Option<u64>,
        pub dirty: DirtySet,
        pub register_payload: Vec<u8>,
        pub audit_ran: bool,
    }

    // Registers are deliberately bounded. The session object's attest state
    // is bounded per session by SESSION_ATTEST_DEVICE_CAP devices of at most
    // MAX_PROTECTED_UNION roots each; larger cardinality-bearing collections
    // are emitted as table rows.
}

pub use state::{
    AppliedPlan, DeleteAttribution, DirtyRow, DirtySet, EntryState, GenerationEntry,
    Hydration as GatewayHydration, PreparedDrain, ReconstructionCursor, RetireReceipt, UsageDelta,
};

/// Classify types that may consume a publication reservation.
///
/// Match the wire enum rather than a discriminant range so adding a new object
/// type remains fail-closed until its publication semantics are set.
pub fn is_publication_object_type(object_type: u8) -> bool {
    matches!(
        ObjectType::from_u8(object_type),
        Some(
            ObjectType::Chunk
                | ObjectType::Slab
                | ObjectType::Manifest
                | ObjectType::HeaderArchive
                | ObjectType::PageMap
        )
    )
}

/// Classify payloads that may be members of a generation closure.
///
/// Closure membership is deliberately distinct from GC collectibility:
/// neither policy can silently widen when the other changes.
pub fn is_closure_member_type(object_type: u8) -> bool {
    matches!(
        ObjectType::from_u8(object_type),
        Some(ObjectType::Chunk | ObjectType::Slab | ObjectType::PageMap)
    )
}

/// The account's durable view of a session identity.  Retired rows remain
/// forever so a new session can never reuse an old reference.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssuedToken {
    pub jti: [u8; 16],
    pub device_pseudonym: [u8; 16],
    pub iat_ms: u64,
    pub exp_ms: u64,
}

/// Pure output of the DeviceAuth mint predicate. The Worker persists the
/// receipt and nonce in the same Durable Object transaction before returning
/// the bearer token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceAuthMint {
    pub token: String,
    pub receipt: IssuedToken,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionIndexRow {
    pub session_ref: [u8; 16],
    pub registered_at_generation: u32,
    /// 0 = live, 1 = retired.
    pub state: u8,
    /// Stored as bytes because serde's portable array support stops at 32.
    /// The session DO derives 48 bytes as its current header hash followed by
    /// a zero-padded big-endian terminal token sequence; the gateway validates
    /// that exact width before accepting it.
    pub terminal_root: Option<Vec<u8>>,
    pub last_settled_token_seq: u64,
}

/// Durable per-device summary of a signed root-set attestation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionRootsAttestInfo {
    pub signer_pseudonym: [u8; 16],
    pub received_at_ms: u64,
    pub live_count: u32,
    pub retired_count: u32,
    pub roots_digest: [u8; 32],
}

/// Birth-time protection for a session tail object.  Upload and protection
/// state are separate because an upload can finish before a token references
/// it, and settlement can only narrow protection after its cutoff is known.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionTailLedgerRow {
    pub object_id: [u8; 16],
    pub session_ref: [u8; 16],
    pub claim_seq: u64,
    /// 0 = claimed, 1 = finalized, 2 = aborted.
    pub upload: u8,
    /// 0 = provisional, 1 = token-referenced, 2 = released.
    pub protection: u8,
}

pub const SESSION_ATTEST_DEVICE_CAP: usize = 256;
pub const SESSION_UPLOAD_CLAIMED: u8 = 0;
pub const SESSION_UPLOAD_FINALIZED: u8 = 1;
pub const SESSION_UPLOAD_ABORTED: u8 = 2;
pub const SESSION_PROTECTION_PROVISIONAL: u8 = 0;
pub const SESSION_PROTECTION_TOKEN_REFERENCED: u8 = 1;
pub const SESSION_PROTECTION_RELEASED: u8 = 2;

/// Server-attested object lifecycle. `UploadPending` is visible only
/// between a Worker claim and registration; every GC pass refuses it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ObjectState {
    UploadPending,
    Live,
    Quarantined {
        plan_digest: [u8; 32],
        quarantined_at_ms: u64,
    },
    DeletePending,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectRow {
    pub bytes: u64,
    pub pin_count: u32,
    pub object_type: u8,
    pub upload_seq: u64,
    pub wire_b3: [u8; 32],
    pub state: ObjectState,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UploadBinding {
    pub pub_id: Option<[u8; 16]>,
    pub attempt: u32,
    pub object_type: u8,
    pub bytes: u64,
    pub wire_b3: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeleteQueueEntry {
    pub account_generation: u32,
    pub delete_token: [u8; 16],
    pub object_type: u8,
    pub bytes: u64,
    pub wire_b3: [u8; 32],
}

const RETIRED_OBJECT_TOMBSTONE_PREFIX: &[u8] = b"engram/r2-retired/v1";

/// Encode the permanent canonical-key fence installed when an expired upload
/// claim may still have an R2 PUT in flight. Replacing the payload with this
/// short value is linearizable with R2's create-if-absent upload: an earlier
/// PUT is overwritten, while a later PUT sees an occupied key and is refused.
pub fn retired_object_tombstone(delete_token: [u8; 16]) -> Vec<u8> {
    let mut body = Vec::with_capacity(RETIRED_OBJECT_TOMBSTONE_PREFIX.len() + delete_token.len());
    body.extend_from_slice(RETIRED_OBJECT_TOMBSTONE_PREFIX);
    body.extend_from_slice(&delete_token);
    body
}

/// Recognize a canonical-key retirement fence without interpreting arbitrary
/// short or malformed object bytes as a tombstone.
pub fn retired_object_tombstone_token(body: &[u8]) -> Option<[u8; 16]> {
    let token = body.strip_prefix(RETIRED_OBJECT_TOMBSTONE_PREFIX)?;
    (token.len() == 16).then(|| token.try_into().expect("tombstone token length checked"))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestorePinRow {
    pub object_ids: BTreeSet<[u8; 16]>,
    pub expires_do_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GcLease {
    pub lease_id: [u8; 16],
    pub owner: [u8; 32],
    pub sweep_epoch: u64,
    pub inventory_cutoff: u64,
    pub expires_do_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActiveGcPlan {
    pub phase: u8,
    pub plan_digest: [u8; 32],
    pub signer: [u8; 32],
    pub chain_seq: u64,
    pub chain_parent: [u8; 32],
    pub q_plan_digest: Option<[u8; 32]>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SweepState {
    pub sweep_epoch: u64,
    pub lease: Option<GcLease>,
    pub current_plan: Option<ActiveGcPlan>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GcCandidate {
    pub object_id: [u8; 16],
    pub object_type: u8,
    pub upload_seq: u64,
    pub quarantined_at_ms: Option<u64>,
    pub q_plan_digest: Option<[u8; 32]>,
}

/// Canonical client plan. The chain anchor deliberately binds
/// pre-signing facts `(seq,parent,signer)` because including the record
/// hash would be circular: that hash already covers `plan_digest`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GcPlan {
    /// Digest of the complete lease-bound inventory snapshot used to author
    /// this plan. A plan without a complete snapshot is not admissible.
    pub snapshot_digest: [u8; 32],
    pub phase: u8,
    pub lease_id: [u8; 16],
    pub sweep_epoch: u64,
    pub inventory_cutoff: u64,
    pub chain_seq: u64,
    pub chain_parent: [u8; 32],
    pub gc_protection_generation: u64,
    pub session_protection_generation: u64,
    pub expected_pin_generation: u64,
    pub expected_heads: BTreeMap<[u8; 16], HeadRef>,
    pub candidates: Vec<GcCandidate>,
    pub client_live_set_digest: [u8; 32],
    pub q_plan_digest: Option<[u8; 32]>,
    pub plan_digest: [u8; 32],
}

pub const GC_GRACE_MS: u64 = 21 * 24 * 60 * 60 * 1000;
pub const MAX_GC_CANDIDATES: usize = 512;
pub const MAX_CLOSURE_IDS: usize = 1_000_000;
pub const GC_SNAPSHOT_PAGE_SIZE: usize = 256;

// --- Retention registry constants (spec §3.5, §6.3, §8.5) ---
/// Steady-state cap on registry entries per device (spec §3.5). A device may
/// publish over the cap only while it is actively retiring old entries.
/// At one daily generation, 64 entries span roughly 64 days; event/manual
/// captures consume entries too, so this is a count cap, not a time guarantee.
pub const MAX_REGISTRY_ENTRIES_PER_DEVICE: usize = 64;
/// Maximum serialized closure bytes per device's registry (spec §3.5).
pub const MAX_REGISTRY_BYTES_PER_DEVICE: u64 = 8 * 1024 * 1024;
/// Maximum entries a single device may register during migration (§8.5).
pub const MAX_MIGRATION_ENTRIES_PER_DEVICE: usize = 1024;
/// Maximum candidates in one retire batch (§6.3).
pub const MAX_RETIRE_BATCH: usize = 256;
/// Domain separator for account-lifetime ManifestRetire plan digests.
///
/// Manifest retirement is not generic object GC: keeping a distinct domain
/// prevents a valid generic-GC preimage from being replayed as a manifest
/// retirement claim with the same account and signer context.
pub const MANIFEST_RETIRE_PLAN_DOMAIN: &[u8] = b"engram/v1/manifest-retire-plan";
const MANIFEST_RETIRE_PLAN_VERSION: u8 = 1;
/// Time after a successful ManifestRetire execution during which an over-cap
/// publication is admitted; twice the garbage-collection grace period.
/// This remains 42 days (roughly 42 daily publications), not a generation cap.
pub const OVERAGE_PROGRESS_WINDOW_MS: u64 = 2 * GC_GRACE_MS;
/// A row exposed by the lease-bound snapshot and the read-only preview.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GcSnapshotRow {
    pub object_id: [u8; 16],
    pub object_type: u8,
    pub state: ObjectState,
    pub wire_bytes: u64,
    pub upload_seq: u64,
    pub gc_protected: bool,
    pub q_plan_digest: Option<[u8; 32]>,
    pub quarantined_at_ms: Option<u64>,
    pub delete_not_before_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GcSnapshotPage {
    pub pin_generation: u64,
    pub gc_protection_generation: u64,
    pub session_protection_generation: u64,
    pub sweep_epoch: u64,
    pub inventory_cutoff: u64,
    pub server_now_ms: u64,
    pub heads: BTreeMap<[u8; 16], HeadRef>,
    pub rows: Vec<GcSnapshotRow>,
    pub next_cursor: Option<[u8; 16]>,
    pub terminal: bool,
    pub total_count: u64,
    pub page_digest: [u8; 32],
    pub snapshot_digest: [u8; 32],
}
const GC_PLAN_VERSION: u8 = 1;

/// Compute the account-bound, domain-separated digest of a ManifestRetire
/// claim body. The body carries its digest at bytes 1..33; that field is
/// excluded from the preimage so a signer can construct the request without a
/// circular hash. The account, generation, signer, phase, lease, chain
/// anchor, per-device generations, and ordered candidates are all covered.
pub fn manifest_retire_plan_digest(
    account_id: [u8; 16],
    account_generation: u32,
    signer: [u8; 32],
    body: &[u8],
) -> Result<[u8; 32], GatewayError> {
    const HEADER_LEN: usize = 141;
    if body.len() < HEADER_LEN {
        return Err(GatewayError::Malformed);
    }
    let phase = body[0];
    if !matches!(phase, 1 | 2) {
        return Err(GatewayError::Malformed);
    }
    let count = u32::from_le_bytes(
        body[137..141]
            .try_into()
            .map_err(|_| GatewayError::Malformed)?,
    ) as usize;
    if count == 0 || count > MAX_RETIRE_BATCH {
        return Err(GatewayError::Malformed);
    }
    const CANDIDATE_LEN: usize = 88;
    let remaining = body.len() - HEADER_LEN;
    if remaining != count * CANDIDATE_LEN {
        return Err(GatewayError::Malformed);
    }
    let mut preimage = Vec::with_capacity(MANIFEST_RETIRE_PLAN_DOMAIN.len() + body.len() + 53);
    preimage.extend_from_slice(MANIFEST_RETIRE_PLAN_DOMAIN);
    preimage.push(MANIFEST_RETIRE_PLAN_VERSION);
    preimage.extend_from_slice(&account_id);
    preimage.extend_from_slice(&account_generation.to_le_bytes());
    preimage.extend_from_slice(&signer);
    preimage.push(phase);
    // Include the complete body except its self-referential digest. The
    // The preceding framing and length checks ensure that the body associated
    // with this registry generation has one unambiguous byte encoding, so
    // hashing it produces a stable preimage.
    preimage
        .extend_from_slice(&body[33..33 + 16 + 8 + 8 + 8 + 32 + 32 + 4 + count * CANDIDATE_LEN]);
    Ok(*blake3::hash(&preimage).as_bytes())
}

impl GcPlan {
    fn push_len(out: &mut Vec<u8>, len: usize) {
        out.extend_from_slice(&(len as u32).to_le_bytes());
    }

    /// Versioned, length-prefixed plan preimage. Map iteration and the
    /// candidate ordering are canonical and duplicate-free.
    pub fn canonical_preimage(
        &self,
        account_id: [u8; 16],
        account_generation: u32,
        signer: [u8; 32],
    ) -> Result<Vec<u8>, GatewayError> {
        if !matches!(self.phase, 1 | 2)
            || self.candidates.is_empty()
            || self.candidates.len() > MAX_GC_CANDIDATES
        {
            return Err(GatewayError::Malformed);
        }
        if self
            .candidates
            .windows(2)
            .any(|pair| pair[0].object_id >= pair[1].object_id)
        {
            return Err(GatewayError::Malformed);
        }
        if (self.phase == 1 && self.q_plan_digest.is_some())
            || (self.phase == 2 && self.q_plan_digest.is_none())
        {
            return Err(GatewayError::Malformed);
        }
        let mut out = Vec::new();
        out.extend_from_slice(b"engram/gc-plan");
        out.push(GC_PLAN_VERSION);
        out.extend_from_slice(&self.snapshot_digest);
        out.extend_from_slice(&account_id);
        out.extend_from_slice(&account_generation.to_le_bytes());
        out.push(self.phase);
        out.extend_from_slice(&self.lease_id);
        out.extend_from_slice(&self.sweep_epoch.to_le_bytes());
        out.extend_from_slice(&self.inventory_cutoff.to_le_bytes());
        out.extend_from_slice(&self.chain_seq.to_le_bytes());
        out.extend_from_slice(&self.chain_parent);
        out.extend_from_slice(&signer);
        out.extend_from_slice(&self.gc_protection_generation.to_le_bytes());
        out.extend_from_slice(&self.session_protection_generation.to_le_bytes());
        out.extend_from_slice(&self.expected_pin_generation.to_le_bytes());
        Self::push_len(&mut out, self.expected_heads.len());
        for (pseudonym, head) in &self.expected_heads {
            out.extend_from_slice(pseudonym);
            push_head_ref(&mut out, head);
        }
        Self::push_len(&mut out, self.candidates.len());
        for candidate in &self.candidates {
            out.extend_from_slice(&candidate.object_id);
            out.push(candidate.object_type);
            out.extend_from_slice(&candidate.upload_seq.to_le_bytes());
            match self.phase {
                1 if candidate.quarantined_at_ms.is_none() && candidate.q_plan_digest.is_none() => {
                }
                2 => {
                    out.extend_from_slice(
                        &candidate
                            .quarantined_at_ms
                            .ok_or(GatewayError::Malformed)?
                            .to_le_bytes(),
                    );
                    out.extend_from_slice(&candidate.q_plan_digest.ok_or(GatewayError::Malformed)?);
                }
                _ => return Err(GatewayError::Malformed),
            }
        }
        out.extend_from_slice(&self.client_live_set_digest);
        if let Some(q) = self.q_plan_digest {
            out.extend_from_slice(&q);
        }
        Ok(out)
    }

    pub fn compute_digest(
        &self,
        account_id: [u8; 16],
        account_generation: u32,
        signer: [u8; 32],
    ) -> Result<[u8; 32], GatewayError> {
        Ok(
            *blake3::hash(&self.canonical_preimage(account_id, account_generation, signer)?)
                .as_bytes(),
        )
    }

    pub fn to_body(&self) -> Result<Vec<u8>, GatewayError> {
        let mut out = vec![GC_PLAN_VERSION];
        out.extend_from_slice(&self.snapshot_digest);
        out.push(self.phase);
        out.extend_from_slice(&self.lease_id);
        out.extend_from_slice(&self.sweep_epoch.to_le_bytes());
        out.extend_from_slice(&self.inventory_cutoff.to_le_bytes());
        out.extend_from_slice(&self.chain_seq.to_le_bytes());
        out.extend_from_slice(&self.chain_parent);
        out.extend_from_slice(&self.gc_protection_generation.to_le_bytes());
        out.extend_from_slice(&self.session_protection_generation.to_le_bytes());
        out.extend_from_slice(&self.expected_pin_generation.to_le_bytes());
        Self::push_len(&mut out, self.expected_heads.len());
        for (pseudonym, head) in &self.expected_heads {
            out.extend_from_slice(pseudonym);
            push_head_ref(&mut out, head);
        }
        Self::push_len(&mut out, self.candidates.len());
        for candidate in &self.candidates {
            out.extend_from_slice(&candidate.object_id);
            out.push(candidate.object_type);
            out.extend_from_slice(&candidate.upload_seq.to_le_bytes());
            if self.phase == 2 {
                out.extend_from_slice(
                    &candidate
                        .quarantined_at_ms
                        .ok_or(GatewayError::Malformed)?
                        .to_le_bytes(),
                );
                out.extend_from_slice(&candidate.q_plan_digest.ok_or(GatewayError::Malformed)?);
            }
        }
        out.extend_from_slice(&self.client_live_set_digest);
        if self.phase == 2 {
            out.extend_from_slice(&self.q_plan_digest.ok_or(GatewayError::Malformed)?);
        }
        out.extend_from_slice(&self.plan_digest);
        Ok(out)
    }

    pub fn from_body(body: &[u8]) -> Result<Self, GatewayError> {
        let mut at = 0usize;
        let take = |at: &mut usize, n: usize| -> Result<&[u8], GatewayError> {
            let value = body.get(*at..*at + n).ok_or(GatewayError::Malformed)?;
            *at += n;
            Ok(value)
        };
        if *take(&mut at, 1)?.first().unwrap() != GC_PLAN_VERSION {
            return Err(GatewayError::Malformed);
        }
        let snapshot_digest = take(&mut at, 32)?.try_into().unwrap();
        let phase = *take(&mut at, 1)?.first().unwrap();
        if !matches!(phase, 1 | 2) {
            return Err(GatewayError::Malformed);
        }
        let lease_id = take(&mut at, 16)?.try_into().unwrap();
        let sweep_epoch = u64::from_le_bytes(take(&mut at, 8)?.try_into().unwrap());
        let inventory_cutoff = u64::from_le_bytes(take(&mut at, 8)?.try_into().unwrap());
        let chain_seq = u64::from_le_bytes(take(&mut at, 8)?.try_into().unwrap());
        let chain_parent = take(&mut at, 32)?.try_into().unwrap();
        let gc_protection_generation = u64::from_le_bytes(take(&mut at, 8)?.try_into().unwrap());
        let session_protection_generation =
            u64::from_le_bytes(take(&mut at, 8)?.try_into().unwrap());
        let expected_pin_generation = u64::from_le_bytes(take(&mut at, 8)?.try_into().unwrap());
        let head_count = u32::from_le_bytes(take(&mut at, 4)?.try_into().unwrap()) as usize;
        if head_count > 4096 {
            return Err(GatewayError::Malformed);
        }
        let mut expected_heads = BTreeMap::new();
        for _ in 0..head_count {
            let pseudonym = take(&mut at, 16)?.try_into().unwrap();
            let head = parse_head_ref(take(&mut at, 53)?)?;
            if expected_heads.insert(pseudonym, head).is_some() {
                return Err(GatewayError::Malformed);
            }
        }
        let candidate_count = u32::from_le_bytes(take(&mut at, 4)?.try_into().unwrap()) as usize;
        if candidate_count == 0 || candidate_count > MAX_GC_CANDIDATES {
            return Err(GatewayError::Malformed);
        }
        let mut candidates = Vec::with_capacity(candidate_count);
        for _ in 0..candidate_count {
            let object_id = take(&mut at, 16)?.try_into().unwrap();
            let object_type = *take(&mut at, 1)?.first().unwrap();
            let upload_seq = u64::from_le_bytes(take(&mut at, 8)?.try_into().unwrap());
            let (quarantined_at_ms, q_plan_digest) = if phase == 2 {
                (
                    Some(u64::from_le_bytes(take(&mut at, 8)?.try_into().unwrap())),
                    Some(take(&mut at, 32)?.try_into().unwrap()),
                )
            } else {
                (None, None)
            };
            candidates.push(GcCandidate {
                object_id,
                object_type,
                upload_seq,
                quarantined_at_ms,
                q_plan_digest,
            });
        }
        let client_live_set_digest = take(&mut at, 32)?.try_into().unwrap();
        let q_plan_digest = if phase == 2 {
            Some(take(&mut at, 32)?.try_into().unwrap())
        } else {
            None
        };
        let plan_digest = take(&mut at, 32)?.try_into().unwrap();
        if at != body.len() {
            return Err(GatewayError::Malformed);
        }
        let plan = Self {
            snapshot_digest,
            phase,
            lease_id,
            sweep_epoch,
            inventory_cutoff,
            chain_seq,
            chain_parent,
            gc_protection_generation,
            session_protection_generation,
            expected_pin_generation,
            expected_heads,
            candidates,
            client_live_set_digest,
            q_plan_digest,
            plan_digest,
        };
        // Canonical ordering and phase-specific fields are validated by
        // constructing the preimage later with authenticated context.
        if plan
            .candidates
            .windows(2)
            .any(|pair| pair[0].object_id >= pair[1].object_id)
        {
            return Err(GatewayError::Malformed);
        }
        Ok(plan)
    }
}

fn push_head_ref(out: &mut Vec<u8>, head: &HeadRef) {
    out.extend_from_slice(&head.0);
    out.extend_from_slice(&head.1);
    out.extend_from_slice(&head.2.to_le_bytes());
    out.push(head.3);
}

fn parse_head_ref(body: &[u8]) -> Result<HeadRef, GatewayError> {
    if body.len() != 53 {
        return Err(GatewayError::Malformed);
    }
    Ok((
        body[0..16].try_into().unwrap(),
        body[16..48].try_into().unwrap(),
        u32::from_le_bytes(body[48..52].try_into().unwrap()),
        body[52],
    ))
}

/// Append one admitted row's contribution to the full-inventory snapshot
/// digest preimage. This is the single source of truth for the per-row digest
/// encoding, shared by the standalone inventory digest and the paged snapshot's
/// single-pass digest so the two cannot diverge byte-for-byte.
#[allow(clippy::too_many_arguments)]
fn append_snapshot_digest_row(
    out: &mut Vec<u8>,
    object_id: &[u8; 16],
    object_type: u8,
    wire_bytes: u64,
    upload_seq: u64,
    gc_protected: bool,
    state: &ObjectState,
) {
    out.extend_from_slice(object_id);
    out.push(object_type);
    out.extend_from_slice(&wire_bytes.to_le_bytes());
    out.extend_from_slice(&upload_seq.to_le_bytes());
    out.push(u8::from(gc_protected));
    match state {
        ObjectState::UploadPending => out.push(0),
        ObjectState::Live => out.push(1),
        ObjectState::Quarantined {
            plan_digest,
            quarantined_at_ms,
        } => {
            out.push(2);
            out.extend_from_slice(plan_digest);
            out.extend_from_slice(&quarantined_at_ms.to_le_bytes());
        }
        ObjectState::DeletePending => out.push(3),
    }
}

/// Incrementally computes the complete-inventory digest used by GC snapshot
/// pages. Callers must append every admitted row in ascending object-id order.
/// The row count precedes the rows in the digest preimage, so it is supplied
/// when the builder is created rather than inferred at the end of the stream.
pub struct GcSnapshotDigestBuilder {
    hasher: blake3::Hasher,
    row_material: Vec<u8>,
}

impl GcSnapshotDigestBuilder {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        sweep_epoch: u64,
        inventory_cutoff: u64,
        pin_generation: u64,
        gc_protection_generation: u64,
        session_protection_generation: u64,
        heads: &BTreeMap<[u8; 16], HeadRef>,
        total_count: u64,
    ) -> Self {
        let mut header = Vec::new();
        header.extend_from_slice(b"engram/gc-snapshot");
        header.push(1);
        header.extend_from_slice(&sweep_epoch.to_le_bytes());
        header.extend_from_slice(&inventory_cutoff.to_le_bytes());
        header.extend_from_slice(&pin_generation.to_le_bytes());
        header.extend_from_slice(&gc_protection_generation.to_le_bytes());
        header.extend_from_slice(&session_protection_generation.to_le_bytes());
        header.extend_from_slice(&(heads.len() as u32).to_le_bytes());
        for (device, head) in heads {
            header.extend_from_slice(device);
            push_head_ref(&mut header, head);
        }
        header.extend_from_slice(&total_count.to_le_bytes());
        let mut hasher = blake3::Hasher::new();
        hasher.update(&header);
        Self {
            hasher,
            row_material: Vec::new(),
        }
    }

    pub fn append(&mut self, row: &GcSnapshotRow) {
        self.row_material.clear();
        append_snapshot_digest_row(
            &mut self.row_material,
            &row.object_id,
            row.object_type,
            row.wire_bytes,
            row.upload_seq,
            row.gc_protected,
            &row.state,
        );
        self.hasher.update(&self.row_material);
    }

    pub fn finish(self) -> [u8; 32] {
        *self.hasher.finalize().as_bytes()
    }
}

/// Compute the chained digest for exactly one ordered GC snapshot page.
pub fn gc_snapshot_page_digest(previous_page_digest: [u8; 32], rows: &[GcSnapshotRow]) -> [u8; 32] {
    let mut material = Vec::new();
    material.extend_from_slice(b"engram/gc-snapshot-page");
    material.extend_from_slice(&previous_page_digest);
    for row in rows {
        material.extend_from_slice(&row.object_id);
        material.push(row.object_type);
        material.extend_from_slice(&row.wire_bytes.to_le_bytes());
        material.extend_from_slice(&row.upload_seq.to_le_bytes());
        material.push(u8::from(row.gc_protected));
    }
    *blake3::hash(&material).as_bytes()
}

/// One journal-intent registration: (intent_seq, object_id, kind)
/// where kind: 0 intent | 1 landed | 2 rollup.
pub type IntentRow = (u64, [u8; 16], u8);

/// A head cell's CommitRef fields: (object_id, commit_hash, key_epoch,
/// encoding_id).
pub type HeadRef = ([u8; 16], [u8; 32], u32, u8);

/// One reservation row (design §7 RESERVED; V18 lifecycle).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReservationRow {
    pub pub_id: [u8; 16],
    pub attempt: u32,
    pub intent_digest: [u8; 32],
    pub bytes: u64,
    pub pins: Vec<[u8; 16]>,
    /// The publication-class object-ids this reservation AUTHORIZES for
    /// upload (audit #2b). A PUT of a publication object is admitted
    /// only if its id is in some OPEN reservation's set — an attacker
    /// without a reservation cannot spend R2 storage. Bounded because
    /// the reservation counted these objects' bytes against quota.
    pub upload_ids: Vec<[u8; 16]>,
    /// 0 reserved | 1 finalized | 2 aborted | 3 expired
    pub state: u8,
    pub expires_do_ms: u64,
}

/// Server-side ceiling on a signed request's declared freshness window
/// (§2A: proofs are ~2-minute artifacts). Without this cap a captured
/// envelope with an attacker-chosen distant `expiry_do_ms` would stay
/// replayable until that expiry AND pin its nonce in the durable nonce
/// map for the same unbounded window. A small allowance above the
/// client's 120s covers clock skew between client mint and DO receipt.
pub const MAX_ENVELOPE_WINDOW_MS: u64 = 5 * 60 * 1_000;

/// Envelope freshness, both directions: not yet expired (DO clock) and
/// not declaring a window beyond the server ceiling.
fn check_envelope_freshness(req: &SignedReq, now_do_ms: u64) -> Result<(), GatewayError> {
    if now_do_ms >= req.expiry_do_ms {
        return Err(GatewayError::Expired);
    }
    if req.expiry_do_ms.saturating_sub(now_do_ms) > MAX_ENVELOPE_WINDOW_MS {
        return Err(GatewayError::Precondition(
            "envelope expiry exceeds the freshness window",
        ));
    }
    Ok(())
}

fn verify_write_envelope_fences(
    req: &SignedReq,
    now_do_ms: u64,
    current_generation: u32,
    nonce_seen: bool,
    purging: bool,
    reseed_frozen: bool,
    allow_when_purging: bool,
) -> Result<(), GatewayError> {
    check_envelope_freshness(req, now_do_ms)?;
    if nonce_seen {
        return Err(GatewayError::NonceReplayed);
    }
    if req.account_generation != current_generation {
        return Err(GatewayError::Req(ReqError::StaleGeneration));
    }
    if purging && !allow_when_purging {
        return Err(GatewayError::Precondition("account is being purged"));
    }
    if reseed_frozen {
        return Err(GatewayError::Precondition(
            "account writes are frozen pending post-reseed head confirmation",
        ));
    }
    Ok(())
}

fn verify_standard_write_envelope_fences(
    req: &SignedReq,
    now_do_ms: u64,
    current_generation: u32,
    nonce_seen: bool,
    purging: bool,
    reseed_frozen: bool,
) -> Result<(), GatewayError> {
    verify_write_envelope_fences(
        req,
        now_do_ms,
        current_generation,
        nonce_seen,
        purging,
        reseed_frozen,
        false,
    )
}

/// Enforce the state fences that `process_with_seed` applies before dispatch.
/// Keeping this predicate public lets the Worker use a narrow SQL transaction
/// without creating a second, weaker DeviceAuth policy.
/// A device-auth mint is fenced by every ordinary write check EXCEPT the purge
/// flag. Minting confers no authority to mutate the account: the token it issues
/// is refused on account lifecycle operations, and every mutating op re-checks
/// the purge fence on its own path, so a token minted mid-purge can still only
/// reach purge-safe routes.
///
/// Exempting it is load-bearing rather than convenient. Deleting a large
/// account's objects takes hundreds of bounded R2 slices, far more than an
/// account JWT's 900s lifetime spans, so a sweep that cannot self-credential
/// requires a human login every fifteen minutes until it finishes. Fencing the
/// mint made the purge fence self-blocking: it denied the credential that the
/// only remaining legal operation needs.
pub fn verify_device_auth_fences(
    req: &SignedReq,
    now_do_ms: u64,
    current_generation: u32,
    nonce_seen: bool,
    purging: bool,
    reseed_frozen: bool,
) -> Result<(), GatewayError> {
    verify_write_envelope_fences(
        req,
        now_do_ms,
        current_generation,
        nonce_seen,
        purging,
        reseed_frozen,
        true,
    )
}

/// Apply the same time, account-generation, nonce, and post-reseed checks in
/// both purge-request storage paths. A fresh request remains admissible after
/// the purge flag is set so callers can safely retry and resume deletion.
pub fn verify_account_purge_envelope_fences(
    req: &SignedReq,
    now_do_ms: u64,
    current_generation: u32,
    nonce_seen: bool,
    purging: bool,
    reseed_frozen: bool,
) -> Result<(), GatewayError> {
    verify_write_envelope_fences(
        req,
        now_do_ms,
        current_generation,
        nonce_seen,
        purging,
        reseed_frozen,
        true,
    )
}

/// Apply the same checks used for normal writes to quota changes in both
/// persistence paths. Keeping this helper public lets the SQL-only path enforce
/// freshness, replay protection, generation, purge, and post-reseed checks too.
pub fn verify_quota_adjust_envelope_fences(
    req: &SignedReq,
    now_do_ms: u64,
    current_generation: u32,
    nonce_seen: bool,
    purging: bool,
    reseed_frozen: bool,
) -> Result<(), GatewayError> {
    verify_standard_write_envelope_fences(
        req,
        now_do_ms,
        current_generation,
        nonce_seen,
        purging,
        reseed_frozen,
    )
}

/// Check the request's authority and decode its new quota for either persistence
/// path. Reject a quota below the durably recorded `used_bytes` value so the
/// account cannot claim less storage than it has already used.
pub fn verify_quota_adjust_request(
    req: &SignedReq,
    op_body: &[u8],
    roster: &RosterState,
    account_generation: u32,
    used_bytes: u64,
) -> Result<u64, GatewayError> {
    verify_req(req, op_body, roster, account_generation).map_err(GatewayError::Req)?;
    let new_quota = u64::from_le_bytes(op_body.try_into().map_err(|_| GatewayError::Malformed)?);
    if new_quota < used_bytes {
        return Err(GatewayError::Precondition(
            "quota cannot be lowered below current used_bytes",
        ));
    }
    Ok(new_quota)
}

/// Verify the roster-bound purge request and its fixed confirmation body once
/// for both storage paths.
pub fn verify_account_purge_request(
    req: &SignedReq,
    op_body: &[u8],
    roster: &RosterState,
    account_generation: u32,
) -> Result<(), GatewayError> {
    verify_req(req, op_body, roster, account_generation).map_err(GatewayError::Req)?;
    if op_body != b"purge-this-account-permanently" {
        return Err(GatewayError::Malformed);
    }
    Ok(())
}

/// Verify the roster-bound DeviceAuth envelope and mint its unchanged worker
/// token format. `verify_req` is the single line enforcing signature/body
/// binding, exact control-head equality, roster membership, and exact account
/// generation for both the full Gateway and the narrow Worker path.
pub fn mint_device_auth(
    req: &SignedReq,
    op_body: &[u8],
    roster: &RosterState,
    account_generation: u32,
    now_do_ms: u64,
    worker_token_seed: Option<[u8; 32]>,
) -> Result<DeviceAuthMint, GatewayError> {
    verify_req(req, op_body, roster, account_generation).map_err(GatewayError::Req)?;
    if op_body.len() < 5 {
        return Err(GatewayError::Malformed);
    }
    let suffix_len = op_body[0] as usize;
    if op_body.len() != 1 + suffix_len + 4 {
        return Err(GatewayError::Malformed);
    }
    let suffix = &op_body[1..1 + suffix_len];
    if !suffix.is_ascii() {
        return Err(GatewayError::Malformed);
    }
    let suffix = std::str::from_utf8(suffix).map_err(|_| GatewayError::Malformed)?;
    if suffix != "engram-worker" {
        return Err(GatewayError::Precondition(
            "unsupported worker token audience",
        ));
    }
    let requested_ttl_s = u32::from_le_bytes(
        op_body[1 + suffix_len..]
            .try_into()
            .map_err(|_| GatewayError::Malformed)?,
    ) as u64;
    let ttl_s = requested_ttl_s.clamp(60, crate::worker_token::MAX_TTL_S);
    let seed = worker_token_seed.ok_or(GatewayError::Precondition("token minting unavailable"))?;
    let device_pseudonym = *roster
        .devices
        .get(&req.signer_pubkey)
        .ok_or(GatewayError::Req(ReqError::UnauthorizedSigner))?;
    let mut jti = [0u8; 16];
    OsRng.fill_bytes(&mut jti);
    let token = crate::worker_token::mint_for_audience_suffix(
        seed,
        req.account_id,
        device_pseudonym,
        account_generation,
        now_do_ms,
        ttl_s,
        jti,
        suffix,
    );
    let exp_ms = (now_do_ms / 1_000)
        .saturating_add(ttl_s)
        .saturating_mul(1_000);
    Ok(DeviceAuthMint {
        token,
        receipt: IssuedToken {
            jti,
            device_pseudonym,
            iat_ms: (now_do_ms / 1_000).saturating_mul(1_000),
            exp_ms,
        },
    })
}

/// Apply the envelope-level write fences used before an object reservation.
/// The Worker supplies scalar SQL projections so the narrow path and the full
/// Gateway expose the same freshness, replay, generation, purge, and reseed
/// policy.
pub fn verify_object_reserve_envelope_fences(
    req: &SignedReq,
    now_do_ms: u64,
    current_generation: u32,
    nonce_seen: bool,
    purging: bool,
    reseed_frozen: bool,
) -> Result<(), GatewayError> {
    verify_standard_write_envelope_fences(
        req,
        now_do_ms,
        current_generation,
        nonce_seen,
        purging,
        reseed_frozen,
    )
}

/// Verify the roster-bound reservation envelope before the expiry sweep runs.
pub fn verify_object_reserve_authorization(
    req: &SignedReq,
    op_body: &[u8],
    roster: &RosterState,
    account_generation: u32,
) -> Result<(), GatewayError> {
    verify_req(req, op_body, roster, account_generation).map_err(GatewayError::Req)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectReserveRequest {
    pub pub_id: [u8; 16],
    pub attempt: u32,
    pub intent_digest: [u8; 32],
    pub bytes: u64,
    pub pins: Vec<[u8; 16]>,
    pub upload_ids: Vec<[u8; 16]>,
}

/// Parse the bounded reservation body without indexing or unwrapping a slice.
pub fn parse_object_reserve_request(op_body: &[u8]) -> Result<ObjectReserveRequest, GatewayError> {
    fn array<const N: usize>(body: &[u8], start: usize) -> Result<[u8; N], GatewayError> {
        body.get(start..start.saturating_add(N))
            .ok_or(GatewayError::Malformed)?
            .try_into()
            .map_err(|_| GatewayError::Malformed)
    }

    let pub_id = array::<16>(op_body, 0)?;
    let attempt = u32::from_le_bytes(array::<4>(op_body, 16)?);
    let intent_digest = array::<32>(op_body, 20)?;
    let bytes = u64::from_le_bytes(array::<8>(op_body, 52)?);
    let pin_count = u32::from_le_bytes(array::<4>(op_body, 60)?) as usize;
    if pin_count > 1 << 20 {
        return Err(GatewayError::Malformed);
    }
    let pin_bytes = pin_count.checked_mul(16).ok_or(GatewayError::Malformed)?;
    let upload_base = 64usize
        .checked_add(pin_bytes)
        .ok_or(GatewayError::Malformed)?;
    let upload_count = u32::from_le_bytes(array::<4>(op_body, upload_base)?) as usize;
    if upload_count > 1 << 20 {
        return Err(GatewayError::Malformed);
    }
    let upload_bytes = upload_count
        .checked_mul(16)
        .ok_or(GatewayError::Malformed)?;
    let expected_len = upload_base
        .checked_add(4)
        .and_then(|base| base.checked_add(upload_bytes))
        .ok_or(GatewayError::Malformed)?;
    if op_body.len() != expected_len {
        return Err(GatewayError::Malformed);
    }
    let mut pins = Vec::with_capacity(pin_count);
    for index in 0..pin_count {
        let start = 64usize
            .checked_add(index.checked_mul(16).ok_or(GatewayError::Malformed)?)
            .ok_or(GatewayError::Malformed)?;
        pins.push(array::<16>(op_body, start)?);
    }
    let mut upload_ids = Vec::with_capacity(upload_count);
    for index in 0..upload_count {
        let start = upload_base
            .checked_add(4)
            .and_then(|base| base.checked_add(index.checked_mul(16)?))
            .ok_or(GatewayError::Malformed)?;
        upload_ids.push(array::<16>(op_body, start)?);
    }
    Ok(ObjectReserveRequest {
        pub_id,
        attempt,
        intent_digest,
        bytes,
        pins,
        upload_ids,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjectReservePinRefusal {
    DeletePendingReuse,
    WrongType,
    Refused,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjectReserveUploadRefusal {
    CannotReuse,
    DeletePendingReuse,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectReserveFenceInput {
    pub existing: Option<([u8; 32], u8)>,
    pub pub_id_intent_matches: bool,
    pub pin_refusal: Option<ObjectReservePinRefusal>,
    pub upload_refusal: Option<ObjectReserveUploadRefusal>,
    pub pin_counts_available: bool,
    pub used_bytes: u64,
    pub quota_bytes: u64,
    pub pin_generation: u64,
    pub gc_protection_generation: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjectReserveTransition {
    Existing(u8),
    Create {
        used_bytes: u64,
        pin_generation: u64,
        gc_protection_generation: u64,
        expires_do_ms: u64,
    },
}

/// Return the exact unspent share of a lapsed reservation charge.
pub fn expired_reservation_refund(reserved_bytes: u64, live_bytes: u64) -> u64 {
    reserved_bytes.saturating_sub(live_bytes)
}

/// Build the immutable delete-queue entry for an unfinalized expired upload.
/// Both hydrated and SQL-backed sweeps use this classifier and token material.
pub fn expired_reservation_delete_entry(
    account_generation: u32,
    reservation: &ReservationRow,
    object_id: [u8; 16],
    object: &ObjectRow,
    binding: Option<&UploadBinding>,
) -> Result<Option<DeleteQueueEntry>, GatewayError> {
    let binding_matches = binding.is_some_and(|binding| {
        binding.pub_id == Some(reservation.pub_id)
            && binding.attempt == reservation.attempt
            && binding.object_type == object.object_type
            && binding.bytes == object.bytes
            && binding.wire_b3 == object.wire_b3
    });
    if !matches!(object.state, ObjectState::UploadPending)
        || object.pin_count != 0
        || !binding_matches
    {
        return Ok(None);
    }
    let mut material = Vec::with_capacity(96);
    material.extend_from_slice(b"engram/delete-token/expired-reservation");
    material.extend_from_slice(&account_generation.to_le_bytes());
    material.extend_from_slice(&reservation.pub_id);
    material.extend_from_slice(&reservation.attempt.to_le_bytes());
    material.extend_from_slice(&object_id);
    material.extend_from_slice(&object.wire_b3);
    let delete_token = blake3::hash(&material).as_bytes()[..16]
        .try_into()
        .map_err(|_| GatewayError::CorruptState)?;
    Ok(Some(DeleteQueueEntry {
        account_generation,
        delete_token,
        object_type: object.object_type,
        bytes: object.bytes,
        wire_b3: object.wire_b3,
    }))
}

#[derive(Debug, Clone)]
pub struct RestorePinRequest {
    pub action: u8,
    pub pin_id: [u8; 16],
    pub ttl_ms: u64,
    pub object_ids: BTreeSet<[u8; 16]>,
}

pub fn parse_restore_pin_request(body: &[u8]) -> Result<RestorePinRequest, GatewayError> {
    if body.len() < 29 {
        return Err(GatewayError::Malformed);
    }
    let ttl_ms = u64::from_le_bytes(body[17..25].try_into().unwrap());
    let count = u32::from_le_bytes(body[25..29].try_into().unwrap()) as usize;
    if ttl_ms == 0
        || ttl_ms > 72 * 60 * 60 * 1000
        || count == 0
        || count > 1 << 16
        || body.len() != 29 + count * 16
    {
        return Err(GatewayError::Malformed);
    }
    let object_ids: BTreeSet<_> = body[29..].as_chunks::<16>().0.iter().copied().collect();
    if object_ids.len() != count {
        return Err(GatewayError::Malformed);
    }
    Ok(RestorePinRequest {
        action: body[0],
        pin_id: body[1..17].try_into().unwrap(),
        ttl_ms,
        object_ids,
    })
}

pub struct RestorePinFenceInput<'a> {
    pub pending_delete: bool,
    pub existing: Option<&'a RestorePinRow>,
    pub pin_generation: u64,
    pub gc_protection_generation: u64,
}

#[derive(Debug, Clone)]
pub struct RestorePinTransition {
    pub pin_generation: u64,
    pub gc_protection_generation: u64,
    pub expires_do_ms: u64,
}

pub fn verify_restore_pin_fences(
    input: &RestorePinFenceInput<'_>,
    request: &RestorePinRequest,
    now_do_ms: u64,
    mut object: impl FnMut(&[u8; 16]) -> Option<(ObjectState, u32)>,
) -> Result<RestorePinTransition, GatewayError> {
    if input.pending_delete {
        return Err(GatewayError::Precondition("delete_pending_reuse"));
    }
    let mut counts_available = true;
    for id in &request.object_ids {
        match object(id) {
            Some((ObjectState::Live | ObjectState::Quarantined { .. }, count)) => {
                counts_available &= count < u32::MAX;
            }
            Some((ObjectState::DeletePending, _)) => {
                return Err(GatewayError::Precondition("delete_pending_reuse"))
            }
            _ => return Err(GatewayError::Precondition("pin object unavailable")),
        }
    }
    match request.action {
        0 => {
            if input.existing.is_some() {
                return Err(GatewayError::Precondition("pin id already exists"));
            }
            if !counts_available {
                return Err(GatewayError::Precondition("pin count exhausted"));
            }
        }
        1 => {
            let pin = input
                .existing
                .ok_or(GatewayError::Precondition("pin does not exist"))?;
            if pin.object_ids != request.object_ids {
                return Err(GatewayError::Precondition(
                    "renewal must preserve the exact pinned closure",
                ));
            }
        }
        _ => return Err(GatewayError::Malformed),
    }
    restore_pin_generation_transition(
        input.pin_generation,
        input.gc_protection_generation,
        now_do_ms.saturating_add(request.ttl_ms),
    )
}

pub fn verify_restore_pin_release_fences(
    body: &[u8],
    existing: Option<&RestorePinRow>,
    pin_generation: u64,
    gc_protection_generation: u64,
) -> Result<RestorePinTransition, GatewayError> {
    if body.len() != 16 {
        return Err(GatewayError::Malformed);
    }
    existing.ok_or(GatewayError::Precondition("pin does not exist"))?;
    restore_pin_generation_transition(pin_generation, gc_protection_generation, 0)
}

pub fn restore_pin_generation_transition(
    pin_generation: u64,
    gc_protection_generation: u64,
    expires_do_ms: u64,
) -> Result<RestorePinTransition, GatewayError> {
    Ok(RestorePinTransition {
        pin_generation: pin_generation
            .checked_add(1)
            .ok_or(GatewayError::Precondition("pin generation exhausted"))?,
        gc_protection_generation: gc_protection_generation.checked_add(1).ok_or(
            GatewayError::Precondition("protection generation exhausted"),
        )?,
        expires_do_ms,
    })
}

/// Registry demotion uses the largest registered rank, not a publication cursor.
/// A second restore pin still protects an otherwise out-of-window manifest.
pub fn restore_pin_demotes(
    rank: u64,
    head_rank: u64,
    retention_n: u8,
    state: EntryState,
    still_pinned: bool,
) -> bool {
    rank < head_rank.saturating_sub(u64::from(retention_n))
        && state == EntryState::ActiveRetained
        && !still_pinned
}

pub fn restore_pin_promotes(state: EntryState) -> bool {
    state == EntryState::RetirementEligible
}

/// Apply every reservation admission fence after storage has reduced the pin
/// and upload sets to their first refusal, if any.
pub fn verify_object_reserve_fences(
    input: &ObjectReserveFenceInput,
    request: &ObjectReserveRequest,
    now_do_ms: u64,
) -> Result<ObjectReserveTransition, GatewayError> {
    if let Some((intent_digest, state)) = input.existing {
        return if intent_digest == request.intent_digest {
            Ok(ObjectReserveTransition::Existing(state))
        } else {
            Err(GatewayError::Precondition(
                "pub_id bound to a different intent",
            ))
        };
    }
    if !input.pub_id_intent_matches {
        return Err(GatewayError::Precondition(
            "pub_id bound to a different intent",
        ));
    }
    if let Some(refusal) = input.pin_refusal {
        return Err(match refusal {
            ObjectReservePinRefusal::DeletePendingReuse => {
                GatewayError::Precondition("delete_pending_reuse")
            }
            ObjectReservePinRefusal::WrongType => {
                GatewayError::Precondition("reuse pin is not a closure-member type")
            }
            ObjectReservePinRefusal::Refused => GatewayError::Precondition("pin refused"),
        });
    }
    if let Some(refusal) = input.upload_refusal {
        return Err(match refusal {
            ObjectReserveUploadRefusal::CannotReuse => {
                GatewayError::Precondition("upload id cannot be reused")
            }
            ObjectReserveUploadRefusal::DeletePendingReuse => {
                GatewayError::Precondition("delete_pending_reuse")
            }
        });
    }
    let used_bytes = input
        .used_bytes
        .checked_add(request.bytes)
        .ok_or(GatewayError::Precondition("quota accounting overflow"))?;
    if used_bytes > input.quota_bytes {
        return Err(GatewayError::Precondition("quota exceeded"));
    }
    if !input.pin_counts_available {
        return Err(GatewayError::Precondition("pin count exhausted"));
    }
    let pin_bump = u64::from(!request.pins.is_empty());
    let pin_generation = input
        .pin_generation
        .checked_add(pin_bump)
        .ok_or(GatewayError::Precondition("pin generation exhausted"))?;
    let gc_protection_generation =
        input
            .gc_protection_generation
            .checked_add(pin_bump)
            .ok_or(GatewayError::Precondition(
                "protection generation exhausted",
            ))?;
    Ok(ObjectReserveTransition::Create {
        used_bytes,
        pin_generation,
        gc_protection_generation,
        expires_do_ms: now_do_ms.saturating_add(24 * 3600 * 1000),
    })
}

/// Apply the envelope-level write fences used before a manifest head CAS.
/// The Worker supplies scalar SQL projections so the narrow path and the full
/// Gateway expose the same freshness, replay, generation, purge, and reseed
/// policy.
pub fn verify_head_cas_envelope_fences(
    req: &SignedReq,
    now_do_ms: u64,
    current_generation: u32,
    nonce_seen: bool,
    purging: bool,
    reseed_frozen: bool,
) -> Result<(), GatewayError> {
    verify_standard_write_envelope_fences(
        req,
        now_do_ms,
        current_generation,
        nonce_seen,
        purging,
        reseed_frozen,
    )
}

/// Apply the envelope-level fences shared by the in-memory and indexed-SQL
/// journal append paths.
pub fn verify_journal_intent_envelope_fences(
    req: &SignedReq,
    now_do_ms: u64,
    current_generation: u32,
    nonce_seen: bool,
    purging: bool,
    reseed_frozen: bool,
) -> Result<(), GatewayError> {
    verify_standard_write_envelope_fences(
        req,
        now_do_ms,
        current_generation,
        nonce_seen,
        purging,
        reseed_frozen,
    )
}

/// Apply the request checks shared by both historical-registration backends:
/// freshness, nonce replay, account generation, purge, and post-reseed freeze.
pub fn verify_register_historical_envelope_fences(
    req: &SignedReq,
    now_do_ms: u64,
    current_generation: u32,
    nonce_seen: bool,
    purging: bool,
    reseed_frozen: bool,
) -> Result<(), GatewayError> {
    verify_standard_write_envelope_fences(
        req,
        now_do_ms,
        current_generation,
        nonce_seen,
        purging,
        reseed_frozen,
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisterHistoricalEntry {
    pub manifest_id: [u8; 16],
    pub parent_manifest: [u8; 16],
    pub closure: BTreeSet<[u8; 16]>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisterHistoricalRequest {
    pub device: [u8; 16],
    pub entries: Vec<RegisterHistoricalEntry>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegisterHistoricalObject {
    pub live: bool,
    pub object_type: u8,
    pub bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisterHistoricalFenceInput {
    pub existing_entry_count: usize,
    pub current_head_id: Option<[u8; 16]>,
    pub migration_frontier: Option<[u8; 16]>,
    pub rank_hi: Option<u64>,
    pub retention_registry_generation: u64,
    pub registered_parent_links: Vec<([u8; 16], [u8; 16])>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisterHistoricalTransition {
    pub start_rank: u64,
    pub last_rank: u64,
    pub closure_bytes: Vec<u64>,
    pub frontier: [u8; 16],
    pub next_retention_registry_generation: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegistrationCompleteFenceInput {
    pub migration_pending: bool,
    pub current_head_id: Option<[u8; 16]>,
    pub migration_frontier: Option<[u8; 16]>,
    pub retention_registry_generation: u64,
    pub migration_pending_device_count: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RegistrationCompleteTransition {
    pub migration_complete: bool,
    pub next_retention_registry_generation: u64,
}

/// Apply the same freshness, nonce, generation, purge, and reseed checks to
/// both migration-completion storage paths.
pub fn verify_registration_complete_envelope_fences(
    req: &SignedReq,
    now_do_ms: u64,
    current_generation: u32,
    nonce_seen: bool,
    purging: bool,
    reseed_frozen: bool,
) -> Result<(), GatewayError> {
    verify_standard_write_envelope_fences(
        req,
        now_do_ms,
        current_generation,
        nonce_seen,
        purging,
        reseed_frozen,
    )
}

/// Verify the signed completion body and return the device it names.
pub fn verify_registration_complete_request(
    req: &SignedReq,
    op_body: &[u8],
    roster: &RosterState,
    account_generation: u32,
) -> Result<[u8; 16], GatewayError> {
    verify_req(req, op_body, roster, account_generation).map_err(GatewayError::Req)?;
    let device: [u8; 16] = op_body.try_into().map_err(|_| GatewayError::Malformed)?;
    let signer_pseudonym = roster
        .devices
        .get(&req.signer_pubkey)
        .ok_or(GatewayError::Req(ReqError::UnauthorizedSigner))?;
    if *signer_pseudonym != device {
        return Err(GatewayError::Precondition(
            "registration complete is for another device",
        ));
    }
    Ok(device)
}

/// Preserve the completion anchor established by historical registration: the
/// accepted frontier advances to the current head only after the persisted
/// parent links prove an unbroken path to that head.
pub fn verify_registration_complete_fences(
    input: &RegistrationCompleteFenceInput,
) -> Result<RegistrationCompleteTransition, GatewayError> {
    if !input.migration_pending {
        return Err(GatewayError::Precondition(
            "device was not in migration pending set",
        ));
    }
    let current_head_id = input.current_head_id.ok_or(GatewayError::Precondition(
        "device has no current head to complete migration",
    ))?;
    if input.migration_frontier != Some(current_head_id) {
        return Err(GatewayError::Precondition(
            "historical registration has not reached the current head",
        ));
    }
    let next_retention_registry_generation = input
        .retention_registry_generation
        .checked_add(1)
        .ok_or(GatewayError::Precondition("registry generation exhausted"))?;
    Ok(RegistrationCompleteTransition {
        migration_complete: input.migration_pending_device_count == 1,
        next_retention_registry_generation,
    })
}

/// Refuse to lift the migration freeze if any retained closure member is
/// missing or no longer live.
pub fn verify_retained_closure_revalidation(
    retained_closure_members_live: bool,
) -> Result<(), GatewayError> {
    if retained_closure_members_live {
        Ok(())
    } else {
        Err(GatewayError::Precondition(
            "migration completion revalidation failed: closure member not live",
        ))
    }
}

/// Verify and parse one historical-registration batch once for every storage
/// backend. This is the sole signer ownership and body-shape check.
pub fn verify_register_historical_request(
    req: &SignedReq,
    op_body: &[u8],
    roster: &RosterState,
    account_generation: u32,
) -> Result<RegisterHistoricalRequest, GatewayError> {
    verify_req(req, op_body, roster, account_generation).map_err(GatewayError::Req)?;
    let mut at = 0;
    let device = op_body
        .get(at..at + 16)
        .ok_or(GatewayError::Malformed)?
        .try_into()
        .map_err(|_| GatewayError::Malformed)?;
    at += 16;
    let signer_pseudonym = roster
        .devices
        .get(&req.signer_pubkey)
        .ok_or(GatewayError::Req(ReqError::UnauthorizedSigner))?;
    if *signer_pseudonym != device {
        return Err(GatewayError::Precondition(
            "historical registration is for another device",
        ));
    }
    let entry_count = u32::from_le_bytes(
        op_body
            .get(at..at + 4)
            .ok_or(GatewayError::Malformed)?
            .try_into()
            .map_err(|_| GatewayError::Malformed)?,
    ) as usize;
    at += 4;
    if entry_count == 0 || entry_count > MAX_MIGRATION_ENTRIES_PER_DEVICE {
        return Err(GatewayError::Malformed);
    }

    let mut entries = Vec::with_capacity(entry_count);
    for _ in 0..entry_count {
        let manifest_id = op_body
            .get(at..at + 16)
            .ok_or(GatewayError::Malformed)?
            .try_into()
            .map_err(|_| GatewayError::Malformed)?;
        at += 16;
        let parent_manifest = op_body
            .get(at..at + 16)
            .ok_or(GatewayError::Malformed)?
            .try_into()
            .map_err(|_| GatewayError::Malformed)?;
        at += 16;
        let closure_count = u32::from_le_bytes(
            op_body
                .get(at..at + 4)
                .ok_or(GatewayError::Malformed)?
                .try_into()
                .map_err(|_| GatewayError::Malformed)?,
        ) as usize;
        at += 4;
        if closure_count > MAX_CLOSURE_IDS {
            return Err(GatewayError::Malformed);
        }
        let mut closure = BTreeSet::new();
        for _ in 0..closure_count {
            let object_id = op_body
                .get(at..at + 16)
                .ok_or(GatewayError::Malformed)?
                .try_into()
                .map_err(|_| GatewayError::Malformed)?;
            at += 16;
            if !closure.insert(object_id) {
                return Err(GatewayError::Malformed);
            }
        }
        entries.push(RegisterHistoricalEntry {
            manifest_id,
            parent_manifest,
            closure,
        });
    }
    if at != op_body.len() {
        return Err(GatewayError::Malformed);
    }

    Ok(RegisterHistoricalRequest { device, entries })
}

fn historical_manifest_reachable(
    links: impl IntoIterator<Item = ([u8; 16], [u8; 16])>,
    from_manifest: [u8; 16],
    target_manifest: [u8; 16],
) -> bool {
    if from_manifest == target_manifest {
        return true;
    }
    let mut children = BTreeMap::<[u8; 16], Vec<[u8; 16]>>::new();
    for (manifest, parent) in links {
        children.entry(parent).or_default().push(manifest);
    }
    let mut visited = BTreeSet::new();
    let mut pending = vec![from_manifest];
    while let Some(parent) = pending.pop() {
        if !visited.insert(parent) {
            continue;
        }
        for child in children.get(&parent).into_iter().flatten() {
            if *child == target_manifest {
                return true;
            }
            pending.push(*child);
        }
    }
    false
}

/// Validate entry limits, head/frontier continuity, rank arithmetic, and exact
/// object lifecycle, type, and byte facts. One lookup supplies all checks for
/// each object, so they cannot observe different rows.
pub fn verify_register_historical_fences(
    input: &RegisterHistoricalFenceInput,
    request: &RegisterHistoricalRequest,
    mut object: impl FnMut(&[u8; 16]) -> Option<RegisterHistoricalObject>,
) -> Result<RegisterHistoricalTransition, GatewayError> {
    if input.existing_entry_count + request.entries.len() > MAX_MIGRATION_ENTRIES_PER_DEVICE {
        return Err(GatewayError::Precondition("migration entry cap exceeded"));
    }
    let current_head_id = input.current_head_id.ok_or(GatewayError::Precondition(
        "device has no current head to anchor migration",
    ))?;
    if input.migration_frontier.is_some_and(|frontier| {
        request.entries.first().map(|entry| entry.parent_manifest) != Some(frontier)
    }) {
        return Err(GatewayError::Precondition(
            "historical registration does not continue the accepted migration tail",
        ));
    }
    for (index, entry) in request.entries.iter().enumerate().skip(1) {
        let prior = request.entries[index - 1].manifest_id;
        if entry.parent_manifest != prior && entry.parent_manifest == [0; 16] {
            return Err(GatewayError::Precondition(
                "historical linearity violation: parent is genesis after first entry",
            ));
        }
    }
    let start_rank = input
        .rank_hi
        .map(|rank| {
            rank.checked_add(1)
                .ok_or(GatewayError::Precondition("rank overflow"))
        })
        .transpose()?
        .unwrap_or(0);

    let mut closure_bytes = Vec::with_capacity(request.entries.len());
    for entry in &request.entries {
        let manifest = object(&entry.manifest_id).ok_or(GatewayError::Precondition(
            "historical manifest object missing",
        ))?;
        if manifest.object_type != ObjectType::Manifest as u8 {
            return Err(GatewayError::Precondition(
                "historical manifest is not manifest-typed",
            ));
        }
        let mut entry_bytes = 0u64;
        for member in &entry.closure {
            let row = if member == &entry.manifest_id {
                manifest
            } else {
                let row = object(member).ok_or(GatewayError::Precondition(
                    "historical closure member is not live",
                ))?;
                if !row.live {
                    return Err(GatewayError::Precondition(
                        "historical closure member is not live",
                    ));
                }
                if !is_closure_member_type(row.object_type) {
                    return Err(GatewayError::Precondition(
                        "historical closure member is not a closure-member type",
                    ));
                }
                row
            };
            entry_bytes += row.bytes;
        }
        closure_bytes.push(entry_bytes);
    }

    let last_rank = start_rank
        .checked_add((request.entries.len() - 1) as u64)
        .ok_or(GatewayError::Precondition("rank_hi overflow"))?;
    let accepted_tail = request.entries.last().unwrap().manifest_id;
    let links = input.registered_parent_links.iter().copied().chain(
        request
            .entries
            .iter()
            .map(|entry| (entry.manifest_id, entry.parent_manifest)),
    );
    let frontier = if historical_manifest_reachable(links, accepted_tail, current_head_id) {
        current_head_id
    } else {
        accepted_tail
    };
    let next_retention_registry_generation = input
        .retention_registry_generation
        .checked_add(1)
        .ok_or(GatewayError::Precondition("registry generation exhausted"))?;

    Ok(RegisterHistoricalTransition {
        start_rank,
        last_rank,
        closure_bytes,
        frontier,
        next_retention_registry_generation,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JournalIntentAppendRequest {
    pub pseudonym: [u8; 16],
    pub intent_seq: u64,
    pub object_id: [u8; 16],
    pub kind: u8,
    pub signer_pseudonym: Option<[u8; 16]>,
}

/// Verify and parse the signed journal body once for every storage backend.
pub fn verify_journal_intent_request(
    req: &SignedReq,
    op_body: &[u8],
    roster: Option<&RosterState>,
    account_generation: u32,
) -> Result<JournalIntentAppendRequest, GatewayError> {
    let roster = roster.ok_or(GatewayError::Precondition("no account"))?;
    verify_req(req, op_body, roster, account_generation).map_err(GatewayError::Req)?;
    if op_body.len() != 16 + 8 + 16 + 1 {
        return Err(GatewayError::Malformed);
    }
    let pseudonym = op_body
        .get(0..16)
        .ok_or(GatewayError::Malformed)?
        .try_into()
        .map_err(|_| GatewayError::Malformed)?;
    let intent_seq = u64::from_le_bytes(
        op_body
            .get(16..24)
            .ok_or(GatewayError::Malformed)?
            .try_into()
            .map_err(|_| GatewayError::Malformed)?,
    );
    let object_id = op_body
        .get(24..40)
        .ok_or(GatewayError::Malformed)?
        .try_into()
        .map_err(|_| GatewayError::Malformed)?;
    let kind = *op_body.get(40).ok_or(GatewayError::Malformed)?;
    if kind > 2 {
        return Err(GatewayError::Malformed);
    }
    Ok(JournalIntentAppendRequest {
        pseudonym,
        intent_seq,
        object_id,
        kind,
        signer_pseudonym: roster.devices.get(&req.signer_pubkey).copied(),
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JournalIntentAppendFenceInput {
    pub object_is_live_journal: bool,
    pub tail_seq: Option<u64>,
    pub existing: Option<([u8; 16], u8)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JournalIntentAppendTransition {
    Append,
    Existing,
}

/// Apply the object, ownership, and gapless-chain fences without materializing
/// the object table or the complete per-device journal.
pub fn verify_journal_intent_fences(
    input: &JournalIntentAppendFenceInput,
    request: &JournalIntentAppendRequest,
) -> Result<JournalIntentAppendTransition, GatewayError> {
    if !input.object_is_live_journal {
        return Err(GatewayError::Precondition(
            "journal object must be Worker-registered and live",
        ));
    }
    if request.signer_pseudonym != Some(request.pseudonym) {
        return Err(GatewayError::Precondition(
            "intent chain belongs to another device",
        ));
    }
    match input.tail_seq {
        None if request.intent_seq == 0 => Ok(JournalIntentAppendTransition::Append),
        Some(tail) if tail.checked_add(1) == Some(request.intent_seq) => {
            Ok(JournalIntentAppendTransition::Append)
        }
        Some(tail) if request.intent_seq <= tail => match input.existing {
            Some((object_id, kind)) if object_id == request.object_id && kind == request.kind => {
                Ok(JournalIntentAppendTransition::Existing)
            }
            _ => Err(GatewayError::Precondition(
                "intent seq already bound differently",
            )),
        },
        _ => Err(GatewayError::Precondition(
            "intent seq gap (chain is gapless)",
        )),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeadCasRequest {
    pub pseudonym: [u8; 16],
    pub pub_id: [u8; 16],
    pub attempt: u32,
    pub expected: Option<HeadRef>,
    pub new_ref: HeadRef,
}

/// Verify the signed body and parse the manifest-head transition once. This is
/// the sole roster ownership check for both the in-memory and SQL paths.
pub fn verify_head_cas_request(
    req: &SignedReq,
    op_body: &[u8],
    roster: &RosterState,
    account_generation: u32,
) -> Result<HeadCasRequest, GatewayError> {
    verify_req(req, op_body, roster, account_generation).map_err(GatewayError::Req)?;
    let pseudonym = op_body
        .get(0..16)
        .ok_or(GatewayError::Malformed)?
        .try_into()
        .map_err(|_| GatewayError::Malformed)?;
    let signer_pseudonym = roster
        .devices
        .get(&req.signer_pubkey)
        .ok_or(GatewayError::Req(ReqError::UnauthorizedSigner))?;
    if *signer_pseudonym != pseudonym {
        return Err(GatewayError::Precondition(
            "head cell belongs to another device",
        ));
    }
    let pub_id = op_body
        .get(16..32)
        .ok_or(GatewayError::Malformed)?
        .try_into()
        .map_err(|_| GatewayError::Malformed)?;
    let attempt = u32::from_le_bytes(
        op_body
            .get(32..36)
            .ok_or(GatewayError::Malformed)?
            .try_into()
            .map_err(|_| GatewayError::Malformed)?,
    );
    let present = *op_body.get(36).ok_or(GatewayError::Malformed)?;
    let (expected, new_at) = match present {
        0 => (None, 37),
        1 => (
            Some(parse_head_ref(
                op_body.get(37..90).ok_or(GatewayError::Malformed)?,
            )?),
            90,
        ),
        _ => return Err(GatewayError::Malformed),
    };
    let new_ref = parse_head_ref(
        op_body
            .get(new_at..new_at + 53)
            .ok_or(GatewayError::Malformed)?,
    )?;
    if op_body.len() != new_at + 53 {
        return Err(GatewayError::Malformed);
    }
    Ok(HeadCasRequest {
        pseudonym,
        pub_id,
        attempt,
        expected,
        new_ref,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeadCasFenceInput {
    pub reservation: Option<PutReservationFence>,
    pub new_head_is_upload: bool,
    pub publication_members_registered: bool,
    pub publication_member_bindings_match: bool,
    pub publication_members_live: bool,
    pub reuse_pins_held: bool,
    pub current_head: Option<HeadRef>,
    pub pin_generation: u64,
    pub gc_protection_generation: u64,
    pub pin_count: u64,
    pub closure_count: u64,
    pub migration_pending: bool,
    pub new_head_object_type: Option<u8>,
    pub closure_members_present: bool,
    pub closure_members_collectible: bool,
    pub rank_hi: Option<u64>,
    pub registry_entry_count: u64,
    pub last_retire_executed_at_ms: Option<u64>,
    pub retention_registry_generation: u64,
    pub retention_n: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeadCasTransition {
    pub next_pin_generation: u64,
    pub next_gc_protection_generation: u64,
    pub new_rank: u64,
    pub next_retention_registry_generation: u64,
    pub demote_before_rank: u64,
}

/// Apply every state-dependent manifest-head fence without requiring object
/// rows. Storage backends answer the universal object predicates separately and
/// pass only their aggregate truth values here.
pub fn verify_head_cas_fences(
    input: &HeadCasFenceInput,
    request: &HeadCasRequest,
    now_do_ms: u64,
) -> Result<HeadCasTransition, GatewayError> {
    let reservation = input
        .reservation
        .ok_or(GatewayError::Precondition("no reservation for publication"))?;
    if reservation.state != 0 || reservation.expires_do_ms <= now_do_ms {
        return Err(GatewayError::Precondition("reservation not admissible"));
    }
    if !input.new_head_is_upload {
        return Err(GatewayError::Precondition(
            "new head is outside publication",
        ));
    }
    if !input.publication_members_registered {
        return Err(GatewayError::Precondition(
            "publication member not registered",
        ));
    }
    if !input.publication_member_bindings_match {
        return Err(GatewayError::Precondition(
            "publication member binding mismatch",
        ));
    }
    if !input.publication_members_live {
        return Err(GatewayError::Precondition("publication member is not live"));
    }
    if !input.reuse_pins_held {
        return Err(GatewayError::Precondition("publication reuse pin was lost"));
    }
    if input.current_head != request.expected {
        return Err(GatewayError::Precondition("head CAS mismatch"));
    }
    let pin_bump = u64::from(input.pin_count != 0);
    let next_pin_generation = input
        .pin_generation
        .checked_add(pin_bump)
        .ok_or(GatewayError::Precondition("pin generation exhausted"))?;
    let next_gc_protection_generation = input
        .gc_protection_generation
        .checked_add(1 + pin_bump)
        .ok_or(GatewayError::Precondition(
            "protection generation exhausted",
        ))?;
    if input.closure_count > MAX_CLOSURE_IDS as u64 {
        return Err(GatewayError::Precondition(
            "publication closure exceeds configured cap",
        ));
    }
    if input.migration_pending {
        return Err(GatewayError::Precondition(
            "complete migration registration first",
        ));
    }
    let new_head_type = input
        .new_head_object_type
        .ok_or(GatewayError::Precondition("new head object row missing"))?;
    if new_head_type != ObjectType::Manifest as u8 {
        return Err(GatewayError::Precondition("new head is not manifest-typed"));
    }
    if !input.closure_members_present {
        return Err(GatewayError::Precondition(
            "closure member object row missing",
        ));
    }
    if !input.closure_members_collectible {
        return Err(GatewayError::Precondition(
            "closure member is not a closure-member type",
        ));
    }
    let new_rank = match input.rank_hi {
        Some(rank) => rank
            .checked_add(1)
            .ok_or(GatewayError::Precondition("rank overflow"))?,
        None => 0,
    };
    if input.registry_entry_count >= MAX_REGISTRY_ENTRIES_PER_DEVICE as u64 {
        let drain_progressing = input.last_retire_executed_at_ms.is_some_and(|last| {
            last <= now_do_ms && now_do_ms - last <= OVERAGE_PROGRESS_WINDOW_MS
        });
        if !drain_progressing {
            return Err(GatewayError::Precondition(
                "registry entry cap reached; retire before publishing",
            ));
        }
    }
    let next_retention_registry_generation = input
        .retention_registry_generation
        .checked_add(1)
        .ok_or(GatewayError::Precondition("registry generation exhausted"))?;
    Ok(HeadCasTransition {
        next_pin_generation,
        next_gc_protection_generation,
        new_rank,
        next_retention_registry_generation,
        demote_before_rank: new_rank.saturating_sub(u64::from(input.retention_n)),
    })
}

#[derive(Debug, PartialEq, Eq)]
pub enum GatewayError {
    Malformed,
    Req(ReqError),
    /// Nonce already seen inside its expiry window (replay).
    NonceReplayed,
    /// Envelope expiry is in the past (DO time).
    Expired,
    /// The op's precondition failed (CAS mismatch, bad chain append).
    Precondition(&'static str),
    /// Recognized op whose slice hasn't landed.
    NotImplemented(Operation),
    /// State blob failed verification on load — refuse to serve.
    CorruptState,
}

/// One processed request: the state mutation happened iff Ok.
#[derive(Debug, PartialEq, Eq)]
pub enum GatewayOk {
    GenesisCreated {
        head: [u8; 32],
    },
    ControlAppended {
        head: [u8; 32],
        seq: u64,
    },
    HeadCasOk,
    Reserved,
    /// Reservation state answered from the idempotency path: 0..3.
    ReservationState(u8),
    PinSet {
        pin_id: [u8; 16],
        pin_generation: u64,
    },
    PinReleased {
        pin_generation: u64,
    },
    LeaseAcquired {
        sweep_epoch: u64,
        inventory_cutoff: u64,
    },
    LeaseRenewed,
    LeaseReleased,
    Quarantined {
        count: u64,
        plan_digest: [u8; 32],
    },
    DeletePending {
        count: u64,
        plan_digest: [u8; 32],
    },
    /// Exact resubmission of a durable plan receipt. The receipt is checked
    /// before lease validation, so a lost response can be reconciled after
    /// the lease has been consumed.
    GcPlanAlreadyApplied {
        phase: u8,
        affected_count: u32,
    },
    Unquarantined {
        count: u64,
    },
    IntentRegistered {
        intent_seq: u64,
    },
    Reseeded {
        account_generation: u32,
        heads: u64,
    },
    /// §12.4 REOPEN RULE: a device confirmed (or the authority
    /// overrode); `writes_open` true once the last one clears.
    ReseedConfirmed {
        writes_open: bool,
    },
    PurgeAccepted,
    SessionRegistered {
        session_ref: [u8; 16],
        account_generation: u32,
        handle_key_generation: u32,
        handle_verifying_key: [u8; 32],
    },
    SessionRootsAttested {
        index_complete: bool,
        missing_live: u32,
    },
    TokenMinted {
        token: String,
    },
    SessionRetired {
        session_ref: [u8; 16],
    },
    /// Quota-adjust applied; carries the new data quota in bytes.
    QuotaAdjusted {
        quota_bytes: u64,
    },
    /// ManifestRetire batch executed (Q or D phase). The receipt digest is
    /// account-lifetime (spec §11): a replay returns `RetireAlreadyApplied`.
    RetireExecuted {
        phase: u8,
        candidate_count: u32,
        plan_digest: [u8; 32],
    },
    /// Idempotent replay of an already-durable retire receipt (spec §11).
    RetireAlreadyApplied {
        phase: u8,
        candidate_count: u32,
    },
    /// ManifestRescue restored a quarantined entry.
    ManifestRescued {
        device: [u8; 16],
        rank: u64,
    },
    /// RetentionPolicySet applied; carries the new window N.
    RetentionPolicySet {
        retention_n: u8,
    },
    /// RegisterHistorical batch admitted; the count of entries registered.
    RegisterHistorical {
        registered: u32,
    },
    /// RegistrationComplete for one device; `migration_complete` is true
    /// once every device has completed or been excluded (spec §8.2).
    RegistrationComplete {
        device: [u8; 16],
        migration_complete: bool,
    },
    /// MigrationExclude recorded for one device.
    MigrationExcluded {
        device: [u8; 16],
        migration_complete: bool,
    },
    /// One page of the authenticated registry projection (spec §13
    /// acceptance: bounded or paginated with claim-construction fields).
    RegistryProjection {
        entries: Vec<RegistryProjectionEntry>,
        next_rank: Option<u64>,
    },
}

/// A single entry in the authenticated registry projection. The fields are
/// the claim-construction set: enough to build a retire claim or inspect
/// retention state without exposing pre-spec history (spec §8.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistryProjectionEntry {
    pub device: [u8; 16],
    pub rank: u64,
    pub manifest_id: [u8; 16],
    pub parent_manifest: [u8; 16],
    pub state: EntryState,
    pub closure_bytes: u64,
    pub registered_at_ms: u64,
    pub quarantined_at_ms: Option<u64>,
    pub q_plan_digest: Option<[u8; 32]>,
    pub delete_completion: Option<u32>,
    pub registry_generation: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PutClaimOk {
    Claimed,
    RetryPending,
    AlreadyLive,
}

/// Scalar reservation fields needed to authorize one publication upload.
/// The upload-set membership and claimed-byte total are supplied separately so
/// storage backends can answer both with indexed lookups instead of hydrating
/// every object in the account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PutReservationFence {
    pub bytes: u64,
    pub state: u8,
    pub expires_do_ms: u64,
}

/// Inputs to the shared put-claim policy. Both the in-memory Gateway and the
/// Worker's narrow SQL path use this function, keeping every admission fence in
/// one spelling while allowing each backend to load only the named rows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PutClaimFenceInput {
    pub account_exists: bool,
    pub account_generation: u32,
    pub quota_bytes: u64,
    pub used_bytes: u64,
    pub purging: bool,
    pub reseed_inventory_pending: bool,
    pub reseed_unconfirmed: bool,
    pub retired: bool,
    pub object: Option<ObjectRow>,
    pub existing_binding: Option<UploadBinding>,
    pub reservation: Option<PutReservationFence>,
    pub reservation_authorizes_object: bool,
    pub reservation_claimed_bytes: u64,
    pub session_state: Option<u8>,
    pub session_claim_seq_hi: Option<u64>,
    pub existing_session_tail: Option<SessionTailLedgerRow>,
    pub session_protection_generation: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PutClaimObjectAction {
    None,
    BindExistingLive,
    InsertPending,
}

/// Mutations authorized by [`verify_put_claim_fences`]. Callers apply this
/// transition atomically to their own storage representation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PutClaimTransition {
    pub result: PutClaimOk,
    pub object_action: PutClaimObjectAction,
    pub used_bytes: Option<u64>,
    pub reservation_claimed_bytes: Option<u64>,
    pub session_claim: Option<([u8; 16], u64)>,
    pub session_protection_generation: Option<u64>,
}

/// Apply every fence used by `Gateway::put_claim_with_session` without
/// depending on the Gateway's full account snapshot.
pub fn verify_put_claim_fences(
    input: &PutClaimFenceInput,
    account_generation: u32,
    binding: &UploadBinding,
    now_do_ms: u64,
    session_ref: Option<[u8; 16]>,
    claim_seq: Option<u64>,
) -> Result<PutClaimTransition, GatewayError> {
    if session_ref.is_some() != claim_seq.is_some() {
        return Err(GatewayError::Malformed);
    }
    if let Some(session_ref) = session_ref {
        if input.session_state != Some(0) {
            return Err(GatewayError::Precondition("session is not live"));
        }
        let expected = input
            .session_claim_seq_hi
            .unwrap_or(0)
            .checked_add(1)
            .ok_or(GatewayError::Precondition(
                "session claim sequence exhausted",
            ))?;
        let existing_claim_seq = input
            .existing_session_tail
            .as_ref()
            .filter(|claim| claim.session_ref == session_ref)
            .map(|claim| claim.claim_seq);
        if claim_seq != Some(existing_claim_seq.unwrap_or(expected)) {
            return Err(GatewayError::Precondition(
                "session claim sequence is not monotonic",
            ));
        }
    }
    if !input.account_exists {
        return Err(GatewayError::Precondition("account does not exist"));
    }
    if account_generation != input.account_generation {
        return Err(GatewayError::Precondition("upload generation mismatch"));
    }
    if input.purging || input.reseed_inventory_pending || input.reseed_unconfirmed {
        return Err(GatewayError::Precondition("account writes are frozen"));
    }
    if input.retired {
        return Err(GatewayError::Precondition(
            "object id is permanently retired",
        ));
    }
    if ObjectType::from_u8(binding.object_type).is_none() {
        return Err(GatewayError::Precondition("unknown object type"));
    }

    let existing_reuse = input.existing_binding.is_none()
        && matches!(
            input.object.as_ref(),
            Some(ObjectRow {
                bytes,
                object_type,
                wire_b3,
                state: ObjectState::Live,
                ..
            }) if *bytes == binding.bytes
                && *object_type == ObjectType::Manifest as u8
                && *object_type == binding.object_type
                && *wire_b3 == binding.wire_b3
                && binding.pub_id.is_some()
        );
    if input
        .object
        .as_ref()
        .is_some_and(|row| matches!(row.state, ObjectState::DeletePending))
    {
        return Err(GatewayError::Precondition("delete_pending_reuse"));
    }
    let existing_pending = if let Some(existing) = input.existing_binding.as_ref() {
        if existing != binding {
            return Err(GatewayError::Precondition(
                "object id already has another binding",
            ));
        }
        match input.object.as_ref().map(|row| &row.state) {
            Some(ObjectState::UploadPending) => true,
            Some(ObjectState::Live) => {
                return Ok(PutClaimTransition {
                    result: PutClaimOk::AlreadyLive,
                    object_action: PutClaimObjectAction::None,
                    used_bytes: None,
                    reservation_claimed_bytes: None,
                    session_claim: None,
                    session_protection_generation: None,
                })
            }
            Some(ObjectState::Quarantined { .. }) => {
                return Err(GatewayError::Precondition(
                    "quarantined object id cannot be reused",
                ))
            }
            Some(ObjectState::DeletePending) => {
                return Err(GatewayError::Precondition("delete_pending_reuse"))
            }
            None => return Err(GatewayError::CorruptState),
        }
    } else {
        false
    };

    let publication_class = is_publication_object_type(binding.object_type);
    let mut used_bytes = None;
    let mut reservation_claimed_bytes = None;
    if session_ref.is_some() {
        if binding.pub_id.is_some() {
            return Err(GatewayError::Malformed);
        }
        if binding.object_type != ObjectType::Slab as u8
            && binding.object_type != ObjectType::TokenHeaderArchive as u8
        {
            return Err(GatewayError::Precondition(
                "session claims accept only tail slabs or header archives",
            ));
        }
        if !existing_pending {
            let projected = input
                .used_bytes
                .checked_add(binding.bytes)
                .ok_or(GatewayError::Precondition("quota accounting overflow"))?;
            if projected > input.quota_bytes {
                return Err(GatewayError::Precondition("quota exceeded"));
            }
            used_bytes = Some(projected);
        }
    } else {
        match (publication_class, binding.pub_id) {
            (true, Some(_)) => {
                let reservation = input
                    .reservation
                    .ok_or(GatewayError::Precondition("no reservation for upload"))?;
                if reservation.state != 0
                    || reservation.expires_do_ms <= now_do_ms
                    || !input.reservation_authorizes_object
                {
                    return Err(GatewayError::Precondition(
                        "upload is not reservation-authorized",
                    ));
                }
                if !existing_pending {
                    let claimed = input
                        .reservation_claimed_bytes
                        .checked_add(binding.bytes)
                        .ok_or(GatewayError::Precondition(
                            "publication byte total overflow",
                        ))?;
                    if claimed > reservation.bytes {
                        return Err(GatewayError::Precondition(
                            "publication uploads exceed reserved bytes",
                        ));
                    }
                    reservation_claimed_bytes = Some(claimed);
                }
            }
            (true, None) => {
                return Err(GatewayError::Precondition(
                    "publication upload requires a reservation binding",
                ))
            }
            (false, Some(_)) => {
                return Err(GatewayError::Precondition(
                    "non-publication upload must not claim a reservation",
                ))
            }
            (false, None) => {}
        }
    }

    if existing_pending {
        return Ok(PutClaimTransition {
            result: PutClaimOk::RetryPending,
            object_action: PutClaimObjectAction::None,
            used_bytes,
            reservation_claimed_bytes: None,
            session_claim: None,
            session_protection_generation: None,
        });
    }
    if existing_reuse {
        return Ok(PutClaimTransition {
            result: PutClaimOk::AlreadyLive,
            object_action: PutClaimObjectAction::BindExistingLive,
            used_bytes,
            reservation_claimed_bytes,
            session_claim: None,
            session_protection_generation: None,
        });
    }
    if input.object.is_some() {
        return Err(GatewayError::Precondition(
            "object id is already registered",
        ));
    }
    let (session_claim, session_protection_generation) = match (session_ref, claim_seq) {
        (Some(session_ref), Some(claim_seq)) => (
            Some((session_ref, claim_seq)),
            Some(input.session_protection_generation.checked_add(1).ok_or(
                GatewayError::Precondition("session protection generation exhausted"),
            )?),
        ),
        _ => (None, None),
    };
    Ok(PutClaimTransition {
        result: PutClaimOk::Claimed,
        object_action: PutClaimObjectAction::InsertPending,
        used_bytes,
        reservation_claimed_bytes,
        session_claim,
        session_protection_generation,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PutFinalizeFenceInput {
    pub account_generation: u32,
    pub reseed_inventory_pending: bool,
    pub upload_seq_hi: u64,
    pub last_do_ms: u64,
    pub retired: bool,
    pub object: Option<ObjectRow>,
    pub existing_binding: Option<UploadBinding>,
    pub reservation: Option<PutReservationFence>,
    pub existing_session_tail: Option<SessionTailLedgerRow>,
    pub session_protection_generation: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PutFinalizeTransition {
    pub upload_seq: u64,
    pub mark_live: bool,
    pub last_do_ms: Option<u64>,
    pub finalize_session_tail: bool,
    pub session_protection_generation: Option<u64>,
}

/// Apply every fence used by `Gateway::put_finalize` without requiring a full
/// Gateway hydration.
pub fn verify_put_finalize_fences(
    input: &PutFinalizeFenceInput,
    account_generation: u32,
    binding: &UploadBinding,
    now_do_ms: u64,
) -> Result<PutFinalizeTransition, GatewayError> {
    if account_generation != input.account_generation {
        return Err(GatewayError::Precondition("upload generation mismatch"));
    }
    if input.reseed_inventory_pending {
        return Err(GatewayError::Precondition("account writes are frozen"));
    }
    if input.retired {
        return Err(GatewayError::Precondition(
            "object id is permanently retired",
        ));
    }
    if input.existing_binding.as_ref() != Some(binding) {
        return Err(GatewayError::Precondition("upload claim binding mismatch"));
    }
    let current = input.object.as_ref().ok_or(GatewayError::CorruptState)?;
    let (mark_live, upload_seq) = match current.state {
        ObjectState::UploadPending => (
            true,
            input
                .upload_seq_hi
                .checked_add(1)
                .ok_or(GatewayError::Precondition("upload sequence exhausted"))?,
        ),
        ObjectState::Live
            if current.bytes == binding.bytes
                && current.object_type == binding.object_type
                && current.wire_b3 == binding.wire_b3 =>
        {
            (false, current.upload_seq)
        }
        ObjectState::DeletePending => {
            return Err(GatewayError::Precondition("delete_pending_reuse"))
        }
        _ => return Err(GatewayError::Precondition("upload cannot be finalized")),
    };
    if !mark_live {
        return Ok(PutFinalizeTransition {
            upload_seq,
            mark_live: false,
            last_do_ms: None,
            finalize_session_tail: false,
            session_protection_generation: None,
        });
    }

    let last_do_ms = binding.pub_id.map(|_| input.last_do_ms.max(now_do_ms));
    if let Some(now_do_ms) = last_do_ms {
        let admissible = input.reservation.is_some_and(|reservation| {
            reservation.state == 0 && reservation.expires_do_ms > now_do_ms
        });
        if !admissible {
            return Err(GatewayError::Precondition("upload reservation lapsed"));
        }
    }
    let finalize_session_tail = input
        .existing_session_tail
        .as_ref()
        .is_some_and(|ledger| ledger.upload == SESSION_UPLOAD_CLAIMED);
    let session_protection_generation =
        finalize_session_tail
            .then(|| {
                input.session_protection_generation.checked_add(1).ok_or(
                    GatewayError::Precondition("session protection generation exhausted"),
                )
            })
            .transpose()?;
    Ok(PutFinalizeTransition {
        upload_seq,
        mark_live: true,
        last_do_ms,
        finalize_session_tail,
        session_protection_generation,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeleteConfirmOk {
    Retired { freed_bytes: u64 },
    AlreadyRetired,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuarantineView {
    pub object_id: [u8; 16],
    pub object_type: u8,
    /// The GC plan that authored a quarantine. `None` for a pending delete,
    /// which no plan authors -- previously this borrowed whatever plan happened
    /// to be loaded and fell back to all-zeroes, so one field carried three
    /// meanings: this plan authored it, no plan is loaded right now, and (during
    /// a live sweep) a lapsed upload claim wearing the sweep's digest.
    pub plan_digest: Option<[u8; 32]>,
    /// Set only when something actually quarantined the object.
    pub quarantined_at_ms: Option<u64>,
    /// Set only when a grace window applies. A pending delete has no grace: it
    /// is a lapsed claim being cleaned up, not a candidate awaiting rescue.
    pub delete_not_before_ms: Option<u64>,
    /// Provenance for a pending delete: the delete token `expire_reservations`
    /// stamps over a named domain string and the claim's identity. This is the
    /// answer to "what authorized this delete", which a zero digest can never
    /// give and which the token was designed to carry.
    pub delete_token: Option<[u8; 16]>,
    pub lifecycle: &'static str,
}

impl QuarantineView {
    /// The single spelling of a quarantined object's view.
    ///
    /// Was three: core's `active_quarantines`, the worker's narrow SQL reader,
    /// and the worker's hydration reader -- which is also the ORACLE the narrow
    /// reader is proven equivalent against. Three copies meant the equivalence
    /// test could only catch a divergence between them, never a defect they
    /// shared, and they shared one.
    pub fn quarantined(
        object_id: [u8; 16],
        object_type: u8,
        plan_digest: [u8; 32],
        quarantined_at_ms: u64,
    ) -> Self {
        Self {
            object_id,
            object_type,
            plan_digest: Some(plan_digest),
            quarantined_at_ms: Some(quarantined_at_ms),
            delete_not_before_ms: Some(quarantined_at_ms.saturating_add(GC_GRACE_MS)),
            delete_token: None,
            lifecycle: "quarantined",
        }
    }

    /// A lapsed upload claim moved to `DeletePending` by reservation expiry.
    /// Nothing quarantined it, so every quarantine-shaped field is absent rather
    /// than zero -- and the alarm text says "pending deletion" for the same
    /// reason, since calling it quarantined sent one reader hunting a completed
    /// sweep in an empty table.
    pub fn pending_delete(
        object_id: [u8; 16],
        object_type: u8,
        delete_token: Option<[u8; 16]>,
    ) -> Self {
        Self {
            object_id,
            object_type,
            plan_digest: None,
            quarantined_at_ms: None,
            delete_not_before_ms: None,
            delete_token,
            lifecycle: "pending_deletion",
        }
    }
}

/// Bootstrap authorization context (§2A.5a) supplied by the Worker
/// BEFORE process(): the Worker verifies the engram-enable attestation
/// JWT (signature, aud, purpose, exp — engram-core's verify_attestation)
/// and hands the gateway the VERIFIED genesis_hash it carried, plus
/// whether enforcement is active. The gateway is pure — it never touches
/// JWKS; it only enforces tuple-EQUALITY (verified genesis_hash ==
/// genesis record hash), which is the binding that stops a stolen
/// resting JWT from squatting an account.
#[derive(Default, Clone)]
pub struct BootstrapAuthz {
    /// When true, GENESIS_CREATE REQUIRES a matching verified
    /// attestation. Flipped ON at the prod cutover (env-gated at the
    /// Worker), the same gate as the JWKS swap — OFF during the
    /// fixture-signed pre-prod posture so the module's own genesis path
    /// still works before the enable-ceremony UX exists.
    pub enforce: bool,
    /// The genesis_hash the Worker extracted from a VERIFIED
    /// engram-enable attestation on this request (None if none present).
    pub verified_genesis_hash: Option<[u8; 32]>,
}

#[cfg(test)]
mod mint_receipt_tests {
    use super::*;
    #[test]
    fn minted_receipt_expiry_matches_token_at_subsecond_clock() {
        let key = ed25519_dalek::SigningKey::from_bytes(&[1; 32]);
        let mut roster = RosterState {
            account_id: [2; 16],
            head: [3; 32],
            ..Default::default()
        };
        roster
            .devices
            .insert(key.verifying_key().to_bytes(), [4; 16]);
        let mut body = vec![13];
        body.extend_from_slice(b"engram-worker");
        body.extend_from_slice(&900u32.to_le_bytes());
        let req = crate::signed_req::sign_req(
            &key,
            roster.account_id,
            Operation::DeviceAuth,
            [0; 32],
            &body,
            [5; 16],
            [6; 24],
            2_001_000,
            roster.head,
            0,
        );
        let seed = [7; 32];
        let minted = mint_device_auth(&req, &body, &roster, 0, 2_000_999, Some(seed)).unwrap();
        let verifying = ed25519_dalek::SigningKey::from_bytes(&seed).verifying_key();
        let keys = vec![crate::jwt::JwksKey {
            kid: serde_json::from_slice::<serde_json::Value>(
                &crate::jwt::b64url_decode(minted.token.split('.').next().unwrap()).unwrap(),
            )
            .unwrap()["kid"]
                .as_str()
                .unwrap()
                .to_string(),
            key: verifying,
        }];
        let claims = crate::worker_token::verify(&keys, &minted.token, 2_000_999).unwrap();
        assert_eq!(minted.receipt.exp_ms, claims.exp_ms);
        assert_eq!(minted.receipt.iat_ms, claims.iat_ms);
    }
}
