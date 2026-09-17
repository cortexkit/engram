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

use ed25519_dalek::SigningKey;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

use crate::envelope::ObjectType;

use crate::control::{record_from_bytes, verify_chain, ControlRecord, RecordBody, RosterState};
use crate::signed_req::{req_from_bytes, verify_req, Operation, ReqError, SignedReq};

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

    /// Whether a registry entry's closure refuses generic GC.
    ///
    /// Keep snapshot selection and plan revalidation on this one lifecycle
    /// predicate so neither side can admit a closure member the other rejects.
    pub(super) const fn registry_state_protects_generic_gc(state: EntryState) -> bool {
        matches!(
            state,
            EntryState::ActiveRetained | EntryState::RetirementEligible | EntryState::Quarantined
        )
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
        /// Count the objects currently held back from deletion: those in the
        /// `Quarantined` or `DeletePending` lifecycle states. This is exactly
        /// the population `Gateway::active_quarantines` reports, computed
        /// straight from the hydration without building a `Gateway`.
        ///
        /// Building a `Gateway` via `Gateway::load` re-decodes and
        /// signature-verifies the entire control chain and re-scans all state,
        /// so callers that only need this count (the plaintext chain-read path
        /// sets it as a response header) must use this instead of loading a
        /// gateway just to measure it.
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

    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct GatewayState {
        pub(super) snapshot: Hydration,
        pub(super) dirty: DirtySet,
    }

    impl std::ops::Deref for GatewayState {
        type Target = Hydration;

        fn deref(&self) -> &Self::Target {
            &self.snapshot
        }
    }

    impl std::ops::DerefMut for GatewayState {
        fn deref_mut(&mut self) -> &mut Self::Target {
            &mut self.snapshot
        }
    }

    impl GatewayState {
        pub fn from_hydration(snapshot: Hydration) -> Self {
            Self {
                snapshot,
                dirty: DirtySet::default(),
            }
        }

        pub fn snapshot(&self) -> Hydration {
            self.snapshot.clone()
        }

        pub fn dirty(&self) -> &DirtySet {
            &self.dirty
        }

        pub(super) fn mark_registers(&mut self) {
            self.dirty.registers = true;
        }

        pub(super) fn prepared_drain(&self) -> PreparedDrain {
            let source = &self.snapshot;
            let dirty = self.dirty.clone();
            // Keep the register projection complete because it is persisted as
            // one bounded row. All cardinality-bearing tables below are copied
            // only when their key appears in the dirty journal.
            let mut snapshot = Hydration {
                account_generation: source.account_generation,
                quota_bytes: source.quota_bytes,
                used_bytes: source.used_bytes,
                sweep: source.sweep.clone(),
                upload_seq_hi: source.upload_seq_hi,
                pin_generation: source.pin_generation,
                gc_protection_generation: source.gc_protection_generation,
                last_do_ms: source.last_do_ms,
                purging: source.purging,
                reseed_inventory_pending: source.reseed_inventory_pending,
                reconstruction_cursor: source.reconstruction_cursor.clone(),
                session_claim_seq_hi: source.session_claim_seq_hi.clone(),
                handle_signing_key: source.handle_signing_key,
                handle_key_generation: source.handle_key_generation,
                authorization_seq_hi: source.authorization_seq_hi,
                session_protection_generation: source.session_protection_generation,
                session_index_incomplete: source.session_index_incomplete,
                session_roots_attested: source.session_roots_attested.clone(),
                session_roots_attest_info: source.session_roots_attest_info.clone(),
                unresolved_authorizations: source.unresolved_authorizations.clone(),
                issued_tokens: source.issued_tokens.clone(),
                retention_n: source.retention_n,
                retention_migration_pending: source.retention_migration_pending,
                migration_pending_devices: source.migration_pending_devices.clone(),
                migration_registration_frontiers: source.migration_registration_frontiers.clone(),
                retention_registry_generation: source.retention_registry_generation.clone(),
                last_retire_executed_at_ms: source.last_retire_executed_at_ms.clone(),
                registry_incomplete: source.registry_incomplete.clone(),
                ..Default::default()
            };
            for key in &dirty.objects {
                if let Some(row) = source.objects.get(key) {
                    snapshot.objects.insert(*key, row.clone());
                }
                if let Some(binding) = source.upload_bindings.get(key) {
                    snapshot.upload_bindings.insert(*key, binding.clone());
                }
            }
            for key in &dirty.retired {
                if source.retired_ids.contains(key) {
                    snapshot.retired_ids.insert(*key);
                }
            }
            for key in &dirty.heads {
                if let Some(head) = source.heads.get(key) {
                    snapshot.heads.insert(*key, *head);
                }
                if let Some(closure) = source.head_closures.get(key) {
                    snapshot.head_closures.insert(*key, closure.clone());
                }
                if source.closure_incomplete.contains(key) {
                    snapshot.closure_incomplete.insert(*key);
                }
            }
            for key in dirty
                .reservation_parents
                .iter()
                .chain(&dirty.reservation_children)
            {
                if let Some(row) = source.reservations.get(key) {
                    snapshot.reservations.insert(*key, row.clone());
                }
            }
            for &(device, seq) in &dirty.intents {
                if let Some((_, object, kind)) = source
                    .journal_intents
                    .get(&device)
                    .and_then(|rows| rows.iter().find(|(row_seq, _, _)| *row_seq == seq))
                {
                    snapshot
                        .journal_intents
                        .entry(device)
                        .or_default()
                        .push((seq, *object, *kind));
                }
            }
            let chain_start = dirty.chain_appended_from;
            if let Some(start) = chain_start {
                snapshot.chain = source
                    .chain
                    .get(start as usize..)
                    .unwrap_or_default()
                    .to_vec();
                for seq in start..source.chain.len() as u64 {
                    if let Some(at) = source.chain_committed_at.get(&seq) {
                        snapshot.chain_committed_at.insert(seq, *at);
                    }
                }
            }
            for key in &dirty.nonces_touched {
                if let Some(expiry) = source.nonces.get(key) {
                    snapshot.nonces.insert(*key, *expiry);
                }
            }
            for key in &dirty.delete_queue {
                if let Some(row) = source.pending_r2_delete.get(key) {
                    snapshot.pending_r2_delete.insert(*key, row.clone());
                }
            }
            for key in &dirty.pins {
                if let Some(row) = source.restore_pins.get(key) {
                    snapshot.restore_pins.insert(*key, row.clone());
                }
            }
            for key in &dirty.applied_plans {
                if let Some(row) = source.applied_plans.get(key) {
                    snapshot.applied_plans.insert(*key, row.clone());
                }
            }
            for key in &dirty.session_index {
                if let Some(row) = source.session_index.get(key) {
                    snapshot.session_index.insert(*key, row.clone());
                }
            }
            for key in &dirty.session_tail_ledger {
                if let Some(row) = source.session_tail_ledger.get(key) {
                    snapshot.session_tail_ledger.insert(*key, row.clone());
                }
            }
            if dirty.session_reseed_touched {
                snapshot.session_reseed_unacked = source.session_reseed_unacked.clone();
            }
            if dirty.session_recovery_touched {
                snapshot.session_recovery_records = source.session_recovery_records.clone();
            }
            for key in &dirty.generation_registry {
                if let Some(row) = source.generation_registry.get(key) {
                    snapshot.generation_registry.insert(*key, row.clone());
                }
            }
            for key in &dirty.delete_attribution {
                if let Some(row) = source.delete_attribution.get(key) {
                    snapshot.delete_attribution.insert(*key, *row);
                }
            }
            for key in &dirty.retire_receipts {
                if let Some(row) = source.retire_receipts.get(key) {
                    snapshot.retire_receipts.insert(*key, *row);
                }
            }
            for key in &dirty.rank_hi {
                if let Some(rank) = source.rank_hi.get(key) {
                    snapshot.rank_hi.insert(*key, *rank);
                }
            }
            if dirty.reseed_unconfirmed_touched {
                snapshot.reseed_unconfirmed = source.reseed_unconfirmed.clone();
            }
            PreparedDrain {
                register_payload: encode_registers(&snapshot),
                snapshot,
                chain_start,
                dirty,
                audit_ran: true,
            }
        }

        pub(super) fn prepared_full_drain(&self) -> PreparedDrain {
            PreparedDrain {
                snapshot: self.snapshot.clone(),
                chain_start: None,
                dirty: self.dirty.clone(),
                register_payload: encode_registers(&self.snapshot),
                audit_ran: true,
            }
        }

        pub(super) fn clear_dirty(&mut self) {
            self.dirty = DirtySet::default();
        }
    }

    fn put_u64(out: &mut Vec<u8>, value: u64) {
        out.extend_from_slice(&value.to_be_bytes());
    }

    // Registers are deliberately bounded. The per-device attest projection
    // is capped by SESSION_ATTEST_DEVICE_CAP × SESSION_LIVE_CAP; larger
    // cardinality-bearing collections are emitted as table rows.
    fn encode_registers(value: &Hydration) -> Vec<u8> {
        let mut out = Vec::with_capacity(256);
        out.extend_from_slice(b"engram-registers-v3\0");
        out.extend_from_slice(&value.account_generation.to_be_bytes());
        put_u64(&mut out, value.quota_bytes);
        put_u64(&mut out, value.used_bytes);
        put_u64(&mut out, value.sweep.sweep_epoch);
        put_u64(&mut out, value.upload_seq_hi);
        put_u64(&mut out, value.pin_generation);
        put_u64(&mut out, value.gc_protection_generation);
        put_u64(&mut out, value.last_do_ms);
        out.push(u8::from(value.purging));
        out.push(u8::from(value.reseed_inventory_pending));
        out.push(u8::from(value.session_index_incomplete));
        out.extend_from_slice(&(value.session_roots_attested.len() as u16).to_be_bytes());
        for (pseudonym, live_refs) in &value.session_roots_attested {
            out.extend_from_slice(pseudonym);
            out.push(live_refs.len() as u8);
            for session_ref in live_refs {
                out.extend_from_slice(session_ref);
            }
            let attest = value
                .session_roots_attest_info
                .get(pseudonym)
                .expect("attest summary exists for every attested device");
            put_u64(&mut out, attest.received_at_ms);
            out.extend_from_slice(&attest.live_count.to_be_bytes());
            out.extend_from_slice(&attest.retired_count.to_be_bytes());
            out.extend_from_slice(&attest.roots_digest);
        }
        // The roster-sized reseed set is a table projection, never part of
        // the bounded singleton register payload.
        out.push(u8::from(value.reseed_unconfirmed.is_some()));
        out.push(value.retention_n);
        out.push(u8::from(value.retention_migration_pending));
        out.push(value.migration_pending_devices.len() as u8);
        for device in &value.migration_pending_devices {
            out.extend_from_slice(device);
        }
        out.push(value.migration_registration_frontiers.len() as u8);
        for (device, manifest) in &value.migration_registration_frontiers {
            out.extend_from_slice(device);
            out.extend_from_slice(manifest);
        }
        out.push(value.retention_registry_generation.len() as u8);
        for (device, generation) in &value.retention_registry_generation {
            out.extend_from_slice(device);
            put_u64(&mut out, *generation);
        }
        out.push(value.last_retire_executed_at_ms.len() as u8);
        for (device, timestamp) in &value.last_retire_executed_at_ms {
            out.extend_from_slice(device);
            put_u64(&mut out, *timestamp);
        }
        out.push(value.registry_incomplete.len() as u8);
        for device in &value.registry_incomplete {
            out.extend_from_slice(device);
        }
        if let Some(cursor) = &value.reconstruction_cursor {
            out.push(1);
            out.extend_from_slice(&cursor.generation.to_be_bytes());
            out.extend_from_slice(&cursor.session);
            out.push(cursor.phase);
            out.push(u8::from(cursor.last_key.is_some()));
            if let Some(key) = cursor.last_key {
                out.extend_from_slice(&key);
            }
        } else {
            out.push(0);
        }
        out.extend_from_slice(&(value.issued_tokens.len() as u8).to_be_bytes());
        for token in &value.issued_tokens {
            out.extend_from_slice(&token.jti);
            out.extend_from_slice(&token.device_pseudonym);
            put_u64(&mut out, token.iat_ms);
            put_u64(&mut out, token.exp_ms);
        }
        out
    }
}

pub use state::{
    AppliedPlan, DeleteAttribution, DirtyRow, DirtySet, EntryState, GatewayState, GenerationEntry,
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

pub const SESSION_LIVE_CAP: usize = 16;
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
/// Retention window range (§7): 0 (head-only) through 8.
/// Eight daily predecessors provide roughly eight days of history; additional
/// event/manual generations shorten that horizon without changing this cap.
pub const MAX_RETENTION_N: u8 = 8;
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
const GC_LEASE_TTL_MS: u64 = 15 * 60 * 1000;
const GC_PLAN_VERSION: u8 = 1;
const PROTECTED_UNKNOWN: u8 = u8::MAX;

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

/// Build one `GcSnapshotRow` from a table row plus its resolved protection
/// flag. Shared by the paged snapshot and the standalone inventory enumeration
/// so both expose an identical row shape for the same underlying object.
fn snapshot_row_from(object_id: [u8; 16], row: &ObjectRow, gc_protected: bool) -> GcSnapshotRow {
    let (q_plan_digest, quarantined_at_ms) = match &row.state {
        ObjectState::Quarantined {
            plan_digest,
            quarantined_at_ms,
        } => (Some(*plan_digest), Some(*quarantined_at_ms)),
        ObjectState::DeletePending | ObjectState::UploadPending | ObjectState::Live => (None, None),
    };
    GcSnapshotRow {
        object_id,
        object_type: row.object_type,
        state: row.state.clone(),
        wire_bytes: row.bytes,
        upload_seq: row.upload_seq,
        gc_protected,
        q_plan_digest,
        quarantined_at_ms,
        delete_not_before_ms: quarantined_at_ms.map(|at| at.saturating_add(GC_GRACE_MS)),
    }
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

fn parse_session_ref(body: &[u8]) -> Option<[u8; 16]> {
    match body.len() {
        16 => body.try_into().ok(),
        17 if body[0] == crate::signed_req::TokenHeadCasSubtype::Register as u8 => {
            body[1..].try_into().ok()
        }
        // SessionGateway's register payload starts with its account id and
        // then the session reference.  Accepting it here keeps the signed
        // account op and the DO-to-DO register push byte-compatible.
        73 if body[0] == crate::signed_req::TokenHeadCasSubtype::Register as u8 => {
            body[17..33].try_into().ok()
        }
        _ => None,
    }
}

fn session_op_class(operation: Operation, body: &[u8]) -> Result<u8, GatewayError> {
    match operation {
        Operation::TokenHeadCas => match crate::signed_req::parse_token_head_cas_body(body)
            .map_err(GatewayError::Req)?
            .subtype
        {
            crate::signed_req::TokenHeadCasSubtype::TokenCas => Ok(1),
            crate::signed_req::TokenHeadCasSubtype::Register => Ok(2),
            crate::signed_req::TokenHeadCasSubtype::VoluntaryRetire => Ok(3),
            crate::signed_req::TokenHeadCasSubtype::ForcedRetire => Ok(4),
        },
        Operation::LeaseAcquire => Ok(Operation::LeaseAcquire as u8),
        Operation::LeaseRenew => Ok(Operation::LeaseRenew as u8),
        Operation::LeaseRelease => Ok(Operation::LeaseRelease as u8),
        _ => Err(GatewayError::Precondition(
            "operation is not a session operation",
        )),
    }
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
    let exp_ms = now_do_ms.saturating_add(ttl_s.saturating_mul(1_000));
    Ok(DeviceAuthMint {
        token,
        receipt: IssuedToken {
            jti,
            device_pseudonym,
            iat_ms: now_do_ms,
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

/// One candidate in a ManifestRetire batch (spec §6.3). Each candidate
/// binds its own device generation at claim time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RetireCandidate {
    device: [u8; 16],
    rank: u64,
    manifest_id: [u8; 16],
    quarantined_at_ms: u64,
    q_plan_digest: [u8; 32],
    /// The generation captured when the claim was built.
    registry_generation: u64,
}

/// One D-batch snapshot of the sets that can protect a closure member.
///
/// The member count plus the active-entry key set let a query subtract the
/// candidate's own closure contribution exactly as the reference predicate
/// does. D transitions remove an entry from this index immediately, matching
/// the sequential state changes in the batch.
#[derive(Debug)]
struct ProtectiveIndex {
    fixed_members: BTreeSet<[u8; 16]>,
    registry_member_counts: BTreeMap<[u8; 16], usize>,
    protective_registry_entries: BTreeSet<([u8; 16], u64)>,
}

impl ProtectiveIndex {
    fn new(state: &GatewayState) -> Self {
        let mut fixed_members = BTreeSet::new();
        fixed_members.extend(
            state
                .head_closures
                .values()
                .flat_map(|closure| closure.iter().copied()),
        );
        fixed_members.extend(
            state
                .restore_pins
                .values()
                .flat_map(|pin| pin.object_ids.iter().copied()),
        );
        fixed_members.extend(
            state
                .reservations
                .values()
                .filter(|reservation| reservation.state == 0)
                .flat_map(|reservation| {
                    reservation
                        .upload_ids
                        .iter()
                        .chain(reservation.pins.iter())
                        .copied()
                }),
        );

        let mut registry_member_counts = BTreeMap::new();
        let mut protective_registry_entries = BTreeSet::new();
        for (key, entry) in &state.generation_registry {
            if matches!(
                entry.state,
                EntryState::ActiveRetained
                    | EntryState::RetirementEligible
                    | EntryState::Quarantined
            ) {
                protective_registry_entries.insert(*key);
                for member in &entry.closure {
                    *registry_member_counts.entry(*member).or_default() += 1;
                }
            }
        }

        Self {
            fixed_members,
            registry_member_counts,
            protective_registry_entries,
        }
    }

    fn is_protected_outside_entry(
        &self,
        member: [u8; 16],
        own_entry_key: ([u8; 16], u64),
        own_closure: &BTreeSet<[u8; 16]>,
    ) -> bool {
        if self.fixed_members.contains(&member) {
            return true;
        }
        let count = self
            .registry_member_counts
            .get(&member)
            .copied()
            .unwrap_or(0);
        let own_contribution = self.protective_registry_entries.contains(&own_entry_key)
            && own_closure.contains(&member);
        count > usize::from(own_contribution)
    }

    fn remove_protective_entry(
        &mut self,
        entry_key: ([u8; 16], u64),
        closure: &BTreeSet<[u8; 16]>,
    ) {
        if !self.protective_registry_entries.remove(&entry_key) {
            return;
        }
        for member in closure {
            let remove_member = {
                let count = self
                    .registry_member_counts
                    .get_mut(member)
                    .expect("protective registry entry must have been indexed");
                *count -= 1;
                *count == 0
            };
            if remove_member {
                self.registry_member_counts.remove(member);
            }
        }
    }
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

pub struct Gateway {
    state: GatewayState,
    /// Verified roster replayed from the chain at load.
    roster: Option<RosterState>,
    /// Per-request bootstrap authorization (set by the Worker before
    /// process; default = no enforcement, no attestation).
    bootstrap: BootstrapAuthz,
    /// A durable marker can impose a higher floor than the state recovered
    /// from this DO. This is consumed only by DO_RESEED generation logic.
    generation_floor: u32,
}

impl Gateway {
    fn mark_registers(&mut self) {
        self.state.mark_registers();
    }

    fn mark_r2_class_a(&mut self) {
        self.state.dirty.usage.r2_class_a_ops =
            self.state.dirty.usage.r2_class_a_ops.saturating_add(1);
    }

    fn mark_object(&mut self, id: [u8; 16]) {
        self.state.dirty.objects.insert(id);
    }

    fn mark_retired(&mut self, id: [u8; 16]) {
        self.state.dirty.retired.insert(id);
    }

    fn mark_delete_queue(&mut self, id: [u8; 16]) {
        self.state.dirty.delete_queue.insert(id);
    }

    fn mark_reservation(&mut self, key: ([u8; 16], u32), children: bool) {
        self.state.dirty.reservation_parents.insert(key);
        if children {
            self.state.dirty.reservation_children.insert(key);
        }
    }

    fn mark_head(&mut self, pseudonym: [u8; 16]) {
        self.state.dirty.heads.insert(pseudonym);
    }

    fn mark_generation_registry(&mut self, device: [u8; 16], rank: u64) {
        self.state.dirty.generation_registry.insert((device, rank));
    }

    fn mark_delete_attribution(&mut self, object_id: [u8; 16]) {
        self.state.dirty.delete_attribution.insert(object_id);
    }

    fn mark_retire_receipt(&mut self, digest: [u8; 32]) {
        self.state.dirty.retire_receipts.insert(digest);
    }

    fn mark_rank_hi(&mut self, device: [u8; 16]) {
        self.state.dirty.rank_hi.insert(device);
    }

    /// Bump the per-device retention registry generation (spec §5.4). Every
    /// GenerationEntry mutation calls this so a bound retire claim can
    /// detect staleness via generation inequality.
    fn bump_registry_generation(&mut self, device: [u8; 16]) -> Result<(), GatewayError> {
        let gen = self
            .state
            .retention_registry_generation
            .entry(device)
            .or_insert(0);
        *gen = gen
            .checked_add(1)
            .ok_or(GatewayError::Precondition("registry generation exhausted"))?;
        self.mark_registers();
        Ok(())
    }

    /// Load from the persisted state; an empty state is a fresh DO
    /// awaiting GENESIS_CREATE. A chain that fails verification is
    /// CorruptState — the DO refuses rather than guesses.
    pub fn load(mut state: GatewayState) -> Result<Self, GatewayError> {
        let live_sessions = state
            .session_index
            .iter()
            .filter(|(key, row)| {
                **key == row.session_ref && row.state == 0 && row.terminal_root.is_none()
            })
            .count();
        if live_sessions > SESSION_LIVE_CAP
            || state.session_index.iter().any(|(key, row)| {
                *key != row.session_ref
                    || row.state > 1
                    || row
                        .terminal_root
                        .as_ref()
                        .is_some_and(|root| root.len() != 48)
                    || (row.state == 0 && row.terminal_root.is_some())
            })
            || state.session_reseed_unacked.iter().any(|session| {
                !state
                    .session_index
                    .get(session)
                    .is_some_and(|row| row.state == 0)
            })
        {
            return Err(GatewayError::CorruptState);
        }
        if state.session_roots_attested.len() > SESSION_ATTEST_DEVICE_CAP
            || state.session_roots_attest_info.len() != state.session_roots_attested.len()
            || state
                .session_roots_attested
                .iter()
                .any(|(pseudonym, live_refs)| {
                    live_refs.len() > SESSION_LIVE_CAP
                        || (state.session_index_incomplete
                            && live_refs.iter().any(|session_ref| {
                                state
                                    .session_index
                                    .get(session_ref)
                                    .is_some_and(|row| row.state != 0)
                            }))
                        || !state
                            .session_roots_attest_info
                            .get(pseudonym)
                            .is_some_and(|attest| {
                                attest.signer_pseudonym == *pseudonym
                                    && attest.live_count as usize == live_refs.len()
                                    && attest.retired_count as usize <= crate::roots::MAX_ROOTS
                            })
                })
        {
            return Err(GatewayError::CorruptState);
        }
        if state.session_tail_ledger.iter().any(|(object_id, row)| {
            *object_id != row.object_id
                || row.upload > SESSION_UPLOAD_ABORTED
                || row.protection > SESSION_PROTECTION_RELEASED
                || !state.session_index.contains_key(&row.session_ref)
        }) {
            return Err(GatewayError::CorruptState);
        }
        let mut recovery_refs = BTreeSet::new();
        if state.session_recovery_records.iter().any(|row| {
            !recovery_refs.insert(row.session_ref)
                || row.state > 1
                || row
                    .terminal_root
                    .as_ref()
                    .is_some_and(|root| root.len() != 48)
                || (row.state == 0 && row.terminal_root.is_some())
        }) {
            return Err(GatewayError::CorruptState);
        }
        if !state.session_recovery_records.is_empty()
            && state
                .session_recovery_records
                .iter()
                .any(|row| state.session_index.get(&row.session_ref) != Some(row))
        {
            return Err(GatewayError::CorruptState);
        }
        if state
            .migration_registration_frontiers
            .iter()
            .any(|(device, frontier)| {
                !state.migration_pending_devices.contains(device)
                    || !state
                        .generation_registry
                        .iter()
                        .any(|((registered_device, _), entry)| {
                            registered_device == device && entry.manifest_id == *frontier
                        })
            })
        {
            return Err(GatewayError::CorruptState);
        }
        // A signing key is a uniformly random 32-byte seed, so every byte
        // string is a valid key seed; its verifying key is derived only when
        // a handle is minted or checked.
        for (id, row) in &state.objects {
            if row.upload_seq > state.upload_seq_hi
                || state.retired_ids.contains(id)
                || matches!(row.state, ObjectState::DeletePending)
                    != state.pending_r2_delete.contains_key(id)
            {
                return Err(GatewayError::CorruptState);
            }
        }
        if state.pending_r2_delete.iter().any(|(id, entry)| {
            !matches!(state.objects.get(id), Some(ObjectRow {
                bytes,
                object_type,
                wire_b3,
                state: ObjectState::DeletePending,
                ..
            }) if *bytes == entry.bytes
                && *object_type == entry.object_type
                && *wire_b3 == entry.wire_b3
                && entry.account_generation == state.account_generation)
        }) {
            return Err(GatewayError::CorruptState);
        }
        // Registry facts are not reconstructible from ciphertext. A missing
        // attribution or queue row must freeze the owning device rather than
        // allowing a reload to guess that a DeletePending member is safe.
        let incomplete_devices: BTreeSet<[u8; 16]> = state
            .delete_attribution
            .iter()
            .filter_map(|(object_id, (device, rank))| {
                let object_ok = matches!(
                    state.objects.get(object_id),
                    Some(ObjectRow {
                        state: ObjectState::DeletePending,
                        ..
                    })
                ) && state.pending_r2_delete.contains_key(object_id);
                let entry_ok = state
                    .generation_registry
                    .get(&(*device, *rank))
                    .is_some_and(|entry| entry.state == EntryState::DeletePending);
                (!object_ok || !entry_ok).then_some(*device)
            })
            .collect();
        state.registry_incomplete.extend(incomplete_devices);
        let pending_registry: Vec<([u8; 16], u64, u32)> = state
            .generation_registry
            .values()
            .filter_map(|entry| {
                (entry.state == EntryState::DeletePending).then_some((
                    entry.device,
                    entry.rank,
                    entry.delete_completion?,
                ))
            })
            .collect();
        for (device, rank, completion) in pending_registry {
            let attributed = state
                .delete_attribution
                .values()
                .filter(|(owner, owner_rank)| *owner == device && *owner_rank == rank)
                .count() as u32;
            if attributed != completion {
                state.registry_incomplete.insert(device);
            }
        }
        let mut expected_pin_counts = BTreeMap::<[u8; 16], u32>::new();
        for reservation in state.reservations.values().filter(|row| row.state == 0) {
            for id in &reservation.pins {
                let count = expected_pin_counts.entry(*id).or_default();
                *count = count.checked_add(1).ok_or(GatewayError::CorruptState)?;
            }
        }
        for pin in state.restore_pins.values() {
            for id in &pin.object_ids {
                let count = expected_pin_counts.entry(*id).or_default();
                *count = count.checked_add(1).ok_or(GatewayError::CorruptState)?;
            }
        }
        if expected_pin_counts
            .keys()
            .any(|id| !state.objects.contains_key(id))
            || state
                .objects
                .iter()
                .any(|(id, row)| row.pin_count != expected_pin_counts.get(id).copied().unwrap_or(0))
        {
            return Err(GatewayError::CorruptState);
        }
        if state.issued_tokens.len() > 64
            || state
                .issued_tokens
                .windows(2)
                .any(|pair| pair[0].iat_ms > pair[1].iat_ms)
        {
            return Err(GatewayError::CorruptState);
        }
        let roster = if state.chain.is_empty() {
            None
        } else {
            let records: Vec<ControlRecord> = state
                .chain
                .iter()
                .map(|w| record_from_bytes(w).ok_or(GatewayError::CorruptState))
                .collect::<Result<_, _>>()?;
            Some(verify_chain(&records).map_err(|_| GatewayError::CorruptState)?)
        };
        Ok(Self {
            state,
            roster,
            bootstrap: BootstrapAuthz::default(),
            generation_floor: 0,
        })
    }

    /// Return an immutable storage view. The live maps remain private to the
    /// gateway so persistence code cannot accidentally mutate a checked-out
    /// instance.
    pub fn snapshot(&self) -> GatewayHydration {
        self.state.snapshot()
    }

    /// Read the account identity without cloning the durable object inventory.
    pub fn account_id(&self) -> Option<[u8; 16]> {
        let record = self
            .state
            .chain
            .first()
            .and_then(|wire| record_from_bytes(wire))?;
        match record.body {
            RecordBody::Genesis { account_id, .. } => Some(account_id),
            _ => None,
        }
    }

    /// Read the reseed generation without cloning the durable object inventory.
    pub fn account_generation(&self) -> u32 {
        self.state.account_generation
    }

    /// Read whether inventory reconstruction is still pending without cloning
    /// durable state.
    pub fn reseed_inventory_pending(&self) -> bool {
        self.state.reseed_inventory_pending
    }

    /// Read the session-index fence without cloning the durable object inventory.
    pub fn session_index_incomplete(&self) -> bool {
        self.state.session_index_incomplete
    }

    /// Prepare the coalesced semantic change journal and bounded register
    /// payload before entering a storage transaction.
    pub fn prepared_drain(&self) -> PreparedDrain {
        self.state.prepared_drain()
    }

    /// Prepare a complete snapshot for the exceptional schema-reset write.
    pub fn prepared_full_drain(&self) -> PreparedDrain {
        self.state.prepared_full_drain()
    }

    /// Mark the prepared drain as durably committed and forget its journal.
    /// This is called only after the SQL commit succeeds.
    pub fn drain_committed(&mut self) {
        self.state.clear_dirty();
    }

    /// Attach the Worker's per-request bootstrap authorization before
    /// process(). Only GENESIS_CREATE consults it.
    pub fn with_bootstrap(mut self, bootstrap: BootstrapAuthz) -> Self {
        self.bootstrap = bootstrap;
        self
    }

    /// Set the minimum generation used by the next DO_RESEED. The Worker
    /// obtains this floor from the account's external generation marker before
    /// checking out the gateway, so a lost DO cannot reuse an old generation.
    pub fn with_generation_floor(mut self, generation: u32) -> Self {
        self.generation_floor = generation;
        self
    }

    /// Is `object_id` authorized for a publication-class PUT (audit
    /// #2b)? True iff it appears in some OPEN (state==reserved)
    /// reservation's upload set. The Worker calls this before writing a
    /// chunk/slab/manifest/header-archive to R2, so an attacker without
    /// a reservation cannot spend storage. Journal-intent objects are
    /// NOT gated here (small, capped, separately accounted) — the
    /// Worker only consults this for publication-class types.
    pub fn is_upload_authorized(&self, object_id: &[u8; 16]) -> bool {
        self.state
            .reservations
            .values()
            .any(|r| r.state == 0 && r.upload_ids.contains(object_id))
    }

    fn mint_handle_key(&mut self) -> Result<(), GatewayError> {
        let key = SigningKey::generate(&mut OsRng);
        self.state.handle_signing_key = key.to_bytes();
        self.state.handle_key_generation = self.state.account_generation;
        self.mark_registers();
        Ok(())
    }

    /// Register a session identity in the account's durable index.  The
    /// caller supplies the signed request bytes that authorized the action;
    /// the session reference itself is parsed from the small lifecycle body.
    /// A retired reference is deliberately treated as occupied forever.
    pub fn session_register(
        &mut self,
        req: &SignedReq,
        op_body: &[u8],
        now_do_ms: u64,
    ) -> Result<GatewayOk, GatewayError> {
        let roster = self
            .roster
            .as_ref()
            .ok_or(GatewayError::Precondition("no account"))?;
        verify_req(req, op_body, roster, self.state.account_generation)
            .map_err(GatewayError::Req)?;
        let session_ref = parse_session_ref(op_body).ok_or(GatewayError::Malformed)?;
        self.consume_authorization_nonce(req, now_do_ms)?;
        if self.state.session_index.contains_key(&session_ref) {
            return Err(GatewayError::Precondition(
                "session reference has already been used",
            ));
        }
        let live = self
            .state
            .session_index
            .values()
            .filter(|row| row.state == 0)
            .count();
        if live >= SESSION_LIVE_CAP {
            return Err(GatewayError::Precondition("live session cap reached"));
        }
        let generation = self.state.account_generation;
        let row = SessionIndexRow {
            session_ref,
            registered_at_generation: generation,
            state: 0,
            terminal_root: None,
            last_settled_token_seq: 0,
        };
        self.state.session_index.insert(session_ref, row.clone());
        self.state.session_recovery_records.push(row);
        self.state.dirty.session_index.insert(session_ref);
        self.state.dirty.session_recovery_touched = true;
        self.refresh_session_index_fence();
        self.mark_registers();
        Ok(GatewayOk::SessionRegistered {
            session_ref,
            account_generation: self.state.account_generation,
            handle_key_generation: self.state.handle_key_generation,
            handle_verifying_key: self.handle_verifying_key(),
        })
    }

    /// Retry the account-side delivery of a registration result after a
    /// response was lost. The signed request is still verified; only an
    /// already-live identical reference takes the idempotent result path.
    pub fn session_register_retry(
        &mut self,
        req: &SignedReq,
        op_body: &[u8],
        now_do_ms: u64,
    ) -> Result<GatewayOk, GatewayError> {
        let roster = self
            .roster
            .as_ref()
            .ok_or(GatewayError::Precondition("no account"))?;
        verify_req(req, op_body, roster, self.state.account_generation)
            .map_err(GatewayError::Req)?;
        let session_ref = parse_session_ref(op_body).ok_or(GatewayError::Malformed)?;
        if self
            .state
            .session_index
            .get(&session_ref)
            .is_some_and(|existing| existing.state == 0)
        {
            // The idempotent re-serve is still a signed operation: it must
            // honor the same freshness window and nonce discipline as the
            // registering path (a retrying client signs a fresh envelope, so
            // uniformity costs nothing and keeps every signed op bounded).
            self.consume_authorization_nonce(req, now_do_ms)?;
            self.refresh_session_index_fence();
            return Ok(GatewayOk::SessionRegistered {
                session_ref,
                account_generation: self.state.account_generation,
                handle_key_generation: self.state.handle_key_generation,
                handle_verifying_key: self.handle_verifying_key(),
            });
        }
        self.session_register(req, op_body, now_do_ms)
    }

    fn refresh_session_index_fence(&mut self) -> bool {
        if !self.state.session_index_incomplete {
            return true;
        }
        let Some(roster) = self.roster.as_ref() else {
            return false;
        };
        let required: BTreeSet<[u8; 16]> = roster.devices.values().copied().collect();
        let previous_attest_count = self.state.session_roots_attested.len();
        self.state
            .session_roots_attested
            .retain(|pseudonym, _| required.contains(pseudonym));
        self.state
            .session_roots_attest_info
            .retain(|pseudonym, _| required.contains(pseudonym));
        let pruned = previous_attest_count != self.state.session_roots_attested.len();
        let every_device_attested = required
            .iter()
            .all(|pseudonym| self.state.session_roots_attested.contains_key(pseudonym));
        let every_attested_live_ref_registered = self
            .state
            .session_roots_attested
            .values()
            .flatten()
            .all(|session_ref| {
                self.state
                    .session_index
                    .get(session_ref)
                    .is_some_and(|row| row.state == 0)
            });
        let complete = every_device_attested && every_attested_live_ref_registered;
        if complete {
            self.state.session_index_incomplete = false;
        }
        if complete || pruned {
            self.mark_registers();
        }
        complete
    }

    /// Reconcile the reconstructed session index with a roster device's
    /// canonical local root set. Each successful request replaces only the
    /// signer's previous live-root entry. Live roots are authoritative coverage
    /// but do not create rows: each live session must re-register through the
    /// normal idempotent path. Retired roots permanently occupy their references.
    fn session_roots_attest(
        &mut self,
        req: &SignedReq,
        op_body: &[u8],
        now_do_ms: u64,
    ) -> Result<GatewayOk, GatewayError> {
        let roster = self
            .roster
            .as_ref()
            .ok_or(GatewayError::Precondition("no account"))?;
        verify_req(req, op_body, roster, self.state.account_generation)
            .map_err(GatewayError::Req)?;
        let signer_pseudonym = *roster
            .devices
            .get(&req.signer_pubkey)
            .ok_or(GatewayError::Req(ReqError::UnauthorizedSigner))?;
        let roots = crate::roots::RootSet::decode(op_body).map_err(|_| GatewayError::Malformed)?;
        if roots.live.len() > SESSION_LIVE_CAP {
            return Err(GatewayError::Precondition("live session cap reached"));
        }
        let roots_digest = *blake3::hash(op_body).as_bytes();
        if req.resource_id != roots_digest {
            return Err(GatewayError::Precondition(
                "session roots digest does not match resource",
            ));
        }
        if !self.state.session_index_incomplete {
            if self
                .state
                .session_roots_attest_info
                .get(&signer_pseudonym)
                .is_some_and(|attest| attest.roots_digest == roots_digest)
            {
                return Ok(GatewayOk::SessionRootsAttested {
                    index_complete: true,
                    missing_live: 0,
                });
            }
            return Err(GatewayError::Precondition(
                "session index is not awaiting a reseed attestation",
            ));
        }

        let attested_live: BTreeSet<[u8; 16]> =
            roots.live.iter().map(|root| root.session_ref).collect();
        if attested_live.iter().any(|session_ref| {
            self.state
                .session_index
                .get(session_ref)
                .is_some_and(|row| row.state != 0)
        }) {
            return Err(GatewayError::Precondition(
                "attested live session reference is permanently retired",
            ));
        }
        for root in &roots.retired {
            if let Some(existing) = self.state.session_index.get(&root.session_ref) {
                if existing.state == 1
                    && existing.terminal_root.as_deref()
                        != Some(root.terminal_root_bytes().as_slice())
                {
                    return Err(GatewayError::Precondition(
                        "attested retirement root conflicts with the recorded root",
                    ));
                }
            }
        }

        if !self
            .state
            .session_roots_attested
            .contains_key(&signer_pseudonym)
            && self.state.session_roots_attested.len() >= SESSION_ATTEST_DEVICE_CAP
        {
            return Err(GatewayError::Precondition(
                "session roots attesting device cap reached",
            ));
        }
        for root in &roots.retired {
            let terminal_root = root.terminal_root_bytes();
            let registered_at_generation = self
                .state
                .session_index
                .get(&root.session_ref)
                .map_or(self.state.account_generation, |row| {
                    row.registered_at_generation
                });
            let row = SessionIndexRow {
                session_ref: root.session_ref,
                registered_at_generation,
                state: 1,
                terminal_root: Some(terminal_root),
                last_settled_token_seq: root.terminal_token_seq,
            };
            if self.state.session_index.get(&root.session_ref) != Some(&row) {
                self.state
                    .session_index
                    .insert(root.session_ref, row.clone());
                if let Some(recovery) = self
                    .state
                    .session_recovery_records
                    .iter_mut()
                    .find(|candidate| candidate.session_ref == root.session_ref)
                {
                    *recovery = row;
                } else {
                    self.state.session_recovery_records.push(row);
                }
                self.state.dirty.session_index.insert(root.session_ref);
                self.state.dirty.session_recovery_touched = true;
            }
        }
        self.state
            .session_roots_attested
            .insert(signer_pseudonym, attested_live);
        self.state.session_roots_attest_info.insert(
            signer_pseudonym,
            SessionRootsAttestInfo {
                signer_pseudonym,
                received_at_ms: now_do_ms,
                live_count: roots.live.len() as u32,
                retired_count: roots.retired.len() as u32,
                roots_digest,
            },
        );
        let missing_live = roots
            .live
            .iter()
            .filter(|root| {
                !self
                    .state
                    .session_index
                    .get(&root.session_ref)
                    .is_some_and(|row| row.state == 0)
            })
            .count() as u32;
        let index_complete = self.refresh_session_index_fence();
        self.mark_registers();
        Ok(GatewayOk::SessionRootsAttested {
            index_complete,
            missing_live,
        })
    }

    /// Client account operations may request lifecycle work, but retirement is
    /// only authoritative after the session DO proves the holder/expiry
    /// predicate and emits its derived terminal root. Rejecting this legacy
    /// path keeps a caller-supplied root from changing the account index.
    pub fn session_retire(
        &mut self,
        req: &SignedReq,
        op_body: &[u8],
        now_do_ms: u64,
    ) -> Result<GatewayOk, GatewayError> {
        let roster = self
            .roster
            .as_ref()
            .ok_or(GatewayError::Precondition("no account"))?;
        verify_req(req, op_body, roster, self.state.account_generation)
            .map_err(GatewayError::Req)?;
        let _ = (op_body, now_do_ms);
        Err(GatewayError::Precondition(
            "session retirement must be finalized by the session DO",
        ))
    }

    /// Apply a retirement finalized by the session DO. Re-delivery of the
    /// exact same root is harmless; a different root is a state conflict.
    pub fn apply_session_retirement(
        &mut self,
        entry: &crate::cloud::session_gateway::SessionRetiredOutboxEntry,
    ) -> Result<(), GatewayError> {
        if entry.do_derived_terminal_root.len() != 48
            || entry.do_derived_terminal_root[32..40] != [0; 8]
            || entry.do_derived_terminal_root[40..48] != entry.token_seq.to_be_bytes()
        {
            return Err(GatewayError::Malformed);
        }
        if !self
            .state
            .session_recovery_records
            .iter()
            .any(|candidate| candidate.session_ref == entry.session_ref)
        {
            return Err(GatewayError::CorruptState);
        }
        let row = self
            .state
            .session_index
            .get_mut(&entry.session_ref)
            .ok_or(GatewayError::Precondition("session is not registered"))?;
        if row.state == 1 {
            if row.terminal_root.as_deref() == Some(entry.do_derived_terminal_root.as_slice()) {
                return Ok(());
            }
            return Err(GatewayError::Precondition(
                "session retirement root conflicts with the recorded root",
            ));
        }
        row.state = 1;
        row.terminal_root = Some(entry.do_derived_terminal_root.clone());
        let updated = row.clone();
        if let Some(recovery) = self
            .state
            .session_recovery_records
            .iter_mut()
            .find(|candidate| candidate.session_ref == entry.session_ref)
        {
            *recovery = updated;
        } else {
            return Err(GatewayError::CorruptState);
        }
        self.state.dirty.session_index.insert(entry.session_ref);
        self.state.dirty.session_recovery_touched = true;
        if self.state.session_reseed_unacked.remove(&entry.session_ref) {
            self.state.dirty.session_reseed_touched = true;
        }
        self.mark_registers();
        Ok(())
    }

    /// Mint one account assertion for one exact signed session operation.
    /// The returned handle is never reused for another request or effect.
    pub fn authorize_session_op(
        &mut self,
        req: &SignedReq,
        op_body: &[u8],
        session_ref: [u8; 16],
        now_do_ms: u64,
    ) -> Result<crate::cloud::session_gateway::SessionHandle, GatewayError> {
        let roster = self
            .roster
            .as_ref()
            .ok_or(GatewayError::Precondition("no account"))?;
        verify_req(req, op_body, roster, self.state.account_generation)
            .map_err(GatewayError::Req)?;
        check_envelope_freshness(req, now_do_ms)?;
        if !self
            .state
            .session_index
            .get(&session_ref)
            .is_some_and(|row| row.state == 0)
        {
            return Err(GatewayError::Precondition("session is not live"));
        }
        if !self.state.session_reseed_unacked.is_empty() {
            return Err(GatewayError::Precondition(
                "account writes are frozen pending session reseed acknowledgements",
            ));
        }
        let pseudonym = *roster
            .devices
            .get(&req.signer_pubkey)
            .ok_or(GatewayError::Req(ReqError::UnauthorizedSigner))?;
        let op_class = session_op_class(req.operation, op_body)?;
        let token_cas_key = if op_class == crate::cloud::session_gateway::OP_CLASS_TOKEN_CAS {
            let ack_through_seq =
                crate::cloud::session_gateway::TokenCasRequest::ack_through_seq(op_body)
                    .map_err(|_| GatewayError::Malformed)?;
            let key = (pseudonym, op_class);
            if let Some(unresolved) = self.state.unresolved_authorizations.get(&key).copied() {
                if ack_through_seq < unresolved {
                    return Err(GatewayError::Precondition(
                        "unresolved session authorization must be acknowledged first",
                    ));
                }
                self.state.unresolved_authorizations.remove(&key);
                self.mark_registers();
            }
            Some(key)
        } else {
            None
        };
        self.consume_authorization_nonce(req, now_do_ms)?;
        if self.state.handle_signing_key == [0; 32] {
            self.mint_handle_key()?;
        }
        self.state.authorization_seq_hi =
            self.state
                .authorization_seq_hi
                .checked_add(1)
                .ok_or(GatewayError::Precondition(
                    "authorization sequence exhausted",
                ))?;
        let authorization_seq = self.state.authorization_seq_hi;
        if let Some(key) = token_cas_key {
            self.state
                .unresolved_authorizations
                .insert(key, authorization_seq);
        }
        let mut handle_id = [0u8; 16];
        OsRng.fill_bytes(&mut handle_id);
        let handle = crate::cloud::session_gateway::SessionHandle::sign(
            crate::cloud::session_gateway::SessionHandle {
                handle_id,
                authorization_seq: self.state.authorization_seq_hi,
                signer_pseudonym: pseudonym,
                account_generation: self.state.account_generation,
                op_class,
                session_ref,
                request_digest: crate::cloud::session_gateway::SessionHandle::digest_for(
                    req, op_body,
                ),
                expiry_do_ms: now_do_ms
                    .saturating_add(crate::cloud::session_gateway::SESSION_HANDLE_TTL_MS),
                handle_key_generation: self.state.handle_key_generation,
                sig: [0; 64],
            },
            &SigningKey::from_bytes(&self.state.handle_signing_key),
        );
        self.mark_registers();
        Ok(handle)
    }

    /// Apply a self-contained settlement outbox entry.  Token sequences are
    /// monotonic per session; an older delivery is a harmless no-op.
    pub fn apply_session_settlement(
        &mut self,
        entry: &crate::cloud::session_gateway::SettlementOutboxEntry,
    ) -> Result<(), GatewayError> {
        if entry.protected_union.len() > 2 * crate::cloud::token::MAX_PROTECTED_UNION
            || entry
                .protected_union
                .windows(2)
                .any(|pair| pair[0] >= pair[1])
        {
            return Err(GatewayError::Malformed);
        }
        let last_settled = self
            .state
            .session_index
            .get(&entry.session_ref)
            .ok_or(GatewayError::Precondition("session is not registered"))?
            .last_settled_token_seq;
        if entry.token_seq <= last_settled {
            return Ok(());
        }
        let union: BTreeSet<[u8; 16]> = entry.protected_union.iter().copied().collect();
        let ids: Vec<[u8; 16]> = self
            .state
            .session_tail_ledger
            .iter()
            .filter_map(|(id, item)| (item.session_ref == entry.session_ref).then_some(*id))
            .collect();
        let mut changed = false;
        for id in ids {
            let item = self.state.session_tail_ledger.get_mut(&id).unwrap();
            let next = if union.contains(&id) {
                SESSION_PROTECTION_TOKEN_REFERENCED
            } else if item.upload == SESSION_UPLOAD_FINALIZED
                && item.claim_seq <= entry.covered_claim_seq
            {
                SESSION_PROTECTION_RELEASED
            } else {
                item.protection
            };
            if next != item.protection {
                item.protection = next;
                self.state.dirty.session_tail_ledger.insert(id);
                changed = true;
            }
        }
        let updated = {
            let row = self
                .state
                .session_index
                .get_mut(&entry.session_ref)
                .expect("session index checked above");
            row.last_settled_token_seq = entry.token_seq;
            row.clone()
        };
        // The recovery record is a load-checked mirror of the index row;
        // leaving it behind would fail hydration on the next DO load.
        if let Some(recovery) = self
            .state
            .session_recovery_records
            .iter_mut()
            .find(|candidate| candidate.session_ref == entry.session_ref)
        {
            *recovery = updated;
            self.state.dirty.session_recovery_touched = true;
        } else {
            return Err(GatewayError::CorruptState);
        }
        self.state.dirty.session_index.insert(entry.session_ref);
        if changed {
            self.state.session_protection_generation = self
                .state
                .session_protection_generation
                .checked_add(1)
                .ok_or(GatewayError::Precondition(
                    "session protection generation exhausted",
                ))?;
            self.mark_registers();
        }
        Ok(())
    }

    pub fn handle_verifying_key(&self) -> [u8; 32] {
        SigningKey::from_bytes(&self.state.handle_signing_key)
            .verifying_key()
            .to_bytes()
    }

    pub fn missing_session_roots_attesters(&self) -> Vec<[u8; 16]> {
        if !self.state.session_index_incomplete {
            return Vec::new();
        }
        self.roster
            .as_ref()
            .map(|roster| {
                roster
                    .devices
                    .values()
                    .copied()
                    .filter(|pseudonym| !self.state.session_roots_attested.contains_key(pseudonym))
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn session_index(&self) -> &BTreeMap<[u8; 16], SessionIndexRow> {
        &self.state.session_index
    }

    pub fn pending_session_reseed(&self) -> &BTreeSet<[u8; 16]> {
        &self.state.session_reseed_unacked
    }

    /// Return only this device's unresolved token-CAS authorization. The
    /// account state route uses this scoped accessor so it never exposes one
    /// roster device's authorization progress to another.
    pub fn unresolved_token_cas_authorization(&self, device_pseudonym: [u8; 16]) -> Option<u64> {
        self.state
            .unresolved_authorizations
            .get(&(
                device_pseudonym,
                crate::cloud::session_gateway::OP_CLASS_TOKEN_CAS,
            ))
            .copied()
    }

    /// A session DO durably acknowledges installation of the current handle
    /// key. Replayed acknowledgements are harmless; an acknowledgement for an
    /// older account or key generation cannot clear the current-generation
    /// pending-acknowledgement marker.
    pub fn acknowledge_session_reseed(
        &mut self,
        session_ref: [u8; 16],
        generation: u32,
        key_generation: u32,
    ) -> Result<(), GatewayError> {
        if generation != self.state.account_generation
            || key_generation != self.state.handle_key_generation
        {
            return Err(GatewayError::Precondition("session reseed ack is stale"));
        }
        self.state.session_reseed_unacked.remove(&session_ref);
        self.state.dirty.session_reseed_touched = true;
        self.mark_registers();
        Ok(())
    }

    pub fn roster_devices(&self) -> Vec<([u8; 16], [u8; 32])> {
        self.roster
            .as_ref()
            .map(|roster| {
                roster
                    .devices
                    .iter()
                    .map(|(key, pseudonym)| (*pseudonym, *key))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Snapshot the chain-derived roster for the Worker's derived SQL cache.
    /// The control chain remains authoritative; the cache records its exact
    /// head and is rebuilt whenever that head changes.
    pub fn roster_projection(&self) -> Option<RosterState> {
        self.roster.clone()
    }

    /// Mirror an already-committed narrow DeviceAuth mutation into a warm
    /// Gateway cache. No dirty rows are marked because the SQL transaction has
    /// durably written this exact nonce, clock, and receipt already.
    pub fn apply_committed_device_auth(
        &mut self,
        req: &SignedReq,
        now_do_ms: u64,
        receipt: IssuedToken,
    ) {
        self.state.last_do_ms = self.state.last_do_ms.max(now_do_ms);
        self.state.nonces.insert(req.nonce, req.expiry_do_ms);
        self.state.nonces.retain(|_, expiry| *expiry > now_do_ms);
        self.state.issued_tokens.push(receipt);
        if self.state.issued_tokens.len() > 64 {
            let remove = self.state.issued_tokens.len() - 64;
            self.state.issued_tokens.drain(..remove);
        }
    }

    /// Canonical optional suffix for DO_RESEED requests.  Callers append it
    /// after the legacy intent list when rebuilding the session index.
    pub fn session_recovery_wire(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + self.state.session_recovery_records.len() * 78);
        out.extend_from_slice(&(self.state.session_recovery_records.len() as u32).to_le_bytes());
        for row in &self.state.session_recovery_records {
            out.extend_from_slice(&row.session_ref);
            out.extend_from_slice(&row.registered_at_generation.to_le_bytes());
            out.push(row.state);
            match &row.terminal_root {
                None => out.push(0),
                Some(root) if root.len() == 48 => {
                    out.push(1);
                    out.extend_from_slice(root);
                }
                Some(_) => return Vec::new(),
            }
            out.extend_from_slice(&row.last_settled_token_seq.to_le_bytes());
        }
        out
    }

    fn consume_authorization_nonce(
        &mut self,
        req: &SignedReq,
        now_do_ms: u64,
    ) -> Result<(), GatewayError> {
        check_envelope_freshness(req, now_do_ms)?;
        if self.state.nonces.contains_key(&req.nonce) {
            return Err(GatewayError::NonceReplayed);
        }
        self.state.nonces.insert(req.nonce, req.expiry_do_ms);
        self.state.dirty.nonces_touched.insert(req.nonce);
        self.mark_registers();
        Ok(())
    }

    fn device_auth(
        &mut self,
        req: &SignedReq,
        op_body: &[u8],
        now_do_ms: u64,
        worker_token_seed: Option<[u8; 32]>,
    ) -> Result<GatewayOk, GatewayError> {
        verify_device_auth_fences(
            req,
            now_do_ms,
            self.state.account_generation,
            self.state.nonces.contains_key(&req.nonce),
            self.state.purging,
            self.state.reseed_inventory_pending
                || self.state.reseed_unconfirmed.is_some()
                || !self.state.session_reseed_unacked.is_empty(),
        )?;
        let roster = self
            .roster
            .as_ref()
            .ok_or(GatewayError::Precondition("no account"))?;
        let minted = mint_device_auth(
            req,
            op_body,
            roster,
            self.state.account_generation,
            now_do_ms,
            worker_token_seed,
        )?;
        self.state.issued_tokens.push(minted.receipt);
        if self.state.issued_tokens.len() > 64 {
            let remove = self.state.issued_tokens.len() - 64;
            self.state.issued_tokens.drain(..remove);
        }
        self.mark_registers();
        Ok(GatewayOk::TokenMinted {
            token: minted.token,
        })
    }

    /// Process one signed mutating request. `platform_now_ms` is the
    /// Worker clock; the persisted high-water makes expiry and GC grace
    /// monotonic across platform clock rollback. The legacy entry point does
    /// not supply a token signing seed; the Worker uses `process_with_seed`
    /// when handling DEVICE_AUTH.
    pub fn process(
        &mut self,
        body: &[u8],
        platform_now_ms: u64,
    ) -> Result<GatewayOk, GatewayError> {
        self.process_with_seed(body, platform_now_ms, None)
    }

    /// Process a request with the optional worker-token signing seed supplied
    /// by the Worker before checkout. Keeping the seed out of Gateway state
    /// ensures it is never serialized in the account DO snapshot.
    pub fn process_with_seed(
        &mut self,
        body: &[u8],
        platform_now_ms: u64,
        worker_token_seed: Option<[u8; 32]>,
    ) -> Result<GatewayOk, GatewayError> {
        let previous_now = self.state.last_do_ms;
        self.state.last_do_ms = self.state.last_do_ms.max(platform_now_ms);
        if self.state.last_do_ms != previous_now {
            self.mark_registers();
        }
        let now_do_ms = self.state.last_do_ms;
        if body.len() < 4 {
            return Err(GatewayError::Malformed);
        }
        let req_len = u32::from_le_bytes(body[0..4].try_into().unwrap()) as usize;
        let rest = &body[4..];
        if rest.len() < req_len {
            return Err(GatewayError::Malformed);
        }
        let (req_wire, op_body) = rest.split_at(req_len);
        let req = req_from_bytes(req_wire).ok_or(GatewayError::Malformed)?;
        let nonce_seen = self.state.nonces.contains_key(&req.nonce);
        let reseed_frozen = self.state.reseed_inventory_pending
            || self.state.reseed_unconfirmed.is_some()
            || !self.state.session_reseed_unacked.is_empty();
        if req.operation == Operation::ManifestHeadCas {
            verify_head_cas_envelope_fences(
                &req,
                now_do_ms,
                self.state.account_generation,
                nonce_seen,
                self.state.purging,
                reseed_frozen,
            )?;
        } else if req.operation == Operation::ObjectReserve {
            verify_object_reserve_envelope_fences(
                &req,
                now_do_ms,
                self.state.account_generation,
                nonce_seen,
                self.state.purging,
                reseed_frozen,
            )?;
        } else if req.operation == Operation::JournalIntentAppend {
            verify_journal_intent_envelope_fences(
                &req,
                now_do_ms,
                self.state.account_generation,
                nonce_seen,
                self.state.purging,
                reseed_frozen,
            )?;
        } else if req.operation == Operation::RegisterHistorical {
            verify_register_historical_envelope_fences(
                &req,
                now_do_ms,
                self.state.account_generation,
                nonce_seen,
                self.state.purging,
                reseed_frozen,
            )?;
        } else if req.operation == Operation::RegistrationComplete {
            verify_registration_complete_envelope_fences(
                &req,
                now_do_ms,
                self.state.account_generation,
                nonce_seen,
                self.state.purging,
                reseed_frozen,
            )?;
        } else if req.operation == Operation::AccountPurgeRequest {
            verify_account_purge_envelope_fences(
                &req,
                now_do_ms,
                self.state.account_generation,
                nonce_seen,
                self.state.purging,
                reseed_frozen,
            )?;
        } else if req.operation == Operation::QuotaAdjust {
            verify_quota_adjust_envelope_fences(
                &req,
                now_do_ms,
                self.state.account_generation,
                nonce_seen,
                self.state.purging,
                reseed_frozen,
            )?;
        } else {
            check_envelope_freshness(&req, now_do_ms)?;
            if nonce_seen {
                return Err(GatewayError::NonceReplayed);
            }
            if !req.operation.is_bootstrap()
                && req.account_generation != self.state.account_generation
            {
                return Err(GatewayError::Req(ReqError::StaleGeneration));
            }
            if self.state.purging {
                return Err(GatewayError::Precondition("account is being purged"));
            }
            let reseed_exempt = matches!(
                req.operation,
                Operation::ReseedConfirm
                    | Operation::ReseedOverride
                    | Operation::DoReseed
                    | Operation::SessionRootsAttest
            ) || (req.operation == Operation::TokenHeadCas
                && op_body.first()
                    == Some(&(crate::signed_req::TokenHeadCasSubtype::Register as u8)));
            if reseed_frozen && !reseed_exempt {
                return Err(GatewayError::Precondition(
                    "account writes are frozen pending post-reseed head confirmation",
                ));
            }
        }

        let result = match req.operation {
            Operation::GenesisCreate => self.genesis_create(&req, op_body, now_do_ms),
            Operation::DeviceAuth => self.device_auth(&req, op_body, now_do_ms, worker_token_seed),
            Operation::ReseedConfirm => self.reseed_confirm(&req, op_body),
            Operation::ReseedOverride => self.reseed_override(&req, op_body),
            Operation::ControlHeadCas => self.control_append(&req, op_body, now_do_ms),
            Operation::ManifestHeadCas => self.head_cas(&req, op_body, now_do_ms),
            Operation::ObjectReserve => self.object_reserve(&req, op_body, now_do_ms),
            Operation::ObjectCommit => Err(GatewayError::Precondition(
                "client object commit retired; Worker registration required",
            )),
            Operation::RestorePin => self.restore_pin(&req, op_body, now_do_ms),
            Operation::RestorePinRelease => self.restore_pin_release(&req, op_body, now_do_ms),
            Operation::TokenHeadCas
                if matches!(op_body.first(), Some(2)) && matches!(op_body.len(), 17 | 73) =>
            {
                self.session_register(&req, op_body, now_do_ms)
            }
            Operation::TokenHeadCas
                if matches!(op_body.first(), Some(3)) && matches!(op_body.len(), 64 | 65) =>
            {
                self.session_retire(&req, op_body, now_do_ms)
            }
            Operation::LeaseAcquire => self.lease_acquire(&req, op_body, now_do_ms),
            Operation::LeaseRenew => self.lease_renew(&req, op_body, now_do_ms),
            Operation::LeaseRelease => self.lease_release(&req, op_body),
            Operation::GcPlanSubmit => self.gc_plan(&req, op_body, now_do_ms),
            Operation::GcUnquarantine => self.gc_unquarantine(&req, op_body),
            Operation::JournalIntentAppend => self.journal_intent_append(&req, op_body),
            Operation::DoReseed => self.do_reseed(&req, op_body),
            Operation::SessionRootsAttest => self.session_roots_attest(&req, op_body, now_do_ms),
            Operation::AccountPurgeRequest => self.purge_request(&req, op_body),
            Operation::QuotaAdjust => self.quota_adjust(&req, op_body),
            Operation::ManifestRetire => self.manifest_retire(&req, op_body, now_do_ms),
            Operation::ManifestRescue => self.manifest_rescue(&req, op_body, now_do_ms),
            Operation::RetentionPolicySet => self.retention_policy_set(&req, op_body),
            Operation::RegisterHistorical => self.register_historical(&req, op_body, now_do_ms),
            Operation::RegistrationComplete => self.registration_complete(&req, op_body),
            Operation::MigrationExclude => self.migration_exclude(&req, op_body),
            other => Err(GatewayError::NotImplemented(other)),
        }?;

        self.state.nonces.insert(req.nonce, req.expiry_do_ms);
        self.state.dirty.nonces_touched.insert(req.nonce);
        let expired_nonces: Vec<[u8; 24]> = self
            .state
            .nonces
            .iter()
            .filter(|(_, exp)| **exp <= now_do_ms)
            .map(|(nonce, _)| *nonce)
            .collect();
        self.state.nonces.retain(|_, exp| *exp > now_do_ms);
        self.state.dirty.nonces_touched.extend(expired_nonces);
        self.mark_registers();
        Ok(result)
    }

    /// GENESIS_CREATE (bootstrap predicate, REQ-2A-4b): valid only on
    /// an EMPTY account; op body = the genesis record; the envelope's
    /// signer must be the genesis device key itself. The step-up
    /// attestation JWT is verified by the Worker (§2A.5a, CKCRED
    /// contract); this predicate enforces its BINDING — the attested
    /// genesis_hash must equal this genesis record's hash, so a stolen
    /// resting JWT (which can neither pass step-up nor bind this hash)
    /// cannot squat an account.
    fn genesis_create(
        &mut self,
        req: &SignedReq,
        op_body: &[u8],
        now_do_ms: u64,
    ) -> Result<GatewayOk, GatewayError> {
        if self.roster.is_some() {
            return Err(GatewayError::Precondition("account already created"));
        }
        let record = record_from_bytes(op_body).ok_or(GatewayError::Malformed)?;
        if !matches!(record.body, RecordBody::Genesis { .. }) {
            return Err(GatewayError::Precondition("genesis record required"));
        }
        if record.signer_pubkey != req.signer_pubkey {
            return Err(GatewayError::Precondition(
                "envelope signer must be genesis device",
            ));
        }
        // BOOTSTRAP ATTESTATION BINDING (§2A.5a): when enforcement is
        // active, a verified engram-enable attestation must be present
        // AND its genesis_hash must equal this record's hash. Mint-time
        // binding means one attestation authorizes exactly ONE genesis.
        if self.bootstrap.enforce {
            let record_hash = crate::control::record_hash(&record);
            match self.bootstrap.verified_genesis_hash {
                Some(h) if h == record_hash => {}
                Some(_) => {
                    return Err(GatewayError::Precondition(
                        "attestation genesis_hash does not bind this genesis",
                    ))
                }
                None => {
                    return Err(GatewayError::Precondition(
                        "genesis requires an engram-enable attestation",
                    ))
                }
            }
        }
        // Chain-of-one must verify (signature, structure, self-binding).
        let roster =
            verify_chain(std::slice::from_ref(&record)).map_err(|_| GatewayError::Malformed)?;
        if roster.account_id != req.account_id {
            return Err(GatewayError::Precondition(
                "genesis names a different account",
            ));
        }
        // Envelope must verify against the just-created roster (the
        // bootstrap predicate: signer IS the roster it creates).
        verify_req(req, op_body, &roster, self.state.account_generation)
            .map_err(GatewayError::Req)?;

        let head = roster.head;
        self.state.chain.push(op_body.to_vec());
        self.state.chain_committed_at.insert(0, now_do_ms);
        self.state.dirty.mark_chain(0);
        // Spec §7: retention window defaults to N=1 (head + 1 prior).
        self.state.retention_n = 1;
        self.mark_registers();
        self.roster = Some(roster);
        self.mint_handle_key()?;
        Ok(GatewayOk::GenesisCreated { head })
    }

    /// CONTROL_HEAD_CAS: append one control record. The record's own
    /// chain rules (parent, seq, per-type authorization) are enforced
    /// by re-verifying the extended chain — the roster state machine
    /// is the single authority, never re-implemented here.
    fn control_append(
        &mut self,
        req: &SignedReq,
        op_body: &[u8],
        now_do_ms: u64,
    ) -> Result<GatewayOk, GatewayError> {
        let roster = self
            .roster
            .as_ref()
            .ok_or(GatewayError::Precondition("no account"))?;
        let record = record_from_bytes(op_body).ok_or(GatewayError::Malformed)?;

        // Authorization predicate (REQ-2A-4b): ordinary records need a
        // roster member at the current head; RECOVERY_RESET is the
        // typed bootstrap case — total loss means NO device key exists,
        // so the envelope is signed by the RECOVERY AUTHORITY itself
        // (the same key verify_chain requires on the record). Envelope
        // freshness (head, generation) still applies; nonce/expiry ran
        // in process().
        match verify_req(req, op_body, roster, self.state.account_generation) {
            Ok(()) => {}
            Err(crate::signed_req::ReqError::UnauthorizedSigner)
                if matches!(record.body, RecordBody::RecoveryReset { .. })
                    && req.signer_pubkey == roster.recovery_authority
                    && req.control_head == roster.head
                    && req.account_generation == self.state.account_generation => {}
            Err(e) => return Err(GatewayError::Req(e)),
        }

        // CAS discipline: resource_id names the head this append
        // expects (serialization under concurrent writers).
        if req.resource_id != roster.head {
            return Err(GatewayError::Precondition("control head moved"));
        }
        let mut records: Vec<ControlRecord> = self
            .state
            .chain
            .iter()
            .map(|w| record_from_bytes(w).expect("verified at load"))
            .collect();
        records.push(record.clone());
        let new_roster = verify_chain(&records)
            .map_err(|_| GatewayError::Precondition("record rejected by chain rules"))?;

        let head = new_roster.head;
        let seq = new_roster.head_seq;
        self.state.chain.push(op_body.to_vec());
        self.state.chain_committed_at.insert(seq, now_do_ms);
        self.state.dirty.mark_chain(seq);
        self.mark_registers();
        self.roster = Some(new_roster);
        self.refresh_session_index_fence();
        Ok(GatewayOk::ControlAppended { head, seq })
    }

    /// OBJECT_RESERVE (§7 RESERVED, V18): verify one reservation against the
    /// same scalar fence inputs used by the Worker's narrow SQL path.
    fn object_reserve(
        &mut self,
        req: &SignedReq,
        op_body: &[u8],
        now_do_ms: u64,
    ) -> Result<GatewayOk, GatewayError> {
        let roster = self
            .roster
            .as_ref()
            .ok_or(GatewayError::Precondition("no account"))?;
        verify_object_reserve_authorization(req, op_body, roster, self.state.account_generation)?;

        // Run the expiry sweep before parsing to preserve the operation order.
        // If a later check refuses the request, the checked-out Gateway is
        // discarded, so the sweep has no durable effect unless reserve succeeds.
        self.expire_reservations(now_do_ms)?;
        let request = parse_object_reserve_request(op_body)?;
        let key = (request.pub_id, request.attempt);
        let existing = self
            .state
            .reservations
            .get(&key)
            .map(|row| (row.intent_digest, row.state));
        let pub_id_intent_matches =
            self.state.reservations.values().all(|row| {
                row.pub_id != request.pub_id || row.intent_digest == request.intent_digest
            });

        let pin_refusal = request
            .pins
            .iter()
            .find_map(|pin| match self.state.objects.get(pin) {
                Some(ObjectRow {
                    state: ObjectState::Live,
                    object_type,
                    ..
                }) if is_closure_member_type(*object_type)
                    || (*object_type == ObjectType::Manifest as u8
                        && request.upload_ids.contains(pin)) =>
                {
                    None
                }
                Some(ObjectRow {
                    state: ObjectState::DeletePending,
                    ..
                }) => Some(ObjectReservePinRefusal::DeletePendingReuse),
                Some(ObjectRow {
                    state: ObjectState::Live,
                    ..
                }) => Some(ObjectReservePinRefusal::WrongType),
                _ => Some(ObjectReservePinRefusal::Refused),
            });
        let upload_refusal = request.upload_ids.iter().find_map(|object_id| {
            if self.state.retired_ids.contains(object_id) {
                return Some(ObjectReserveUploadRefusal::CannotReuse);
            }
            match self.state.objects.get(object_id) {
                Some(ObjectRow {
                    state: ObjectState::Quarantined { .. },
                    ..
                }) => Some(ObjectReserveUploadRefusal::CannotReuse),
                Some(ObjectRow {
                    state: ObjectState::DeletePending,
                    ..
                }) => Some(ObjectReserveUploadRefusal::DeletePendingReuse),
                Some(ObjectRow {
                    state: ObjectState::Live,
                    object_type,
                    ..
                }) if *object_type != ObjectType::Manifest as u8 => {
                    Some(ObjectReserveUploadRefusal::CannotReuse)
                }
                _ => None,
            }
        });
        let mut projected_pin_counts = BTreeMap::new();
        let mut pin_counts_available = true;
        for pin in &request.pins {
            let Some(row) = self.state.objects.get(pin) else {
                pin_counts_available = false;
                break;
            };
            let count = projected_pin_counts.entry(*pin).or_insert(row.pin_count);
            let Some(next) = count.checked_add(1) else {
                pin_counts_available = false;
                break;
            };
            *count = next;
        }
        let input = ObjectReserveFenceInput {
            existing,
            pub_id_intent_matches,
            pin_refusal,
            upload_refusal,
            pin_counts_available,
            used_bytes: self.state.used_bytes,
            quota_bytes: self.state.quota_bytes,
            pin_generation: self.state.pin_generation,
            gc_protection_generation: self.state.gc_protection_generation,
        };
        match verify_object_reserve_fences(&input, &request, now_do_ms)? {
            ObjectReserveTransition::Existing(state) => Ok(GatewayOk::ReservationState(state)),
            ObjectReserveTransition::Create {
                used_bytes,
                pin_generation,
                gc_protection_generation,
                expires_do_ms,
            } => {
                for pin in &request.pins {
                    let row = self
                        .state
                        .objects
                        .get_mut(pin)
                        .ok_or(GatewayError::CorruptState)?;
                    row.pin_count = row
                        .pin_count
                        .checked_add(1)
                        .ok_or(GatewayError::Precondition("pin count exhausted"))?;
                }
                self.state.used_bytes = used_bytes;
                self.state.pin_generation = pin_generation;
                self.state.gc_protection_generation = gc_protection_generation;
                self.state.reservations.insert(
                    key,
                    ReservationRow {
                        pub_id: request.pub_id,
                        attempt: request.attempt,
                        intent_digest: request.intent_digest,
                        bytes: request.bytes,
                        pins: request.pins,
                        upload_ids: request.upload_ids,
                        state: 0,
                        expires_do_ms,
                    },
                );
                self.mark_reservation(key, true);
                let pins = self
                    .state
                    .reservations
                    .get(&key)
                    .ok_or(GatewayError::CorruptState)?
                    .pins
                    .clone();
                for object_id in pins {
                    self.state.dirty.pins.insert(object_id);
                    self.mark_object(object_id);
                }
                self.mark_registers();
                Ok(GatewayOk::Reserved)
            }
        }
    }

    /// Claim an object id before any R2 write. This is called only by
    /// the Worker after it parsed the public header and transport JWT.
    /// The immutable binding closes concurrent PUT/register inversion.
    pub fn put_claim(
        &mut self,
        account_generation: u32,
        object_id: [u8; 16],
        binding: UploadBinding,
        platform_now_ms: u64,
    ) -> Result<PutClaimOk, GatewayError> {
        self.put_claim_with_session(
            account_generation,
            object_id,
            binding,
            platform_now_ms,
            None,
            None,
        )
    }

    /// Claim a tail object and its per-session sequence in one account-DO
    /// mutation. The optional session fields must be supplied together or
    /// omitted together, and are kept separate from the fields that identify
    /// and authorize the upload itself.
    pub fn put_claim_with_session(
        &mut self,
        account_generation: u32,
        object_id: [u8; 16],
        binding: UploadBinding,
        platform_now_ms: u64,
        session_ref: Option<[u8; 16]>,
        claim_seq: Option<u64>,
    ) -> Result<PutClaimOk, GatewayError> {
        self.state.last_do_ms = self.state.last_do_ms.max(platform_now_ms);
        self.expire_reservations(self.state.last_do_ms)?;

        let reservation = binding.pub_id.and_then(|pub_id| {
            self.state
                .reservations
                .get(&(pub_id, binding.attempt))
                .map(|row| PutReservationFence {
                    bytes: row.bytes,
                    state: row.state,
                    expires_do_ms: row.expires_do_ms,
                })
        });
        let reservation_authorizes_object = binding.pub_id.is_some_and(|pub_id| {
            self.state
                .reservations
                .get(&(pub_id, binding.attempt))
                .is_some_and(|row| row.upload_ids.contains(&object_id))
        });
        let reservation_claimed_bytes = if let Some(pub_id) = binding.pub_id {
            if let Some(row) = self.state.reservations.get(&(pub_id, binding.attempt)) {
                row.upload_ids.iter().try_fold(0u64, |total, id| {
                    let Some(claimed) = self.state.upload_bindings.get(id) else {
                        return Ok(total);
                    };
                    if claimed.pub_id == Some(pub_id) && claimed.attempt == binding.attempt {
                        total
                            .checked_add(claimed.bytes)
                            .ok_or(GatewayError::Precondition(
                                "publication byte total overflow",
                            ))
                    } else {
                        Ok(total)
                    }
                })?
            } else {
                0
            }
        } else {
            0
        };
        let input = PutClaimFenceInput {
            account_exists: self.roster.is_some(),
            account_generation: self.state.account_generation,
            quota_bytes: self.state.quota_bytes,
            used_bytes: self.state.used_bytes,
            purging: self.state.purging,
            reseed_inventory_pending: self.state.reseed_inventory_pending,
            reseed_unconfirmed: self.state.reseed_unconfirmed.is_some(),
            retired: self.state.retired_ids.contains(&object_id),
            object: self.state.objects.get(&object_id).cloned(),
            existing_binding: self.state.upload_bindings.get(&object_id).cloned(),
            reservation,
            reservation_authorizes_object,
            reservation_claimed_bytes,
            session_state: session_ref
                .and_then(|session_ref| self.state.session_index.get(&session_ref))
                .map(|row| row.state),
            session_claim_seq_hi: session_ref
                .and_then(|session_ref| self.state.session_claim_seq_hi.get(&session_ref))
                .copied(),
            existing_session_tail: self.state.session_tail_ledger.get(&object_id).cloned(),
            session_protection_generation: self.state.session_protection_generation,
        };
        let transition = verify_put_claim_fences(
            &input,
            account_generation,
            &binding,
            self.state.last_do_ms,
            session_ref,
            claim_seq,
        )?;

        if let Some(used_bytes) = transition.used_bytes {
            self.state.used_bytes = used_bytes;
            self.mark_registers();
        }
        match transition.object_action {
            PutClaimObjectAction::None => {}
            PutClaimObjectAction::BindExistingLive => {
                self.state
                    .upload_bindings
                    .insert(object_id, binding.clone());
                self.mark_object(object_id);
                self.mark_registers();
            }
            PutClaimObjectAction::InsertPending => {
                self.state
                    .upload_bindings
                    .insert(object_id, binding.clone());
                self.state.objects.insert(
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
                if let Some((session_ref, claim_seq)) = transition.session_claim {
                    self.state
                        .session_claim_seq_hi
                        .insert(session_ref, claim_seq);
                    self.state.session_tail_ledger.insert(
                        object_id,
                        SessionTailLedgerRow {
                            object_id,
                            session_ref,
                            claim_seq,
                            upload: SESSION_UPLOAD_CLAIMED,
                            protection: SESSION_PROTECTION_PROVISIONAL,
                        },
                    );
                    self.state.dirty.session_tail_ledger.insert(object_id);
                    self.state.session_protection_generation = transition
                        .session_protection_generation
                        .expect("session claim transition carries its generation");
                }
                self.mark_object(object_id);
                self.mark_registers();
            }
        }
        Ok(transition.result)
    }

    /// Finalize a matching claim only after the Worker has proved R2
    /// contains the exact bytes. Success is not returned before this
    /// registration point has durably landed.
    pub fn put_finalize(
        &mut self,
        account_generation: u32,
        object_id: [u8; 16],
        binding: &UploadBinding,
        now_do_ms: u64,
    ) -> Result<u64, GatewayError> {
        let reservation = binding.pub_id.and_then(|pub_id| {
            self.state
                .reservations
                .get(&(pub_id, binding.attempt))
                .map(|row| PutReservationFence {
                    bytes: row.bytes,
                    state: row.state,
                    expires_do_ms: row.expires_do_ms,
                })
        });
        let input = PutFinalizeFenceInput {
            account_generation: self.state.account_generation,
            reseed_inventory_pending: self.state.reseed_inventory_pending,
            upload_seq_hi: self.state.upload_seq_hi,
            last_do_ms: self.state.last_do_ms,
            retired: self.state.retired_ids.contains(&object_id),
            object: self.state.objects.get(&object_id).cloned(),
            existing_binding: self.state.upload_bindings.get(&object_id).cloned(),
            reservation,
            existing_session_tail: self.state.session_tail_ledger.get(&object_id).cloned(),
            session_protection_generation: self.state.session_protection_generation,
        };
        let transition =
            verify_put_finalize_fences(&input, account_generation, binding, now_do_ms)?;
        if transition.mark_live {
            if let Some(last_do_ms) = transition.last_do_ms {
                self.state.last_do_ms = last_do_ms;
            }
            self.mark_r2_class_a();
            self.state.upload_seq_hi = transition.upload_seq;
            let row = self
                .state
                .objects
                .get_mut(&object_id)
                .expect("finalize transition requires an object row");
            row.upload_seq = transition.upload_seq;
            row.state = ObjectState::Live;
            if transition.finalize_session_tail {
                self.state
                    .session_tail_ledger
                    .get_mut(&object_id)
                    .expect("session finalize transition requires its ledger row")
                    .upload = SESSION_UPLOAD_FINALIZED;
                self.state.dirty.session_tail_ledger.insert(object_id);
                self.state.session_protection_generation = transition
                    .session_protection_generation
                    .expect("session finalize transition carries its generation");
            }
        }
        self.mark_object(object_id);
        self.mark_registers();
        Ok(transition.upload_seq)
    }

    /// Abort a session claim that has never been referenced by a token.
    /// Finalized or token-referenced rows cannot be aborted, and an already
    /// aborted row is refused so a retry is visible rather than silently
    /// refunding the same bytes a second time.
    ///
    /// The abort is the quota refund point (the object never became Live). It
    /// also removes the provisional object row and its upload binding: leaving
    /// the binding behind let a re-claim of the same object id slip through the
    /// existing-binding retry path and finalize Live storage that was never
    /// counted in `used_bytes`, and let a repeated abort refund again. With the
    /// row gone the refund is exact and a re-claim re-runs the fresh-claim
    /// quota gate; the ledger row stays (ABORTED/RELEASED) as the audit record.
    pub fn abort_session_claim(
        &mut self,
        session_ref: [u8; 16],
        object_id: [u8; 16],
    ) -> Result<(), GatewayError> {
        let row = self
            .state
            .session_tail_ledger
            .get_mut(&object_id)
            .filter(|row| row.session_ref == session_ref)
            .ok_or(GatewayError::Precondition("session claim is missing"))?;
        if row.protection == SESSION_PROTECTION_TOKEN_REFERENCED
            || row.upload == SESSION_UPLOAD_FINALIZED
        {
            return Err(GatewayError::Precondition(
                "finalized or referenced session claim cannot be aborted",
            ));
        }
        if row.upload == SESSION_UPLOAD_ABORTED {
            return Err(GatewayError::Precondition("session claim already aborted"));
        }
        row.upload = SESSION_UPLOAD_ABORTED;
        row.protection = SESSION_PROTECTION_RELEASED;
        // Refund the bound byte count and drop the provisional object row plus
        // its upload binding. The refund is gated on the row being present so
        // it stays exact; removing the row is what forces a re-claim to pay
        // quota again and makes a repeated abort a structural no-op.
        if let Some(object) = self.state.objects.remove(&object_id) {
            self.state.used_bytes = self.state.used_bytes.saturating_sub(object.bytes);
        }
        self.state.upload_bindings.remove(&object_id);
        self.mark_object(object_id);
        self.state.dirty.session_tail_ledger.insert(object_id);
        self.state.session_protection_generation = self
            .state
            .session_protection_generation
            .checked_add(1)
            .ok_or(GatewayError::Precondition(
                "session protection generation exhausted",
            ))?;
        self.mark_registers();
        Ok(())
    }

    pub fn active_quarantines(&self) -> Vec<QuarantineView> {
        self.state
            .objects
            .iter()
            .filter_map(|(object_id, row)| match row.state {
                ObjectState::Quarantined {
                    plan_digest,
                    quarantined_at_ms,
                } => Some(QuarantineView::quarantined(
                    *object_id,
                    row.object_type,
                    plan_digest,
                    quarantined_at_ms,
                )),
                ObjectState::DeletePending => Some(QuarantineView::pending_delete(
                    *object_id,
                    row.object_type,
                    self.state
                        .pending_r2_delete
                        .get(object_id)
                        .map(|entry| entry.delete_token),
                )),
                _ => None,
            })
            .collect()
    }

    pub fn inventory(
        &self,
        lease_id: [u8; 16],
    ) -> Result<Vec<([u8; 16], ObjectRow)>, GatewayError> {
        let lease = self
            .state
            .sweep
            .lease
            .as_ref()
            .filter(|l| l.lease_id == lease_id)
            .ok_or(GatewayError::Precondition("no matching GC lease"))?;
        Ok(self
            .state
            .objects
            .iter()
            .filter(|(_, row)| row.upload_seq != 0 && row.upload_seq <= lease.inventory_cutoff)
            .map(|(id, row)| (*id, row.clone()))
            .collect())
    }

    fn snapshot_protected_ids(&self) -> BTreeSet<[u8; 16]> {
        let mut protected = self
            .state
            .head_closures
            .values()
            .flat_map(|ids| ids.iter().copied())
            .collect::<BTreeSet<_>>();
        protected.extend(
            self.state
                .restore_pins
                .values()
                .flat_map(|pin| pin.object_ids.iter().copied()),
        );
        protected.extend(
            self.state
                .reservations
                .values()
                .filter(|reservation| reservation.state == 0)
                .flat_map(|reservation| {
                    reservation
                        .pins
                        .iter()
                        .chain(reservation.upload_ids.iter())
                        .copied()
                }),
        );
        protected.extend(
            self.state
                .journal_intents
                .values()
                .flat_map(|intents| intents.iter().map(|(_, object_id, _)| *object_id)),
        );
        protected.extend(
            self.state
                .objects
                .iter()
                .filter(|(_, row)| row.pin_count != 0)
                .map(|(object_id, _)| *object_id),
        );
        protected.extend(
            self.state
                .session_tail_ledger
                .iter()
                .filter(|(_, row)| row.protection != SESSION_PROTECTION_RELEASED)
                .map(|(object_id, _)| *object_id),
        );
        protected.extend(self.registry_protected_ids());
        protected
    }

    /// The rows a GC inventory page projects: finalized uploads at or below the
    /// caller's cutoff.
    ///
    /// `upload_seq != 0` READS AS A MERE NULL FILTER AND IS NOT ONE. `upload_seq`
    /// is assigned at finalize, so this clause is the only thing excluding
    /// pre-finalize rows from the projection -- and two mutators outside GC rely
    /// on that exclusion for their safety:
    ///
    /// * `abort_session_claim` removes rows, but refuses finalized claims, so
    ///   every row it can reach is invisible here.
    /// * `expire_reservations` writes `state = DeletePending` on existing rows,
    ///   but admits only unpinned `UploadPending` ones -- again never projected.
    ///
    /// Both are therefore DISJOINT FROM THE PROJECTION BY CONSTRUCTION rather
    /// than by rarity, which is what lets a walk treat a projected row as stable
    /// against non-GC activity. ASSIGNING `upload_seq` EARLIER (at claim rather
    /// than finalize), OR RELAXING THIS CLAUSE, BREAKS BOTH ARGUMENTS AT ONCE --
    /// silently, since a walk would simply begin projecting rows that ordinary
    /// session traffic mutates and deletes underneath it. No existing test fails
    /// on that change; the damage appears as a GC candidate list naming rows that
    /// no longer exist.
    fn snapshot_rows(&self, cutoff: u64) -> Vec<GcSnapshotRow> {
        let protected = self.snapshot_protected_ids();
        self.state
            .objects
            .iter()
            .filter(|(_, row)| row.upload_seq != 0 && row.upload_seq <= cutoff)
            .map(|(object_id, row)| {
                snapshot_row_from(*object_id, row, protected.contains(object_id))
            })
            .collect()
    }

    fn snapshot_digest_material(
        &self,
        sweep_epoch: u64,
        cutoff: u64,
        pin_generation: u64,
        gc_protection_generation: u64,
        session_protection_generation: u64,
    ) -> Vec<u8> {
        let rows = self.snapshot_rows(cutoff);
        let mut out = Vec::new();
        out.extend_from_slice(b"engram/gc-snapshot");
        out.push(1);
        out.extend_from_slice(&sweep_epoch.to_le_bytes());
        out.extend_from_slice(&cutoff.to_le_bytes());
        out.extend_from_slice(&pin_generation.to_le_bytes());
        out.extend_from_slice(&gc_protection_generation.to_le_bytes());
        out.extend_from_slice(&session_protection_generation.to_le_bytes());
        out.extend_from_slice(&(self.state.heads.len() as u32).to_le_bytes());
        for (device, head) in &self.state.heads {
            out.extend_from_slice(device);
            push_head_ref(&mut out, head);
        }
        out.extend_from_slice(&(rows.len() as u64).to_le_bytes());
        for row in rows {
            append_snapshot_digest_row(
                &mut out,
                &row.object_id,
                row.object_type,
                row.wire_bytes,
                row.upload_seq,
                row.gc_protected,
                &row.state,
            );
        }
        out
    }

    /// Digest of the complete inventory for a lease. It deliberately covers
    /// all rows, not just the current page, so a dropped page cannot yield an
    /// admissible plan.
    pub fn snapshot_digest(&self, lease_id: [u8; 16]) -> Result<[u8; 32], GatewayError> {
        let lease = self
            .state
            .sweep
            .lease
            .as_ref()
            .filter(|lease| lease.lease_id == lease_id)
            .ok_or(GatewayError::Precondition("no matching GC lease"))?;
        Ok(*blake3::hash(&self.snapshot_digest_material(
            lease.sweep_epoch,
            lease.inventory_cutoff,
            self.state.pin_generation,
            self.state.gc_protection_generation,
            self.state.session_protection_generation,
        ))
        .as_bytes())
    }

    fn snapshot_page_inner(
        &self,
        lease: Option<[u8; 16]>,
        cursor: Option<[u8; 16]>,
        previous_page_digest: [u8; 32],
        page_size: usize,
        server_now_ms: u64,
    ) -> Result<GcSnapshotPage, GatewayError> {
        let (sweep_epoch, cutoff) = match lease {
            Some(lease_id) => {
                let lease = self
                    .state
                    .sweep
                    .lease
                    .as_ref()
                    .filter(|lease| {
                        lease.lease_id == lease_id && lease.expires_do_ms > server_now_ms
                    })
                    .ok_or(GatewayError::Precondition("no matching active GC lease"))?;
                (lease.sweep_epoch, lease.inventory_cutoff)
            }
            None => (self.state.sweep.sweep_epoch, self.state.upload_seq_hi),
        };
        let page_size = page_size.clamp(1, GC_SNAPSHOT_PAGE_SIZE);

        // A caller-supplied cursor must name an exact row boundary: an object
        // that is present in the table AND admitted by the cutoff filter. The
        // table is a BTreeMap keyed by object_id, so this direct lookup is
        // O(log N) and refuses near-misses exactly like the old linear scan did
        // -- an id that is absent or filtered out is never accepted as a hit.
        if let Some(cursor_id) = cursor {
            let is_boundary = self
                .state
                .objects
                .get(&cursor_id)
                .is_some_and(|row| row.upload_seq != 0 && row.upload_seq <= cutoff);
            if !is_boundary {
                return Err(GatewayError::Precondition(
                    "snapshot cursor is not a row boundary",
                ));
            }
        }

        // Build the protection set once for this request. It is bounded by the
        // protection state (closures, restore pins, open reservations, journal
        // intents, pinned objects, session tail), not by the object table.
        let protected = self.snapshot_protected_ids();

        // Begin the full-inventory digest preimage. It deliberately covers
        // every admitted row, not just this page, so a dropped page cannot
        // yield an admissible plan. The row count is patched in once the single
        // pass below has counted every admitted row.
        let mut digest_material = Vec::new();
        digest_material.extend_from_slice(b"engram/gc-snapshot");
        digest_material.push(1);
        digest_material.extend_from_slice(&sweep_epoch.to_le_bytes());
        digest_material.extend_from_slice(&cutoff.to_le_bytes());
        digest_material.extend_from_slice(&self.state.pin_generation.to_le_bytes());
        digest_material.extend_from_slice(&self.state.gc_protection_generation.to_le_bytes());
        digest_material.extend_from_slice(&self.state.session_protection_generation.to_le_bytes());
        digest_material.extend_from_slice(&(self.state.heads.len() as u32).to_le_bytes());
        for (device, head) in &self.state.heads {
            digest_material.extend_from_slice(device);
            push_head_ref(&mut digest_material, head);
        }
        let count_offset = digest_material.len();
        digest_material.extend_from_slice(&0u64.to_le_bytes());

        // Single ordered pass over the object table (BTreeMap yields ascending
        // object_id). For every admitted row we feed the digest and count it,
        // and only while inside the requested page window do we materialize a
        // full snapshot row. The window opens just past the cursor, so serving
        // one page costs O(page + digest pass) rather than rebuilding and
        // cloning the whole inventory twice.
        let mut total_count: u64 = 0;
        let mut page_rows: Vec<GcSnapshotRow> = Vec::with_capacity(page_size);
        let mut past_cursor = cursor.is_none();
        let mut last_page_row_id: Option<[u8; 16]> = None;
        let mut has_row_after_page = false;
        for (object_id, row) in &self.state.objects {
            if row.upload_seq == 0 || row.upload_seq > cutoff {
                continue;
            }
            let gc_protected = protected.contains(object_id);
            append_snapshot_digest_row(
                &mut digest_material,
                object_id,
                row.object_type,
                row.bytes,
                row.upload_seq,
                gc_protected,
                &row.state,
            );
            total_count += 1;
            if !past_cursor {
                // The cursor is an admitted row (validated above), so it is met
                // exactly once here; the page begins with the row after it.
                if Some(*object_id) == cursor {
                    past_cursor = true;
                }
                continue;
            }
            if page_rows.len() < page_size {
                page_rows.push(snapshot_row_from(*object_id, row, gc_protected));
                last_page_row_id = Some(*object_id);
            } else {
                // The page is already full and another admitted row follows.
                has_row_after_page = true;
            }
        }
        digest_material[count_offset..count_offset + 8].copy_from_slice(&total_count.to_le_bytes());
        let snapshot_digest = *blake3::hash(&digest_material).as_bytes();

        // The next cursor is the last row of this page, present only when a
        // later admitted row exists; otherwise this page is terminal.
        let next_cursor = has_row_after_page.then_some(last_page_row_id).flatten();
        let terminal = next_cursor.is_none();

        let page_digest = gc_snapshot_page_digest(previous_page_digest, &page_rows);

        Ok(GcSnapshotPage {
            pin_generation: self.state.pin_generation,
            gc_protection_generation: self.state.gc_protection_generation,
            session_protection_generation: self.state.session_protection_generation,
            sweep_epoch,
            inventory_cutoff: cutoff,
            server_now_ms,
            heads: self.state.heads.clone(),
            rows: page_rows,
            next_cursor,
            terminal,
            total_count,
            page_digest,
            snapshot_digest,
        })
    }

    /// Lease-bound paged snapshot. `previous_page_digest` is supplied by the
    /// client and is chained into the returned page digest.
    pub fn gc_snapshot(
        &self,
        lease_id: [u8; 16],
        cursor: Option<[u8; 16]>,
        previous_page_digest: [u8; 32],
        page_size: usize,
        server_now_ms: u64,
    ) -> Result<GcSnapshotPage, GatewayError> {
        self.snapshot_page_inner(
            Some(lease_id),
            cursor,
            previous_page_digest,
            page_size,
            server_now_ms,
        )
    }

    /// Read-only snapshot source for `gc.run { dryRun: true }`. Fallible:
    /// a caller-supplied cursor that is not a row boundary is a typed
    /// rejection, never a panic.
    pub fn gc_preview(
        &self,
        cursor: Option<[u8; 16]>,
        previous_page_digest: [u8; 32],
        page_size: usize,
        server_now_ms: u64,
    ) -> Result<GcSnapshotPage, GatewayError> {
        self.snapshot_page_inner(None, cursor, previous_page_digest, page_size, server_now_ms)
    }

    /// Reconstruct one R2-backed row while the post-reseed freeze is
    /// active. The Worker supplies the type parsed from the actual
    /// header; an unknown label is retained as ProtectedUnknown.
    pub fn reseed_register_object(
        &mut self,
        account_generation: u32,
        object_id: [u8; 16],
        object_type: Option<u8>,
        bytes: u64,
        wire_b3: [u8; 32],
        upload_seq: u64,
    ) -> Result<(), GatewayError> {
        if account_generation != self.state.account_generation
            || !self.state.reseed_inventory_pending
        {
            return Err(GatewayError::Precondition(
                "reseed inventory is not admissible",
            ));
        }
        if self.state.retired_ids.contains(&object_id) || upload_seq == 0 {
            return Err(GatewayError::Precondition("invalid reseed object"));
        }
        let object_type = object_type
            .filter(|value| ObjectType::from_u8(*value).is_some())
            .unwrap_or(PROTECTED_UNKNOWN);
        if let Some(existing) = self.state.objects.get(&object_id) {
            if existing.bytes != bytes
                || existing.object_type != object_type
                || existing.upload_seq != upload_seq
                || existing.wire_b3 != wire_b3
                || existing.state != ObjectState::Live
            {
                return Err(GatewayError::Precondition("reseed object binding mismatch"));
            }
            return Ok(());
        }
        if object_type == ObjectType::Token as u8 {
            self.state.session_index_incomplete = true;
        }
        self.state.upload_seq_hi = self.state.upload_seq_hi.max(upload_seq);
        self.state.objects.insert(
            object_id,
            ObjectRow {
                bytes,
                pin_count: 0,
                object_type,
                upload_seq,
                wire_b3,
                state: ObjectState::Live,
            },
        );
        self.mark_object(object_id);
        self.mark_registers();
        Ok(())
    }

    pub fn reseed_register_retired(
        &mut self,
        account_generation: u32,
        object_id: [u8; 16],
    ) -> Result<(), GatewayError> {
        if account_generation != self.state.account_generation
            || !self.state.reseed_inventory_pending
        {
            return Err(GatewayError::Precondition(
                "reseed tombstone is not admissible",
            ));
        }
        if self.state.retired_ids.contains(&object_id) {
            return Ok(());
        }
        if self.state.objects.contains_key(&object_id) {
            return Err(GatewayError::Precondition(
                "reseed tombstone is not admissible",
            ));
        }
        self.state.retired_ids.insert(object_id);
        self.mark_retired(object_id);
        self.mark_registers();
        Ok(())
    }

    pub fn set_reconstruction_cursor(
        &mut self,
        account_generation: u32,
        session: [u8; 16],
        phase: u8,
        last_key: Option<[u8; 16]>,
    ) -> Result<(), GatewayError> {
        if account_generation != self.state.account_generation
            || !self.state.reseed_inventory_pending
        {
            return Err(GatewayError::Precondition(
                "reseed inventory is not admissible",
            ));
        }
        let cursor = self
            .state
            .reconstruction_cursor
            .as_ref()
            .ok_or(GatewayError::CorruptState)?;
        if cursor.generation != account_generation
            || cursor.session != session
            || phase < cursor.phase
        {
            return Err(GatewayError::Precondition("reconstruction cursor mismatch"));
        }
        self.state.reconstruction_cursor = Some(state::ReconstructionCursor {
            generation: account_generation,
            session,
            phase,
            last_key,
        });
        self.mark_registers();
        Ok(())
    }

    pub fn set_reconstruction_used_bytes(
        &mut self,
        account_generation: u32,
        used_bytes: u64,
    ) -> Result<(), GatewayError> {
        if account_generation != self.state.account_generation
            || !self.state.reseed_inventory_pending
        {
            return Err(GatewayError::Precondition(
                "reseed inventory is not admissible",
            ));
        }
        self.state.used_bytes = used_bytes;
        self.mark_registers();
        Ok(())
    }

    pub fn complete_reseed_inventory(
        &mut self,
        account_generation: u32,
    ) -> Result<(), GatewayError> {
        if account_generation != self.state.account_generation
            || !self.state.reseed_inventory_pending
        {
            return Err(GatewayError::Precondition(
                "reseed inventory is not pending",
            ));
        }
        self.state.reseed_inventory_pending = false;
        self.state.reconstruction_cursor = None;
        self.mark_registers();
        Ok(())
    }

    pub fn validate_delete_token(
        &self,
        account_generation: u32,
        object_id: [u8; 16],
        entry: &DeleteQueueEntry,
    ) -> Result<(), GatewayError> {
        if account_generation != self.state.account_generation {
            return Err(GatewayError::Precondition("delete generation mismatch"));
        }
        if self.state.pending_r2_delete.get(&object_id) != Some(entry) {
            return Err(GatewayError::Precondition("delete token mismatch"));
        }
        match self.state.objects.get(&object_id) {
            Some(ObjectRow {
                state: ObjectState::DeletePending,
                ..
            }) => Ok(()),
            _ => Err(GatewayError::Precondition("object is not delete-pending")),
        }
    }

    pub fn confirm_r2_delete(
        &mut self,
        account_generation: u32,
        object_id: [u8; 16],
        entry: &DeleteQueueEntry,
    ) -> Result<DeleteConfirmOk, GatewayError> {
        if self.state.retired_ids.contains(&object_id) {
            return Ok(DeleteConfirmOk::AlreadyRetired);
        }
        self.validate_delete_token(account_generation, object_id, entry)?;
        // Validate the registry side of an attributed delete before removing
        // the object. A missing owner or counter is durable corruption, not a
        // reason to silently free bytes without completing the entry.
        let attribution = self.state.delete_attribution.get(&object_id).copied();
        let owner_entry = attribution.map(|(device, rank)| {
            self.state
                .generation_registry
                .get(&(device, rank))
                .ok_or(GatewayError::CorruptState)
                .and_then(|entry| {
                    (entry.state == EntryState::DeletePending
                        && entry.delete_completion.is_some_and(|count| count > 0))
                    .then_some(())
                    .ok_or(GatewayError::CorruptState)
                })
        });
        if let Some(result) = owner_entry {
            result?;
        }

        let row = self
            .state
            .objects
            .get(&object_id)
            .cloned()
            .ok_or(GatewayError::CorruptState)?;
        // A normal Q/D candidate was charged when it became Live. An expired
        // UploadPending claim keeps upload_seq == 0 and was refunded atomically
        // when it entered this same delete queue, so confirming its physical
        // cleanup must not subtract those bytes a second time.
        let accounted_bytes = if row.upload_seq != 0 { row.bytes } else { 0 };
        if self.state.used_bytes < accounted_bytes {
            return Err(GatewayError::CorruptState);
        }
        self.state.objects.remove(&object_id);
        self.state.pending_r2_delete.remove(&object_id);
        self.state.upload_bindings.remove(&object_id);
        self.state.retired_ids.insert(object_id);
        self.state.used_bytes = self
            .state
            .used_bytes
            .checked_sub(accounted_bytes)
            .ok_or(GatewayError::CorruptState)?;
        self.mark_object(object_id);
        self.mark_delete_queue(object_id);
        self.mark_retired(object_id);

        // §4.3.4 drain: if this object is attributed to a registry entry,
        // decrement the entry's delete_completion idempotently; at 0 the
        // entry -> RetiredMetadata, drops only that entry's attribution rows,
        // and bumps the device generation. Filtering by owner is important
        // for shared closures: another entry may own a sibling's delete.
        if let Some((device, rank)) = attribution {
            self.state.delete_attribution.remove(&object_id);
            self.mark_delete_attribution(object_id);
            let completed = {
                let reg_entry = self
                    .state
                    .generation_registry
                    .get_mut(&(device, rank))
                    .ok_or(GatewayError::CorruptState)?;
                let completion = reg_entry
                    .delete_completion
                    .ok_or(GatewayError::CorruptState)?;
                let decremented = completion
                    .checked_sub(1)
                    .ok_or(GatewayError::CorruptState)?;
                if decremented == 0 {
                    reg_entry.state = EntryState::RetiredMetadata;
                    reg_entry.delete_completion = None;
                    reg_entry.quarantined_at_ms = None;
                    reg_entry.q_plan_digest = None;
                    let _ = std::mem::take(&mut reg_entry.closure);
                    true
                } else {
                    reg_entry.delete_completion = Some(decremented);
                    false
                }
            };
            self.mark_generation_registry(device, rank);
            if completed {
                let owned: Vec<[u8; 16]> = self
                    .state
                    .delete_attribution
                    .iter()
                    .filter_map(|(member, owner)| (*owner == (device, rank)).then_some(*member))
                    .collect();
                for member in owned {
                    self.state.delete_attribution.remove(&member);
                    self.mark_delete_attribution(member);
                }
                // Completion reaching zero is one device-generation mutation,
                // even when the batch contained many closure members.
                self.bump_registry_generation(device)?;
            }
        }

        self.mark_registers();
        Ok(DeleteConfirmOk::Retired {
            freed_bytes: accounted_bytes,
        })
    }

    /// Set or renew an explicit object-id closure pin. A pin is never
    /// admitted behind pending physical deletion because the DO cannot
    /// infer whether the pending payload belongs to the restore point.
    fn restore_pin(
        &mut self,
        req: &SignedReq,
        op_body: &[u8],
        now_do_ms: u64,
    ) -> Result<GatewayOk, GatewayError> {
        let roster = self
            .roster
            .as_ref()
            .ok_or(GatewayError::Precondition("no account"))?;
        verify_req(req, op_body, roster, self.state.account_generation)
            .map_err(GatewayError::Req)?;
        self.expire_restore_pins(now_do_ms)?;
        if !self.state.pending_r2_delete.is_empty() {
            return Err(GatewayError::Precondition("delete_pending_reuse"));
        }
        let request = parse_restore_pin_request(op_body)?;
        let transition = verify_restore_pin_fences(
            &RestorePinFenceInput {
                pending_delete: !self.state.pending_r2_delete.is_empty(),
                existing: self.state.restore_pins.get(&request.pin_id),
                pin_generation: self.state.pin_generation,
                gc_protection_generation: self.state.gc_protection_generation,
            },
            &request,
            now_do_ms,
            |id| {
                self.state
                    .objects
                    .get(id)
                    .map(|row| (row.state.clone(), row.pin_count))
            },
        )?;
        let RestorePinRequest {
            action,
            pin_id,
            object_ids,
            ..
        } = request;
        match action {
            0 => {
                for id in &object_ids {
                    let row = self.state.objects.get_mut(id).unwrap();
                    row.pin_count = row
                        .pin_count
                        .checked_add(1)
                        .ok_or(GatewayError::Precondition("pin count exhausted"))?;
                }
                self.state.restore_pins.insert(
                    pin_id,
                    RestorePinRow {
                        object_ids,
                        expires_do_ms: transition.expires_do_ms,
                    },
                );
            }
            1 => {
                let pin = self
                    .state
                    .restore_pins
                    .get_mut(&pin_id)
                    .ok_or(GatewayError::Precondition("pin does not exist"))?;
                pin.expires_do_ms = transition.expires_do_ms;
            }
            _ => return Err(GatewayError::Malformed),
        }
        self.state.pin_generation = transition.pin_generation;
        self.state.gc_protection_generation = transition.gc_protection_generation;
        let pinned_objects = self.state.restore_pins[&pin_id].object_ids.clone();
        self.state.dirty.pins.insert(pin_id);
        for id in &pinned_objects {
            self.mark_object(*id);
        }

        // Adding a pin promotes eligible entries rooted at pinned manifests.
        // Each device whose entries are promoted gets one registry generation bump.
        if action == 0 {
            let affected_devices: Vec<[u8; 16]> = self
                .state
                .generation_registry
                .iter()
                .filter(|(_, entry)| {
                    pinned_objects.contains(&entry.manifest_id) && restore_pin_promotes(entry.state)
                })
                .map(|((dev, _), _)| *dev)
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            for device in &affected_devices {
                // Promote pinned entries back to ActiveRetained.
                let ranks: Vec<u64> = self
                    .state
                    .generation_registry
                    .iter()
                    .filter(|((dev, _rank), entry)| {
                        *dev == *device
                            && pinned_objects.contains(&entry.manifest_id)
                            && restore_pin_promotes(entry.state)
                    })
                    .map(|((_, rank), _)| *rank)
                    .collect();
                for rank in ranks {
                    if let Some(entry) = self.state.generation_registry.get_mut(&(*device, rank)) {
                        entry.state = EntryState::ActiveRetained;
                        self.mark_generation_registry(*device, rank);
                    }
                }
                self.bump_registry_generation(*device)?;
            }
        }

        self.mark_registers();
        Ok(GatewayOk::PinSet {
            pin_id,
            pin_generation: self.state.pin_generation,
        })
    }

    fn restore_pin_release(
        &mut self,
        req: &SignedReq,
        op_body: &[u8],
        now_do_ms: u64,
    ) -> Result<GatewayOk, GatewayError> {
        let roster = self
            .roster
            .as_ref()
            .ok_or(GatewayError::Precondition("no account"))?;
        verify_req(req, op_body, roster, self.state.account_generation)
            .map_err(GatewayError::Req)?;
        self.expire_restore_pins(now_do_ms)?;
        if op_body.len() != 16 {
            return Err(GatewayError::Malformed);
        }
        let pin_id: [u8; 16] = op_body.try_into().unwrap();
        let transition = verify_restore_pin_release_fences(
            op_body,
            self.state.restore_pins.get(&pin_id),
            self.state.pin_generation,
            self.state.gc_protection_generation,
        )?;
        let pin = self
            .state
            .restore_pins
            .remove(&pin_id)
            .ok_or(GatewayError::Precondition("pin does not exist"))?;
        let released_ids = pin.object_ids.clone();
        self.release_pin_counts(&pin.object_ids);
        self.state.dirty.pins.insert(pin_id);
        for id in &released_ids {
            self.mark_object(*id);
        }
        self.state.pin_generation = transition.pin_generation;
        self.state.gc_protection_generation = transition.gc_protection_generation;

        // §10.4 / §5.2: pin release re-evaluates window membership. Every
        // device owning an entry rooted at a released manifest gets its
        // out-of-window unpinned entries demoted.
        let n = self.state.retention_n;
        let affected_devices: Vec<[u8; 16]> = self
            .state
            .generation_registry
            .iter()
            .filter(|(_, entry)| {
                released_ids.contains(&entry.manifest_id)
                    && entry.state == EntryState::ActiveRetained
            })
            .map(|((dev, _), _)| *dev)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        for device in &affected_devices {
            self.demote_out_of_window(*device, n);
            self.bump_registry_generation(*device)?;
        }

        self.mark_registers();
        Ok(GatewayOk::PinReleased {
            pin_generation: self.state.pin_generation,
        })
    }

    fn release_pin_counts(&mut self, ids: &BTreeSet<[u8; 16]>) {
        for id in ids {
            if let Some(row) = self.state.objects.get_mut(id) {
                row.pin_count = row.pin_count.saturating_sub(1);
            }
            self.mark_object(*id);
        }
    }

    fn bump_pin_protection_generation(&mut self) -> Result<(), GatewayError> {
        self.state.pin_generation = self
            .state
            .pin_generation
            .checked_add(1)
            .ok_or(GatewayError::Precondition("pin generation exhausted"))?;
        self.state.gc_protection_generation =
            self.state.gc_protection_generation.checked_add(1).ok_or(
                GatewayError::Precondition("protection generation exhausted"),
            )?;
        Ok(())
    }

    fn bump_gc_protection_generation(&mut self) -> Result<(), GatewayError> {
        self.state.gc_protection_generation =
            self.state.gc_protection_generation.checked_add(1).ok_or(
                GatewayError::Precondition("protection generation exhausted"),
            )?;
        Ok(())
    }

    fn expire_restore_pins(&mut self, now_do_ms: u64) -> Result<(), GatewayError> {
        let expired: Vec<[u8; 16]> = self
            .state
            .restore_pins
            .iter()
            .filter(|(_, pin)| pin.expires_do_ms <= now_do_ms)
            .map(|(id, _)| *id)
            .collect();
        let mut all_released_ids: BTreeSet<[u8; 16]> = BTreeSet::new();
        for pin_id in &expired {
            let pin = self.state.restore_pins.remove(pin_id).unwrap();
            self.release_pin_counts(&pin.object_ids);
            self.state.dirty.pins.insert(*pin_id);
            all_released_ids.extend(pin.object_ids.iter().copied());
        }
        if !expired.is_empty() {
            self.bump_pin_protection_generation()?;
            // §10.4 / §5.2: pin expiry re-evaluates window membership.
            let n = self.state.retention_n;
            let affected_devices: Vec<[u8; 16]> = self
                .state
                .generation_registry
                .iter()
                .filter(|(_, entry)| {
                    all_released_ids.contains(&entry.manifest_id)
                        && entry.state == EntryState::ActiveRetained
                })
                .map(|((dev, _), _)| *dev)
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect();
            for device in &affected_devices {
                self.demote_out_of_window(*device, n);
                self.bump_registry_generation(*device)?;
            }
            self.mark_registers();
        }
        Ok(())
    }

    fn lease_acquire(
        &mut self,
        req: &SignedReq,
        op_body: &[u8],
        now_do_ms: u64,
    ) -> Result<GatewayOk, GatewayError> {
        let roster = self
            .roster
            .as_ref()
            .ok_or(GatewayError::Precondition("no account"))?;
        verify_req(req, op_body, roster, self.state.account_generation)
            .map_err(GatewayError::Req)?;
        if op_body.len() != 16 {
            return Err(GatewayError::Malformed);
        }
        let lease_id: [u8; 16] = op_body.try_into().unwrap();
        if let Some(lease) = &self.state.sweep.lease {
            if lease.expires_do_ms > now_do_ms {
                return Err(GatewayError::Precondition("GC lease already held"));
            }
        }
        self.state.sweep.sweep_epoch = self
            .state
            .sweep
            .sweep_epoch
            .checked_add(1)
            .ok_or(GatewayError::Precondition("sweep epoch exhausted"))?;
        let lease = GcLease {
            lease_id,
            owner: req.signer_pubkey,
            sweep_epoch: self.state.sweep.sweep_epoch,
            inventory_cutoff: self.state.upload_seq_hi,
            expires_do_ms: now_do_ms + GC_LEASE_TTL_MS,
        };
        let result = GatewayOk::LeaseAcquired {
            sweep_epoch: lease.sweep_epoch,
            inventory_cutoff: lease.inventory_cutoff,
        };
        self.state.sweep.lease = Some(lease);
        Ok(result)
    }

    fn lease_renew(
        &mut self,
        req: &SignedReq,
        op_body: &[u8],
        now_do_ms: u64,
    ) -> Result<GatewayOk, GatewayError> {
        let roster = self
            .roster
            .as_ref()
            .ok_or(GatewayError::Precondition("no account"))?;
        verify_req(req, op_body, roster, self.state.account_generation)
            .map_err(GatewayError::Req)?;
        if op_body.len() != 16 {
            return Err(GatewayError::Malformed);
        }
        let lease_id: [u8; 16] = op_body.try_into().unwrap();
        let lease = self
            .state
            .sweep
            .lease
            .as_mut()
            .filter(|lease| {
                lease.lease_id == lease_id
                    && lease.owner == req.signer_pubkey
                    && lease.expires_do_ms > now_do_ms
            })
            .ok_or(GatewayError::Precondition("GC lease is not renewable"))?;
        lease.expires_do_ms = now_do_ms + GC_LEASE_TTL_MS;
        Ok(GatewayOk::LeaseRenewed)
    }

    fn lease_release(
        &mut self,
        req: &SignedReq,
        op_body: &[u8],
    ) -> Result<GatewayOk, GatewayError> {
        let roster = self
            .roster
            .as_ref()
            .ok_or(GatewayError::Precondition("no account"))?;
        verify_req(req, op_body, roster, self.state.account_generation)
            .map_err(GatewayError::Req)?;
        if op_body.len() != 16 {
            return Err(GatewayError::Malformed);
        }
        let lease_id: [u8; 16] = op_body.try_into().unwrap();
        let lease = self
            .state
            .sweep
            .lease
            .as_ref()
            .filter(|lease| lease.lease_id == lease_id && lease.owner == req.signer_pubkey)
            .ok_or(GatewayError::Precondition("GC lease does not match"))?;
        let _ = lease;
        self.state.sweep.lease = None;
        Ok(GatewayOk::LeaseReleased)
    }

    /// Execute one chain-committed phase under its exact lease. Every
    /// candidate is re-derived from current rows, and the whole bounded
    /// batch either transitions together or not at all.
    fn gc_plan(
        &mut self,
        req: &SignedReq,
        op_body: &[u8],
        now_do_ms: u64,
    ) -> Result<GatewayOk, GatewayError> {
        let roster = self
            .roster
            .as_ref()
            .ok_or(GatewayError::Precondition("no account"))?;
        verify_req(req, op_body, roster, self.state.account_generation)
            .map_err(GatewayError::Req)?;
        if self.state.session_index_incomplete {
            return Err(GatewayError::Precondition(
                "session index incomplete after reseed",
            ));
        }
        if !self.state.registry_incomplete.is_empty() {
            return Err(GatewayError::Precondition(
                "retention registry incomplete after reseed",
            ));
        }
        let plan = GcPlan::from_body(op_body)?;
        let recomputed = plan.compute_digest(
            req.account_id,
            self.state.account_generation,
            req.signer_pubkey,
        )?;
        if recomputed != plan.plan_digest || req.resource_id != plan.plan_digest {
            return Err(GatewayError::Precondition("GC plan digest mismatch"));
        }
        if let Some(receipt) = self.state.applied_plans.get(&plan.plan_digest) {
            return Ok(GatewayOk::GcPlanAlreadyApplied {
                phase: receipt.phase,
                affected_count: receipt.affected_count,
            });
        }
        self.expire_restore_pins(now_do_ms)?;
        self.expire_reservations(now_do_ms)?;
        let lease = self
            .state
            .sweep
            .lease
            .as_ref()
            .filter(|lease| {
                lease.lease_id == plan.lease_id
                    && lease.owner == req.signer_pubkey
                    && lease.sweep_epoch == plan.sweep_epoch
                    && lease.inventory_cutoff == plan.inventory_cutoff
                    && lease.expires_do_ms > now_do_ms
            })
            .ok_or(GatewayError::Precondition("GC lease mismatch or expired"))?;
        let _ = lease;
        if plan.expected_heads != self.state.heads
            || plan.expected_pin_generation != self.state.pin_generation
            || plan.gc_protection_generation != self.state.gc_protection_generation
            || plan.session_protection_generation != self.state.session_protection_generation
        {
            return Err(GatewayError::Precondition("GC protection snapshot moved"));
        }
        if plan.snapshot_digest != self.snapshot_digest(plan.lease_id)? {
            return Err(GatewayError::Precondition("GC snapshot digest mismatch"));
        }

        let wire = self
            .state
            .chain
            .get(plan.chain_seq as usize)
            .ok_or(GatewayError::Precondition("GC plan chain record missing"))?;
        let record = record_from_bytes(wire).ok_or(GatewayError::CorruptState)?;
        if record.seq != plan.chain_seq
            || record.parent != plan.chain_parent
            || record.signer_pubkey != req.signer_pubkey
        {
            return Err(GatewayError::Precondition("GC plan chain anchor mismatch"));
        }
        match record.body {
            RecordBody::GcPlan {
                plan_digest,
                sweep_epoch,
                ..
            } if plan_digest == plan.plan_digest && sweep_epoch == plan.sweep_epoch => {}
            _ => {
                return Err(GatewayError::Precondition(
                    "matching GC_PLAN record required",
                ))
            }
        }
        let chain_commit_ms = *self
            .state
            .chain_committed_at
            .get(&plan.chain_seq)
            .ok_or(GatewayError::CorruptState)?;

        if !self.state.closure_incomplete.is_empty() {
            return Err(GatewayError::Precondition("head closure is incomplete"));
        }
        let head_ids: BTreeSet<[u8; 16]> = self
            .state
            .head_closures
            .values()
            .flat_map(|closure| closure.iter().copied())
            .collect();
        let intent_ids: BTreeSet<[u8; 16]> = self
            .state
            .journal_intents
            .values()
            .flat_map(|chain| chain.iter().map(|(_, id, _)| *id))
            .collect();
        let open_upload_ids: BTreeSet<[u8; 16]> = self
            .state
            .reservations
            .values()
            .filter(|reservation| reservation.state == 0)
            .flat_map(|reservation| reservation.upload_ids.iter().copied())
            .collect();
        let restore_ids: BTreeSet<[u8; 16]> = self
            .state
            .restore_pins
            .values()
            .flat_map(|pin| pin.object_ids.iter().copied())
            .collect();
        // §4.2 / §10.1: registry closures (ActiveRetained,
        // RetirementEligible, Quarantined, entry-pinned) extend the
        // generic GC protective set. A registered closure member refuses
        // generic GC immediately (spec §13 test 15).
        let registry_ids = self.registry_protected_ids();

        for candidate in &plan.candidates {
            let row = self
                .state
                .objects
                .get(&candidate.object_id)
                .ok_or(GatewayError::Precondition("GC candidate missing"))?;
            if !ObjectType::is_gc_collectible_u8(row.object_type)
                || row.object_type == PROTECTED_UNKNOWN
                || row.object_type != candidate.object_type
                || row.upload_seq != candidate.upload_seq
                || row.upload_seq == 0
                || row.upload_seq > plan.inventory_cutoff
                || row.pin_count != 0
                || head_ids.contains(&candidate.object_id)
                || intent_ids.contains(&candidate.object_id)
                || open_upload_ids.contains(&candidate.object_id)
                || restore_ids.contains(&candidate.object_id)
                || registry_ids.contains(&candidate.object_id)
                || self
                    .state
                    .session_tail_ledger
                    .get(&candidate.object_id)
                    .is_some_and(|tail| tail.protection != SESSION_PROTECTION_RELEASED)
            {
                return Err(GatewayError::Precondition("GC candidate is protected"));
            }
            match (&row.state, plan.phase) {
                (ObjectState::Live, 1)
                    if candidate.quarantined_at_ms.is_none()
                        && candidate.q_plan_digest.is_none() => {}
                (
                    ObjectState::Quarantined {
                        plan_digest,
                        quarantined_at_ms,
                    },
                    2,
                ) => {
                    if candidate.quarantined_at_ms != Some(*quarantined_at_ms)
                        || candidate.q_plan_digest != Some(*plan_digest)
                        || plan.q_plan_digest != Some(*plan_digest)
                    {
                        return Err(GatewayError::Precondition(
                            "D-plan Q-cycle binding mismatch",
                        ));
                    }
                    if *quarantined_at_ms > now_do_ms {
                        return Err(GatewayError::Precondition(
                            "quarantine timestamp is in the future",
                        ));
                    }
                    let deadline = quarantined_at_ms
                        .checked_add(GC_GRACE_MS)
                        .ok_or(GatewayError::Precondition("quarantine deadline overflow"))?;
                    if now_do_ms < deadline || chain_commit_ms < deadline {
                        return Err(GatewayError::Precondition("GC grace has not elapsed"));
                    }
                }
                _ => return Err(GatewayError::Precondition("GC lifecycle mismatch")),
            }
        }

        self.state.sweep.current_plan = Some(ActiveGcPlan {
            phase: plan.phase,
            plan_digest: plan.plan_digest,
            signer: req.signer_pubkey,
            chain_seq: plan.chain_seq,
            chain_parent: plan.chain_parent,
            q_plan_digest: plan.q_plan_digest,
        });
        self.state.dirty.applied_plans.insert(plan.plan_digest);
        self.state.applied_plans.insert(
            plan.plan_digest,
            state::AppliedPlan {
                phase: plan.phase,
                chain_seq: plan.chain_seq,
                affected_count: plan.candidates.len() as u32,
                applied_at_ms: now_do_ms,
            },
        );
        for candidate in &plan.candidates {
            self.mark_object(candidate.object_id);
            if plan.phase == 2 {
                self.mark_delete_queue(candidate.object_id);
            }
        }
        self.mark_registers();
        match plan.phase {
            1 => {
                for candidate in &plan.candidates {
                    self.state
                        .objects
                        .get_mut(&candidate.object_id)
                        .unwrap()
                        .state = ObjectState::Quarantined {
                        plan_digest: plan.plan_digest,
                        quarantined_at_ms: now_do_ms,
                    };
                }
                self.state.sweep.lease = None;
                Ok(GatewayOk::Quarantined {
                    count: plan.candidates.len() as u64,
                    plan_digest: plan.plan_digest,
                })
            }
            2 => {
                let account_generation = self.state.account_generation;
                for candidate in &plan.candidates {
                    let (object_type, bytes, wire_b3) = {
                        let row = self.state.objects.get(&candidate.object_id).unwrap();
                        (row.object_type, row.bytes, row.wire_b3)
                    };
                    self.state
                        .objects
                        .get_mut(&candidate.object_id)
                        .unwrap()
                        .state = ObjectState::DeletePending;
                    let mut material = Vec::with_capacity(84);
                    material.extend_from_slice(b"engram/delete-token");
                    material.extend_from_slice(&account_generation.to_le_bytes());
                    material.extend_from_slice(&plan.plan_digest);
                    material.extend_from_slice(&candidate.object_id);
                    let hash = blake3::hash(&material);
                    let delete_token = hash.as_bytes()[..16].try_into().unwrap();
                    self.state.pending_r2_delete.insert(
                        candidate.object_id,
                        DeleteQueueEntry {
                            account_generation,
                            delete_token,
                            object_type,
                            bytes,
                            wire_b3,
                        },
                    );
                }
                self.state.sweep.lease = None;
                Ok(GatewayOk::DeletePending {
                    count: plan.candidates.len() as u64,
                    plan_digest: plan.plan_digest,
                })
            }
            _ => unreachable!(),
        }
    }

    /// Rescue a whole disputed quarantine set. DeletePending is
    /// irreversible and therefore refused; a later re-quarantine starts
    /// a new cycle with a fresh timestamp and full grace.
    fn gc_unquarantine(
        &mut self,
        req: &SignedReq,
        op_body: &[u8],
    ) -> Result<GatewayOk, GatewayError> {
        let roster = self
            .roster
            .as_ref()
            .ok_or(GatewayError::Precondition("no account"))?;
        verify_req(req, op_body, roster, self.state.account_generation)
            .map_err(GatewayError::Req)?;
        let count = u32::from_le_bytes(
            op_body
                .get(0..4)
                .ok_or(GatewayError::Malformed)?
                .try_into()
                .unwrap(),
        ) as usize;
        if count == 0 || count > MAX_GC_CANDIDATES || op_body.len() != 4 + count * 16 {
            return Err(GatewayError::Malformed);
        }
        let mut ids: BTreeSet<[u8; 16]> = BTreeSet::new();
        for i in 0..count {
            let at = 4 + i * 16;
            if !ids.insert(op_body[at..at + 16].try_into().unwrap()) {
                return Err(GatewayError::Malformed);
            }
        }
        for id in &ids {
            match self.state.objects.get(id).map(|row| &row.state) {
                Some(ObjectState::Quarantined { .. }) => {}
                _ => {
                    return Err(GatewayError::Precondition(
                        "unquarantine candidate not eligible",
                    ))
                }
            }
        }
        // §5.3: generic gc_unquarantine REFUSES manifest-typed objects —
        // manifest rescue rides the dedicated ManifestRescue op. Account-
        // wide rescue tooling must split manifests from chunks (spec §13
        // test 22).
        for id in &ids {
            if let Some(row) = self.state.objects.get(id) {
                if row.object_type == ObjectType::Manifest as u8 {
                    return Err(GatewayError::Precondition(
                        "manifest-typed objects require ManifestRescue",
                    ));
                }
            }
        }
        for id in &ids {
            self.state.objects.get_mut(id).unwrap().state = ObjectState::Live;
            self.mark_object(*id);
        }
        self.bump_gc_protection_generation()?;
        self.mark_registers();
        Ok(GatewayOk::Unquarantined {
            count: ids.len() as u64,
        })
    }

    /// JOURNAL_INTENT_APPEND (design §12.4): register one journal
    /// record object in the protected per-device index. The object
    /// itself is a normal encrypted R2 PUT (journal role); this op is
    /// the DO-side index entry reconstruction replays. Op body =
    /// pseudonym[16] || intent_seq u64 || object_id[16] || kind u8.
    /// intent_seq must be the device's next (gapless per-device chain;
    /// an equal-seq replay with the same object id is idempotent).
    fn journal_intent_append(
        &mut self,
        req: &SignedReq,
        op_body: &[u8],
    ) -> Result<GatewayOk, GatewayError> {
        let request = verify_journal_intent_request(
            req,
            op_body,
            self.roster.as_ref(),
            self.state.account_generation,
        )?;
        let chain = self.state.journal_intents.get(&request.pseudonym);
        let input = JournalIntentAppendFenceInput {
            object_is_live_journal: matches!(
                self.state.objects.get(&request.object_id),
                Some(ObjectRow {
                    object_type,
                    state: ObjectState::Live,
                    ..
                }) if *object_type == ObjectType::JournalIntent as u8
            ),
            tail_seq: chain.and_then(|rows| rows.last().map(|(seq, _, _)| *seq)),
            existing: chain.and_then(|rows| {
                rows.iter()
                    .find(|(seq, _, _)| *seq == request.intent_seq)
                    .map(|(_, object_id, kind)| (*object_id, *kind))
            }),
        };
        match verify_journal_intent_fences(&input, &request)? {
            JournalIntentAppendTransition::Append => {
                self.state
                    .journal_intents
                    .entry(request.pseudonym)
                    .or_default()
                    .push((request.intent_seq, request.object_id, request.kind));
                self.state
                    .dirty
                    .intents
                    .insert((request.pseudonym, request.intent_seq));
                self.mark_registers();
            }
            JournalIntentAppendTransition::Existing => {}
        }
        Ok(GatewayOk::IntentRegistered {
            intent_seq: request.intent_seq,
        })
    }

    /// ACCOUNT_PURGE_REQUEST (design §13): an enrolled device requests
    /// full account deletion. The gateway flips the purge flag — the
    /// Worker's purge job (retryable, queryable) does the actual R2 +
    /// DO deletion. Op body = the fixed confirmation string (a typed
    /// speed bump against a stray signed call; the REAL consent gate
    /// is client-side UX). Purge is terminal: every subsequent
    /// mutation on this DO is refused until deletion completes.
    fn purge_request(
        &mut self,
        req: &SignedReq,
        op_body: &[u8],
    ) -> Result<GatewayOk, GatewayError> {
        let roster = self
            .roster
            .as_ref()
            .ok_or(GatewayError::Precondition("no account"))?;
        verify_account_purge_request(req, op_body, roster, self.state.account_generation)?;
        self.state.purging = true;
        self.mark_registers();
        Ok(GatewayOk::PurgeAccepted)
    }

    /// QUOTA_ADJUST (arm-(a) bridge primitive): set the account's data
    /// quota to a new byte count. Roster-device-signed (same authority
    /// class as purge — `verify_req`), worker-token-refused at the edge.
    /// Op body = `new_quota_bytes` (u64 LE).
    ///
    /// Monotonic floor: a LOWER is refused below current `used_bytes` so
    /// the account can never be stranded over-quota by a bad lower (the
    /// reclaim-then-lower round-trip is safe by construction — the lower
    /// only admits once the reclaim has dropped `used_bytes` below the
    /// target). A RAISE always admits. Nonce-protected by the envelope,
    /// so an exact replay is refused (idempotent).
    fn quota_adjust(&mut self, req: &SignedReq, op_body: &[u8]) -> Result<GatewayOk, GatewayError> {
        let roster = self
            .roster
            .as_ref()
            .ok_or(GatewayError::Precondition("no account"))?;
        let new_quota = verify_quota_adjust_request(
            req,
            op_body,
            roster,
            self.state.account_generation,
            self.state.used_bytes,
        )?;
        self.state.quota_bytes = new_quota;
        self.mark_registers();
        Ok(GatewayOk::QuotaAdjusted {
            quota_bytes: new_quota,
        })
    }

    // --- Retention registry operations (spec §6, §7, §8) ---

    /// MANIFEST_RETIRE (Operation 22): batched Q/D claims (spec §6). Q and
    /// D are body phases, not separate ops. The plan digest is domain-
    /// separated ("engram/v1/manifest-retire-plan"). Execution checks are
    /// identical at Q and D (spec §6.1). All-or-nothing per batch (§6.3).
    ///
    /// Op body:
    ///   phase u8 || plan_digest[32] || lease_id[16] || sweep_epoch u64 ||
    ///   inventory_cutoff u64 || chain_seq u64 || chain_parent[32] ||
    ///   q_plan_digest[32] (0 for Q) || candidate_count u32 ||
    ///   (device[16] || rank u64 || manifest_id[16] || quarantined_at_ms u64
    ///    || q_plan_digest[32] || registry_generation u64)*
    fn manifest_retire(
        &mut self,
        req: &SignedReq,
        op_body: &[u8],
        now_do_ms: u64,
    ) -> Result<GatewayOk, GatewayError> {
        let roster = self
            .roster
            .as_ref()
            .ok_or(GatewayError::Precondition("no account"))?;
        verify_req(req, op_body, roster, self.state.account_generation)
            .map_err(GatewayError::Req)?;

        // §8.3 freeze scope: while migration is pending, retire is refused.
        if self.state.retention_migration_pending {
            return Err(GatewayError::Precondition(
                "retire refused while migration is pending",
            ));
        }
        // §10.2: registry_incomplete freezes ManifestRetire account-wide.
        if !self.state.registry_incomplete.is_empty() {
            return Err(GatewayError::Precondition(
                "retention registry incomplete after reseed",
            ));
        }

        let mut at = 0;
        let phase = *op_body.get(at).ok_or(GatewayError::Malformed)?;
        at += 1;
        if phase != 1 && phase != 2 {
            return Err(GatewayError::Malformed);
        }
        let plan_digest: [u8; 32] = op_body
            .get(at..at + 32)
            .ok_or(GatewayError::Malformed)?
            .try_into()
            .unwrap();
        at += 32;
        // The digest is checked against the domain-separated canonical
        // preimage after the ordered candidate batch is parsed.
        if plan_digest == [0u8; 32] {
            return Err(GatewayError::Malformed);
        }
        let lease_id: [u8; 16] = op_body
            .get(at..at + 16)
            .ok_or(GatewayError::Malformed)?
            .try_into()
            .unwrap();
        at += 16;
        let sweep_epoch = u64::from_le_bytes(
            op_body
                .get(at..at + 8)
                .ok_or(GatewayError::Malformed)?
                .try_into()
                .unwrap(),
        );
        at += 8;
        let inventory_cutoff = u64::from_le_bytes(
            op_body
                .get(at..at + 8)
                .ok_or(GatewayError::Malformed)?
                .try_into()
                .unwrap(),
        );
        at += 8;
        let chain_seq = u64::from_le_bytes(
            op_body
                .get(at..at + 8)
                .ok_or(GatewayError::Malformed)?
                .try_into()
                .unwrap(),
        );
        at += 8;
        let chain_parent: [u8; 32] = op_body
            .get(at..at + 32)
            .ok_or(GatewayError::Malformed)?
            .try_into()
            .unwrap();
        at += 32;
        let body_q_plan_digest: [u8; 32] = op_body
            .get(at..at + 32)
            .ok_or(GatewayError::Malformed)?
            .try_into()
            .unwrap();
        at += 32;
        let candidate_count = u32::from_le_bytes(
            op_body
                .get(at..at + 4)
                .ok_or(GatewayError::Malformed)?
                .try_into()
                .unwrap(),
        ) as usize;
        at += 4;
        if candidate_count == 0 || candidate_count > MAX_RETIRE_BATCH {
            return Err(GatewayError::Malformed);
        }
        // Every candidate binds the target device's registry generation.
        const CANDIDATE_LEN: usize = 88;
        if op_body.len() != at + candidate_count * CANDIDATE_LEN {
            return Err(GatewayError::Malformed);
        }

        // Parse candidates.
        let mut candidates = Vec::with_capacity(candidate_count);
        for i in 0..candidate_count {
            let base = at + i * CANDIDATE_LEN;
            let device: [u8; 16] = op_body
                .get(base..base + 16)
                .ok_or(GatewayError::Malformed)?
                .try_into()
                .unwrap();
            let rank = u64::from_le_bytes(
                op_body
                    .get(base + 16..base + 24)
                    .ok_or(GatewayError::Malformed)?
                    .try_into()
                    .unwrap(),
            );
            let manifest_id: [u8; 16] = op_body
                .get(base + 24..base + 40)
                .ok_or(GatewayError::Malformed)?
                .try_into()
                .unwrap();
            let quarantined_at_ms = u64::from_le_bytes(
                op_body
                    .get(base + 40..base + 48)
                    .ok_or(GatewayError::Malformed)?
                    .try_into()
                    .unwrap(),
            );
            let q_plan_digest: [u8; 32] = op_body
                .get(base + 48..base + 80)
                .ok_or(GatewayError::Malformed)?
                .try_into()
                .unwrap();
            let registry_generation = u64::from_le_bytes(
                op_body
                    .get(base + 80..base + 88)
                    .ok_or(GatewayError::Malformed)?
                    .try_into()
                    .unwrap(),
            );
            candidates.push(RetireCandidate {
                device,
                rank,
                manifest_id,
                quarantined_at_ms,
                q_plan_digest,
                registry_generation,
            });
        }

        if req.resource_id != plan_digest
            || manifest_retire_plan_digest(
                req.account_id,
                self.state.account_generation,
                req.signer_pubkey,
                op_body,
            )? != plan_digest
        {
            return Err(GatewayError::Precondition(
                "ManifestRetire plan digest mismatch",
            ));
        }
        // Idempotent replay: if the receipt is durable, return it (spec §11)
        // only after proving that this request still carries the same
        // canonical digest and framing.
        if let Some(receipt) = self.state.retire_receipts.get(&plan_digest) {
            return Ok(GatewayOk::RetireAlreadyApplied {
                phase: receipt.phase,
                candidate_count: receipt.candidate_count,
            });
        }

        // §6.1 execution checks (identical at Q and D), in order:
        // (1) expire restore pins and reservations BEFORE revalidation.
        self.expire_restore_pins(now_do_ms)?;
        self.expire_reservations(now_do_ms)?;

        // (2) per-target-device registry generation check. Each candidate
        // binds its own device's generation at claim time (D: post-Q).
        // A mismatch invalidates the entire batch before any lease or row
        // transition is attempted.
        for candidate in &candidates {
            let current = self
                .state
                .retention_registry_generation
                .get(&candidate.device)
                .copied()
                .unwrap_or(0);
            if current != candidate.registry_generation {
                return Err(GatewayError::Precondition(
                    "retire registry generation mismatch",
                ));
            }
        }

        // (3) lease valid + chain anchor matches.
        let lease = self
            .state
            .sweep
            .lease
            .as_ref()
            .filter(|lease| {
                lease.lease_id == lease_id
                    && lease.owner == req.signer_pubkey
                    && lease.sweep_epoch == sweep_epoch
                    && lease.inventory_cutoff == inventory_cutoff
                    && lease.expires_do_ms > now_do_ms
            })
            .ok_or(GatewayError::Precondition("GC lease mismatch or expired"))?;
        let _ = lease;
        let wire = self
            .state
            .chain
            .get(chain_seq as usize)
            .ok_or(GatewayError::Precondition("retire chain record missing"))?;
        let record = record_from_bytes(wire).ok_or(GatewayError::CorruptState)?;
        if record.seq != chain_seq
            || record.parent != chain_parent
            || record.signer_pubkey != req.signer_pubkey
        {
            return Err(GatewayError::Precondition("retire chain anchor mismatch"));
        }
        match record.body {
            RecordBody::GcPlan {
                plan_digest: recorded_digest,
                sweep_epoch: recorded_epoch,
                ..
            } if recorded_digest == plan_digest && recorded_epoch == sweep_epoch => {}
            _ => {
                return Err(GatewayError::Precondition(
                    "matching GC_PLAN record required",
                ))
            }
        }

        let n = self.state.retention_n;

        // (4) per-candidate checks.
        for candidate in &candidates {
            let entry = self
                .state
                .generation_registry
                .get(&(candidate.device, candidate.rank))
                .ok_or(GatewayError::Precondition(
                    "retire candidate not registered",
                ))?;
            if entry.manifest_id != candidate.manifest_id {
                return Err(GatewayError::Precondition(
                    "retire candidate manifest mismatch",
                ));
            }
            // §3.4 root exclusivity at execution: no other non-RetiredMetadata
            // entry roots the manifest, and it is no device's current head.
            if !self.root_is_exclusive(candidate.device, candidate.rank, candidate.manifest_id) {
                return Err(GatewayError::Precondition(
                    "retire candidate root is not exclusive",
                ));
            }
            // Entry in expected state.
            match (entry.state, phase) {
                (EntryState::RetirementEligible, 1) => {
                    if candidate.quarantined_at_ms != 0 || candidate.q_plan_digest != [0u8; 32] {
                        return Err(GatewayError::Precondition(
                            "Q candidate must not carry Q metadata",
                        ));
                    }
                }
                (EntryState::Quarantined, 2) => {
                    if entry.quarantined_at_ms != Some(candidate.quarantined_at_ms)
                        || entry.q_plan_digest != Some(candidate.q_plan_digest)
                        || candidate.q_plan_digest != body_q_plan_digest
                    {
                        return Err(GatewayError::Precondition("D-cycle Q binding mismatch"));
                    }
                    // Grace elapsed (dual-clock, as shipped).
                    let q_at = candidate.quarantined_at_ms;
                    if q_at > now_do_ms {
                        return Err(GatewayError::Precondition(
                            "quarantine timestamp is in the future",
                        ));
                    }
                    let deadline = q_at
                        .checked_add(GC_GRACE_MS)
                        .ok_or(GatewayError::Precondition("quarantine deadline overflow"))?;
                    let chain_commit_ms = *self
                        .state
                        .chain_committed_at
                        .get(&chain_seq)
                        .ok_or(GatewayError::CorruptState)?;
                    if now_do_ms < deadline || chain_commit_ms < deadline {
                        return Err(GatewayError::Precondition("retire grace has not elapsed"));
                    }
                }
                _ => {
                    return Err(GatewayError::Precondition(
                        "retire candidate state mismatch",
                    ));
                }
            }
            if phase == 2 {
                match self.state.objects.get(&candidate.manifest_id) {
                    Some(ObjectRow {
                        object_type: manifest_type,
                        state:
                            ObjectState::Quarantined {
                                plan_digest,
                                quarantined_at_ms,
                            },
                        pin_count,
                        ..
                    }) if *manifest_type == ObjectType::Manifest as u8
                        && *plan_digest == candidate.q_plan_digest
                        && *quarantined_at_ms == candidate.quarantined_at_ms
                        && *pin_count == 0 => {}
                    Some(ObjectRow {
                        state: ObjectState::DeletePending,
                        ..
                    }) => {
                        return Err(GatewayError::Precondition(
                            "retire candidate is already delete-pending",
                        ))
                    }
                    _ => {
                        return Err(GatewayError::Precondition(
                            "retire candidate manifest lifecycle mismatch",
                        ))
                    }
                }
            }
            // Window re-check under N in force at execution: the head entry
            // is never eligible (spec §2.1 invariant, §7).
            if self.in_window(candidate.device, candidate.rank, n) {
                return Err(GatewayError::Precondition("retire candidate is in-window"));
            }
            // manifest pin_count == 0.
            if let Some(row) = self.state.objects.get(&candidate.manifest_id) {
                if row.pin_count != 0 {
                    return Err(GatewayError::Precondition(
                        "retire candidate manifest is pinned",
                    ));
                }
            }
            // §3.6 (e): open head_reuse reservation on root M refuses Q.
            let open_reservation_on_root = self
                .state
                .reservations
                .values()
                .any(|res| res.state == 0 && res.upload_ids.contains(&candidate.manifest_id));
            if open_reservation_on_root {
                return Err(GatewayError::Precondition(
                    "retire candidate has an open reservation",
                ));
            }
        }

        // All checks passed — execute atomically.
        let candidate_count_u32 = candidate_count as u32;

        if phase == 1 {
            // Q: RetirementEligible -> Quarantined. Manifest Live -> Quarantined.
            let mut bumped_devices = BTreeSet::new();
            for candidate in &candidates {
                let entry = self
                    .state
                    .generation_registry
                    .get_mut(&(candidate.device, candidate.rank))
                    .unwrap();
                entry.state = EntryState::Quarantined;
                entry.quarantined_at_ms = Some(now_do_ms);
                entry.q_plan_digest = Some(plan_digest);
                self.mark_generation_registry(candidate.device, candidate.rank);
                // Manifest object Live -> Quarantined.
                if let Some(row) = self.state.objects.get_mut(&candidate.manifest_id) {
                    row.state = ObjectState::Quarantined {
                        plan_digest,
                        quarantined_at_ms: now_do_ms,
                    };
                    self.mark_object(candidate.manifest_id);
                }
                bumped_devices.insert(candidate.device);
            }
            // One bump per affected device makes a mixed batch one atomic
            // registry mutation while still invalidating every bound claim.
            for device in &bumped_devices {
                self.bump_registry_generation(*device)?;
            }
            for device in bumped_devices {
                self.state
                    .last_retire_executed_at_ms
                    .insert(device, now_do_ms);
            }
            self.mark_registers();
            self.state.sweep.lease = None;
            self.state.retire_receipts.insert(
                plan_digest,
                RetireReceipt {
                    phase: 1,
                    candidate_count: candidate_count_u32,
                    recorded_at_ms: now_do_ms,
                },
            );
            self.mark_retire_receipt(plan_digest);
            self.mark_registers();
            Ok(GatewayOk::RetireExecuted {
                phase: 1,
                candidate_count: candidate_count_u32,
                plan_digest,
            })
        } else {
            // D: Quarantined -> DeletePending. Execute §4.3 exclusive
            // transition: Live closure members -> DeletePending + enqueue
            // pending_r2_delete + delete_attribution. Manifest too.
            let account_generation = self.state.account_generation;
            let mut protective_index = ProtectiveIndex::new(&self.state);
            let mut bumped_devices = BTreeSet::new();
            for candidate in &candidates {
                let entry = self
                    .state
                    .generation_registry
                    .get(&(candidate.device, candidate.rank))
                    .unwrap();
                let closure = entry.closure.clone();
                let mut transitioned_count: u32 = 0u32;

                // §4.3.1 exclusivity: a member already DeletePending is
                // owned by its existing attribution — never recounted.
                // A member in any non-Live state is skipped.
                for member in &closure {
                    let is_exclusive = match self.state.objects.get(member) {
                        Some(ObjectRow {
                            state: ObjectState::Live,
                            ..
                        }) => {
                            // Not in any other post-transition protective set
                            // (evaluated excluding this entry's own closure).
                            // For D execution, the other protective sets are
                            // head closures, restore pins, open reservations,
                            // and other registry entries' closures. A member
                            // already attributed (DeletePending) is skipped.
                            !self.state.delete_attribution.contains_key(member)
                                && !protective_index.is_protected_outside_entry(
                                    *member,
                                    (candidate.device, candidate.rank),
                                    &closure,
                                )
                        }
                        _ => false,
                    };
                    if is_exclusive {
                        let (object_type, bytes, wire_b3) = {
                            let row = self.state.objects.get(member).unwrap();
                            (row.object_type, row.bytes, row.wire_b3)
                        };
                        self.state.objects.get_mut(member).unwrap().state =
                            ObjectState::DeletePending;
                        let mut material = Vec::with_capacity(84);
                        material.extend_from_slice(b"engram/delete-token");
                        material.extend_from_slice(&account_generation.to_le_bytes());
                        material.extend_from_slice(&plan_digest);
                        material.extend_from_slice(member);
                        let hash = blake3::hash(&material);
                        let delete_token = hash.as_bytes()[..16].try_into().unwrap();
                        self.state.pending_r2_delete.insert(
                            *member,
                            DeleteQueueEntry {
                                account_generation,
                                delete_token,
                                object_type,
                                bytes,
                                wire_b3,
                            },
                        );
                        self.state
                            .delete_attribution
                            .insert(*member, (candidate.device, candidate.rank));
                        self.mark_object(*member);
                        self.mark_delete_queue(*member);
                        self.mark_delete_attribution(*member);
                        transitioned_count = transitioned_count
                            .checked_add(1)
                            .ok_or(GatewayError::Precondition("transitioned count overflow"))?;
                    }
                }

                // Manifest object -> DeletePending + attribution. The
                // execution revalidation above guarantees this row exists;
                // absence would otherwise strand the completion counter.
                let row = self
                    .state
                    .objects
                    .get_mut(&candidate.manifest_id)
                    .ok_or(GatewayError::CorruptState)?;
                row.state = ObjectState::DeletePending;
                let (object_type, bytes, wire_b3) = {
                    let r = self.state.objects.get(&candidate.manifest_id).unwrap();
                    (r.object_type, r.bytes, r.wire_b3)
                };
                let mut material = Vec::with_capacity(84);
                material.extend_from_slice(b"engram/delete-token");
                material.extend_from_slice(&account_generation.to_le_bytes());
                material.extend_from_slice(&plan_digest);
                material.extend_from_slice(&candidate.manifest_id);
                let hash = blake3::hash(&material);
                let delete_token = hash.as_bytes()[..16].try_into().unwrap();
                self.state.pending_r2_delete.insert(
                    candidate.manifest_id,
                    DeleteQueueEntry {
                        account_generation,
                        delete_token,
                        object_type,
                        bytes,
                        wire_b3,
                    },
                );
                self.state
                    .delete_attribution
                    .insert(candidate.manifest_id, (candidate.device, candidate.rank));
                self.mark_object(candidate.manifest_id);
                self.mark_delete_queue(candidate.manifest_id);
                self.mark_delete_attribution(candidate.manifest_id);

                // §4.3.3: delete_completion = transitioned_count + 1 (manifest).
                let completion = transitioned_count
                    .checked_add(1)
                    .ok_or(GatewayError::Precondition("completion overflow"))?;
                let entry = self
                    .state
                    .generation_registry
                    .get_mut(&(candidate.device, candidate.rank))
                    .unwrap();
                entry.state = EntryState::DeletePending;
                entry.delete_completion = Some(completion);
                self.mark_generation_registry(candidate.device, candidate.rank);
                protective_index
                    .remove_protective_entry((candidate.device, candidate.rank), &closure);
                bumped_devices.insert(candidate.device);
            }
            for device in &bumped_devices {
                self.bump_registry_generation(*device)?;
            }
            for device in bumped_devices {
                self.state
                    .last_retire_executed_at_ms
                    .insert(device, now_do_ms);
            }
            self.mark_registers();
            self.state.sweep.lease = None;
            self.state.retire_receipts.insert(
                plan_digest,
                RetireReceipt {
                    phase: 2,
                    candidate_count: candidate_count_u32,
                    recorded_at_ms: now_do_ms,
                },
            );
            self.mark_retire_receipt(plan_digest);
            self.mark_registers();
            Ok(GatewayOk::RetireExecuted {
                phase: 2,
                candidate_count: candidate_count_u32,
                plan_digest,
            })
        }
    }

    /// Check whether `member` is protected by any set OTHER than the given
    /// entry's closure (spec §4.3.1 exclusivity predicate).
    #[cfg(test)]
    fn is_protected_outside_entry(&self, member: [u8; 16], own_entry_key: ([u8; 16], u64)) -> bool {
        // Head closures (excluding the entry's own — but head closures are
        // per-device current head; a member in a head closure is protected).
        let in_head_closure = self
            .state
            .head_closures
            .values()
            .any(|closure| closure.contains(&member));
        if in_head_closure {
            return true;
        }
        // Restore pins.
        if self
            .state
            .restore_pins
            .values()
            .any(|pin| pin.object_ids.contains(&member))
        {
            return true;
        }
        // Open reservations.
        if self
            .state
            .reservations
            .values()
            .filter(|res| res.state == 0)
            .any(|res| res.upload_ids.contains(&member) || res.pins.contains(&member))
        {
            return true;
        }
        // Other registry entries' closures (ActiveRetained/RetirementEligible/
        // Quarantined), excluding this exact entry. Comparing closures would
        // incorrectly treat two distinct identical-root generations as one.
        for ((device, rank), entry) in &self.state.generation_registry {
            if (*device, *rank) == own_entry_key {
                continue;
            }
            match entry.state {
                EntryState::ActiveRetained
                | EntryState::RetirementEligible
                | EntryState::Quarantined => {
                    if entry.closure.contains(&member) {
                        return true;
                    }
                }
                EntryState::DeletePending | EntryState::RetiredMetadata => {}
            }
        }
        false
    }

    /// MANIFEST_RESCUE (Operation 23): rescue one quarantined entry (spec
    /// §5.3). Manifest Quarantined -> Live, entry -> ActiveRetained if
    /// in-window or entry-pinned else RetirementEligible. Clears stale Q
    /// metadata. Device generation bump voids pending D-claims. Fail-closed
    /// all-members-Live check.
    ///
    /// Op body: device[16] || rank u64 || manifest_id[16]
    fn manifest_rescue(
        &mut self,
        req: &SignedReq,
        op_body: &[u8],
        now_do_ms: u64,
    ) -> Result<GatewayOk, GatewayError> {
        let roster = self
            .roster
            .as_ref()
            .ok_or(GatewayError::Precondition("no account"))?;
        verify_req(req, op_body, roster, self.state.account_generation)
            .map_err(GatewayError::Req)?;
        // §8.3 freeze scope: while retention migration is pending, rescue
        // is refused until every device has completed or been excluded —
        // the registry is not yet authoritative for entry states.
        if self.state.retention_migration_pending {
            return Err(GatewayError::Precondition(
                "rescue refused while migration is pending",
            ));
        }
        if !self.state.registry_incomplete.is_empty() {
            return Err(GatewayError::Precondition(
                "retention registry incomplete after reseed",
            ));
        }
        if op_body.len() != 16 + 8 + 16 {
            return Err(GatewayError::Malformed);
        }
        let device: [u8; 16] = op_body.get(0..16).unwrap().try_into().unwrap();
        let rank = u64::from_le_bytes(op_body.get(16..24).unwrap().try_into().unwrap());
        let manifest_id: [u8; 16] = op_body.get(24..40).unwrap().try_into().unwrap();

        let entry = self
            .state
            .generation_registry
            .get(&(device, rank))
            .ok_or(GatewayError::Precondition("rescue target not registered"))?;
        if entry.manifest_id != manifest_id {
            return Err(GatewayError::Precondition("rescue manifest mismatch"));
        }
        if entry.state != EntryState::Quarantined {
            return Err(GatewayError::Precondition(
                "rescue target is not quarantined",
            ));
        }
        // The named root must still carry the entry's quarantine metadata;
        // otherwise a stale rescue could revive a different lifecycle.
        match self.state.objects.get(&manifest_id) {
            Some(ObjectRow {
                object_type,
                state:
                    ObjectState::Quarantined {
                        plan_digest,
                        quarantined_at_ms,
                    },
                ..
            }) if *object_type == ObjectType::Manifest as u8
                && entry.q_plan_digest == Some(*plan_digest)
                && entry.quarantined_at_ms == Some(*quarantined_at_ms) => {}
            _ => {
                return Err(GatewayError::Precondition(
                    "rescue manifest is not quarantined",
                ))
            }
        }
        // Fail-closed: every non-manifest closure member must be Live (spec
        // §5.3). The manifest itself is Quarantined (being rescued); the
        // rescue restores it to Live.
        let closure = entry.closure.clone();
        for member in &closure {
            if *member == manifest_id {
                continue;
            }
            match self.state.objects.get(member) {
                Some(ObjectRow {
                    state: ObjectState::Live,
                    ..
                }) => {}
                _ => {
                    return Err(GatewayError::Precondition(
                        "rescue closure member is not live",
                    ));
                }
            }
        }
        // Manifest Quarantined -> Live.
        if let Some(row) = self.state.objects.get_mut(&manifest_id) {
            row.state = ObjectState::Live;
            self.mark_object(manifest_id);
        }
        // Entry -> ActiveRetained if in-window or entry-pinned, else
        // RetirementEligible (spec §5.3 round-5 qwen M3: correct window
        // state, no artificial promotion).
        let n = self.state.retention_n;
        let in_window = self.in_window(device, rank, n);
        let pinned = self.entry_pinned(manifest_id);
        let new_state = if in_window || pinned {
            EntryState::ActiveRetained
        } else {
            EntryState::RetirementEligible
        };
        let entry = self
            .state
            .generation_registry
            .get_mut(&(device, rank))
            .unwrap();
        entry.state = new_state;
        entry.quarantined_at_ms = None; // Clear stale Q metadata (round-5 sol minor).
        entry.q_plan_digest = None;
        self.mark_generation_registry(device, rank);
        // §5.4 device generation bump (voids pending D-claims).
        self.bump_registry_generation(device)?;
        // Bump gc protection generation (manifest back to Live).
        self.bump_gc_protection_generation()?;
        let _ = now_do_ms;
        self.mark_registers();
        Ok(GatewayOk::ManifestRescued { device, rank })
    }

    /// RETENTION_POLICY_SET (Operation 24): change the account retention
    /// window (spec §7). Roster-signed, worker-token-refused, nonce-
    /// idempotent. Bumps ONLY devices whose entries promote/demote.
    ///
    /// Op body: new_n u8
    fn retention_policy_set(
        &mut self,
        req: &SignedReq,
        op_body: &[u8],
    ) -> Result<GatewayOk, GatewayError> {
        let roster = self
            .roster
            .as_ref()
            .ok_or(GatewayError::Precondition("no account"))?;
        verify_req(req, op_body, roster, self.state.account_generation)
            .map_err(GatewayError::Req)?;
        // §8.3 freeze scope: while retention migration is pending, policy
        // changes are refused so the retention window cannot move while
        // devices are still registering their historical generations.
        if self.state.retention_migration_pending {
            return Err(GatewayError::Precondition(
                "policy change refused while migration is pending",
            ));
        }
        if op_body.len() != 1 {
            return Err(GatewayError::Malformed);
        }
        let new_n = op_body[0];
        if new_n > MAX_RETENTION_N {
            return Err(GatewayError::Precondition("retention N out of range"));
        }
        let old_n = self.state.retention_n;
        self.state.retention_n = new_n;

        // §7: bump ONLY devices whose entries actually promote/demote.
        // Demote with the new (possibly smaller) N; promote with the new
        // (possibly larger) N. We re-evaluate every device's entries.
        let devices: Vec<[u8; 16]> = self
            .state
            .generation_registry
            .keys()
            .map(|(dev, _)| *dev)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let mut bumped_devices = Vec::new();
        for device in &devices {
            let mut changed = false;
            // Demote out-of-window under new N.
            let demoted = self.demote_out_of_window(*device, new_n);
            if !demoted.is_empty() {
                changed = true;
            }
            // Promote: entries that are now in-window under new N and were
            // RetirementEligible (not pinned-required, but spec §5.3 says
            // RetirementEligible -> ActiveRetained via N increase).
            if new_n > old_n {
                let head_rank = self.head_rank(*device).unwrap_or(0);
                let threshold = head_rank.saturating_sub(u64::from(new_n));
                let ranks: Vec<u64> = self
                    .state
                    .generation_registry
                    .iter()
                    .filter(|((dev, rank), entry)| {
                        *dev == *device
                            && *rank >= threshold
                            && entry.state == EntryState::RetirementEligible
                    })
                    .map(|((_, rank), _)| *rank)
                    .collect();
                for rank in ranks {
                    if let Some(entry) = self.state.generation_registry.get_mut(&(*device, rank)) {
                        entry.state = EntryState::ActiveRetained;
                        self.mark_generation_registry(*device, rank);
                        changed = true;
                    }
                }
            }
            if changed {
                bumped_devices.push(*device);
            }
        }
        for device in &bumped_devices {
            self.bump_registry_generation(*device)?;
        }
        self.mark_registers();
        Ok(GatewayOk::RetentionPolicySet { retention_n: new_n })
    }

    /// REGISTER_HISTORICAL (Operation 25): register historical generations
    /// during the migration ceremony (spec §8.2). Oldest-first, gap-tolerant
    /// linearity, immediate protection, type restriction.
    ///
    /// Op body: device[16] || entry_count u32 ||
    ///   (manifest_id[16] || parent_manifest[16] || closure_count u32 ||
    ///    (object_id[16])*)*
    fn register_historical(
        &mut self,
        req: &SignedReq,
        op_body: &[u8],
        now_do_ms: u64,
    ) -> Result<GatewayOk, GatewayError> {
        let roster = self
            .roster
            .as_ref()
            .ok_or(GatewayError::Precondition("no account"))?;
        let request = verify_register_historical_request(
            req,
            op_body,
            roster,
            self.state.account_generation,
        )?;
        let device = request.device;
        let registered_parent_links = self
            .state
            .generation_registry
            .values()
            .filter(|entry| entry.device == device)
            .map(|entry| (entry.manifest_id, entry.parent_manifest))
            .collect::<Vec<_>>();
        let input = RegisterHistoricalFenceInput {
            existing_entry_count: registered_parent_links.len(),
            current_head_id: self.state.heads.get(&device).map(|head| head.0),
            migration_frontier: self
                .state
                .migration_registration_frontiers
                .get(&device)
                .copied(),
            rank_hi: self.state.rank_hi.get(&device).copied(),
            retention_registry_generation: self
                .state
                .retention_registry_generation
                .get(&device)
                .copied()
                .unwrap_or(0),
            registered_parent_links,
        };
        let transition = verify_register_historical_fences(&input, &request, |object_id| {
            self.state
                .objects
                .get(object_id)
                .map(|row| RegisterHistoricalObject {
                    live: row.state == ObjectState::Live,
                    object_type: row.object_type,
                    bytes: row.bytes,
                })
        })?;

        // The freeze is account-wide, but the obligation it protects is
        // per-device. On the first ordinary migration, include every active
        // roster device rather than only the caller. If an older deployment
        // already cleared a partial migration, reopen only devices that have
        // no registry rows; devices with registered history already completed
        // their part of the ceremony.
        if !self.state.retention_migration_pending {
            let registered_devices: BTreeSet<[u8; 16]> = self
                .state
                .generation_registry
                .keys()
                .map(|(registered_device, _)| *registered_device)
                .collect();
            self.state.migration_pending_devices = roster
                .devices
                .values()
                .copied()
                .filter(|roster_device| !registered_devices.contains(roster_device))
                .collect();
            self.state.retention_migration_pending = true;
        }
        self.state.migration_pending_devices.insert(device);

        for (index, (entry, closure_bytes)) in request
            .entries
            .iter()
            .zip(&transition.closure_bytes)
            .enumerate()
        {
            let rank = transition.start_rank + index as u64;
            self.state.generation_registry.insert(
                (device, rank),
                GenerationEntry {
                    device,
                    rank,
                    manifest_id: entry.manifest_id,
                    parent_manifest: entry.parent_manifest,
                    closure: entry.closure.clone(),
                    closure_bytes: *closure_bytes,
                    state: EntryState::ActiveRetained,
                    registered_at_ms: now_do_ms,
                    quarantined_at_ms: None,
                    q_plan_digest: None,
                    delete_completion: None,
                },
            );
            self.mark_generation_registry(device, rank);
        }
        self.state.rank_hi.insert(device, transition.last_rank);
        self.mark_rank_hi(device);
        self.state
            .migration_registration_frontiers
            .insert(device, transition.frontier);
        self.state
            .retention_registry_generation
            .insert(device, transition.next_retention_registry_generation);
        self.mark_registers();
        Ok(GatewayOk::RegisterHistorical {
            registered: request.entries.len() as u32,
        })
    }

    /// Revalidate the retained closures before the migration freeze lifts.
    /// This runs before any completion state changes so a failed revalidation
    /// leaves the device pending and the registry freeze intact.
    fn revalidate_retained_closures(&self) -> Result<(), GatewayError> {
        for entry in self.state.generation_registry.values() {
            if entry.state == EntryState::ActiveRetained
                || entry.state == EntryState::RetirementEligible
            {
                for member in &entry.closure {
                    match self.state.objects.get(member) {
                        Some(ObjectRow {
                            state: ObjectState::Live,
                            ..
                        }) => {}
                        _ => return verify_retained_closure_revalidation(false),
                    }
                }
            }
        }
        verify_retained_closure_revalidation(true)
    }

    /// REGISTRATION_COMPLETE (Operation 26): complete one device's
    /// historical-generation registration (spec §8.2). When all devices
    /// complete or are excluded, the server atomically revalidates every
    /// registered retained closure and clears the freeze.
    ///
    /// Op body: device[16]
    fn registration_complete(
        &mut self,
        req: &SignedReq,
        op_body: &[u8],
    ) -> Result<GatewayOk, GatewayError> {
        let roster = self
            .roster
            .as_ref()
            .ok_or(GatewayError::Precondition("no account"))?;
        let device = verify_registration_complete_request(
            req,
            op_body,
            roster,
            self.state.account_generation,
        )?;
        let input = RegistrationCompleteFenceInput {
            migration_pending: self.state.migration_pending_devices.contains(&device),
            current_head_id: self.state.heads.get(&device).map(|head| head.0),
            migration_frontier: self
                .state
                .migration_registration_frontiers
                .get(&device)
                .copied(),
            retention_registry_generation: self
                .state
                .retention_registry_generation
                .get(&device)
                .copied()
                .unwrap_or(0),
            migration_pending_device_count: self.state.migration_pending_devices.len(),
        };
        let transition = verify_registration_complete_fences(&input)?;
        if transition.migration_complete {
            self.revalidate_retained_closures()?;
        }

        self.state.migration_pending_devices.remove(&device);
        self.state.migration_registration_frontiers.remove(&device);
        // §5.4 device generation bump (migration completion).
        self.state
            .retention_registry_generation
            .insert(device, transition.next_retention_registry_generation);
        self.state.registry_incomplete.remove(&device);
        if transition.migration_complete {
            self.state.retention_migration_pending = false;
        }
        self.mark_registers();
        Ok(GatewayOk::RegistrationComplete {
            device,
            migration_complete: transition.migration_complete,
        })
    }

    /// MIGRATION_EXCLUDE (Operation 27): exclude an unreachable device from
    /// the migration ceremony (spec §8.4). Its current head + head closure
    /// stay protective; superseded generations' exclusive chunks receive no
    /// new protection (pre-spec status quo).
    ///
    /// Op body: device[16]
    fn migration_exclude(
        &mut self,
        req: &SignedReq,
        op_body: &[u8],
    ) -> Result<GatewayOk, GatewayError> {
        let roster = self
            .roster
            .as_ref()
            .ok_or(GatewayError::Precondition("no account"))?;
        // Recovery-authority signature required (spec §8.4). This is an
        // account-management escape hatch, not a device operation: using
        // verify_req here would let any roster device expose another
        // device's unregistered history.
        crate::signed_req::verify_req_by_key(
            req,
            op_body,
            &roster.recovery_authority,
            self.state.account_generation,
        )
        .map_err(GatewayError::Req)?;
        if req.control_head != roster.head {
            return Err(GatewayError::Req(ReqError::StaleControlHead));
        }
        if op_body.len() != 16 {
            return Err(GatewayError::Malformed);
        }
        let device: [u8; 16] = op_body.get(0..16).unwrap().try_into().unwrap();
        if !self.state.migration_pending_devices.contains(&device) {
            return Err(GatewayError::Precondition(
                "device was not in migration pending set",
            ));
        }
        self.state
            .retention_registry_generation
            .get(&device)
            .copied()
            .unwrap_or(0)
            .checked_add(1)
            .ok_or(GatewayError::Precondition("registry generation exhausted"))?;
        let migration_complete = self.state.migration_pending_devices.len() == 1;
        if migration_complete {
            self.revalidate_retained_closures()?;
        }

        self.state.migration_pending_devices.remove(&device);
        self.state.migration_registration_frontiers.remove(&device);
        // §5.4 device generation bump (migration exclusion).
        self.bump_registry_generation(device)?;
        self.state.registry_incomplete.remove(&device);
        if migration_complete {
            self.state.retention_migration_pending = false;
        }
        self.mark_registers();
        Ok(GatewayOk::MigrationExcluded {
            device,
            migration_complete,
        })
    }

    /// Authenticated registry projection (spec §13 acceptance: bounded or
    /// paginated with claim-construction fields). Returns entries for a
    /// device ordered by rank, with a cursor for pagination.
    ///
    /// This is a read-only projection called by the Worker after auth.
    pub fn registry_projection(
        &self,
        device: [u8; 16],
        after_rank: Option<u64>,
        limit: usize,
    ) -> Result<GatewayOk, GatewayError> {
        let limit = limit.min(MAX_RETIRE_BATCH);
        let mut entries: Vec<RegistryProjectionEntry> = self
            .state
            .generation_registry
            .iter()
            .filter(|((dev, rank), _)| {
                *dev == device && after_rank.map(|after| *rank > after).unwrap_or(true)
            })
            .map(|((_, rank), entry)| RegistryProjectionEntry {
                device: entry.device,
                rank: *rank,
                manifest_id: entry.manifest_id,
                parent_manifest: entry.parent_manifest,
                state: entry.state,
                closure_bytes: entry.closure_bytes,
                registered_at_ms: entry.registered_at_ms,
                quarantined_at_ms: entry.quarantined_at_ms,
                q_plan_digest: entry.q_plan_digest,
                delete_completion: entry.delete_completion,
                registry_generation: self
                    .state
                    .retention_registry_generation
                    .get(&device)
                    .copied()
                    .unwrap_or(0),
            })
            .take(limit + 1)
            .collect();
        let next_rank = if entries.len() > limit {
            // More entries exist: the cursor is the last entry IN the page
            // (the caller passes it as after_rank for the next page).
            entries.pop();
            entries.last().map(|e| e.rank)
        } else {
            None
        };
        Ok(GatewayOk::RegistryProjection { entries, next_rank })
    }

    /// DO_RESEED (design §12.4 rebuild order; REQ-2A-4b predicate c):
    /// rebuild an EMPTY-OR-REBUILDING account DO from client-replayed
    /// durable records. The reseeding device proves nothing about
    /// itself — every trust decision re-derives from record signatures:
    /// the control chain re-verifies from genesis, and each head cell
    /// re-verifies against its device's journal chain (INTENT+LANDED
    /// pairs, decrypted client-side and re-signed — the DO receives the
    /// verified result but only accepts it under the full chain replay
    /// and only into an account whose generation strictly advances).
    ///
    /// Op body:
    ///   chain_count u32 || (len u32 || control record wire)* ||
    ///   head_count u32 || (pseudonym[16] || CommitRef[53])* ||
    ///   intent_count u32 || (pseudonym[16] || seq u64 || object_id[16] || kind u8)*
    ///
    /// Writes stay closed (the generation fence rejects every pre-reseed
    /// envelope; REOPEN is head-confirmation per device, tracked by the
    /// caller — v1 keeps the DO-side gate minimal: reseed itself only
    /// succeeds on an empty/rebuilding DO, never over live state).
    fn do_reseed(&mut self, req: &SignedReq, op_body: &[u8]) -> Result<GatewayOk, GatewayError> {
        // Predicate: only an EMPTY DO (no chain) accepts a reseed — a
        // live account can never be overwritten by this op.
        if self.roster.is_some() {
            return Err(GatewayError::Precondition(
                "reseed requires an empty account DO",
            ));
        }

        let mut at = 0usize;
        let take = |at: &mut usize, n: usize| -> Result<&[u8], GatewayError> {
            let s = op_body.get(*at..*at + n).ok_or(GatewayError::Malformed)?;
            *at += n;
            Ok(s)
        };

        // 1. Control chain: full re-verification from genesis.
        let chain_count = u32::from_le_bytes(take(&mut at, 4)?.try_into().unwrap()) as usize;
        if chain_count == 0 || chain_count > 1 << 16 {
            return Err(GatewayError::Malformed);
        }
        let mut wires = Vec::with_capacity(chain_count);
        let mut records = Vec::with_capacity(chain_count);
        for _ in 0..chain_count {
            let len = u32::from_le_bytes(take(&mut at, 4)?.try_into().unwrap()) as usize;
            if len > 1 << 20 {
                return Err(GatewayError::Malformed);
            }
            let wire = take(&mut at, len)?.to_vec();
            records.push(record_from_bytes(&wire).ok_or(GatewayError::Malformed)?);
            wires.push(wire);
        }
        let roster = verify_chain(&records)
            .map_err(|_| GatewayError::Precondition("reseed chain fails verification"))?;
        if roster.account_id != req.account_id {
            return Err(GatewayError::Precondition(
                "reseed chain names a different account",
            ));
        }

        // 2. The envelope: signed by an unrevoked member of the
        // REPLAYED roster at ITS head (the bootstrap predicate — there
        // is no current roster to check against).
        if req.control_head != roster.head {
            return Err(GatewayError::Precondition(
                "reseed envelope must name the replayed head",
            ));
        }
        if !roster.devices.contains_key(&req.signer_pubkey) {
            return Err(GatewayError::Req(ReqError::UnauthorizedSigner));
        }
        verify_req(req, op_body, &roster, 0).map_err(GatewayError::Req)?;

        // 3. Head cells + journal-intent index, replayed as claimed —
        // bounded and well-formed; per-device verification happened
        // client-side against decrypted records, and every future
        // publication re-validates against these cells by CAS.
        let head_count = u32::from_le_bytes(take(&mut at, 4)?.try_into().unwrap()) as usize;
        if head_count > 1 << 12 {
            return Err(GatewayError::Malformed);
        }
        let mut heads = BTreeMap::new();
        for _ in 0..head_count {
            let pseudonym: [u8; 16] = take(&mut at, 16)?.try_into().unwrap();
            let cell = take(&mut at, 53)?;
            let head_ref: HeadRef = (
                cell[0..16].try_into().unwrap(),
                cell[16..48].try_into().unwrap(),
                u32::from_le_bytes(cell[48..52].try_into().unwrap()),
                cell[52],
            );
            heads.insert(pseudonym, head_ref);
        }
        let intent_count = u32::from_le_bytes(take(&mut at, 4)?.try_into().unwrap()) as usize;
        if intent_count > 1 << 20 {
            return Err(GatewayError::Malformed);
        }
        let mut intents: BTreeMap<[u8; 16], Vec<IntentRow>> = BTreeMap::new();
        for _ in 0..intent_count {
            let pseudonym: [u8; 16] = take(&mut at, 16)?.try_into().unwrap();
            let seq = u64::from_le_bytes(take(&mut at, 8)?.try_into().unwrap());
            let object_id: [u8; 16] = take(&mut at, 16)?.try_into().unwrap();
            let kind = *take(&mut at, 1)?.first().unwrap();
            if kind > 2 {
                return Err(GatewayError::Malformed);
            }
            intents
                .entry(pseudonym)
                .or_default()
                .push((seq, object_id, kind));
        }
        // The old optional suffix accepted a client-asserted session index.
        // Session registration and retirement records do not yet have a
        // signed recovery-record codec in this wire, so accepting that suffix
        // would let a valid reseed signer erase or replace the live set.
        // Refuse it until the index is reconstructed from authenticated
        // account-owned recovery records instead.
        if at < op_body.len() {
            return Err(GatewayError::Precondition(
                "reseed session index is not corroborated by signed recovery records",
            ));
        }
        let recovered_sessions: Vec<SessionIndexRow> = Vec::new();
        if at != op_body.len() {
            return Err(GatewayError::Malformed);
        }
        // Intent chains must be gapless from 0 per device (the same
        // discipline JOURNAL_INTENT_APPEND enforces incrementally).
        for chain in intents.values() {
            for (i, (seq, _, _)) in chain.iter().enumerate() {
                if *seq != i as u64 {
                    return Err(GatewayError::Precondition("reseed intent chain has gaps"));
                }
            }
        }
        // Every replayed head's device must exist in the replayed
        // roster (pseudonym-level integrity).
        let roster_pseudonyms: std::collections::BTreeSet<[u8; 16]> =
            roster.devices.values().copied().collect();
        for pseudonym in heads.keys() {
            if !roster_pseudonyms.contains(pseudonym) {
                return Err(GatewayError::Precondition(
                    "reseed head names an unknown device",
                ));
            }
        }

        // 4. Commit: GENERATION STRICTLY ADVANCES (the fence that makes
        // lost nonce/authorization ledgers safe — pre-reseed envelopes
        // carry the old generation and die at verify_req). The lost DO
        // cannot know the previous generation; the reseeding client
        // CAN (its GENERATION_ADVANCE records are durable), and claims
        // it in the envelope — the new generation clears both that
        // claim and anything this DO instance has seen.
        let heads_count = heads.len() as u64;
        let replayed_sweep_epoch = records
            .iter()
            .filter_map(|record| match record.body {
                RecordBody::GcPlan { sweep_epoch, .. } => Some(sweep_epoch),
                _ => None,
            })
            .max()
            .unwrap_or(0);
        let next_sweep_epoch = self
            .state
            .sweep
            .sweep_epoch
            .max(replayed_sweep_epoch)
            .checked_add(1)
            .ok_or(GatewayError::Precondition("sweep epoch exhausted"))?;
        let next_pin_generation = self
            .state
            .pin_generation
            .checked_add(1)
            .ok_or(GatewayError::Precondition("pin generation exhausted"))?;
        let next_gc_generation = self.state.gc_protection_generation.checked_add(1).ok_or(
            GatewayError::Precondition("protection generation exhausted"),
        )?;
        self.state.chain = wires;
        self.state.chain_committed_at.clear();
        self.state.heads = heads;
        self.state.journal_intents = intents;
        self.state.account_generation = self
            .state
            .account_generation
            .max(req.account_generation)
            .max(self.generation_floor)
            .checked_add(1)
            .ok_or(GatewayError::Precondition("account generation exhausted"))?;
        self.mint_handle_key()?;
        self.state.nonces.clear();
        // Lost-DO reconstruction repopulates object rows from Worker-
        // parsed R2 headers before writes reopen. Old generation delete
        // authority is discarded immediately.
        self.state.objects.clear();
        self.state.used_bytes = 0;
        self.state.upload_bindings.clear();
        self.state.upload_seq_hi = 0;
        self.state.reservations.clear();
        self.state.restore_pins.clear();
        self.state.pending_r2_delete.clear();
        self.state.retired_ids.clear();
        self.state.session_index = recovered_sessions
            .iter()
            .cloned()
            .map(|row| (row.session_ref, row))
            .collect();
        // Registry entries, rank high-water marks, and delete attribution are
        // not derivable from ciphertext inventory. Keep the account frozen
        // for retention and generic GC until the migration/recovery ceremony
        // restores those durable facts.
        self.state.generation_registry.clear();
        self.state.delete_attribution.clear();
        // Retirement receipts are account-lifetime idempotency facts. They
        // survive DO reseed/eviction even though their old generation-bound
        // requests cannot pass the new generation fence.
        self.state.rank_hi.clear();
        self.state.retention_migration_pending = true;
        self.state.migration_pending_devices = roster.devices.values().copied().collect();
        self.state.registry_incomplete = roster.devices.values().copied().collect();
        self.state.session_recovery_records = recovered_sessions;
        self.state.session_index_incomplete = false;
        self.state.session_roots_attested.clear();
        self.state.session_roots_attest_info.clear();
        // §10 fail-closed posture: reconstruction cannot recover closures
        // from ciphertext, so every replayed head starts closure-INCOMPLETE
        // and gc_plan refuses ALL candidates account-wide until each device
        // republishes (head_cas re-establishes its closure). This is the
        // structural fence; ProtectedUnknown typing on reconstructed rows
        // is only defense-in-depth on top of it.
        self.state.head_closures.clear();
        self.state.closure_incomplete = self.state.heads.keys().copied().collect();
        self.state.sweep.lease = None;
        self.state.sweep.current_plan = None;
        self.state.sweep.sweep_epoch = next_sweep_epoch;
        self.state.reseed_inventory_pending = true;
        self.state.reconstruction_cursor = Some(state::ReconstructionCursor {
            generation: self.state.account_generation,
            session: req.nonce[..16].try_into().unwrap(),
            phase: 0,
            last_key: None,
        });
        self.state.pin_generation = next_pin_generation;
        self.state.gc_protection_generation = next_gc_generation;
        self.state.dirty.bulk_reset = true;
        self.state.dirty.registers = true;
        self.state.dirty.session_recovery_touched = true;
        self.state.dirty.session_index = self.state.session_index.keys().copied().collect();

        // §12.4 REOPEN RULE (audit #6): writes FREEZE until every
        // unrevoked roster device confirms its own head cell. The
        // reseeding device presented the whole state, so its own cell is
        // taken as confirmed; every OTHER unrevoked device must confirm
        // (or be overridden by the recovery authority). A sole-device
        // account (the reseeder is the only member) reopens immediately.
        let reseeder_pseudonym = roster.devices.get(&req.signer_pubkey).copied();
        let unconfirmed: std::collections::BTreeSet<[u8; 16]> = roster
            .devices
            .values()
            .copied()
            .filter(|p| Some(*p) != reseeder_pseudonym)
            .collect();
        self.state.reseed_unconfirmed = if unconfirmed.is_empty() {
            None
        } else {
            Some(unconfirmed)
        };
        self.state.session_reseed_unacked = self
            .state
            .session_index
            .values()
            .filter(|row| row.state == 0)
            .map(|row| row.session_ref)
            .collect();
        self.state.dirty.session_reseed_touched = true;

        self.roster = Some(roster);
        Ok(GatewayOk::Reseeded {
            account_generation: self.state.account_generation,
            heads: heads_count,
        })
    }

    /// RESEED_CONFIRM (§12.4 REOPEN RULE): a roster device asserts its
    /// AUTHORITATIVE head cell after a reseed. Because a device is the
    /// sole authority for its own head cell (heads move only via their
    /// device), this OVERWRITES the reseed-provisional cell with the
    /// device's true head — so a reseeder that fabricated another
    /// device's head cannot make it stick; the real device corrects it
    /// on confirmation. When the last device confirms, writes reopen.
    /// Op body = the confirming device's CommitRef (53 bytes:
    /// object_id[16] || commit_hash[32] || key_epoch u32 || encoding u8).
    fn reseed_confirm(
        &mut self,
        req: &SignedReq,
        op_body: &[u8],
    ) -> Result<GatewayOk, GatewayError> {
        let roster = self
            .roster
            .as_ref()
            .ok_or(GatewayError::Precondition("no account"))?;
        verify_req(req, op_body, roster, self.state.account_generation)
            .map_err(GatewayError::Req)?;
        let pseudonym = *roster
            .devices
            .get(&req.signer_pubkey)
            .ok_or(GatewayError::Req(ReqError::UnauthorizedSigner))?;
        if op_body.len() != 53 {
            return Err(GatewayError::Malformed);
        }
        let cell: HeadRef = (
            op_body[0..16].try_into().unwrap(),
            op_body[16..48].try_into().unwrap(),
            u32::from_le_bytes(op_body[48..52].try_into().unwrap()),
            op_body[52],
        );
        // The device owns its cell — set it to the confirmed value.
        self.state.heads.insert(pseudonym, cell);
        self.mark_head(pseudonym);
        let reopened = match self.state.reseed_unconfirmed.as_mut() {
            Some(set) => {
                set.remove(&pseudonym);
                if set.is_empty() {
                    self.state.reseed_unconfirmed = None;
                    true
                } else {
                    false
                }
            }
            None => true, // already open — a redundant confirm is harmless
        };
        self.state.dirty.reseed_unconfirmed_touched = true;
        self.bump_gc_protection_generation()?;
        Ok(GatewayOk::ReseedConfirmed {
            writes_open: reopened
                && !self.state.reseed_inventory_pending
                && self.state.session_reseed_unacked.is_empty(),
        })
    }

    /// RESEED_OVERRIDE (§12.4 REOPEN RULE): the RECOVERY AUTHORITY signs
    /// off the lost/unreachable devices so a sole-survivor account is
    /// not dead-ended forever. Op body = count u32 || pseudonyms[16*n].
    /// Signed by the recovery-authority key (the one the chain names),
    /// NOT a device key — the same authority that can author
    /// RECOVERY_RESET. Named devices are cleared from the unconfirmed
    /// set; when empty, writes reopen.
    fn reseed_override(
        &mut self,
        req: &SignedReq,
        op_body: &[u8],
    ) -> Result<GatewayOk, GatewayError> {
        let roster = self
            .roster
            .as_ref()
            .ok_or(GatewayError::Precondition("no account"))?;
        // Recovery-authority signature (not device membership): the
        // envelope must verify under the chain-named recovery authority.
        crate::signed_req::verify_req_by_key(
            req,
            op_body,
            &roster.recovery_authority,
            self.state.account_generation,
        )
        .map_err(GatewayError::Req)?;
        let count = u32::from_le_bytes(
            op_body
                .get(0..4)
                .ok_or(GatewayError::Malformed)?
                .try_into()
                .unwrap(),
        ) as usize;
        if op_body.len() != 4 + count * 16 {
            return Err(GatewayError::Malformed);
        }
        let reopened = match self.state.reseed_unconfirmed.as_mut() {
            Some(set) => {
                for i in 0..count {
                    let at = 4 + i * 16;
                    let p: [u8; 16] = op_body[at..at + 16].try_into().unwrap();
                    set.remove(&p);
                }
                if set.is_empty() {
                    self.state.reseed_unconfirmed = None;
                    true
                } else {
                    false
                }
            }
            None => true,
        };
        self.state.dirty.reseed_unconfirmed_touched = true;
        self.bump_gc_protection_generation()?;
        Ok(GatewayOk::ReseedConfirmed {
            writes_open: reopened
                && !self.state.reseed_inventory_pending
                && self.state.session_reseed_unacked.is_empty(),
        })
    }

    fn expire_reservations(&mut self, now_do_ms: u64) -> Result<(), GatewayError> {
        let mut freed = 0u64;
        let mut released = Vec::new();
        let mut expired_keys = Vec::new();
        let mut cleanup_queued = false;
        // Collect the open reservations past their deadline first so the
        // refund accounting below can read the object table without holding a
        // mutable borrow of the reservation map.
        let expiring: Vec<([u8; 16], u32)> = self
            .state
            .reservations
            .iter()
            .filter(|(_, reservation)| {
                reservation.state == 0 && reservation.expires_do_ms <= now_do_ms
            })
            .map(|(key, _)| *key)
            .collect();
        for key in expiring {
            // A lapsed reservation refunds only the share of its charge that
            // never became Live. The reserve charged the whole reservation
            // upfront, and that charge is the permanent charge for any object
            // that finalized Live under it, so bytes still backing a Live
            // object must stay counted until that object is actually deleted.
            // Refunding them here would leave Live storage un-counted and let
            // a later delete subtract the same bytes a second time.
            //
            // UploadPending is the third lifecycle partition beside Q's Live
            // and D's Quarantined rows. Its R2 PUT may already have landed even
            // though finalize did not, so expiry must move the exact immutable
            // claim into the existing delete queue in the same transaction as
            // the refund. Only unpinned UploadPending rows whose binding names
            // this reservation are admitted; Live, Quarantined, pinned, and
            // unrelated rows remain untouched.
            let reservation = self
                .state
                .reservations
                .get(&key)
                .cloned()
                .ok_or(GatewayError::CorruptState)?;
            let mut live_bytes = 0u64;
            let mut pending_cleanup = Vec::new();
            for id in &reservation.upload_ids {
                let Some(row) = self.state.objects.get(id) else {
                    continue;
                };
                if matches!(row.state, ObjectState::Live) {
                    live_bytes = live_bytes.saturating_add(row.bytes);
                    continue;
                }
                if expired_reservation_delete_entry(
                    self.state.account_generation,
                    &reservation,
                    *id,
                    row,
                    self.state.upload_bindings.get(id),
                )?
                .is_some()
                {
                    pending_cleanup.push((*id, row.clone()));
                }
            }
            for (object_id, row) in pending_cleanup {
                let entry = expired_reservation_delete_entry(
                    self.state.account_generation,
                    &reservation,
                    object_id,
                    &row,
                    self.state.upload_bindings.get(&object_id),
                )?
                .ok_or(GatewayError::CorruptState)?;
                self.state
                    .objects
                    .get_mut(&object_id)
                    .ok_or(GatewayError::CorruptState)?
                    .state = ObjectState::DeletePending;
                self.state.pending_r2_delete.insert(object_id, entry);
                self.mark_object(object_id);
                self.mark_delete_queue(object_id);
                cleanup_queued = true;
            }
            let reservation = self
                .state
                .reservations
                .get_mut(&key)
                .ok_or(GatewayError::CorruptState)?;
            reservation.state = 3;
            freed = freed.saturating_add(expired_reservation_refund(reservation.bytes, live_bytes));
            released.extend(reservation.pins.iter().copied());
            expired_keys.push(key);
        }
        self.state.used_bytes = self.state.used_bytes.saturating_sub(freed);
        for pin in &released {
            if let Some(row) = self.state.objects.get_mut(pin) {
                row.pin_count = row.pin_count.saturating_sub(1);
            }
        }
        for key in expired_keys {
            self.mark_reservation(key, false);
        }
        for id in &released {
            self.state.dirty.pins.insert(*id);
            self.mark_object(*id);
        }
        if !released.is_empty() {
            self.bump_pin_protection_generation()?;
        }
        if freed != 0 || !released.is_empty() || cleanup_queued {
            self.mark_registers();
        }
        Ok(())
    }

    // --- Retention registry helpers (spec §2, §3, §4, §5) ---

    /// The current head rank for a device: the rank of its head entry, or
    /// None if the device has no registered generations (spec §2.1).
    fn head_rank(&self, device: [u8; 16]) -> Option<u64> {
        self.state
            .generation_registry
            .iter()
            .filter(|((dev, _), _)| *dev == device)
            .map(|((_, rank), _)| *rank)
            .max()
    }

    /// Whether an entry rank is in the retention window (spec §2.1):
    /// `rank >= head_rank.saturating_sub(N)`. The head rank entry is
    /// never demoted (the invariant holds because head_rank - 0 <= N
    /// for any N >= 0, and saturating_sub clamps at 0).
    fn in_window(&self, device: [u8; 16], rank: u64, n: u8) -> bool {
        let head_rank = self.head_rank(device).unwrap_or(0);
        rank >= head_rank.saturating_sub(u64::from(n))
    }

    /// Whether an entry is entry-pinned: an active restore_pin contains
    /// its manifest_id (spec §10.4).
    fn entry_pinned(&self, manifest_id: [u8; 16]) -> bool {
        self.state
            .restore_pins
            .values()
            .any(|pin| pin.object_ids.contains(&manifest_id))
    }

    /// Collect every closure member protected from generic GC by the registry:
    /// closures of ActiveRetained, RetirementEligible, and Quarantined entries
    /// (spec §4.2). DeletePending members are owned by their delete_attribution
    /// and are not protective here.
    fn registry_protected_ids(&self) -> BTreeSet<[u8; 16]> {
        let mut ids = BTreeSet::new();
        for entry in self.state.generation_registry.values() {
            if state::registry_state_protects_generic_gc(entry.state) {
                ids.extend(entry.closure.iter().copied());
            }
        }
        ids
    }

    /// Account-wide root exclusivity check (spec §3.4): no other
    /// non-RetiredMetadata entry in any device's registry roots the
    /// manifest_id, and it is no device's current head. The candidate
    /// (device, rank) itself is excluded from the search.
    fn root_is_exclusive(
        &self,
        candidate_device: [u8; 16],
        candidate_rank: u64,
        manifest_id: [u8; 16],
    ) -> bool {
        // Not any device's current head.
        let is_head = self
            .state
            .heads
            .values()
            .any(|head_ref| head_ref.0 == manifest_id);
        if is_head {
            return false;
        }
        // No other non-RetiredMetadata entry roots it.
        let shared = self
            .state
            .generation_registry
            .iter()
            .any(|((dev, rank), entry)| {
                !((*dev == candidate_device && *rank == candidate_rank)
                    || entry.state == EntryState::RetiredMetadata)
                    && entry.manifest_id == manifest_id
            });
        !shared
    }

    /// Demote out-of-window unpinned entries to RetirementEligible (spec
    /// §5.2). Called at publication and at pin release. Returns the devices
    /// whose entries changed (for generation bumps).
    fn demote_out_of_window(&mut self, device: [u8; 16], n: u8) -> Vec<([u8; 16], u64)> {
        let mut changed = Vec::new();
        let head_rank = self.head_rank(device).unwrap_or(0);
        let ranks: Vec<u64> = self
            .state
            .generation_registry
            .iter()
            .filter(|((dev, rank), entry)| {
                *dev == device
                    && restore_pin_demotes(
                        *rank,
                        head_rank,
                        n,
                        entry.state,
                        self.entry_pinned(entry.manifest_id),
                    )
            })
            .map(|((_, rank), _)| *rank)
            .collect();
        for rank in ranks {
            if let Some(entry) = self.state.generation_registry.get_mut(&(device, rank)) {
                entry.state = EntryState::RetirementEligible;
                changed.push((device, rank));
                self.mark_generation_registry(device, rank);
            }
        }
        changed
    }

    /// Move one device head and finalize its publication atomically.
    /// Every uploaded member must already be Live and every reuse pin
    /// must still be held, so a publication cannot land around GC.
    fn head_cas(
        &mut self,
        req: &SignedReq,
        op_body: &[u8],
        now_do_ms: u64,
    ) -> Result<GatewayOk, GatewayError> {
        let roster = self
            .roster
            .as_ref()
            .ok_or(GatewayError::Precondition("no account"))?;
        let request = verify_head_cas_request(req, op_body, roster, self.state.account_generation)?;
        let reservation = self
            .state
            .reservations
            .get(&(request.pub_id, request.attempt));
        let mut closure = BTreeSet::new();
        if let Some(reservation) = reservation {
            closure.extend(reservation.pins.iter().copied());
            closure.extend(reservation.upload_ids.iter().copied());
        }
        let publication_members_registered = reservation.is_some_and(|reservation| {
            reservation
                .upload_ids
                .iter()
                .all(|id| self.state.upload_bindings.contains_key(id))
        });
        let publication_member_bindings_match = reservation.is_some_and(|reservation| {
            reservation.upload_ids.iter().all(|id| {
                self.state.upload_bindings.get(id).is_some_and(|binding| {
                    binding.pub_id == Some(request.pub_id) && binding.attempt == request.attempt
                })
            })
        });
        let publication_members_live = reservation.is_some_and(|reservation| {
            reservation.upload_ids.iter().all(|id| {
                matches!(
                    self.state.objects.get(id),
                    Some(ObjectRow {
                        state: ObjectState::Live,
                        ..
                    })
                )
            })
        });
        let reuse_pins_held = reservation.is_some_and(|reservation| {
            reservation.pins.iter().all(|id| {
                matches!(
                    self.state.objects.get(id),
                    Some(ObjectRow {
                        pin_count,
                        state: ObjectState::Live,
                        ..
                    }) if *pin_count > 0
                )
            })
        });
        let new_head_id = request.new_ref.0;
        let input = HeadCasFenceInput {
            reservation: reservation.map(|reservation| PutReservationFence {
                bytes: reservation.bytes,
                state: reservation.state,
                expires_do_ms: reservation.expires_do_ms,
            }),
            new_head_is_upload: reservation
                .is_some_and(|reservation| reservation.upload_ids.contains(&new_head_id)),
            publication_members_registered,
            publication_member_bindings_match,
            publication_members_live,
            reuse_pins_held,
            current_head: self.state.heads.get(&request.pseudonym).copied(),
            pin_generation: self.state.pin_generation,
            gc_protection_generation: self.state.gc_protection_generation,
            pin_count: reservation.map_or(0, |reservation| reservation.pins.len() as u64),
            closure_count: closure.len() as u64,
            migration_pending: self
                .state
                .migration_pending_devices
                .contains(&request.pseudonym),
            new_head_object_type: self
                .state
                .objects
                .get(&new_head_id)
                .map(|row| row.object_type),
            closure_members_present: closure
                .iter()
                .filter(|id| **id != new_head_id)
                .all(|id| self.state.objects.contains_key(id)),
            closure_members_collectible: closure.iter().filter(|id| **id != new_head_id).all(
                |id| {
                    self.state
                        .objects
                        .get(id)
                        .is_some_and(|row| is_closure_member_type(row.object_type))
                },
            ),
            rank_hi: self.state.rank_hi.get(&request.pseudonym).copied(),
            registry_entry_count: self
                .state
                .generation_registry
                .keys()
                .filter(|(device, _)| *device == request.pseudonym)
                .count() as u64,
            last_retire_executed_at_ms: self
                .state
                .last_retire_executed_at_ms
                .get(&request.pseudonym)
                .copied(),
            retention_registry_generation: self
                .state
                .retention_registry_generation
                .get(&request.pseudonym)
                .copied()
                .unwrap_or(0),
            retention_n: self.state.retention_n,
        };
        let transition = verify_head_cas_fences(&input, &request, now_do_ms)?;
        let parent_manifest = input.current_head.map(|head| head.0).unwrap_or([0; 16]);
        let closure_bytes = closure.iter().fold(0u64, |total, id| {
            total.saturating_add(self.state.objects.get(id).map_or(0, |row| row.bytes))
        });

        self.state.heads.insert(request.pseudonym, request.new_ref);
        self.state
            .head_closures
            .insert(request.pseudonym, closure.clone());
        self.state.closure_incomplete.remove(&request.pseudonym);
        self.mark_head(request.pseudonym);
        let reservation = self
            .state
            .reservations
            .get_mut(&(request.pub_id, request.attempt))
            .ok_or(GatewayError::Precondition("no reservation for publication"))?;
        reservation.state = 1;
        let pins = reservation.pins.clone();
        reservation.pins.clear();
        reservation.upload_ids.clear();
        for pin in &pins {
            let row = self
                .state
                .objects
                .get_mut(pin)
                .ok_or(GatewayError::Precondition("publication reuse pin was lost"))?;
            row.pin_count = row
                .pin_count
                .checked_sub(1)
                .ok_or(GatewayError::Precondition("publication reuse pin was lost"))?;
        }
        self.state.pin_generation = transition.next_pin_generation;
        self.state.gc_protection_generation = transition.next_gc_protection_generation;
        self.mark_reservation((request.pub_id, request.attempt), true);
        for id in &pins {
            self.mark_object(*id);
        }

        self.state.generation_registry.insert(
            (request.pseudonym, transition.new_rank),
            GenerationEntry {
                device: request.pseudonym,
                rank: transition.new_rank,
                manifest_id: new_head_id,
                parent_manifest,
                closure,
                closure_bytes,
                state: EntryState::ActiveRetained,
                registered_at_ms: now_do_ms,
                quarantined_at_ms: None,
                q_plan_digest: None,
                delete_completion: None,
            },
        );
        self.state
            .rank_hi
            .insert(request.pseudonym, transition.new_rank);
        self.mark_generation_registry(request.pseudonym, transition.new_rank);
        self.mark_rank_hi(request.pseudonym);

        let demoted = self.demote_out_of_window(request.pseudonym, self.state.retention_n);
        self.state.retention_registry_generation.insert(
            request.pseudonym,
            transition.next_retention_registry_generation,
        );
        for (device, rank) in &demoted {
            let _ = (device, rank);
        }
        self.mark_registers();
        Ok(GatewayOk::HeadCasOk)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::sign_record;
    use crate::signed_req::sign_req;
    use ed25519_dalek::SigningKey;

    pub(super) fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    pub(super) fn genesis_record(device: &SigningKey) -> ControlRecord {
        sign_record(
            [0; 32],
            0,
            device,
            RecordBody::Genesis {
                account_id: [0xAA; 16],
                keyset_id: [0xBB; 16],
                device_pseudonym: [0x01; 16],
                recovery_authority_pubkey: key(9).verifying_key().to_bytes(),
                bmk_commitment: [0; 32],
                wrapper_locator: [0xCC; 32],
                ts: 1,
            },
        )
    }

    pub(super) fn wire_body(req: &SignedReq, op_body: &[u8]) -> Vec<u8> {
        let req_wire = crate::signed_req::req_to_bytes(req);
        let mut b = (req_wire.len() as u32).to_le_bytes().to_vec();
        b.extend_from_slice(&req_wire);
        b.extend_from_slice(op_body);
        b
    }

    pub(super) fn signed(
        device: &SigningKey,
        op: Operation,
        resource: [u8; 32],
        op_body: &[u8],
        head: [u8; 32],
        nonce_seed: u8,
    ) -> Vec<u8> {
        // In-window for tests running at now <= 100_000; suites that
        // advance the clock further use signed_at with their real now.
        signed_at(device, op, resource, op_body, head, nonce_seed, 0)
    }

    /// Like `signed`, but stamps a fresh in-window expiry relative to the
    /// caller's simulated clock (the gateway enforces a server-side
    /// ceiling on the declared window, so far-future expiries refuse).
    #[allow(clippy::too_many_arguments)]
    pub(super) fn signed_at(
        device: &SigningKey,
        op: Operation,
        resource: [u8; 32],
        op_body: &[u8],
        head: [u8; 32],
        nonce_seed: u8,
        now: u64,
    ) -> Vec<u8> {
        let req = sign_req(
            device,
            [0xAA; 16],
            op,
            resource,
            op_body,
            [nonce_seed; 16],
            [nonce_seed; 24],
            now + 120_000,
            head,
            0,
        );
        wire_body(&req, op_body)
    }

    pub(super) fn fresh_with_genesis() -> (Gateway, SigningKey, [u8; 32]) {
        let d = key(1);
        let g = genesis_record(&d);
        let g_wire = crate::control::record_to_bytes(&g);
        let state = GatewayState::from_hydration(GatewayHydration {
            quota_bytes: 1 << 30,
            ..Default::default()
        });
        let mut gw = Gateway::load(state).unwrap();
        let body = signed(&d, Operation::GenesisCreate, [0; 32], &g_wire, [0; 32], 1);
        let GatewayOk::GenesisCreated { head } = gw.process(&body, 100).unwrap() else {
            panic!("genesis must create");
        };
        (gw, d, head)
    }

    /// The plaintext chain-read path reports the quarantine count as a response
    /// header via `Hydration::quarantine_count`, which must stay in lockstep
    /// with the full `Gateway::active_quarantines` view it replaced. Build a
    /// lifecycle mix and assert the cheap count equals the gateway view's
    /// length (and is non-zero, so a filter that matched nothing would fail).
    #[test]
    fn quarantine_count_matches_active_quarantines() {
        fn row(state: ObjectState, object_type: u8, seed: u8) -> ObjectRow {
            ObjectRow {
                bytes: seed as u64 * 10,
                pin_count: 0,
                object_type,
                upload_seq: 0,
                wire_b3: [seed; 32],
                state,
            }
        }
        // Two Quarantined + one DeletePending are held back; Live and
        // UploadPending must not be counted.
        let mut objects = std::collections::BTreeMap::new();
        objects.insert(
            [1; 16],
            row(
                ObjectState::Quarantined {
                    plan_digest: [7; 32],
                    quarantined_at_ms: 100,
                },
                1,
                1,
            ),
        );
        objects.insert(
            [2; 16],
            row(
                ObjectState::Quarantined {
                    plan_digest: [8; 32],
                    quarantined_at_ms: 200,
                },
                2,
                2,
            ),
        );
        objects.insert([3; 16], row(ObjectState::DeletePending, 3, 3));
        objects.insert([4; 16], row(ObjectState::Live, 1, 4));
        objects.insert([5; 16], row(ObjectState::UploadPending, 1, 5));

        // Gateway::load requires a matching pending R2 delete entry for every
        // DeletePending object and none for the others.
        let mut pending_r2_delete = std::collections::BTreeMap::new();
        pending_r2_delete.insert(
            [3; 16],
            DeleteQueueEntry {
                account_generation: 0,
                delete_token: [9; 16],
                object_type: 3,
                bytes: 30,
                wire_b3: [3; 32],
            },
        );

        let hydration = GatewayHydration {
            objects,
            pending_r2_delete,
            ..Default::default()
        };
        assert_eq!(hydration.quarantine_count(), 3);

        let gateway = Gateway::load(GatewayState::from_hydration(hydration.clone())).unwrap();
        assert_eq!(
            gateway.active_quarantines().len(),
            hydration.quarantine_count()
        );
    }

    /// The server bounds a request's declared freshness window: an
    /// envelope naming a far-future expiry must refuse BEFORE any nonce
    /// is inserted (else a captured proof stays replayable — and its
    /// nonce durably pinned — for an attacker-chosen window).
    #[test]
    fn envelope_expiry_window_is_server_capped() {
        let (mut gw, d, head) = fresh_with_genesis();
        let lease_id = [0x4C; 16];
        let req = sign_req(
            &d,
            [0xAA; 16],
            Operation::LeaseAcquire,
            [0; 32],
            &lease_id,
            [0x51; 16],
            [0x51; 24],
            200 + MAX_ENVELOPE_WINDOW_MS + 1,
            head,
            0,
        );
        let body = wire_body(&req, &lease_id);
        assert_eq!(
            gw.process(&body, 200),
            Err(GatewayError::Precondition(
                "envelope expiry exceeds the freshness window"
            ))
        );
        assert!(
            !gw.state.nonces.contains_key(&[0x51; 24]),
            "refused envelope must not pin its nonce"
        );
        // The exact ceiling is legal.
        let req = sign_req(
            &d,
            [0xAA; 16],
            Operation::LeaseAcquire,
            [0; 32],
            &lease_id,
            [0x52; 16],
            [0x52; 24],
            200 + MAX_ENVELOPE_WINDOW_MS,
            head,
            0,
        );
        let body = wire_body(&req, &lease_id);
        assert!(
            gw.process(&body, 200).is_ok(),
            "ceiling-exact window is legal"
        );
    }

    /// §2A.5a: with enforcement ON, genesis requires an attestation
    /// whose genesis_hash binds THIS record; without it (or with a
    /// mismatched hash) genesis is refused, closing the squat.
    #[test]
    fn genesis_attestation_binding_enforced() {
        let d = key(1);
        let g = genesis_record(&d);
        let g_wire = crate::control::record_to_bytes(&g);
        let record_hash = crate::control::record_hash(&g);
        let body = signed(&d, Operation::GenesisCreate, [0; 32], &g_wire, [0; 32], 1);

        // Enforcement ON, NO attestation → refused.
        let state = GatewayState::from_hydration(GatewayHydration {
            quota_bytes: 1 << 30,
            ..Default::default()
        });
        let mut gw = Gateway::load(state)
            .unwrap()
            .with_bootstrap(BootstrapAuthz {
                enforce: true,
                verified_genesis_hash: None,
            });
        assert!(matches!(
            gw.process(&body, 100),
            Err(GatewayError::Precondition(
                "genesis requires an engram-enable attestation"
            ))
        ));

        // Enforcement ON, WRONG hash → refused.
        let state = GatewayState::from_hydration(GatewayHydration {
            quota_bytes: 1 << 30,
            ..Default::default()
        });
        let mut gw = Gateway::load(state)
            .unwrap()
            .with_bootstrap(BootstrapAuthz {
                enforce: true,
                verified_genesis_hash: Some([0x77; 32]),
            });
        assert!(matches!(
            gw.process(&body, 100),
            Err(GatewayError::Precondition(
                "attestation genesis_hash does not bind this genesis"
            ))
        ));

        // Enforcement ON, CORRECT hash → created.
        let state = GatewayState::from_hydration(GatewayHydration {
            quota_bytes: 1 << 30,
            ..Default::default()
        });
        let mut gw = Gateway::load(state)
            .unwrap()
            .with_bootstrap(BootstrapAuthz {
                enforce: true,
                verified_genesis_hash: Some(record_hash),
            });
        assert!(matches!(
            gw.process(&body, 100),
            Ok(GatewayOk::GenesisCreated { .. })
        ));

        // Enforcement OFF (pre-prod posture) → created without attestation.
        let state = GatewayState::from_hydration(GatewayHydration {
            quota_bytes: 1 << 30,
            ..Default::default()
        });
        let mut gw = Gateway::load(state).unwrap();
        assert!(matches!(
            gw.process(&body, 100),
            Ok(GatewayOk::GenesisCreated { .. })
        ));
    }

    /// Reserve op body: pub_id, attempt, intent, bytes, pins.
    pub(super) fn reserve_body(
        pub_id: u8,
        attempt: u32,
        intent: u8,
        bytes: u64,
        pins: &[[u8; 16]],
    ) -> Vec<u8> {
        reserve_body_with_uploads(pub_id, attempt, intent, bytes, pins, &[])
    }

    pub(super) fn reserve_body_with_uploads(
        pub_id: u8,
        attempt: u32,
        intent: u8,
        bytes: u64,
        pins: &[[u8; 16]],
        uploads: &[[u8; 16]],
    ) -> Vec<u8> {
        let mut op = Vec::new();
        op.extend_from_slice(&[pub_id; 16]);
        op.extend_from_slice(&attempt.to_le_bytes());
        op.extend_from_slice(&[intent; 32]);
        op.extend_from_slice(&bytes.to_le_bytes());
        op.extend_from_slice(&(pins.len() as u32).to_le_bytes());
        for p in pins {
            op.extend_from_slice(p);
        }
        op.extend_from_slice(&(uploads.len() as u32).to_le_bytes());
        for u in uploads {
            op.extend_from_slice(u);
        }
        op
    }

    /// Head-CAS op body for the publication (pub_id, attempt).
    pub(super) fn cas_body(
        pseudonym: [u8; 16],
        pub_id: u8,
        attempt: u32,
        expected: Option<u8>,
        new: u8,
    ) -> Vec<u8> {
        let mut op = Vec::new();
        op.extend_from_slice(&pseudonym);
        op.extend_from_slice(&[pub_id; 16]);
        op.extend_from_slice(&attempt.to_le_bytes());
        match expected {
            None => op.push(0),
            Some(fill) => {
                op.push(1);
                op.extend_from_slice(&[fill; 16]);
                op.extend_from_slice(&[fill; 32]);
                op.extend_from_slice(&0u32.to_le_bytes());
                op.push(1);
            }
        }
        op.extend_from_slice(&[new; 16]);
        op.extend_from_slice(&[new; 32]);
        op.extend_from_slice(&0u32.to_le_bytes());
        op.push(1);
        op
    }

    /// Reserve (pub_id, attempt 0, no pins) then return the CAS body.
    pub(super) fn reserve_then_cas(
        gw: &mut Gateway,
        d: &SigningKey,
        control_head: [u8; 32],
        pub_id: u8,
        nonce: u8,
    ) {
        let object_id = [0xE1; 16];
        let op = reserve_body_with_uploads(pub_id, 0, pub_id, 1000, &[], &[object_id]);
        let body = signed(
            d,
            Operation::ObjectReserve,
            [0; 32],
            &op,
            control_head,
            nonce,
        );
        assert_eq!(gw.process(&body, 100).unwrap(), GatewayOk::Reserved);
        let binding = UploadBinding {
            pub_id: Some([pub_id; 16]),
            attempt: 0,
            object_type: ObjectType::Manifest as u8,
            bytes: 1000,
            wire_b3: [pub_id; 32],
        };
        gw.put_claim(0, object_id, binding.clone(), 100).unwrap();
        gw.put_finalize(0, object_id, &binding, 100).unwrap();
    }

    #[test]
    fn device_auth_mints_clamped_worker_token_and_persists_receipt() {
        let (mut gateway, device, head) = fresh_with_genesis();
        let mut op_body = vec![13];
        op_body.extend_from_slice(b"engram-worker");
        op_body.extend_from_slice(&1u32.to_le_bytes());
        let request = signed(&device, Operation::DeviceAuth, [0; 32], &op_body, head, 41);
        let seed = [0x77; 32];
        let GatewayOk::TokenMinted { token } = gateway
            .process_with_seed(&request, 1_000, Some(seed))
            .unwrap()
        else {
            panic!("device auth must mint a token");
        };
        let signing = SigningKey::from_bytes(&seed);
        let jwks = vec![crate::jwt::JwksKey {
            kid: format!(
                "ewt-{}",
                blake3::hash(&signing.verifying_key().to_bytes()).as_bytes()[..4]
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect::<String>()
            ),
            key: signing.verifying_key(),
        }];
        let claims = crate::worker_token::verify(&jwks, &token, 1_001).unwrap();
        assert_eq!(claims.iss, "engram-worker");
        assert_eq!(claims.aud, "cortexkit-engram-worker");
        assert_eq!(claims.sub, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        assert_eq!(claims.device_pseudonym, [1; 16]);
        assert_eq!(claims.exp_ms - claims.iat_ms, 60_000);
        assert_eq!(gateway.snapshot().issued_tokens.len(), 1);
        assert!(gateway.prepared_drain().dirty.registers);
    }

    #[test]
    fn device_auth_refuses_unsupported_audience_suffix() {
        let (mut gateway, device, head) = fresh_with_genesis();
        let mut op_body = vec![5];
        op_body.extend_from_slice(b"other");
        op_body.extend_from_slice(&60u32.to_le_bytes());
        let request = signed(&device, Operation::DeviceAuth, [0; 32], &op_body, head, 42);
        assert_eq!(
            gateway.process_with_seed(&request, 1_000, Some([0x77; 32])),
            Err(GatewayError::Precondition(
                "unsupported worker token audience"
            ))
        );
    }

    #[test]
    fn device_auth_fails_closed_without_worker_seed() {
        let (mut gateway, device, head) = fresh_with_genesis();
        let mut op_body = vec![13];
        op_body.extend_from_slice(b"engram-worker");
        op_body.extend_from_slice(&60u32.to_le_bytes());
        let request = signed(&device, Operation::DeviceAuth, [0; 32], &op_body, head, 42);
        assert_eq!(
            gateway.process_with_seed(&request, 1_000, None),
            Err(GatewayError::Precondition("token minting unavailable"))
        );
    }

    #[test]
    fn genesis_then_reload_then_head_cas() {
        let (gw, d, control_head) = fresh_with_genesis();

        // Reload from the persisted state (the DO restart path): the
        // chain re-verifies.
        let mut gw = Gateway::load(gw.state).unwrap();

        // Reserve, then head CAS: absent → some ref, finalizing.
        reserve_then_cas(&mut gw, &d, control_head, 0x30, 2);
        let op = cas_body([0x01; 16], 0x30, 0, None, 0xE1);
        let body = signed(
            &d,
            Operation::ManifestHeadCas,
            [0; 32],
            &op,
            control_head,
            3,
        );
        assert_eq!(gw.process(&body, 100).unwrap(), GatewayOk::HeadCasOk);
        assert_eq!(
            gw.state.reservations[&([0x30; 16], 0)].state,
            1,
            "finalized"
        );
        assert!(gw.state.reservations[&([0x30; 16], 0)].pins.is_empty());
        assert!(gw.state.reservations[&([0x30; 16], 0)]
            .upload_ids
            .is_empty());
        assert!(gw
            .state
            .dirty
            .reservation_children
            .contains(&([0x30; 16], 0)));

        // Same CAS again (absent-expected) fails twice over: the cell
        // moved AND the reservation is no longer admissible.
        let object_id = [0xE2; 16];
        let op = reserve_body_with_uploads(0x31, 0, 0x31, 1000, &[], &[object_id]);
        let body = signed(&d, Operation::ObjectReserve, [0; 32], &op, control_head, 4);
        assert_eq!(gw.process(&body, 100).unwrap(), GatewayOk::Reserved);
        let binding = UploadBinding {
            pub_id: Some([0x31; 16]),
            attempt: 0,
            object_type: ObjectType::Manifest as u8,
            bytes: 1000,
            wire_b3: [2; 32],
        };
        gw.put_claim(0, object_id, binding.clone(), 100).unwrap();
        gw.put_finalize(0, object_id, &binding, 100).unwrap();
        let op = cas_body([0x01; 16], 0x31, 0, None, 0xE2);
        let body = signed(
            &d,
            Operation::ManifestHeadCas,
            [0; 32],
            &op,
            control_head,
            5,
        );
        assert_eq!(
            gw.process(&body, 100),
            Err(GatewayError::Precondition("head CAS mismatch"))
        );
    }

    /// §2b: a publication PUT is authorized ONLY while an OPEN
    /// reservation names its object-id — before reserve: no; while
    /// reserved: yes; after finalize/expiry: no.
    #[test]
    fn upload_authorization_follows_reservation_lifecycle() {
        let (mut gw, d, control_head) = fresh_with_genesis();
        let oid = [0xD7; 16];
        assert!(
            !gw.is_upload_authorized(&oid),
            "unreserved id must be unauthorized"
        );

        let op = reserve_body_with_uploads(0x21, 0, 0x21, 1000, &[], &[oid]);
        let body = signed(&d, Operation::ObjectReserve, [0; 32], &op, control_head, 95);
        assert_eq!(gw.process(&body, 100).unwrap(), GatewayOk::Reserved);
        assert!(gw.is_upload_authorized(&oid), "open reservation authorizes");
        assert!(
            !gw.is_upload_authorized(&[0xD8; 16]),
            "unnamed id stays unauthorized"
        );

        // Finalize via head CAS → the reservation closes → unauthorized.
        let binding = UploadBinding {
            pub_id: Some([0x21; 16]),
            attempt: 0,
            object_type: ObjectType::Manifest as u8,
            bytes: 1000,
            wire_b3: [1; 32],
        };
        gw.put_claim(0, oid, binding.clone(), 100).unwrap();
        gw.put_finalize(0, oid, &binding, 100).unwrap();
        let op = cas_body([0x01; 16], 0x21, 0, None, 0xD7);
        let body = signed(
            &d,
            Operation::ManifestHeadCas,
            [0; 32],
            &op,
            control_head,
            96,
        );
        assert_eq!(gw.process(&body, 100).unwrap(), GatewayOk::HeadCasOk);
        assert!(
            !gw.is_upload_authorized(&oid),
            "finalized reservation no longer authorizes"
        );
        assert_eq!(
            gw.put_claim(0, oid, binding, 100).unwrap(),
            PutClaimOk::AlreadyLive,
            "same-binding PUT retry must survive a lost finalize response"
        );
    }

    /// The publication byte gate in put_claim_with_session must sum only the
    /// bindings keyed by THIS reservation's authorized ids (res.upload_ids),
    /// not every binding in the account. This differential test pins both
    /// halves of that claim:
    ///   * equivalence -- with only realistic state present, summing over
    ///     upload_ids ∩ upload_bindings equals the old full-map scan; and
    ///   * boundedness -- a stray binding that merely MATCHES the
    ///     (pub_id, attempt) predicate but is keyed by an id OUTSIDE
    ///     upload_ids is ignored by the gate (the old full scan would have
    ///     counted it), so unrelated account state cannot inflate the budget.
    #[test]
    fn put_claim_shared_fence_refuses_object_outside_reservation_upload_set() {
        let binding = UploadBinding {
            pub_id: Some([0x41; 16]),
            attempt: 7,
            object_type: ObjectType::Chunk as u8,
            bytes: 12,
            wire_b3: [0x51; 32],
        };
        let input = PutClaimFenceInput {
            account_exists: true,
            account_generation: 3,
            quota_bytes: 1_000,
            used_bytes: 12,
            purging: false,
            reseed_inventory_pending: false,
            reseed_unconfirmed: false,
            retired: false,
            object: None,
            existing_binding: None,
            reservation: Some(PutReservationFence {
                bytes: 100,
                state: 0,
                expires_do_ms: 1_000,
            }),
            reservation_authorizes_object: false,
            reservation_claimed_bytes: 0,
            session_state: None,
            session_claim_seq_hi: None,
            existing_session_tail: None,
            session_protection_generation: 0,
        };

        assert_eq!(
            verify_put_claim_fences(&input, 3, &binding, 100, None, None),
            Err(GatewayError::Precondition(
                "upload is not reservation-authorized"
            ))
        );
    }

    #[test]
    fn put_claim_byte_gate_is_bounded_to_reservation_uploads() {
        let (mut gw, d, control_head) = fresh_with_genesis();

        // Reservation (P, attempt 0) authorizes four ids with a 1000-byte budget.
        let pub_id = [0x21; 16];
        let ids: Vec<[u8; 16]> = (0..4u8).map(|i| [0x40 + i; 16]).collect();
        let op = reserve_body_with_uploads(0x21, 0, 0x21, 1000, &[], &ids);
        let body = signed(&d, Operation::ObjectReserve, [0; 32], &op, control_head, 95);
        assert_eq!(gw.process(&body, 100).unwrap(), GatewayOk::Reserved);

        let binding = |bytes: u64, wire_b3: [u8; 32]| UploadBinding {
            pub_id: Some(pub_id),
            attempt: 0,
            object_type: ObjectType::Chunk as u8,
            bytes,
            wire_b3,
        };
        // Claim two authorized ids: 100 + 200 = 300 bytes against (P, 0).
        assert_eq!(
            gw.put_claim(0, ids[0], binding(100, [1; 32]), 100).unwrap(),
            PutClaimOk::Claimed
        );
        assert_eq!(
            gw.put_claim(0, ids[1], binding(200, [2; 32]), 100).unwrap(),
            PutClaimOk::Claimed
        );

        // Unrelated account state: a binding for ANOTHER publication, a binding
        // for another attempt of P, and a Live object carrying no binding. None
        // belongs to (P, attempt 0).
        gw.state.upload_bindings.insert(
            [0x70; 16],
            UploadBinding {
                pub_id: Some([0x99; 16]),
                attempt: 0,
                object_type: ObjectType::Chunk as u8,
                bytes: 5000,
                wire_b3: [7; 32],
            },
        );
        gw.state.upload_bindings.insert(
            [0x71; 16],
            UploadBinding {
                pub_id: Some(pub_id),
                attempt: 7,
                object_type: ObjectType::Chunk as u8,
                bytes: 4000,
                wire_b3: [8; 32],
            },
        );
        gw.state.objects.insert(
            [0x72; 16],
            ObjectRow {
                bytes: 9000,
                pin_count: 0,
                object_type: ObjectType::Chunk as u8,
                upload_seq: 1,
                wire_b3: [9; 32],
                state: ObjectState::Live,
            },
        );

        // Equivalence under the realistic invariant: the bounded sum over the
        // reservation's authorized ids equals the old full upload_bindings scan
        // (both exclude the unrelated state by the pub_id/attempt predicate).
        let full_scan: u64 = gw
            .state
            .upload_bindings
            .values()
            .filter(|b| b.pub_id == Some(pub_id) && b.attempt == 0)
            .map(|b| b.bytes)
            .sum();
        let bounded: u64 = gw.state.reservations[&(pub_id, 0)]
            .upload_ids
            .iter()
            .filter_map(|id| gw.state.upload_bindings.get(id))
            .filter(|b| b.pub_id == Some(pub_id) && b.attempt == 0)
            .map(|b| b.bytes)
            .sum();
        assert_eq!(full_scan, 300, "only this reservation's claims count");
        assert_eq!(
            bounded, full_scan,
            "bounded sum must equal the full-map scan"
        );

        // Boundedness: a stray binding that MATCHES (P, 0) but is keyed by an id
        // outside upload_ids. The old full scan would now count it (5300); the
        // bounded gate must still see only 300.
        gw.state
            .upload_bindings
            .insert([0x80; 16], binding(5000, [3; 32]));
        let full_scan_with_stray: u64 = gw
            .state
            .upload_bindings
            .values()
            .filter(|b| b.pub_id == Some(pub_id) && b.attempt == 0)
            .map(|b| b.bytes)
            .sum();
        let bounded_with_stray: u64 = gw.state.reservations[&(pub_id, 0)]
            .upload_ids
            .iter()
            .filter_map(|id| gw.state.upload_bindings.get(id))
            .filter(|b| b.pub_id == Some(pub_id) && b.attempt == 0)
            .map(|b| b.bytes)
            .sum();
        assert_eq!(
            full_scan_with_stray, 5300,
            "full scan would count the stray"
        );
        assert_eq!(bounded_with_stray, 300, "bounded gate ignores the stray id");

        // The production gate follows the bounded value: a 700-byte claim fills
        // the 1000 budget exactly (300 + 700) and is ADMITTED. Had the gate
        // scanned all bindings it would have summed 5300 + 700 and refused.
        assert_eq!(
            gw.put_claim(0, ids[2], binding(700, [4; 32]), 100).unwrap(),
            PutClaimOk::Claimed,
            "unrelated/stray bindings must not inflate the byte gate"
        );

        // The budget is still enforced on the bounded total: 300 + 700 = 1000
        // is claimed, so one more byte exceeds the reservation and is refused.
        assert_eq!(
            gw.put_claim(0, ids[3], binding(1, [5; 32]), 100),
            Err(GatewayError::Precondition(
                "publication uploads exceed reserved bytes"
            )),
            "over-budget claim is still refused"
        );
    }

    #[test]
    fn reservation_lifecycle() {
        let (mut gw, d, control_head) = fresh_with_genesis();

        // Admit with a pin on a live object.
        let obj = [0xAB; 16];
        gw.state.upload_seq_hi = 1;
        gw.state.objects.insert(
            obj,
            ObjectRow {
                bytes: 500,
                pin_count: 0,
                object_type: ObjectType::Chunk as u8,
                upload_seq: 1,
                wire_b3: [1; 32],
                state: ObjectState::Live,
            },
        );
        let op = reserve_body(1, 0, 7, 1000, &[obj]);
        let body = signed(&d, Operation::ObjectReserve, [0; 32], &op, control_head, 20);
        assert_eq!(gw.process(&body, 100).unwrap(), GatewayOk::Reserved);
        assert_eq!(gw.state.objects[&obj].pin_count, 1, "pinned");
        assert_eq!(gw.state.used_bytes, 1000);

        // Same (pub_id, attempt), same intent → idempotent state answer.
        let body = signed(&d, Operation::ObjectReserve, [0; 32], &op, control_head, 21);
        assert_eq!(
            gw.process(&body, 100).unwrap(),
            GatewayOk::ReservationState(0)
        );

        // Same pub_id, DIFFERENT intent → rejected (V18 binding).
        let op_evil = reserve_body(1, 1, 9, 1000, &[]);
        let body = signed(
            &d,
            Operation::ObjectReserve,
            [0; 32],
            &op_evil,
            control_head,
            22,
        );
        assert_eq!(
            gw.process(&body, 100),
            Err(GatewayError::Precondition(
                "pub_id bound to a different intent"
            ))
        );

        // Pin on a quarantined object → refused.
        gw.state.objects.insert(
            [0xAC; 16],
            ObjectRow {
                bytes: 500,
                pin_count: 0,
                object_type: ObjectType::Chunk as u8,
                upload_seq: 1,
                wire_b3: [2; 32],
                state: ObjectState::Quarantined {
                    plan_digest: [3; 32],
                    quarantined_at_ms: 1,
                },
            },
        );
        let op = reserve_body(2, 0, 8, 100, &[[0xAC; 16]]);
        let body = signed(&d, Operation::ObjectReserve, [0; 32], &op, control_head, 23);
        assert_eq!(
            gw.process(&body, 100),
            Err(GatewayError::Precondition("pin refused"))
        );

        // Quota exceeded → refused at admission.
        let op = reserve_body(3, 0, 9, 2 << 30, &[]);
        let body = signed(&d, Operation::ObjectReserve, [0; 32], &op, control_head, 24);
        assert_eq!(
            gw.process(&body, 100),
            Err(GatewayError::Precondition("quota exceeded"))
        );

        // Expiry: bytes return, pins release; resume answers Expired;
        // a lapsed reservation cannot finalize.
        let day = 25 * 3600 * 1000;
        let op = reserve_body(1, 0, 7, 1000, &[obj]);
        let body = signed_at(
            &d,
            Operation::ObjectReserve,
            [0; 32],
            &op,
            control_head,
            25,
            day,
        );
        assert_eq!(
            gw.process(&body, day).unwrap(),
            GatewayOk::ReservationState(3)
        );
        assert_eq!(gw.state.used_bytes, 0, "expired bytes returned");
        assert_eq!(gw.state.objects[&obj].pin_count, 0, "expired pins released");
        let op = cas_body([0x01; 16], 1, 0, None, 0xE1);
        let body = signed_at(
            &d,
            Operation::ManifestHeadCas,
            [0; 32],
            &op,
            control_head,
            26,
            day,
        );
        assert_eq!(
            gw.process(&body, day),
            Err(GatewayError::Precondition("reservation not admissible"))
        );
    }

    // Regression: a publication reservation charges its bytes upfront at
    // reserve time, and a claim only creates an UploadPending row + binding
    // (it never advances the reservation state). If the reservation lapses
    // before head CAS, expire_reservations refunds those bytes but leaves the
    // UploadPending row and binding intact. A put_finalize arriving after the
    // lapse must refuse: without the guard it moved the object Live whose
    // bytes had already been refunded, so used_bytes under-counted Live
    // storage (a quota under-count). head_cas already carried this guard;
    // put_finalize is the sibling spend point and now matches it.
    #[test]
    fn put_finalize_refuses_after_reservation_expiry() {
        let (mut gw, d, control_head) = fresh_with_genesis();
        let object_id = [0xC1; 16];
        let op = reserve_body_with_uploads(0x41, 0, 0x41, 1000, &[], &[object_id]);
        let body = signed_at(
            &d,
            Operation::ObjectReserve,
            [0; 32],
            &op,
            control_head,
            60,
            100,
        );
        assert_eq!(gw.process(&body, 100).unwrap(), GatewayOk::Reserved);
        assert_eq!(gw.state.used_bytes, 1000, "reserve charges upfront");
        let binding = UploadBinding {
            pub_id: Some([0x41; 16]),
            attempt: 0,
            object_type: ObjectType::Manifest as u8,
            bytes: 1000,
            wire_b3: [9; 32],
        };
        gw.put_claim(0, object_id, binding.clone(), 100).unwrap();

        // Expiry refunds the unfinalized bytes and moves the immutable claim
        // into physical cleanup instead of leaving it in UploadPending, which
        // neither garbage-collection phase scans.
        let expired_now = 100 + 24 * 3600 * 1000 + 1;
        gw.expire_reservations(expired_now).unwrap();
        assert_eq!(gw.state.used_bytes, 0, "lapsed reservation bytes refunded");
        assert!(matches!(
            gw.state.objects[&object_id].state,
            ObjectState::DeletePending
        ));
        assert!(gw.state.pending_r2_delete.contains_key(&object_id));

        // The writer that was already in flight cannot finalize after expiry.
        assert_eq!(
            gw.put_finalize(0, object_id, &binding, expired_now),
            Err(GatewayError::Precondition("delete_pending_reuse"))
        );
        assert_eq!(gw.state.used_bytes, 0, "no un-counted Live bytes admitted");
    }

    #[test]
    fn expired_upload_pending_drains_without_double_subtract_and_retires_id() {
        let (mut gw, d, control_head) = fresh_with_genesis();
        let object_id = [0xC2; 16];
        let op = reserve_body_with_uploads(0x42, 0, 0x42, 400, &[], &[object_id]);
        let body = signed_at(
            &d,
            Operation::ObjectReserve,
            [0; 32],
            &op,
            control_head,
            61,
            100,
        );
        assert_eq!(gw.process(&body, 100).unwrap(), GatewayOk::Reserved);
        let binding = UploadBinding {
            pub_id: Some([0x42; 16]),
            attempt: 0,
            object_type: ObjectType::Chunk as u8,
            bytes: 400,
            wire_b3: [0xC2; 32],
        };
        gw.put_claim(0, object_id, binding.clone(), 100).unwrap();

        let expired_now = 100 + 24 * 3600 * 1000 + 1;
        gw.expire_reservations(expired_now).unwrap();
        assert_eq!(gw.state.used_bytes, 0, "expiry performs the only refund");
        let entry = gw.state.pending_r2_delete[&object_id].clone();
        assert_eq!(entry.object_type, ObjectType::Chunk as u8);
        assert_eq!(entry.bytes, binding.bytes);
        assert_eq!(entry.wire_b3, binding.wire_b3);
        gw = Gateway::load(GatewayState::from_hydration(gw.snapshot()))
            .expect("expired cleanup lane survives durable reload");

        // Model the Worker's exact-bound R2 replacement and callback. A row
        // that never became Live has upload_seq zero, so callback retirement
        // removes the queue without subtracting its already-refunded bytes.
        assert_eq!(
            gw.confirm_r2_delete(0, object_id, &entry).unwrap(),
            DeleteConfirmOk::Retired { freed_bytes: 0 }
        );
        assert_eq!(gw.state.used_bytes, 0);
        assert!(!gw.state.objects.contains_key(&object_id));
        assert!(!gw.state.upload_bindings.contains_key(&object_id));
        assert!(!gw.state.pending_r2_delete.contains_key(&object_id));
        assert!(gw.state.retired_ids.contains(&object_id));

        assert_eq!(
            gw.put_claim(0, object_id, binding.clone(), expired_now),
            Err(GatewayError::Precondition(
                "object id is permanently retired"
            ))
        );
        assert_eq!(
            gw.put_finalize(0, object_id, &binding, expired_now),
            Err(GatewayError::Precondition(
                "object id is permanently retired"
            ))
        );
    }

    #[test]
    fn expiry_cleanup_ignores_live_pinned_and_quarantined_rows() {
        let (mut gw, d, control_head) = fresh_with_genesis();
        let pinned_id = [0xD1; 16];
        let pending_id = [0xD2; 16];
        let quarantined_id = [0xD3; 16];
        gw.state.objects.insert(
            pinned_id,
            ObjectRow {
                bytes: 100,
                pin_count: 0,
                object_type: ObjectType::Chunk as u8,
                upload_seq: 1,
                wire_b3: [0xD1; 32],
                state: ObjectState::Live,
            },
        );
        gw.state.upload_seq_hi = 1;
        let op = reserve_body_with_uploads(
            0x52,
            0,
            0x52,
            800,
            &[pinned_id],
            &[pending_id, quarantined_id],
        );
        let body = signed_at(
            &d,
            Operation::ObjectReserve,
            [0; 32],
            &op,
            control_head,
            62,
            100,
        );
        assert_eq!(gw.process(&body, 100).unwrap(), GatewayOk::Reserved);
        for (id, byte) in [(pending_id, 0xD2), (quarantined_id, 0xD3)] {
            gw.put_claim(
                0,
                id,
                UploadBinding {
                    pub_id: Some([0x52; 16]),
                    attempt: 0,
                    object_type: ObjectType::Chunk as u8,
                    bytes: 400,
                    wire_b3: [byte; 32],
                },
                100,
            )
            .unwrap();
        }
        gw.state.objects.get_mut(&quarantined_id).unwrap().state = ObjectState::Quarantined {
            plan_digest: [0x77; 32],
            quarantined_at_ms: 100,
        };
        gw.state
            .objects
            .get_mut(&quarantined_id)
            .unwrap()
            .upload_seq = 1;

        gw.expire_reservations(100 + 24 * 3600 * 1000 + 1).unwrap();

        assert!(matches!(
            gw.state.objects[&pending_id].state,
            ObjectState::DeletePending
        ));
        assert!(matches!(
            gw.state.objects[&pinned_id].state,
            ObjectState::Live
        ));
        assert_eq!(gw.state.objects[&pinned_id].pin_count, 0);
        assert!(matches!(
            gw.state.objects[&quarantined_id].state,
            ObjectState::Quarantined { .. }
        ));
        assert_eq!(
            gw.state
                .pending_r2_delete
                .keys()
                .copied()
                .collect::<Vec<_>>(),
            vec![pending_id]
        );
    }

    #[test]
    fn retired_object_tombstone_is_exact_and_versioned() {
        let token = [0xA5; 16];
        let body = retired_object_tombstone(token);
        assert!(body.len() < 43, "one R2 prefix read must recover the fence");
        assert_eq!(retired_object_tombstone_token(&body), Some(token));
        assert_eq!(
            retired_object_tombstone_token(&body[..body.len() - 1]),
            None
        );
        let mut extended = body;
        extended.push(0);
        assert_eq!(retired_object_tombstone_token(&extended), None);
    }

    // Happy path is unchanged: finalize within the reservation TTL succeeds
    // and the upfront reservation charge stays counted exactly once.
    #[test]
    fn put_finalize_within_ttl_keeps_reservation_bytes_counted() {
        let (mut gw, d, control_head) = fresh_with_genesis();
        let object_id = [0xC3; 16];
        let op = reserve_body_with_uploads(0x43, 0, 0x43, 1000, &[], &[object_id]);
        let body = signed_at(
            &d,
            Operation::ObjectReserve,
            [0; 32],
            &op,
            control_head,
            62,
            100,
        );
        assert_eq!(gw.process(&body, 100).unwrap(), GatewayOk::Reserved);
        assert_eq!(gw.state.used_bytes, 1000);
        let binding = UploadBinding {
            pub_id: Some([0x43; 16]),
            attempt: 0,
            object_type: ObjectType::Manifest as u8,
            bytes: 1000,
            wire_b3: [9; 32],
        };
        gw.put_claim(0, object_id, binding.clone(), 100).unwrap();
        gw.put_finalize(0, object_id, &binding, 100).unwrap();
        assert!(matches!(
            gw.state.objects[&object_id].state,
            ObjectState::Live
        ));
        assert_eq!(
            gw.state.used_bytes, 1000,
            "reservation charge counted exactly once"
        );
    }

    // Sibling symmetry pin: even when the member finalized Live in time, a
    // head CAS arriving after the reservation lapsed is still refused by
    // head_cas's pre-existing guard. Together with the put_finalize guard this
    // keeps both publication spend points closed once the reservation lapses.
    #[test]
    fn head_cas_still_refuses_after_expiry_when_finalize_landed_in_time() {
        let (mut gw, d, control_head) = fresh_with_genesis();
        let object_id = [0xC4; 16];
        let op = reserve_body_with_uploads(0x44, 0, 0x44, 1000, &[], &[object_id]);
        let body = signed_at(
            &d,
            Operation::ObjectReserve,
            [0; 32],
            &op,
            control_head,
            63,
            100,
        );
        assert_eq!(gw.process(&body, 100).unwrap(), GatewayOk::Reserved);
        let binding = UploadBinding {
            pub_id: Some([0x44; 16]),
            attempt: 0,
            object_type: ObjectType::Manifest as u8,
            bytes: 1000,
            wire_b3: [9; 32],
        };
        gw.put_claim(0, object_id, binding.clone(), 100).unwrap();
        gw.put_finalize(0, object_id, &binding, 100).unwrap();
        assert!(matches!(
            gw.state.objects[&object_id].state,
            ObjectState::Live
        ));

        let expired_now = 100 + 24 * 3600 * 1000 + 1;
        let cas = cas_body([0x01; 16], 0x44, 0, None, 0xC4);
        let body = signed_at(
            &d,
            Operation::ManifestHeadCas,
            [0; 32],
            &cas,
            control_head,
            64,
            expired_now,
        );
        assert_eq!(
            gw.process(&body, expired_now),
            Err(GatewayError::Precondition("reservation not admissible"))
        );
    }

    // A publication reservation that lapses after some of its objects already
    // finalized Live must keep those Live bytes counted. The reserve charged
    // the whole reservation upfront and a finalize spends that charge, so the
    // expiry refund may only release the share that never became Live.
    // Refunding the whole reservation left the Live objects un-counted: a
    // device could drive a quota bypass by reserve -> upload -> finalize ->
    // never head_cas -> wait out the TTL.
    #[test]
    fn expired_reservation_retains_bytes_backing_live_objects() {
        let (mut gw, d, control_head) = fresh_with_genesis();
        let object_id = [0xC6; 16];
        let op = reserve_body_with_uploads(0x46, 0, 0x46, 1000, &[], &[object_id]);
        let body = signed_at(
            &d,
            Operation::ObjectReserve,
            [0; 32],
            &op,
            control_head,
            80,
            100,
        );
        assert_eq!(gw.process(&body, 100).unwrap(), GatewayOk::Reserved);
        assert_eq!(gw.state.used_bytes, 1000, "reserve charges upfront");
        let binding = UploadBinding {
            pub_id: Some([0x46; 16]),
            attempt: 0,
            object_type: ObjectType::Manifest as u8,
            bytes: 1000,
            wire_b3: [9; 32],
        };
        gw.put_claim(0, object_id, binding.clone(), 100).unwrap();
        gw.put_finalize(0, object_id, &binding, 100).unwrap();
        assert!(matches!(
            gw.state.objects[&object_id].state,
            ObjectState::Live
        ));
        assert_eq!(
            gw.state.used_bytes, 1000,
            "finalize spends the reserve charge"
        );

        // Never head_cas: the reservation stays open and lapses at the TTL.
        let expired_now = 100 + 24 * 3600 * 1000 + 1;
        gw.expire_reservations(expired_now).unwrap();
        assert_eq!(
            gw.state.used_bytes, 1000,
            "lapsed reservation keeps the bytes backing the Live object"
        );
        assert!(matches!(
            gw.state.objects[&object_id].state,
            ObjectState::Live
        ));
        assert!(!gw.state.pending_r2_delete.contains_key(&object_id));
        assert!(!gw.state.retired_ids.contains(&object_id));
    }

    // When only part of a reservation finalized Live before the lapse, the
    // expiry refund releases exactly the unfinalized share and retains the
    // share backing the Live object.
    #[test]
    fn expired_reservation_refunds_only_the_unfinalized_share() {
        let (mut gw, d, control_head) = fresh_with_genesis();
        let live_id = [0xC7; 16];
        let pending_id = [0xC8; 16];
        let op = reserve_body_with_uploads(0x47, 0, 0x47, 1000, &[], &[live_id, pending_id]);
        let body = signed_at(
            &d,
            Operation::ObjectReserve,
            [0; 32],
            &op,
            control_head,
            81,
            100,
        );
        assert_eq!(gw.process(&body, 100).unwrap(), GatewayOk::Reserved);
        assert_eq!(gw.state.used_bytes, 1000);

        // Finalize only live_id (600 bytes) within the TTL; claim pending_id
        // (400 bytes) but leave it UploadPending.
        let live_binding = UploadBinding {
            pub_id: Some([0x47; 16]),
            attempt: 0,
            object_type: ObjectType::Manifest as u8,
            bytes: 600,
            wire_b3: [1; 32],
        };
        gw.put_claim(0, live_id, live_binding.clone(), 100).unwrap();
        gw.put_finalize(0, live_id, &live_binding, 100).unwrap();
        let pending_binding = UploadBinding {
            pub_id: Some([0x47; 16]),
            attempt: 0,
            object_type: ObjectType::Manifest as u8,
            bytes: 400,
            wire_b3: [2; 32],
        };
        gw.put_claim(0, pending_id, pending_binding.clone(), 100)
            .unwrap();
        assert!(matches!(
            gw.state.objects[&live_id].state,
            ObjectState::Live
        ));
        assert!(matches!(
            gw.state.objects[&pending_id].state,
            ObjectState::UploadPending
        ));
        assert_eq!(gw.state.used_bytes, 1000);

        let expired_now = 100 + 24 * 3600 * 1000 + 1;
        gw.expire_reservations(expired_now).unwrap();
        assert_eq!(
            gw.state.used_bytes, 600,
            "only the unfinalized 400-byte share is refunded; the 600 Live bytes stay counted"
        );
        assert!(matches!(
            gw.state.objects[&live_id].state,
            ObjectState::Live
        ));
        assert!(matches!(
            gw.state.objects[&pending_id].state,
            ObjectState::DeletePending
        ));
        assert!(!gw.state.pending_r2_delete.contains_key(&live_id));
        assert!(gw.state.pending_r2_delete.contains_key(&pending_id));
    }

    #[test]
    fn worker_claim_is_immutable_and_finalize_registers_live_row() {
        let (mut gw, d, control_head) = fresh_with_genesis();
        let object_id = [0xCD; 16];
        let op = reserve_body_with_uploads(0x41, 0, 8, 4096, &[], &[object_id]);
        let body = signed(&d, Operation::ObjectReserve, [0; 32], &op, control_head, 30);
        assert_eq!(gw.process(&body, 100).unwrap(), GatewayOk::Reserved);
        let binding = UploadBinding {
            pub_id: Some([0x41; 16]),
            attempt: 0,
            object_type: ObjectType::Chunk as u8,
            bytes: 4096,
            wire_b3: [7; 32],
        };
        assert_eq!(
            gw.put_claim(0, object_id, binding.clone(), 100).unwrap(),
            PutClaimOk::Claimed
        );
        assert_eq!(
            gw.put_claim(0, object_id, binding.clone(), 100).unwrap(),
            PutClaimOk::RetryPending
        );
        let conflicting = UploadBinding {
            wire_b3: [8; 32],
            ..binding.clone()
        };
        assert_eq!(
            gw.put_claim(0, object_id, conflicting, 100),
            Err(GatewayError::Precondition(
                "object id already has another binding"
            ))
        );
        assert_eq!(gw.put_finalize(0, object_id, &binding, 100).unwrap(), 1);
        assert!(matches!(
            gw.state.objects[&object_id].state,
            ObjectState::Live
        ));
        assert_eq!(
            gw.put_claim(0, object_id, binding, 100).unwrap(),
            PutClaimOk::AlreadyLive
        );
    }

    #[test]
    fn session_index_cap_retirement_and_non_reuse_are_atomic() {
        let (mut gateway, device, head) = fresh_with_genesis();
        for index in 0..SESSION_LIVE_CAP {
            let mut body = vec![2u8];
            body.extend_from_slice(&[(index + 1) as u8; 16]);
            let wire = signed(
                &device,
                Operation::TokenHeadCas,
                [0; 32],
                &body,
                head,
                (index + 2) as u8,
            );
            let result = gateway.process(&wire, 100);
            assert!(
                matches!(&result, Ok(GatewayOk::SessionRegistered { .. })),
                "{result:?}"
            );
        }
        let mut cap_body = vec![2u8];
        cap_body.extend_from_slice(&[0xF0; 16]);
        let cap = signed(
            &device,
            Operation::TokenHeadCas,
            [0; 32],
            &cap_body,
            head,
            40,
        );
        assert_eq!(
            gateway.process(&cap, 100),
            Err(GatewayError::Precondition("live session cap reached"))
        );

        let mut retire = vec![3u8];
        retire.extend_from_slice(&[1; 16]);
        retire.extend_from_slice(&[7; 48]);
        let retire_wire = signed(&device, Operation::TokenHeadCas, [0; 32], &retire, head, 41);
        assert_eq!(
            gateway.process(&retire_wire, 100),
            Err(GatewayError::Precondition(
                "session retirement must be finalized by the session DO"
            ))
        );
        assert_eq!(gateway.snapshot().session_index[&[1; 16]].state, 0);
        let mut reuse_body = vec![2u8];
        reuse_body.extend_from_slice(&[1; 16]);
        let reuse = signed(
            &device,
            Operation::TokenHeadCas,
            [0; 32],
            &reuse_body,
            head,
            42,
        );
        assert_eq!(
            gateway.process(&reuse, 100),
            Err(GatewayError::Precondition(
                "session reference has already been used"
            ))
        );
    }

    #[test]
    fn session_do_retirement_root_is_applied_idempotently() {
        use crate::cloud::session_gateway::SessionRetiredOutboxEntry;

        let (mut gateway, device, head) = fresh_with_genesis();
        let session_ref = [0xA1; 16];
        let mut register = vec![2u8];
        register.extend_from_slice(&session_ref);
        let wire = signed(
            &device,
            Operation::TokenHeadCas,
            [0; 32],
            &register,
            head,
            50,
        );
        assert!(matches!(
            gateway.process(&wire, 100),
            Ok(GatewayOk::SessionRegistered { .. })
        ));

        let mut terminal_root = vec![7; 48];
        terminal_root[32..40].fill(0);
        terminal_root[40..48].copy_from_slice(&3u64.to_be_bytes());
        let entry = SessionRetiredOutboxEntry {
            session_ref,
            do_derived_terminal_root: terminal_root,
            token_seq: 3,
        };
        gateway.apply_session_retirement(&entry).unwrap();
        gateway.apply_session_retirement(&entry).unwrap();
        assert_eq!(gateway.snapshot().session_index[&session_ref].state, 1);
        let stored_root = gateway.snapshot().session_index[&session_ref]
            .terminal_root
            .clone()
            .unwrap();
        assert_eq!(&stored_root[..32], &[7; 32]);
        assert_eq!(&stored_root[32..40], &[0; 8]);
        assert_eq!(&stored_root[40..], &3u64.to_be_bytes());
        let mut conflicting_root = vec![8; 48];
        conflicting_root[32..40].fill(0);
        conflicting_root[40..48].copy_from_slice(&3u64.to_be_bytes());
        let conflicting = SessionRetiredOutboxEntry {
            do_derived_terminal_root: conflicting_root,
            ..entry
        };
        assert_eq!(
            gateway.apply_session_retirement(&conflicting),
            Err(GatewayError::Precondition(
                "session retirement root conflicts with the recorded root"
            ))
        );
    }

    #[test]
    fn session_tail_claim_survives_reload() {
        // Repro for the live-smoke 500: a finalized session tail must
        // load back cleanly (the pairing found hydrate CorruptState after
        // the first ship landed).
        let (mut gateway, device, head) = fresh_with_genesis();
        let session_ref = [0xA1; 16];
        let mut register = vec![2u8];
        register.extend_from_slice(&session_ref);
        let wire = signed(
            &device,
            Operation::TokenHeadCas,
            [0; 32],
            &register,
            head,
            50,
        );
        assert!(matches!(
            gateway.process(&wire, 100),
            Ok(GatewayOk::SessionRegistered { .. })
        ));
        let binding = UploadBinding {
            pub_id: None,
            attempt: 0,
            object_type: ObjectType::Slab as u8,
            bytes: 10,
            wire_b3: [4; 32],
        };
        gateway
            .put_claim_with_session(
                0,
                [0xB1; 16],
                binding.clone(),
                100,
                Some(session_ref),
                Some(1),
            )
            .unwrap();
        gateway.put_finalize(0, [0xB1; 16], &binding, 100).unwrap();
        let hydration = gateway.snapshot().clone();
        if let Err(error) = Gateway::load(GatewayState::from_hydration(hydration)) {
            panic!("reload after finalized session tail failed: {error:?}");
        }
        // And after the settlement references the tail (the live pairing hit
        // hydrate CorruptState only once a full ship had gone through).
        use crate::cloud::session_gateway::SettlementOutboxEntry;
        gateway
            .apply_session_settlement(&SettlementOutboxEntry {
                session_ref,
                token_seq: 1,
                covered_claim_seq: 1,
                protected_union: vec![[0xB1; 16]],
                term: 1,
            })
            .unwrap();
        let hydration = gateway.snapshot().clone();
        if let Err(error) = Gateway::load(GatewayState::from_hydration(hydration)) {
            panic!("reload after settlement failed: {error:?}");
        }
    }

    fn register_live_session(
        gateway: &mut Gateway,
        device: &SigningKey,
        head: [u8; 32],
        session_ref: [u8; 16],
    ) {
        let mut register = vec![2u8];
        register.extend_from_slice(&session_ref);
        let wire = signed(
            device,
            Operation::TokenHeadCas,
            [0; 32],
            &register,
            head,
            50,
        );
        assert!(matches!(
            gateway.process(&wire, 100),
            Ok(GatewayOk::SessionRegistered { .. })
        ));
    }

    fn slab_binding(bytes: u64, wire_b3: [u8; 32]) -> UploadBinding {
        UploadBinding {
            pub_id: None,
            attempt: 0,
            object_type: ObjectType::Slab as u8,
            bytes,
            wire_b3,
        }
    }

    // Regression: abort removes the provisional object row and its binding, so
    // a re-claim of the same object id re-runs the fresh-claim quota charge
    // instead of slipping through the existing-binding retry path. Before the
    // fix the re-claim returned RetryPending without charging, and finalize
    // left used_bytes at 0 for a now-Live object.
    #[test]
    fn aborted_session_claim_reclaim_charges_quota_exactly_once() {
        let (mut gateway, device, head) = fresh_with_genesis();
        let session_ref = [0xA1; 16];
        register_live_session(&mut gateway, &device, head, session_ref);
        let object_id = [0xB1; 16];
        let binding = slab_binding(10, [4; 32]);

        gateway
            .put_claim_with_session(
                0,
                object_id,
                binding.clone(),
                100,
                Some(session_ref),
                Some(1),
            )
            .unwrap();
        assert_eq!(gateway.state.used_bytes, 10);

        gateway.abort_session_claim(session_ref, object_id).unwrap();
        assert_eq!(gateway.state.used_bytes, 0);

        // Same object id and claim seq: the writer derives both
        // deterministically, so this is the realistic re-upload after an abort.
        gateway
            .put_claim_with_session(
                0,
                object_id,
                binding.clone(),
                100,
                Some(session_ref),
                Some(1),
            )
            .unwrap();
        gateway.put_finalize(0, object_id, &binding, 100).unwrap();
        assert_eq!(
            gateway.state.used_bytes, 10,
            "re-claimed then finalized tail must be counted exactly once"
        );
    }

    // Regression: abort is safe against repetition. A second abort of an
    // already aborted claim is refused rather than refunding the same bytes
    // again. Before the fix the second abort passed the guard (only
    // TOKEN_REFERENCED / FINALIZED were rejected) and saturating_sub drove
    // used_bytes below the surviving claim's contribution.
    #[test]
    fn aborted_session_claim_double_abort_refunds_exactly_once() {
        let (mut gateway, device, head) = fresh_with_genesis();
        let session_ref = [0xA1; 16];
        register_live_session(&mut gateway, &device, head, session_ref);

        let first = [0xB1; 16];
        let second = [0xB2; 16];
        gateway
            .put_claim_with_session(
                0,
                first,
                slab_binding(10, [4; 32]),
                100,
                Some(session_ref),
                Some(1),
            )
            .unwrap();
        gateway
            .put_claim_with_session(
                0,
                second,
                slab_binding(10, [5; 32]),
                100,
                Some(session_ref),
                Some(2),
            )
            .unwrap();
        assert_eq!(gateway.state.used_bytes, 20);

        gateway.abort_session_claim(session_ref, first).unwrap();
        assert_eq!(gateway.state.used_bytes, 10);

        // The second claim still occupies 10 bytes; a double abort of `first`
        // must not refund it again.
        assert_eq!(
            gateway.abort_session_claim(session_ref, first),
            Err(GatewayError::Precondition("session claim already aborted"))
        );
        assert_eq!(
            gateway.state.used_bytes, 10,
            "double abort must not drive used_bytes below the surviving claim"
        );
    }

    // Regression: because abort removes the binding, a re-claim takes the
    // fresh-claim path and re-runs the quota gate. Before the fix the leftover
    // binding made the re-claim an unchecked RetryPending, so it succeeded even
    // when the account no longer had room.
    #[test]
    fn aborted_session_claim_reclaim_reruns_quota_gate() {
        let (mut gateway, device, head) = fresh_with_genesis();
        let session_ref = [0xA1; 16];
        register_live_session(&mut gateway, &device, head, session_ref);
        let object_id = [0xB1; 16];
        let binding = slab_binding(10, [4; 32]);

        gateway
            .put_claim_with_session(
                0,
                object_id,
                binding.clone(),
                100,
                Some(session_ref),
                Some(1),
            )
            .unwrap();
        gateway.abort_session_claim(session_ref, object_id).unwrap();
        assert_eq!(gateway.state.used_bytes, 0);

        // Tighten quota below the tail's size after the refund; the re-claim
        // must hit the quota gate again now that the binding is gone.
        gateway.state.quota_bytes = 5;
        assert_eq!(
            gateway.put_claim_with_session(0, object_id, binding, 100, Some(session_ref), Some(1)),
            Err(GatewayError::Precondition("quota exceeded"))
        );
    }

    #[test]
    fn session_handle_authorization_and_tail_settlement_use_exact_cutoffs() {
        use crate::cloud::session_gateway::SettlementOutboxEntry;
        let (mut gateway, device, head) = fresh_with_genesis();
        let session_ref = [0xA1; 16];
        let mut register = vec![2u8];
        register.extend_from_slice(&session_ref);
        let wire = signed(
            &device,
            Operation::TokenHeadCas,
            [0; 32],
            &register,
            head,
            50,
        );
        assert!(matches!(
            gateway.process(&wire, 100),
            Ok(GatewayOk::SessionRegistered { .. })
        ));

        let op_body = vec![0u8; 9];
        let wire = signed(&device, Operation::LeaseRenew, [0; 32], &op_body, head, 51);
        let req_len = u32::from_le_bytes(wire[..4].try_into().unwrap()) as usize;
        let req = crate::signed_req::req_from_bytes(&wire[4..4 + req_len]).unwrap();
        let handle = gateway
            .authorize_session_op(&req, &op_body, session_ref, 100)
            .unwrap();
        assert!(handle.verify(
            &ed25519_dalek::VerifyingKey::from_bytes(&gateway.handle_verifying_key()).unwrap()
        ));

        let binding = UploadBinding {
            pub_id: None,
            attempt: 0,
            object_type: ObjectType::Slab as u8,
            bytes: 10,
            wire_b3: [4; 32],
        };
        let used_before = gateway.snapshot().used_bytes;
        gateway
            .put_claim_with_session(
                0,
                [0xB1; 16],
                binding.clone(),
                100,
                Some(session_ref),
                Some(1),
            )
            .unwrap();
        // Session claims charge quota at claim time (no publication
        // reservation exists to carry the byte hold).
        assert_eq!(gateway.snapshot().used_bytes, used_before + 10);
        gateway.put_finalize(0, [0xB1; 16], &binding, 100).unwrap();
        gateway
            .apply_session_settlement(&SettlementOutboxEntry {
                session_ref,
                token_seq: 1,
                covered_claim_seq: 1,
                protected_union: Vec::new(),
                term: 1,
            })
            .unwrap();
        assert_eq!(
            gateway.snapshot().session_tail_ledger[&[0xB1; 16]].protection,
            SESSION_PROTECTION_RELEASED
        );

        gateway
            .put_claim_with_session(
                0,
                [0xB2; 16],
                binding.clone(),
                100,
                Some(session_ref),
                Some(2),
            )
            .unwrap();
        gateway.put_finalize(0, [0xB2; 16], &binding, 100).unwrap();
        gateway
            .apply_session_settlement(&SettlementOutboxEntry {
                session_ref,
                token_seq: 2,
                covered_claim_seq: 1,
                protected_union: Vec::new(),
                term: 1,
            })
            .unwrap();
        assert_eq!(
            gateway.snapshot().session_tail_ledger[&[0xB2; 16]].protection,
            SESSION_PROTECTION_PROVISIONAL
        );
    }

    #[test]
    fn unresolved_authorization_read_is_scoped_to_the_calling_device() {
        use crate::cloud::session_gateway::OP_CLASS_TOKEN_CAS;

        let (mut gateway, _, _) = fresh_with_genesis();
        let calling_device = [0x01; 16];
        let other_device = [0x02; 16];
        gateway
            .state
            .unresolved_authorizations
            .insert((calling_device, OP_CLASS_TOKEN_CAS), 41);
        gateway
            .state
            .unresolved_authorizations
            .insert((other_device, OP_CLASS_TOKEN_CAS), 99);

        assert_eq!(
            gateway.unresolved_token_cas_authorization(calling_device),
            Some(41)
        );
        assert_ne!(
            gateway.unresolved_token_cas_authorization(calling_device),
            gateway.unresolved_token_cas_authorization(other_device),
            "a device-scoped read must not return another device's sequence"
        );
    }

    #[test]
    fn unresolved_authorization_gate_is_token_cas_only() {
        use crate::cloud::session_gateway::{TokenCasRequest, OP_CLASS_TOKEN_CAS};
        use crate::cloud::token::{AncestryHeader, TokenBlob, TokenBody, TokenHints, TOKEN_FMT};
        use crate::envelope::{Encoding, ObjectContext};

        fn request(wire: &[u8]) -> SignedReq {
            let req_len = u32::from_le_bytes(wire[..4].try_into().unwrap()) as usize;
            crate::signed_req::req_from_bytes(&wire[4..4 + req_len]).unwrap()
        }

        fn token_body(device: &SigningKey, session_ref: [u8; 16], ack: u64) -> Vec<u8> {
            let body = TokenBody {
                fmt: TOKEN_FMT,
                account_id: [0xAA; 16],
                session_ref,
                term: 1,
                account_generation: 0,
                holder: [0x01; 16],
                token_seq: 1,
                predecessor_token_hash: [0; 32],
                control_head: [0x55; 32],
                lineage_id: [0x66; 16],
                last_seq: 1,
                fence_epoch: 1,
                folded_commit: None,
                tails: Vec::new(),
                hints: TokenHints {
                    segment_id: [0x77; 16],
                    end_offset: 1,
                    end_hash: [0x88; 32],
                },
            };
            let signed_token = body.sign(device).unwrap();
            let object_id = [0xA2; 16];
            let context = ObjectContext {
                account_id: [0xAA; 16],
                keyset_id: [0x99; 16],
                key_epoch: 1,
                object_type: ObjectType::Token,
                object_id,
                encoding: Encoding::Raw,
            };
            let blob =
                TokenBlob::seal(object_id, &[0xAB; 32], &context, &[0xBC; 24], &signed_token)
                    .unwrap();
            let header = AncestryHeader::sign(
                body.header_body_with_predecessor_hash([0; 32]).unwrap(),
                blob.wire_b3(),
                None,
                device,
            )
            .unwrap();
            TokenCasRequest {
                expected_term: 1,
                expected_blob_b3: [0; 32],
                new_blob: blob,
                ancestry_header: header,
                fold_marker: None,
                protected_union: Vec::new(),
            }
            .encode_with_ack(ack)
            .unwrap()
        }

        let (mut gateway, device, head) = fresh_with_genesis();
        let session_ref = [0xA1; 16];
        let mut register = vec![2u8];
        register.extend_from_slice(&session_ref);
        let wire = signed(
            &device,
            Operation::TokenHeadCas,
            [0; 32],
            &register,
            head,
            50,
        );
        assert!(matches!(
            gateway.process(&wire, 100),
            Ok(GatewayOk::SessionRegistered { .. })
        ));

        let renew_body = vec![0u8; 9];
        for nonce in [51, 52] {
            let wire = signed(
                &device,
                Operation::LeaseRenew,
                [0; 32],
                &renew_body,
                head,
                nonce,
            );
            gateway
                .authorize_session_op(&request(&wire), &renew_body, session_ref, 100)
                .unwrap();
        }
        assert!(gateway.snapshot().unresolved_authorizations.is_empty());

        let first_body = token_body(&device, session_ref, 0);
        let first_wire = signed(
            &device,
            Operation::TokenHeadCas,
            [0; 32],
            &first_body,
            head,
            53,
        );
        let first = gateway
            .authorize_session_op(&request(&first_wire), &first_body, session_ref, 100)
            .unwrap();
        assert_eq!(
            gateway.snapshot().unresolved_authorizations[&([0x01; 16], OP_CLASS_TOKEN_CAS)],
            first.authorization_seq
        );

        let second_wire = signed(
            &device,
            Operation::TokenHeadCas,
            [0; 32],
            &first_body,
            head,
            54,
        );
        assert_eq!(
            gateway.authorize_session_op(&request(&second_wire), &first_body, session_ref, 100),
            Err(GatewayError::Precondition(
                "unresolved session authorization must be acknowledged first"
            ))
        );

        let acked_body = token_body(&device, session_ref, first.authorization_seq);
        let acked_wire = signed(
            &device,
            Operation::TokenHeadCas,
            [0; 32],
            &acked_body,
            head,
            55,
        );
        let acked = gateway
            .authorize_session_op(&request(&acked_wire), &acked_body, session_ref, 100)
            .unwrap();
        assert_eq!(
            gateway.snapshot().unresolved_authorizations[&([0x01; 16], OP_CLASS_TOKEN_CAS)],
            acked.authorization_seq
        );
    }

    fn mark_reseed_token(gateway: &mut Gateway) {
        let generation = gateway.snapshot().account_generation;
        gateway.state.reseed_inventory_pending = true;
        gateway
            .reseed_register_object(
                generation,
                [0xF0; 16],
                Some(ObjectType::Token as u8),
                4096,
                [0xF1; 32],
                1,
            )
            .unwrap();
        gateway.complete_reseed_inventory(generation).unwrap();
    }

    fn attest_roots(
        gateway: &mut Gateway,
        device: &SigningKey,
        head: [u8; 32],
        roots: crate::roots::RootSet,
        nonce: u8,
    ) -> Result<GatewayOk, GatewayError> {
        let body = roots.canonical_bytes().unwrap();
        let digest = *blake3::hash(&body).as_bytes();
        let wire = signed(
            device,
            Operation::SessionRootsAttest,
            digest,
            &body,
            head,
            nonce,
        );
        gateway.process(&wire, 100)
    }

    pub(super) fn add_second_roster_device(
        gateway: &mut Gateway,
        owner: &SigningKey,
        second: &SigningKey,
        control_head: [u8; 32],
        nonce: u8,
    ) -> [u8; 32] {
        let add = sign_record(
            control_head,
            1,
            owner,
            RecordBody::RosterAdd {
                new_pubkey: second.verifying_key().to_bytes(),
                device_pseudonym: [0x02; 16],
                ts: 2,
            },
        );
        let add_wire = crate::control::record_to_bytes(&add);
        let wire = signed(
            owner,
            Operation::ControlHeadCas,
            control_head,
            &add_wire,
            control_head,
            nonce,
        );
        match gateway.process(&wire, 100).unwrap() {
            GatewayOk::ControlAppended { head, .. } => head,
            other => panic!("unexpected roster-add result: {other:?}"),
        }
    }

    fn register_attested_session(
        gateway: &mut Gateway,
        device: &SigningKey,
        control_head: [u8; 32],
        session_ref: [u8; 16],
        nonce: u8,
    ) {
        let mut body = vec![crate::signed_req::TokenHeadCasSubtype::Register as u8];
        body.extend_from_slice(&session_ref);
        let wire = signed(
            device,
            Operation::TokenHeadCas,
            [0; 32],
            &body,
            control_head,
            nonce,
        );
        assert!(matches!(
            gateway.process(&wire, 100),
            Ok(GatewayOk::SessionRegistered { .. })
        ));
    }

    fn one_live_root(session_ref: [u8; 16], token_hash: [u8; 32]) -> crate::roots::RootSet {
        crate::roots::RootSet {
            live: vec![crate::roots::TokenRoot {
                session_ref,
                token_hash,
                token_seq: 1,
            }],
            retired: Vec::new(),
        }
    }

    #[test]
    fn reseed_token_reconstruction_sets_session_index_fence_and_refuses_gc() {
        let (mut gateway, device, head) = fresh_with_genesis();
        mark_reseed_token(&mut gateway);
        assert!(gateway.snapshot().session_index_incomplete);

        let gc_wire = signed(&device, Operation::GcPlanSubmit, [0; 32], &[], head, 70);
        assert_eq!(
            gateway.process(&gc_wire, 100),
            Err(GatewayError::Precondition(
                "session index incomplete after reseed"
            ))
        );
    }

    #[test]
    fn roots_attest_clears_after_every_live_session_reregisters() {
        let (mut gateway, device, head) = fresh_with_genesis();
        mark_reseed_token(&mut gateway);
        let session_ref = [0xA4; 16];
        let roots = crate::roots::RootSet {
            live: vec![crate::roots::TokenRoot {
                session_ref,
                token_hash: [0xA5; 32],
                token_seq: 9,
            }],
            retired: Vec::new(),
        };
        assert_eq!(
            attest_roots(&mut gateway, &device, head, roots, 71),
            Ok(GatewayOk::SessionRootsAttested {
                index_complete: false,
                missing_live: 1,
            })
        );
        assert!(gateway.snapshot().session_index_incomplete);

        let mut register = vec![crate::signed_req::TokenHeadCasSubtype::Register as u8];
        register.extend_from_slice(&session_ref);
        let register_wire = signed(
            &device,
            Operation::TokenHeadCas,
            [0; 32],
            &register,
            head,
            72,
        );
        assert!(matches!(
            gateway.process(&register_wire, 100),
            Ok(GatewayOk::SessionRegistered { .. })
        ));
        let snapshot = gateway.snapshot();
        assert!(!snapshot.session_index_incomplete);
        assert_eq!(
            snapshot.session_roots_attest_info[&[0x01; 16]].live_count,
            1
        );
    }

    #[test]
    fn roots_attest_persists_retired_reference_without_live_row() {
        let (mut gateway, device, head) = fresh_with_genesis();
        mark_reseed_token(&mut gateway);
        let session_ref = [0xB4; 16];
        let retired = crate::roots::RetiredTokenRoot {
            session_ref,
            terminal_header_hash: [0xB5; 32],
            terminal_token_seq: 11,
        };
        assert_eq!(
            attest_roots(
                &mut gateway,
                &device,
                head,
                crate::roots::RootSet {
                    live: Vec::new(),
                    retired: vec![retired.clone()],
                },
                73,
            ),
            Ok(GatewayOk::SessionRootsAttested {
                index_complete: true,
                missing_live: 0,
            })
        );
        let snapshot = gateway.snapshot();
        let row = &snapshot.session_index[&session_ref];
        assert_eq!(row.state, 1);
        assert_eq!(row.terminal_root, Some(retired.terminal_root_bytes()));
        assert!(!snapshot.session_index_incomplete);
    }

    #[test]
    fn roots_attest_missing_live_session_keeps_gc_frozen() {
        let (mut gateway, device, head) = fresh_with_genesis();
        mark_reseed_token(&mut gateway);
        let roots = crate::roots::RootSet {
            live: vec![crate::roots::TokenRoot {
                session_ref: [0xC4; 16],
                token_hash: [0xC5; 32],
                token_seq: 1,
            }],
            retired: Vec::new(),
        };
        attest_roots(&mut gateway, &device, head, roots, 74).unwrap();
        assert!(gateway.snapshot().session_index_incomplete);
        let gc_wire = signed(&device, Operation::GcPlanSubmit, [0; 32], &[], head, 75);
        assert_eq!(
            gateway.process(&gc_wire, 100),
            Err(GatewayError::Precondition(
                "session index incomplete after reseed"
            ))
        );
    }

    #[test]
    fn empty_roots_attest_clears_empty_reseed_index() {
        let (mut gateway, device, head) = fresh_with_genesis();
        mark_reseed_token(&mut gateway);
        assert_eq!(
            attest_roots(
                &mut gateway,
                &device,
                head,
                crate::roots::RootSet::default(),
                76,
            ),
            Ok(GatewayOk::SessionRootsAttested {
                index_complete: true,
                missing_live: 0,
            })
        );
        assert!(!gateway.snapshot().session_index_incomplete);
    }

    #[test]
    fn multidevice_empty_attest_cannot_clear_another_devices_reseed_sessions() {
        let (mut gateway, owner, genesis_head) = fresh_with_genesis();
        let second = key(2);
        let control_head =
            add_second_roster_device(&mut gateway, &owner, &second, genesis_head, 80);
        mark_reseed_token(&mut gateway);

        assert_eq!(
            attest_roots(
                &mut gateway,
                &owner,
                control_head,
                crate::roots::RootSet::default(),
                81,
            ),
            Ok(GatewayOk::SessionRootsAttested {
                index_complete: false,
                missing_live: 0,
            })
        );
        assert_eq!(gateway.missing_session_roots_attesters(), vec![[0x02; 16]]);
        let gc_wire = signed(
            &owner,
            Operation::GcPlanSubmit,
            [0; 32],
            &[],
            control_head,
            82,
        );
        assert_eq!(
            gateway.process(&gc_wire, 100),
            Err(GatewayError::Precondition(
                "session index incomplete after reseed"
            ))
        );

        let second_session = [0xD2; 16];
        assert_eq!(
            attest_roots(
                &mut gateway,
                &second,
                control_head,
                one_live_root(second_session, [0xD3; 32]),
                83,
            ),
            Ok(GatewayOk::SessionRootsAttested {
                index_complete: false,
                missing_live: 1,
            })
        );
        register_attested_session(&mut gateway, &second, control_head, second_session, 84);
        assert!(!gateway.snapshot().session_index_incomplete);
    }

    #[test]
    fn multidevice_attested_live_union_clears_after_both_reregister() {
        let (mut gateway, owner, genesis_head) = fresh_with_genesis();
        let second = key(2);
        let control_head =
            add_second_roster_device(&mut gateway, &owner, &second, genesis_head, 85);
        mark_reseed_token(&mut gateway);
        let first_session = [0xE1; 16];
        let second_session = [0xE2; 16];

        attest_roots(
            &mut gateway,
            &owner,
            control_head,
            one_live_root(first_session, [0xE3; 32]),
            86,
        )
        .unwrap();
        attest_roots(
            &mut gateway,
            &second,
            control_head,
            one_live_root(second_session, [0xE4; 32]),
            87,
        )
        .unwrap();
        assert_eq!(gateway.snapshot().session_roots_attested.len(), 2);
        register_attested_session(&mut gateway, &owner, control_head, first_session, 88);
        assert!(gateway.snapshot().session_index_incomplete);
        register_attested_session(&mut gateway, &second, control_head, second_session, 89);
        assert!(!gateway.snapshot().session_index_incomplete);
    }

    #[test]
    fn roster_revocation_removes_missing_attester_from_reseed_fence() {
        let (mut gateway, owner, genesis_head) = fresh_with_genesis();
        let second = key(2);
        let control_head =
            add_second_roster_device(&mut gateway, &owner, &second, genesis_head, 90);
        mark_reseed_token(&mut gateway);
        attest_roots(
            &mut gateway,
            &owner,
            control_head,
            crate::roots::RootSet::default(),
            91,
        )
        .unwrap();
        assert_eq!(gateway.missing_session_roots_attesters(), vec![[0x02; 16]]);

        let revoke = sign_record(
            control_head,
            2,
            &owner,
            RecordBody::RosterRevoke {
                revoked_pubkey: second.verifying_key().to_bytes(),
                reason_class: 0,
                ts: 3,
            },
        );
        let revoke_wire = crate::control::record_to_bytes(&revoke);
        let wire = signed(
            &owner,
            Operation::ControlHeadCas,
            control_head,
            &revoke_wire,
            control_head,
            92,
        );
        assert!(matches!(
            gateway.process(&wire, 100),
            Ok(GatewayOk::ControlAppended { .. })
        ));
        assert!(!gateway.snapshot().session_index_incomplete);
        assert!(gateway.missing_session_roots_attesters().is_empty());
    }

    #[test]
    fn genesis_only_once_and_only_self_signed() {
        let (mut gw, d, _) = fresh_with_genesis();
        let g_wire = crate::control::record_to_bytes(&genesis_record(&d));
        let body = signed(&d, Operation::GenesisCreate, [0; 32], &g_wire, [0; 32], 4);
        assert_eq!(
            gw.process(&body, 100),
            Err(GatewayError::Precondition("account already created"))
        );

        // A genesis record signed by X inside an envelope signed by Y.
        let mut gw2 = Gateway::load(GatewayState::default()).unwrap();
        let outsider = key(7);
        let g_wire = crate::control::record_to_bytes(&genesis_record(&d));
        let body = signed(
            &outsider,
            Operation::GenesisCreate,
            [0; 32],
            &g_wire,
            [0; 32],
            5,
        );
        assert_eq!(
            gw2.process(&body, 100),
            Err(GatewayError::Precondition(
                "envelope signer must be genesis device"
            ))
        );
    }

    #[test]
    fn control_append_and_revoked_device_loses_access() {
        let (mut gw, d, control_head) = fresh_with_genesis();
        let d2 = key(2);

        // Add device 2 via CONTROL_HEAD_CAS.
        let add = sign_record(
            control_head,
            1,
            &d,
            RecordBody::RosterAdd {
                new_pubkey: d2.verifying_key().to_bytes(),
                device_pseudonym: [0x02; 16],
                ts: 2,
            },
        );
        let add_wire = crate::control::record_to_bytes(&add);
        let body = signed(
            &d,
            Operation::ControlHeadCas,
            control_head,
            &add_wire,
            control_head,
            6,
        );
        let GatewayOk::ControlAppended { head: head2, seq } = gw.process(&body, 100).unwrap()
        else {
            panic!("append");
        };
        assert_eq!(seq, 1);

        // Device 2 can now mutate (its own head cell)…
        reserve_then_cas(&mut gw, &d2, head2, 0x40, 70);
        let op = cas_body([0x02; 16], 0x40, 0, None, 0xE1);
        let body = signed(&d2, Operation::ManifestHeadCas, [0; 32], &op, head2, 7);
        assert_eq!(gw.process(&body, 100).unwrap(), GatewayOk::HeadCasOk);

        // Revoke device 2; its envelopes now fail — and an envelope
        // signed against the PRE-revocation head fails too
        // (STALE_CONTROL_HEAD closes the race).
        let revoke = sign_record(
            head2,
            2,
            &d,
            RecordBody::RosterRevoke {
                revoked_pubkey: d2.verifying_key().to_bytes(),
                reason_class: 0,
                ts: 3,
            },
        );
        let revoke_wire = crate::control::record_to_bytes(&revoke);
        let body = signed(&d, Operation::ControlHeadCas, head2, &revoke_wire, head2, 8);
        let GatewayOk::ControlAppended { head: head3, .. } = gw.process(&body, 100).unwrap() else {
            panic!("append");
        };

        let op = cas_body([0x02; 16], 0x41, 0, None, 0xE2);
        let body = signed(&d2, Operation::ManifestHeadCas, [0; 32], &op, head2, 9);
        assert_eq!(
            gw.process(&body, 100),
            Err(GatewayError::Req(ReqError::StaleControlHead))
        );
        let body = signed(&d2, Operation::ManifestHeadCas, [0; 32], &op, head3, 10);
        assert_eq!(
            gw.process(&body, 100),
            Err(GatewayError::Req(ReqError::UnauthorizedSigner))
        );
    }

    #[test]
    fn replay_expiry_and_cross_device_cells() {
        let (mut gw, d, control_head) = fresh_with_genesis();
        reserve_then_cas(&mut gw, &d, control_head, 0x50, 60);
        let op = cas_body([0x01; 16], 0x50, 0, None, 0xE1);

        // Expired envelope (explicit short expiry).
        let req = sign_req(
            &d,
            [0xAA; 16],
            Operation::ManifestHeadCas,
            [0; 32],
            &op,
            [11; 16],
            [11; 24],
            10_000,
            control_head,
            0,
        );
        let body = wire_body(&req, &op);
        assert_eq!(gw.process(&body, 20_000), Err(GatewayError::Expired));

        // Successful op, then the SAME wire replayed → nonce.
        let body = signed(
            &d,
            Operation::ManifestHeadCas,
            [0; 32],
            &op,
            control_head,
            12,
        );
        assert_eq!(gw.process(&body, 100).unwrap(), GatewayOk::HeadCasOk);
        assert_eq!(gw.process(&body, 100), Err(GatewayError::NonceReplayed));

        // A device cannot move another device's head cell.
        let foreign = cas_body([0x99; 16], 0x50, 0, None, 0xE1);
        let body = signed(
            &d,
            Operation::ManifestHeadCas,
            [0; 32],
            &foreign,
            control_head,
            13,
        );
        assert_eq!(
            gw.process(&body, 100),
            Err(GatewayError::Precondition(
                "head cell belongs to another device"
            ))
        );
    }

    #[test]
    fn torn_delete_queue_and_pin_ledgers_fail_load() {
        let id = [0x44; 16];
        let mut state = GatewayState::default();
        state.objects.insert(
            id,
            ObjectRow {
                bytes: 10,
                pin_count: 0,
                object_type: ObjectType::Chunk as u8,
                upload_seq: 1,
                wire_b3: [2; 32],
                state: ObjectState::DeletePending,
            },
        );
        state.upload_seq_hi = 1;
        assert!(matches!(
            Gateway::load(state),
            Err(GatewayError::CorruptState)
        ));

        let mut state = GatewayState::default();
        state.objects.insert(
            id,
            ObjectRow {
                bytes: 10,
                pin_count: 1,
                object_type: ObjectType::Chunk as u8,
                upload_seq: 1,
                wire_b3: [2; 32],
                state: ObjectState::Live,
            },
        );
        state.upload_seq_hi = 1;
        assert!(matches!(
            Gateway::load(state),
            Err(GatewayError::CorruptState)
        ));
    }

    #[test]
    fn corrupt_state_refuses_to_serve() {
        let (gw, _, _) = fresh_with_genesis();
        let mut state = gw.state;
        // Flip a byte inside the stored genesis record.
        let mid = state.chain[0].len() / 2;
        state.chain[0][mid] ^= 1;
        assert_eq!(Gateway::load(state).err(), Some(GatewayError::CorruptState));
    }

    /// §12.4 journal-intent chains: gapless per device, idempotent
    /// same-content replay, cross-device registration refused.
    #[test]
    fn journal_intent_chain_discipline() {
        let (mut gw, d, control_head) = fresh_with_genesis();
        for (seq, oid) in (0xA0u8..=0xA4).enumerate() {
            gw.state.objects.insert(
                [oid; 16],
                ObjectRow {
                    bytes: 64,
                    pin_count: 0,
                    object_type: ObjectType::JournalIntent as u8,
                    upload_seq: seq as u64 + 1,
                    wire_b3: [oid; 32],
                    state: ObjectState::Live,
                },
            );
        }
        gw.state.objects.insert(
            [0xEE; 16],
            ObjectRow {
                bytes: 64,
                pin_count: 0,
                object_type: ObjectType::JournalIntent as u8,
                upload_seq: 6,
                wire_b3: [0xEE; 32],
                state: ObjectState::Live,
            },
        );
        gw.state.objects.insert(
            [0xB0; 16],
            ObjectRow {
                bytes: 64,
                pin_count: 0,
                object_type: ObjectType::JournalIntent as u8,
                upload_seq: 7,
                wire_b3: [0xB0; 32],
                state: ObjectState::Live,
            },
        );
        gw.state.upload_seq_hi = 7;
        let intent = |seq: u64, oid: u8, kind: u8| {
            let mut op = Vec::new();
            op.extend_from_slice(&[0x01; 16]); // own pseudonym
            op.extend_from_slice(&seq.to_le_bytes());
            op.extend_from_slice(&[oid; 16]);
            op.push(kind);
            op
        };
        let send = |gw: &mut Gateway, op: &[u8], nonce: u8| {
            let body = signed(
                &d,
                Operation::JournalIntentAppend,
                [0; 32],
                op,
                control_head,
                nonce,
            );
            gw.process(&body, 100)
        };

        assert_eq!(
            send(&mut gw, &intent(0, 0xA0, 0), 70).unwrap(),
            GatewayOk::IntentRegistered { intent_seq: 0 }
        );
        assert_eq!(
            send(&mut gw, &intent(1, 0xA1, 1), 71).unwrap(),
            GatewayOk::IntentRegistered { intent_seq: 1 }
        );
        // Gap refused.
        assert_eq!(
            send(&mut gw, &intent(3, 0xA3, 0), 72),
            Err(GatewayError::Precondition(
                "intent seq gap (chain is gapless)"
            ))
        );
        // Same-content replay of seq 1: idempotent.
        assert_eq!(
            send(&mut gw, &intent(1, 0xA1, 1), 73).unwrap(),
            GatewayOk::IntentRegistered { intent_seq: 1 }
        );
        // Different content under seq 1: refused.
        assert_eq!(
            send(&mut gw, &intent(1, 0xEE, 1), 74),
            Err(GatewayError::Precondition(
                "intent seq already bound differently"
            ))
        );
        // Another device's chain: refused.
        let mut foreign = Vec::new();
        foreign.extend_from_slice(&[0x99; 16]);
        foreign.extend_from_slice(&0u64.to_le_bytes());
        foreign.extend_from_slice(&[0xB0; 16]);
        foreign.push(0);
        assert_eq!(
            send(&mut gw, &foreign, 75),
            Err(GatewayError::Precondition(
                "intent chain belongs to another device"
            ))
        );
    }

    fn journal_request_fixture() -> (SignedReq, Vec<u8>, RosterState) {
        let (gateway, device, head) = fresh_with_genesis();
        let mut body = Vec::new();
        body.extend_from_slice(&[0x01; 16]);
        body.extend_from_slice(&0u64.to_le_bytes());
        body.extend_from_slice(&[0xA0; 16]);
        body.push(0);
        let request = sign_req(
            &device,
            [0xAA; 16],
            Operation::JournalIntentAppend,
            [0; 32],
            &body,
            [0xA0; 16],
            [0xA0; 24],
            120_100,
            head,
            0,
        );
        (request, body, gateway.roster.unwrap())
    }

    fn parsed_journal_request() -> JournalIntentAppendRequest {
        let (request, body, roster) = journal_request_fixture();
        verify_journal_intent_request(&request, &body, Some(&roster), 0).unwrap()
    }

    #[test]
    fn journal_envelope_expiry_guard_refuses_expired_requests() {
        let (request, _, _) = journal_request_fixture();
        assert_eq!(
            verify_journal_intent_envelope_fences(&request, 120_100, 0, false, false, false),
            Err(GatewayError::Expired)
        );
    }

    #[test]
    fn journal_envelope_window_guard_refuses_far_future_expiry() {
        let (mut request, _, _) = journal_request_fixture();
        request.expiry_do_ms = 100 + MAX_ENVELOPE_WINDOW_MS + 1;
        assert_eq!(
            verify_journal_intent_envelope_fences(&request, 100, 0, false, false, false),
            Err(GatewayError::Precondition(
                "envelope expiry exceeds the freshness window"
            ))
        );
    }

    #[test]
    fn journal_envelope_nonce_guard_refuses_replay() {
        let (request, _, _) = journal_request_fixture();
        assert_eq!(
            verify_journal_intent_envelope_fences(&request, 100, 0, true, false, false),
            Err(GatewayError::NonceReplayed)
        );
    }

    #[test]
    fn journal_envelope_generation_guard_refuses_stale_generation() {
        let (request, _, _) = journal_request_fixture();
        assert_eq!(
            verify_journal_intent_envelope_fences(&request, 100, 1, false, false, false),
            Err(GatewayError::Req(ReqError::StaleGeneration))
        );
    }

    #[test]
    fn device_auth_mint_survives_the_purge_fence_while_ordinary_writes_do_not() {
        // The sweep is the only legal operation on a purging account and it needs
        // a device credential to run unattended. The control arm is what makes this
        // non-vacuous: the SAME fence helper must still refuse an ordinary write,
        // so this proves an exemption rather than a disabled fence.
        let (request, _, _) = journal_request_fixture();
        assert_eq!(
            verify_device_auth_fences(&request, 100, 0, false, true, false),
            Ok(()),
            "a mint must remain admissible while the account is purging"
        );
        assert_eq!(
            verify_journal_intent_envelope_fences(&request, 100, 0, false, true, false),
            Err(GatewayError::Precondition("account is being purged")),
            "the purge fence must still refuse ordinary writes"
        );
        // And the exemption is scoped to purge only: a reseed freeze still bites.
        assert_eq!(
            verify_device_auth_fences(&request, 100, 0, false, false, true),
            Err(GatewayError::Precondition(
                "account writes are frozen pending post-reseed head confirmation"
            )),
            "the purge exemption must not weaken the reseed freeze"
        );
    }

    #[test]
    fn journal_envelope_purge_guard_refuses_writes() {
        let (request, _, _) = journal_request_fixture();
        assert_eq!(
            verify_journal_intent_envelope_fences(&request, 100, 0, false, true, false),
            Err(GatewayError::Precondition("account is being purged"))
        );
    }

    #[test]
    fn journal_envelope_reseed_guard_refuses_frozen_writes() {
        let (request, _, _) = journal_request_fixture();
        assert_eq!(
            verify_journal_intent_envelope_fences(&request, 100, 0, false, false, true),
            Err(GatewayError::Precondition(
                "account writes are frozen pending post-reseed head confirmation"
            ))
        );
    }

    #[test]
    fn journal_request_account_guard_refuses_missing_account() {
        let (request, body, _) = journal_request_fixture();
        assert_eq!(
            verify_journal_intent_request(&request, &body, None, 0),
            Err(GatewayError::Precondition("no account"))
        );
    }

    #[test]
    fn journal_request_account_binding_guard_refuses_wrong_account() {
        let (mut request, body, roster) = journal_request_fixture();
        request.account_id = [0xAB; 16];
        assert_eq!(
            verify_journal_intent_request(&request, &body, Some(&roster), 0),
            Err(GatewayError::Req(ReqError::WrongAccount))
        );
    }

    #[test]
    fn journal_request_body_binding_guard_refuses_changed_body() {
        let (request, mut body, roster) = journal_request_fixture();
        body[24] ^= 1;
        assert_eq!(
            verify_journal_intent_request(&request, &body, Some(&roster), 0),
            Err(GatewayError::Req(ReqError::BodyMismatch))
        );
    }

    #[test]
    fn journal_request_signature_guard_refuses_bad_signature() {
        let (mut request, body, roster) = journal_request_fixture();
        request.sig[0] ^= 1;
        assert_eq!(
            verify_journal_intent_request(&request, &body, Some(&roster), 0),
            Err(GatewayError::Req(ReqError::BadSignature))
        );
    }

    #[test]
    fn journal_request_head_guard_refuses_stale_control_head() {
        let (_, body, roster) = journal_request_fixture();
        let stranger = key(1);
        let request = sign_req(
            &stranger,
            [0xAA; 16],
            Operation::JournalIntentAppend,
            [0; 32],
            &body,
            [0xA0; 16],
            [0xA1; 24],
            120_100,
            [0xEF; 32],
            0,
        );
        assert_eq!(
            verify_journal_intent_request(&request, &body, Some(&roster), 0),
            Err(GatewayError::Req(ReqError::StaleControlHead))
        );
    }

    #[test]
    fn journal_request_membership_guard_refuses_unknown_signer() {
        let (_, body, roster) = journal_request_fixture();
        let stranger = key(2);
        let request = sign_req(
            &stranger,
            [0xAA; 16],
            Operation::JournalIntentAppend,
            [0; 32],
            &body,
            [0xA0; 16],
            [0xA2; 24],
            120_100,
            roster.head,
            0,
        );
        assert_eq!(
            verify_journal_intent_request(&request, &body, Some(&roster), 0),
            Err(GatewayError::Req(ReqError::UnauthorizedSigner))
        );
    }

    #[test]
    fn journal_request_generation_guard_refuses_stale_generation() {
        let (request, body, roster) = journal_request_fixture();
        assert_eq!(
            verify_journal_intent_request(&request, &body, Some(&roster), 1),
            Err(GatewayError::Req(ReqError::StaleGeneration))
        );
    }

    #[test]
    fn journal_request_length_guard_refuses_malformed_body() {
        let (_, body, roster) = journal_request_fixture();
        for (nonce, malformed) in [
            (0xA3, body[..40].to_vec()),
            (0xA4, {
                let mut long = body.clone();
                long.push(0);
                long
            }),
        ] {
            let request = sign_req(
                &key(1),
                [0xAA; 16],
                Operation::JournalIntentAppend,
                [0; 32],
                &malformed,
                [0xA0; 16],
                [nonce; 24],
                120_100,
                roster.head,
                0,
            );
            assert_eq!(
                verify_journal_intent_request(&request, &malformed, Some(&roster), 0),
                Err(GatewayError::Malformed)
            );
        }
    }

    #[test]
    fn journal_request_kind_guard_refuses_unknown_kind() {
        let (_, mut body, roster) = journal_request_fixture();
        body[40] = 3;
        let request = sign_req(
            &key(1),
            [0xAA; 16],
            Operation::JournalIntentAppend,
            [0; 32],
            &body,
            [0xA0; 16],
            [0xA4; 24],
            120_100,
            roster.head,
            0,
        );
        assert_eq!(
            verify_journal_intent_request(&request, &body, Some(&roster), 0),
            Err(GatewayError::Malformed)
        );
    }

    #[test]
    fn journal_object_guard_requires_registered_live_journal_type() {
        let request = parsed_journal_request();
        let input = JournalIntentAppendFenceInput {
            object_is_live_journal: false,
            tail_seq: None,
            existing: None,
        };
        assert_eq!(
            verify_journal_intent_fences(&input, &request),
            Err(GatewayError::Precondition(
                "journal object must be Worker-registered and live"
            ))
        );
    }

    #[test]
    fn journal_owner_guard_requires_signers_own_chain() {
        let mut request = parsed_journal_request();
        request.pseudonym = [0x02; 16];
        let input = JournalIntentAppendFenceInput {
            object_is_live_journal: true,
            tail_seq: None,
            existing: None,
        };
        assert_eq!(
            verify_journal_intent_fences(&input, &request),
            Err(GatewayError::Precondition(
                "intent chain belongs to another device"
            ))
        );
    }

    #[test]
    fn journal_gap_guard_requires_the_next_sequence() {
        let mut request = parsed_journal_request();
        request.intent_seq = 2;
        let input = JournalIntentAppendFenceInput {
            object_is_live_journal: true,
            tail_seq: Some(0),
            existing: None,
        };
        assert_eq!(
            verify_journal_intent_fences(&input, &request),
            Err(GatewayError::Precondition(
                "intent seq gap (chain is gapless)"
            ))
        );
    }

    #[test]
    fn journal_existing_binding_guard_refuses_different_content() {
        let request = parsed_journal_request();
        let input = JournalIntentAppendFenceInput {
            object_is_live_journal: true,
            tail_seq: Some(0),
            existing: Some(([0xA1; 16], request.kind)),
        };
        assert_eq!(
            verify_journal_intent_fences(&input, &request),
            Err(GatewayError::Precondition(
                "intent seq already bound differently"
            ))
        );
    }

    #[test]
    fn journal_transition_distinguishes_append_and_idempotent_replay() {
        let request = parsed_journal_request();
        let append = JournalIntentAppendFenceInput {
            object_is_live_journal: true,
            tail_seq: None,
            existing: None,
        };
        assert_eq!(
            verify_journal_intent_fences(&append, &request),
            Ok(JournalIntentAppendTransition::Append)
        );
        let replay = JournalIntentAppendFenceInput {
            object_is_live_journal: true,
            tail_seq: Some(0),
            existing: Some((request.object_id, request.kind)),
        };
        assert_eq!(
            verify_journal_intent_fences(&replay, &request),
            Ok(JournalIntentAppendTransition::Existing)
        );
    }

    #[test]
    fn journal_sequence_max_replay_returns_typed_result_without_panicking() {
        let mut request = parsed_journal_request();
        request.intent_seq = u64::MAX;
        let input = JournalIntentAppendFenceInput {
            object_is_live_journal: true,
            tail_seq: Some(u64::MAX),
            existing: Some((request.object_id, request.kind)),
        };
        assert_eq!(
            verify_journal_intent_fences(&input, &request),
            Ok(JournalIntentAppendTransition::Existing)
        );
    }

    #[test]
    fn unimplemented_ops_are_typed() {
        let (mut gw, d, control_head) = fresh_with_genesis();
        let body = signed(&d, Operation::QuotaReserve, [0; 32], b"x", control_head, 14);
        assert_eq!(
            gw.process(&body, 100),
            Err(GatewayError::NotImplemented(Operation::QuotaReserve))
        );
        // Operations 22-27 (ManifestRetire, ManifestRescue,
        // RetentionPolicySet, RegisterHistorical, RegistrationComplete,
        // MigrationExclude) are now implemented. A malformed body must
        // return a typed error (Malformed or Precondition), never
        // NotImplemented — proving the dispatch reaches the executor.
        for operation in Operation::all()
            .iter()
            .copied()
            .filter(|operation| (*operation as u8) >= 22)
        {
            let body = signed(
                &d,
                operation,
                [0; 32],
                b"retirement-body",
                control_head,
                operation as u8,
            );
            let result = gw.process(&body, 100);
            assert!(
                !matches!(result, Err(GatewayError::NotImplemented(_))),
                "implemented operation {operation:?} must not return NotImplemented, got {result:?}"
            );
        }
        assert_eq!(
            Operation::all()
                .iter()
                .filter(|operation| operation.is_manifest_retire())
                .count(),
            1
        );
    }

    #[test]
    fn retention_registry_incompleteness_freezes_generic_gc() {
        let (mut gw, d, control_head) = fresh_with_genesis();
        gw.state.registry_incomplete.insert([0xAA; 16]);
        let body = signed(
            &d,
            Operation::GcPlanSubmit,
            [0; 32],
            b"not-a-plan",
            control_head,
            15,
        );
        assert_eq!(
            gw.process(&body, 100),
            Err(GatewayError::Precondition(
                "retention registry incomplete after reseed"
            ))
        );
    }

    /// DO_RESEED (§12.4): a lost DO rebuilds from the replayed chain +
    /// heads + intent index; the generation fences the old world; a
    /// LIVE DO refuses reseed outright.
    #[test]
    fn do_reseed_rebuilds_empty_do_and_fences() {
        // Build the "lost" DO's world: genesis + one published head +
        // a two-record intent chain.
        let (gw_old, d, control_head) = fresh_with_genesis();
        let genesis_wire = gw_old.state.chain[0].clone();
        let pseudonym = [0x01; 16];
        let head_ref: HeadRef = ([0xE1; 16], [0xE2; 32], 0, 1);

        let mut op = Vec::new();
        op.extend_from_slice(&1u32.to_le_bytes());
        op.extend_from_slice(&(genesis_wire.len() as u32).to_le_bytes());
        op.extend_from_slice(&genesis_wire);
        op.extend_from_slice(&1u32.to_le_bytes());
        op.extend_from_slice(&pseudonym);
        op.extend_from_slice(&head_ref.0);
        op.extend_from_slice(&head_ref.1);
        op.extend_from_slice(&head_ref.2.to_le_bytes());
        op.push(head_ref.3);
        op.extend_from_slice(&2u32.to_le_bytes());
        for (seq, oid, kind) in [(0u64, [0xAA; 16], 0u8), (1, [0xAB; 16], 1)] {
            op.extend_from_slice(&pseudonym);
            op.extend_from_slice(&seq.to_le_bytes());
            op.extend_from_slice(&oid);
            op.push(kind);
        }

        // A LIVE DO refuses.
        let mut gw_live = Gateway::load(gw_old.state).unwrap();
        let body = signed(&d, Operation::DoReseed, [0; 32], &op, control_head, 80);
        assert_eq!(
            gw_live.process(&body, 100),
            Err(GatewayError::Precondition(
                "reseed requires an empty account DO"
            ))
        );

        // An EMPTY DO rebuilds. The envelope claims the pre-loss
        // generation (0 here) via account_generation.
        let mut empty_after_eviction = GatewayHydration {
            quota_bytes: 1 << 30,
            ..Default::default()
        };
        empty_after_eviction.retire_receipts.insert(
            [0xEE; 32],
            RetireReceipt {
                phase: 2,
                candidate_count: 1,
                recorded_at_ms: 99,
            },
        );
        let mut gw_new = Gateway::load(GatewayState::from_hydration(empty_after_eviction)).unwrap();
        let body = signed(&d, Operation::DoReseed, [0; 32], &op, control_head, 81);
        assert_eq!(
            gw_new.process(&body, 100).unwrap(),
            GatewayOk::Reseeded {
                account_generation: 1,
                heads: 1
            }
        );
        assert_eq!(gw_new.state.heads[&pseudonym], head_ref);
        assert_eq!(gw_new.state.journal_intents[&pseudonym].len(), 2);
        assert_eq!(gw_new.state.retire_receipts[&[0xEE; 32]].phase, 2);
        // §10: reconstruction cannot recover closures, so every replayed
        // head must come back closure-incomplete (GC frozen until the
        // device republishes through head_cas).
        assert!(gw_new.state.head_closures.is_empty());
        assert!(gw_new.state.closure_incomplete.contains(&pseudonym));
        gw_new.complete_reseed_inventory(1).unwrap();

        // The fence: a pre-reseed envelope (generation 0 — what the
        // `signed` helper produces) dies at StaleGeneration.
        let op_stale = reserve_body(0x70, 0, 0x70, 1000, &[]);
        let body = signed(
            &d,
            Operation::ObjectReserve,
            [0; 32],
            &op_stale,
            control_head,
            82,
        );
        assert_eq!(
            gw_new.process(&body, 100),
            Err(GatewayError::Req(ReqError::StaleGeneration))
        );

        // Post-reseed traffic at the new generation works.
        let op2 = reserve_body(0x71, 0, 0x71, 1000, &[]);
        let req = sign_req(
            &d,
            [0xAA; 16],
            Operation::ObjectReserve,
            [0; 32],
            &op2,
            [83; 16],
            [83; 24],
            120_000,
            control_head,
            1, // the new generation
        );
        let body = wire_body(&req, &op2);
        assert_eq!(gw_new.process(&body, 100).unwrap(), GatewayOk::Reserved);

        // A marker floor forces a fresh DO to skip every generation up to
        // the externally recorded value, even when the request claims zero.
        let gw_floored = Gateway::load(GatewayState::from_hydration(GatewayHydration {
            quota_bytes: 1 << 30,
            ..Default::default()
        }))
        .unwrap();
        let body = signed(&d, Operation::DoReseed, [0; 32], &op, control_head, 85);
        assert_eq!(
            gw_floored
                .with_generation_floor(7)
                .process(&body, 100)
                .unwrap(),
            GatewayOk::Reseeded {
                account_generation: 8,
                heads: 1
            }
        );

        // Tampered reseed bodies fail closed.
        let mut evil = op.clone();
        let n = evil.len();
        evil[n - 1] = 9; // invalid intent kind
        let body = signed(&d, Operation::DoReseed, [0; 32], &evil, control_head, 84);
        let mut gw_fresh = Gateway::load(GatewayState::default()).unwrap();
        assert_eq!(gw_fresh.process(&body, 100), Err(GatewayError::Malformed));
    }

    /// §12.4 REOPEN RULE (audit #6): a MULTI-device reseed FREEZES
    /// writes until every non-reseeding device confirms its head (or
    /// the recovery authority overrides). The single-device case
    /// reopens immediately (covered by do_reseed_rebuilds_*).
    #[test]
    fn reseed_freezes_writes_until_devices_confirm() {
        use crate::control::{record_hash, record_to_bytes, sign_record, RecordBody};
        // Two-device roster: genesis d1 ([0x01]) + ROSTER_ADD d2 ([0x02]).
        let d1 = key(1);
        let d2 = key(2);
        let genesis = genesis_record(&d1);
        let g_wire = record_to_bytes(&genesis);
        let g_head = record_hash(&genesis);
        let add = sign_record(
            g_head,
            1,
            &d1,
            RecordBody::RosterAdd {
                new_pubkey: d2.verifying_key().to_bytes(),
                device_pseudonym: [0x02; 16],
                ts: 2,
            },
        );
        let add_wire = record_to_bytes(&add);
        let head2 = record_hash(&add);

        // Reseed op: both records + both device head cells + no intents.
        let cell1: HeadRef = ([0xE1; 16], [0xE2; 32], 0, 1);
        let cell2: HeadRef = ([0xF1; 16], [0xF2; 32], 0, 1);
        let mut op = Vec::new();
        op.extend_from_slice(&2u32.to_le_bytes());
        for w in [&g_wire, &add_wire] {
            op.extend_from_slice(&(w.len() as u32).to_le_bytes());
            op.extend_from_slice(w);
        }
        op.extend_from_slice(&2u32.to_le_bytes());
        for (p, c) in [([0x01u8; 16], cell1), ([0x02; 16], cell2)] {
            op.extend_from_slice(&p);
            op.extend_from_slice(&c.0);
            op.extend_from_slice(&c.1);
            op.extend_from_slice(&c.2.to_le_bytes());
            op.push(c.3);
        }
        op.extend_from_slice(&0u32.to_le_bytes()); // no intents

        // Reseed into an empty DO, signed by d1 (names the replayed head).
        let mut gw = Gateway::load(GatewayState::from_hydration(GatewayHydration {
            quota_bytes: 1 << 30,
            ..Default::default()
        }))
        .unwrap();
        let req = sign_req(
            &d1,
            [0xAA; 16],
            Operation::DoReseed,
            [0; 32],
            &op,
            [90; 16],
            [90; 24],
            120_000,
            head2,
            0,
        );
        let body = wire_body(&req, &op);
        assert_eq!(
            gw.process(&body, 100).unwrap(),
            GatewayOk::Reseeded {
                account_generation: 1,
                heads: 2
            }
        );
        gw.complete_reseed_inventory(1).unwrap();
        // d1 (the reseeder) counts confirmed; d2 is still pending → frozen.
        assert_eq!(
            gw.state
                .reseed_unconfirmed
                .as_ref()
                .unwrap()
                .iter()
                .copied()
                .collect::<Vec<_>>(),
            vec![[0x02; 16]]
        );

        // A write is FROZEN while confirmation is pending.
        let op_r = reserve_body(0x70, 0, 0x70, 1000, &[]);
        let req = sign_req(
            &d1,
            [0xAA; 16],
            Operation::ObjectReserve,
            [0; 32],
            &op_r,
            [91; 16],
            [91; 24],
            120_000,
            head2,
            1,
        );
        let body = wire_body(&req, &op_r);
        assert_eq!(
            gw.process(&body, 100),
            Err(GatewayError::Precondition(
                "account writes are frozen pending post-reseed head confirmation"
            ))
        );

        // d2 confirms its OWN head → its cell is set + writes reopen.
        let confirmed: HeadRef = ([0xC2; 16], [0xC3; 32], 0, 1);
        let mut cbody = Vec::new();
        cbody.extend_from_slice(&confirmed.0);
        cbody.extend_from_slice(&confirmed.1);
        cbody.extend_from_slice(&confirmed.2.to_le_bytes());
        cbody.push(confirmed.3);
        let req = sign_req(
            &d2,
            [0xAA; 16],
            Operation::ReseedConfirm,
            [0; 32],
            &cbody,
            [92; 16],
            [92; 24],
            120_000,
            head2,
            1,
        );
        let body = wire_body(&req, &cbody);
        assert_eq!(
            gw.process(&body, 100).unwrap(),
            GatewayOk::ReseedConfirmed { writes_open: true }
        );
        assert!(gw.state.reseed_unconfirmed.is_none(), "writes reopened");
        assert_eq!(
            gw.state.heads[&[0x02; 16]], confirmed,
            "d2's cell corrected to its truth"
        );

        // Now a write is admitted.
        let op_r = reserve_body(0x71, 0, 0x71, 1000, &[]);
        let req = sign_req(
            &d1,
            [0xAA; 16],
            Operation::ObjectReserve,
            [0; 32],
            &op_r,
            [93; 16],
            [93; 24],
            120_000,
            head2,
            1,
        );
        let body = wire_body(&req, &op_r);
        assert_eq!(gw.process(&body, 100).unwrap(), GatewayOk::Reserved);
    }

    fn account_purge_request_fixture() -> (SignedReq, Vec<u8>, RosterState, SigningKey) {
        let (gateway, device, control_head) = fresh_with_genesis();
        let body = b"purge-this-account-permanently".to_vec();
        let request = sign_req(
            &device,
            [0xAA; 16],
            Operation::AccountPurgeRequest,
            [0; 32],
            &body,
            [0x70; 16],
            [0x70; 24],
            120_100,
            control_head,
            0,
        );
        (request, body, gateway.roster.unwrap(), device)
    }

    #[test]
    fn account_purge_shared_envelope_fences_cover_every_wide_guard() {
        let (request, _, _, _) = account_purge_request_fixture();
        assert_eq!(
            verify_account_purge_envelope_fences(&request, 100, 0, false, false, false),
            Ok(())
        );
        assert_eq!(
            verify_account_purge_envelope_fences(&request, 100, 0, false, true, false),
            Ok(()),
            "a fresh re-request remains admissible after the purge flag is set"
        );
        assert_eq!(
            verify_account_purge_envelope_fences(&request, 120_100, 0, false, false, false),
            Err(GatewayError::Expired)
        );
        let mut far_future = request.clone();
        far_future.expiry_do_ms = 100 + MAX_ENVELOPE_WINDOW_MS + 1;
        assert_eq!(
            verify_account_purge_envelope_fences(&far_future, 100, 0, false, false, false),
            Err(GatewayError::Precondition(
                "envelope expiry exceeds the freshness window"
            ))
        );
        assert_eq!(
            verify_account_purge_envelope_fences(&request, 100, 0, true, false, false),
            Err(GatewayError::NonceReplayed)
        );
        assert_eq!(
            verify_account_purge_envelope_fences(&request, 100, 1, false, false, false),
            Err(GatewayError::Req(ReqError::StaleGeneration))
        );
        assert_eq!(
            verify_account_purge_envelope_fences(&request, 100, 0, false, false, true),
            Err(GatewayError::Precondition(
                "account writes are frozen pending post-reseed head confirmation"
            ))
        );
    }

    #[test]
    fn account_purge_shared_request_validation_covers_every_authority_guard() {
        let (request, body, roster, device) = account_purge_request_fixture();
        assert_eq!(
            verify_account_purge_request(&request, &body, &roster, 0),
            Ok(())
        );

        assert_eq!(
            verify_account_purge_request(&request, b"different body", &roster, 0),
            Err(GatewayError::Req(ReqError::BodyMismatch))
        );
        let mut bad_signature = request.clone();
        bad_signature.sig[0] ^= 1;
        assert_eq!(
            verify_account_purge_request(&bad_signature, &body, &roster, 0),
            Err(GatewayError::Req(ReqError::BadSignature))
        );
        let mut wrong_account = request.clone();
        wrong_account.account_id = [0xAB; 16];
        assert_eq!(
            verify_account_purge_request(&wrong_account, &body, &roster, 0),
            Err(GatewayError::Req(ReqError::WrongAccount))
        );
        let stale_head = sign_req(
            &device,
            roster.account_id,
            Operation::AccountPurgeRequest,
            [0; 32],
            &body,
            [0x71; 16],
            [0x71; 24],
            120_100,
            [0xEE; 32],
            0,
        );
        assert_eq!(
            verify_account_purge_request(&stale_head, &body, &roster, 0),
            Err(GatewayError::Req(ReqError::StaleControlHead))
        );
        let stranger = key(8);
        let unauthorized = sign_req(
            &stranger,
            roster.account_id,
            Operation::AccountPurgeRequest,
            [0; 32],
            &body,
            [0x72; 16],
            [0x72; 24],
            120_100,
            roster.head,
            0,
        );
        assert_eq!(
            verify_account_purge_request(&unauthorized, &body, &roster, 0),
            Err(GatewayError::Req(ReqError::UnauthorizedSigner))
        );
        let stale_generation = sign_req(
            &device,
            roster.account_id,
            Operation::AccountPurgeRequest,
            [0; 32],
            &body,
            [0x73; 16],
            [0x73; 24],
            120_100,
            roster.head,
            1,
        );
        assert_eq!(
            verify_account_purge_request(&stale_generation, &body, &roster, 0),
            Err(GatewayError::Req(ReqError::StaleGeneration))
        );
        let malformed_body = b"yes";
        let malformed = sign_req(
            &device,
            roster.account_id,
            Operation::AccountPurgeRequest,
            [0; 32],
            malformed_body,
            [0x74; 16],
            [0x74; 24],
            120_100,
            roster.head,
            0,
        );
        assert_eq!(
            verify_account_purge_request(&malformed, malformed_body, &roster, 0),
            Err(GatewayError::Malformed)
        );
    }

    /// §13 purge: typed confirmation body, terminal fence on every
    /// other op, idempotent re-request.
    #[test]
    fn purge_flag_and_fence() {
        let (mut gw, d, control_head) = fresh_with_genesis();
        // Wrong confirmation string → malformed, nothing flips.
        let body = signed(
            &d,
            Operation::AccountPurgeRequest,
            [0; 32],
            b"yes",
            control_head,
            70,
        );
        assert_eq!(gw.process(&body, 100), Err(GatewayError::Malformed));
        assert!(!gw.state.purging);

        let confirm = b"purge-this-account-permanently";
        let body = signed(
            &d,
            Operation::AccountPurgeRequest,
            [0; 32],
            confirm,
            control_head,
            71,
        );
        assert_eq!(gw.process(&body, 100).unwrap(), GatewayOk::PurgeAccepted);
        assert!(gw.state.purging);

        // Every other mutation is fenced.
        let op = reserve_body(0x60, 0, 0x60, 100, &[]);
        let body = signed(&d, Operation::ObjectReserve, [0; 32], &op, control_head, 72);
        assert_eq!(
            gw.process(&body, 100),
            Err(GatewayError::Precondition("account is being purged"))
        );
        // Re-request stays answerable (idempotent job kick).
        let body = signed(
            &d,
            Operation::AccountPurgeRequest,
            [0; 32],
            confirm,
            control_head,
            73,
        );
        assert_eq!(gw.process(&body, 100).unwrap(), GatewayOk::PurgeAccepted);
    }

    fn quota_adjust_request_fixture() -> (SignedReq, Vec<u8>, RosterState, SigningKey) {
        let (gateway, device, control_head) = fresh_with_genesis();
        let body = (2u64 << 30).to_le_bytes().to_vec();
        let request = sign_req(
            &device,
            [0xAA; 16],
            Operation::QuotaAdjust,
            [0; 32],
            &body,
            [0x74; 16],
            [0x74; 24],
            120_100,
            control_head,
            0,
        );
        (request, body, gateway.roster.unwrap(), device)
    }

    #[test]
    fn quota_adjust_shared_envelope_fences_cover_every_wide_guard() {
        let (request, _, _, _) = quota_adjust_request_fixture();
        assert_eq!(
            verify_quota_adjust_envelope_fences(&request, 100, 0, false, false, false),
            Ok(())
        );
        assert_eq!(
            verify_quota_adjust_envelope_fences(&request, 120_100, 0, false, false, false),
            Err(GatewayError::Expired)
        );
        let mut far_future = request.clone();
        far_future.expiry_do_ms = 100 + MAX_ENVELOPE_WINDOW_MS + 1;
        assert_eq!(
            verify_quota_adjust_envelope_fences(&far_future, 100, 0, false, false, false),
            Err(GatewayError::Precondition(
                "envelope expiry exceeds the freshness window"
            ))
        );
        assert_eq!(
            verify_quota_adjust_envelope_fences(&request, 100, 0, true, false, false),
            Err(GatewayError::NonceReplayed)
        );
        assert_eq!(
            verify_quota_adjust_envelope_fences(&request, 100, 1, false, false, false),
            Err(GatewayError::Req(ReqError::StaleGeneration))
        );
        assert_eq!(
            verify_quota_adjust_envelope_fences(&request, 100, 0, false, true, false),
            Err(GatewayError::Precondition("account is being purged"))
        );
        assert_eq!(
            verify_quota_adjust_envelope_fences(&request, 100, 0, false, false, true),
            Err(GatewayError::Precondition(
                "account writes are frozen pending post-reseed head confirmation"
            ))
        );
    }

    #[test]
    fn quota_adjust_shared_request_validation_covers_authority_and_floor() {
        let (request, body, roster, device) = quota_adjust_request_fixture();
        let requested_quota = 2u64 << 30;
        assert_eq!(
            verify_quota_adjust_request(&request, &body, &roster, 0, requested_quota),
            Ok(requested_quota),
            "a quota equal to durable used_bytes remains admissible"
        );
        assert_eq!(
            verify_quota_adjust_request(&request, &body, &roster, 0, requested_quota + 1),
            Err(GatewayError::Precondition(
                "quota cannot be lowered below current used_bytes"
            ))
        );
        assert_eq!(
            verify_quota_adjust_request(&request, b"different", &roster, 0, 0),
            Err(GatewayError::Req(ReqError::BodyMismatch))
        );
        let malformed_body = vec![1, 2, 3];
        let malformed = sign_req(
            &device,
            roster.account_id,
            Operation::QuotaAdjust,
            [0; 32],
            &malformed_body,
            [0x75; 16],
            [0x75; 24],
            120_100,
            roster.head,
            0,
        );
        assert_eq!(
            verify_quota_adjust_request(&malformed, &malformed_body, &roster, 0, 0),
            Err(GatewayError::Malformed)
        );
        let mut bad_signature = request.clone();
        bad_signature.sig[0] ^= 1;
        assert_eq!(
            verify_quota_adjust_request(&bad_signature, &body, &roster, 0, 0),
            Err(GatewayError::Req(ReqError::BadSignature))
        );
        let mut wrong_account = request.clone();
        wrong_account.account_id = [0xAB; 16];
        assert_eq!(
            verify_quota_adjust_request(&wrong_account, &body, &roster, 0, 0),
            Err(GatewayError::Req(ReqError::WrongAccount))
        );
        let stale_head = sign_req(
            &device,
            roster.account_id,
            Operation::QuotaAdjust,
            [0; 32],
            &body,
            [0x76; 16],
            [0x76; 24],
            120_100,
            [0xEE; 32],
            0,
        );
        assert_eq!(
            verify_quota_adjust_request(&stale_head, &body, &roster, 0, 0),
            Err(GatewayError::Req(ReqError::StaleControlHead))
        );
        let stranger = key(8);
        let unauthorized = sign_req(
            &stranger,
            roster.account_id,
            Operation::QuotaAdjust,
            [0; 32],
            &body,
            [0x77; 16],
            [0x77; 24],
            120_100,
            roster.head,
            0,
        );
        assert_eq!(
            verify_quota_adjust_request(&unauthorized, &body, &roster, 0, 0),
            Err(GatewayError::Req(ReqError::UnauthorizedSigner))
        );
        let stale_generation = sign_req(
            &device,
            roster.account_id,
            Operation::QuotaAdjust,
            [0; 32],
            &body,
            [0x78; 16],
            [0x78; 24],
            120_100,
            roster.head,
            1,
        );
        assert_eq!(
            verify_quota_adjust_request(&stale_generation, &body, &roster, 0, 0),
            Err(GatewayError::Req(ReqError::StaleGeneration))
        );
    }

    /// QUOTA_ADJUST: a roster-device-signed op that sets the data quota.
    /// A RAISE always admits; a LOWER is refused below current `used_bytes`
    /// (monotonic floor — the account can never be stranded over-quota by a
    /// bad lower); a LOWER to exactly `used_bytes` admits; an exact replay
    /// is nonce-refused; and a non-roster signer is refused.
    #[test]
    fn quota_adjust_raise_and_lower_floor() {
        let (mut gw, d, head) = fresh_with_genesis();
        // genesis quota is 1 GiB; raise to 32 GiB admits.
        let new_quota = 32u64 << 30;
        let body = signed_at(
            &d,
            Operation::QuotaAdjust,
            [0; 32],
            &new_quota.to_le_bytes(),
            head,
            90,
            100,
        );
        assert_eq!(
            gw.process(&body, 100).unwrap(),
            GatewayOk::QuotaAdjusted {
                quota_bytes: new_quota
            }
        );
        assert_eq!(gw.state.quota_bytes, new_quota);

        // Charge some used_bytes so the floor is non-trivial.
        let op = reserve_body(0x61, 0, 0x61, 1000, &[]);
        let body = signed_at(&d, Operation::ObjectReserve, [0; 32], &op, head, 91, 100);
        gw.process(&body, 100).unwrap();
        assert_eq!(gw.state.used_bytes, 1000);

        // LOWER below used_bytes is refused; quota unchanged.
        let below = 999u64.to_le_bytes();
        let body = signed_at(&d, Operation::QuotaAdjust, [0; 32], &below, head, 92, 100);
        assert_eq!(
            gw.process(&body, 100),
            Err(GatewayError::Precondition(
                "quota cannot be lowered below current used_bytes"
            ))
        );
        assert_eq!(gw.state.quota_bytes, new_quota);

        // LOWER to exactly used_bytes admits.
        let exact = 1000u64.to_le_bytes();
        let body = signed_at(&d, Operation::QuotaAdjust, [0; 32], &exact, head, 93, 100);
        assert_eq!(
            gw.process(&body, 100).unwrap(),
            GatewayOk::QuotaAdjusted { quota_bytes: 1000 }
        );
        assert_eq!(gw.state.quota_bytes, 1000);
    }

    /// QUOTA_ADJUST is nonce-protected: an exact replay is refused.
    #[test]
    fn quota_adjust_replay_is_refused() {
        let (mut gw, d, head) = fresh_with_genesis();
        let new_quota = 2u64 << 30;
        let body = signed_at(
            &d,
            Operation::QuotaAdjust,
            [0; 32],
            &new_quota.to_le_bytes(),
            head,
            94,
            100,
        );
        assert_eq!(
            gw.process(&body, 100).unwrap(),
            GatewayOk::QuotaAdjusted {
                quota_bytes: new_quota
            }
        );
        // Same nonce → replayed.
        assert_eq!(gw.process(&body, 100), Err(GatewayError::NonceReplayed));
    }

    /// FRESHNESS AND NONCE ARE CHECKED BEFORE ANY HANDLER RUNS, so a
    /// replayed or expired envelope never reaches `verify_req`'s head or
    /// membership checks at all.
    ///
    /// This is load-bearing for a design question that keeps being asked:
    /// a device stranded on a stale head cannot learn the current one,
    /// because the refusal is deliberately opaque. The obvious remedy is to
    /// disclose the head on refusal, and the standing objection has been that
    /// disclosure would be reachable by REPLAY, since freshness was believed
    /// to live behind the head check rather than in front of it.
    ///
    /// It does not. `process_with_seed` is the single entry for every signed
    /// operation and checks both before dispatch. So a replayed envelope is
    /// refused for its nonce and an expired one for its expiry, whatever the
    /// head says — which is what this test pins, in both directions, against
    /// a control proving the same envelope works when fresh and unused.
    ///
    /// What that leaves is a different and narrower objection: `verify_req`
    /// runs crypto against the key the request CARRIES, never consulting the
    /// roster, so a stranger can self-sign a FRESH envelope and reach the head
    /// check. Disclosure there would still be an unauthenticated read of the
    /// account's head. That is a bounded, current-possession-only leak rather
    /// than an unbounded replay oracle, and it is the real trade to argue.
    #[test]
    fn freshness_and_nonce_are_checked_before_the_head_check() {
        let (mut gw, d, head) = fresh_with_genesis();
        let wrong_head = [0x5C; 32];
        let op = 4u64.to_le_bytes();

        // CONTROL: fresh, unused, correct head — the same shape must work,
        // so a refusal below cannot be blamed on the request being malformed.
        let good = signed_at(&d, Operation::QuotaAdjust, [0; 32], &op, head, 60, 100);
        assert!(
            gw.process(&good, 100).is_ok(),
            "the control must succeed or the refusals below prove nothing"
        );

        // REPLAY beats the head check: same nonce, and now ALSO a wrong head.
        // If the head were checked first this would be StaleControlHead.
        let replayed = signed_at(
            &d,
            Operation::QuotaAdjust,
            [0; 32],
            &op,
            wrong_head,
            60,
            100,
        );
        assert_eq!(
            gw.process(&replayed, 100),
            Err(GatewayError::NonceReplayed),
            "a replayed envelope must be refused for its nonce before its head \
             is ever considered"
        );

        // EXPIRY beats the head check too: fresh nonce, wrong head, expired.
        let stale = sign_req(
            &d,
            [0xAA; 16],
            Operation::QuotaAdjust,
            [0; 32],
            &op,
            [61; 16],
            [61; 24],
            10_000,
            wrong_head,
            0,
        );
        assert_eq!(
            gw.process(&wire_body(&stale, &op), 20_000),
            Err(GatewayError::Expired),
            "an expired envelope must be refused for its expiry before its \
             head is ever considered"
        );

        // And the head check is genuinely reachable for a fresh, unused
        // envelope — otherwise the two assertions above would hold trivially
        // because nothing ever reaches it.
        let fresh_wrong_head = signed_at(
            &d,
            Operation::QuotaAdjust,
            [0; 32],
            &op,
            wrong_head,
            62,
            100,
        );
        assert_eq!(
            gw.process(&fresh_wrong_head, 100),
            Err(GatewayError::Req(ReqError::StaleControlHead)),
            "a fresh unused envelope with a wrong head must reach the head \
             check, or this test proves nothing about ordering"
        );

        // AND THE BOUND ON ALL OF THAT: a REFUSED request does not consume its
        // nonce — the insert at the end of `process_with_seed` runs only after
        // the handler succeeds. So the same envelope can be presented again and
        // reaches the head check again. The replay window is therefore bounded
        // by the envelope's own expiry (capped at MAX_ENVELOPE_WINDOW_MS)
        // rather than by nonce consumption, which is the honest shape of the
        // disclosure question: not unbounded, not zero.
        assert_eq!(
            gw.process(&fresh_wrong_head, 100),
            Err(GatewayError::Req(ReqError::StaleControlHead)),
            "a refused request must not burn its nonce, so re-presenting it \
             reaches the same refusal rather than NonceReplayed"
        );
        assert_eq!(
            gw.process(&fresh_wrong_head, 100 + MAX_ENVELOPE_WINDOW_MS),
            Err(GatewayError::Expired),
            "and the expiry is what finally closes that window"
        );
    }

    /// QUOTA_ADJUST requires a roster-device signature: a stranger's
    /// signature is refused and the quota is unchanged.
    #[test]
    fn quota_adjust_requires_roster_signer() {
        let (mut gw, _d, head) = fresh_with_genesis();
        let stranger = key(7);
        let new_quota = 2u64 << 30;
        let body = signed_at(
            &stranger,
            Operation::QuotaAdjust,
            [0; 32],
            &new_quota.to_le_bytes(),
            head,
            95,
            100,
        );
        assert!(gw.process(&body, 100).is_err());
        assert_eq!(gw.state.quota_bytes, 1 << 30);
    }

    /// Reseed refuses: chains failing verification, wrong-account
    /// chains, non-member envelope signers, gapped intent chains, and
    /// heads naming unknown devices.
    #[test]
    fn do_reseed_rejection_matrix() {
        let (gw_old, d, control_head) = fresh_with_genesis();
        let genesis_wire = gw_old.state.chain[0].clone();
        let stranger = key(9);

        let build = |heads: &[([u8; 16], HeadRef)], intents: &[([u8; 16], u64, u8)]| {
            let mut op = Vec::new();
            op.extend_from_slice(&1u32.to_le_bytes());
            op.extend_from_slice(&(genesis_wire.len() as u32).to_le_bytes());
            op.extend_from_slice(&genesis_wire);
            op.extend_from_slice(&(heads.len() as u32).to_le_bytes());
            for (p, h) in heads {
                op.extend_from_slice(p);
                op.extend_from_slice(&h.0);
                op.extend_from_slice(&h.1);
                op.extend_from_slice(&h.2.to_le_bytes());
                op.push(h.3);
            }
            op.extend_from_slice(&(intents.len() as u32).to_le_bytes());
            for (p, seq, kind) in intents {
                op.extend_from_slice(p);
                op.extend_from_slice(&seq.to_le_bytes());
                op.extend_from_slice(&[0xAA; 16]);
                op.push(*kind);
            }
            op
        };

        // Non-member signer.
        let op = build(&[], &[]);
        let body = signed(
            &stranger,
            Operation::DoReseed,
            [0; 32],
            &op,
            control_head,
            90,
        );
        let mut gw = Gateway::load(GatewayState::default()).unwrap();
        assert_eq!(
            gw.process(&body, 100),
            Err(GatewayError::Req(ReqError::UnauthorizedSigner))
        );

        // Gapped intent chain (seq 0 then 2).
        let op = build(&[], &[([0x01; 16], 0, 0), ([0x01; 16], 2, 1)]);
        let body = signed(&d, Operation::DoReseed, [0; 32], &op, control_head, 91);
        let mut gw = Gateway::load(GatewayState::default()).unwrap();
        assert_eq!(
            gw.process(&body, 100),
            Err(GatewayError::Precondition("reseed intent chain has gaps"))
        );

        // Head cell for a pseudonym the roster never enrolled.
        let op = build(&[([0x99; 16], ([1; 16], [2; 32], 0, 1))], &[]);
        let body = signed(&d, Operation::DoReseed, [0; 32], &op, control_head, 92);
        let mut gw = Gateway::load(GatewayState::default()).unwrap();
        assert_eq!(
            gw.process(&body, 100),
            Err(GatewayError::Precondition(
                "reseed head names an unknown device"
            ))
        );

        // A caller cannot replace the reconstructed session set with an
        // unsigned/client-asserted suffix; only authenticated recovery
        // records may eventually populate it.
        let mut op = build(&[], &[]);
        op.extend_from_slice(&1u32.to_le_bytes());
        op.extend_from_slice(&[0xAB; 16]);
        let body = signed(&d, Operation::DoReseed, [0; 32], &op, control_head, 93);
        let mut gw = Gateway::load(GatewayState::default()).unwrap();
        assert_eq!(
            gw.process(&body, 100),
            Err(GatewayError::Precondition(
                "reseed session index is not corroborated by signed recovery records"
            ))
        );
    }

    #[test]
    fn prepared_drain_exposes_audited_semantic_journal() {
        let (mut gateway, device, head) = fresh_with_genesis();
        let drain = gateway.prepared_drain();
        assert!(drain.audit_ran);
        assert!(drain.dirty.registers);
        assert_eq!(drain.dirty.chain_appended_from, Some(0));
        assert!(!drain.snapshot.chain.is_empty());
        let body = signed(
            &device,
            Operation::LeaseAcquire,
            [7; 32],
            &[8; 16],
            head,
            93,
        );
        gateway.process(&body, 100).unwrap();
        let drain = gateway.prepared_drain();
        assert!(drain.dirty.registers);
    }

    #[test]
    fn prepared_drain_omits_undirtied_object_rows() {
        let (mut gateway, device, head) = fresh_with_genesis();
        gateway.drain_committed();
        let object = |upload_seq| ObjectRow {
            bytes: 100,
            pin_count: 0,
            object_type: ObjectType::Chunk as u8,
            upload_seq,
            wire_b3: [upload_seq as u8; 32],
            state: ObjectState::Live,
        };
        for value in 0..64u8 {
            gateway
                .state
                .objects
                .insert([value; 16], object(value as u64 + 1));
        }
        gateway.state.upload_seq_hi = 64;
        let pinned = [0xFF; 16];
        gateway.state.objects.insert(pinned, object(65));
        gateway.state.upload_seq_hi = 65;
        let mut pin_body = vec![0];
        pin_body.extend_from_slice(&[0xA5; 16]);
        pin_body.extend_from_slice(&3_600_000u64.to_le_bytes());
        pin_body.extend_from_slice(&1u32.to_le_bytes());
        pin_body.extend_from_slice(&pinned);
        let body = signed(&device, Operation::RestorePin, [0; 32], &pin_body, head, 94);
        assert!(matches!(
            gateway.process(&body, 100),
            Ok(GatewayOk::PinSet { .. })
        ));

        let drain = gateway.prepared_drain();
        assert_eq!(drain.snapshot.objects.len(), 1);
        assert!(drain.snapshot.objects.contains_key(&pinned));
        assert_eq!(drain.snapshot.restore_pins.len(), 1);
    }
}

#[cfg(test)]
mod recovery_tests {
    use super::tests::*;
    use super::*;
    use crate::control::sign_record;
    use crate::signed_req::{sign_req, Operation};

    /// Total-loss recovery against the gateway: the RECOVERY_RESET
    /// control append is signed by the recovery AUTHORITY (no device
    /// key exists), lands as a bootstrap-predicate exception, and the
    /// new device is a functioning roster member afterwards. A
    /// non-authority signer with the same shape still fails.
    #[test]
    fn recovery_reset_bootstrap_append() {
        let (mut gw, _lost_device, control_head) = fresh_with_genesis();
        let recovery = key(9); // fresh_with_genesis names key(9) as the authority
        let new_device = key(7);

        let reset = sign_record(
            control_head,
            1,
            &recovery,
            RecordBody::RecoveryReset {
                new_device_pubkey: new_device.verifying_key().to_bytes(),
                device_pseudonym: [0x77; 16],
                recovery_authority_pubkey: recovery.verifying_key().to_bytes(),
                wrapper_epoch: 0,
                ts: 9,
            },
        );
        let wire = crate::control::record_to_bytes(&reset);

        // A RANDOM key signing the envelope (even with the valid
        // record inside) must fail — only the authority passes.
        let impostor = key(8);
        let body = {
            let req = sign_req(
                &impostor,
                [0xAA; 16],
                Operation::ControlHeadCas,
                control_head,
                &wire,
                [90; 16],
                [90; 24],
                120_000,
                control_head,
                0,
            );
            wire_body(&req, &wire)
        };
        assert!(
            gw.process(&body, 100).is_err(),
            "impostor envelope must fail"
        );

        // The authority's envelope passes.
        let body = {
            let req = sign_req(
                &recovery,
                [0xAA; 16],
                Operation::ControlHeadCas,
                control_head,
                &wire,
                [91; 16],
                [91; 24],
                120_000,
                control_head,
                0,
            );
            wire_body(&req, &wire)
        };
        let GatewayOk::ControlAppended { head, seq } = gw.process(&body, 100).unwrap() else {
            panic!("reset must append");
        };
        assert_eq!(seq, 1);

        // The recovered device can now mutate (reserve).
        let op = reserve_body(0x71, 0, 1, 100, &[]);
        let body = signed(
            &new_device,
            Operation::ObjectReserve,
            [0; 32],
            &op,
            head,
            92,
        );
        assert_eq!(gw.process(&body, 100).unwrap(), GatewayOk::Reserved);
    }
}

#[cfg(test)]
mod gc_tests {
    use super::tests::*;
    use super::*;
    use crate::control::{record_hash, record_to_bytes, sign_record};
    use ed25519_dalek::SigningKey;

    fn row(object_type: ObjectType, upload_seq: u64) -> ObjectRow {
        ObjectRow {
            bytes: 100,
            pin_count: 0,
            object_type: object_type as u8,
            upload_seq,
            wire_b3: [upload_seq as u8; 32],
            state: ObjectState::Live,
        }
    }

    fn pin_body(action: u8, pin_id: [u8; 16], ttl_ms: u64, ids: &[[u8; 16]]) -> Vec<u8> {
        let mut body = vec![action];
        body.extend_from_slice(&pin_id);
        body.extend_from_slice(&ttl_ms.to_le_bytes());
        body.extend_from_slice(&(ids.len() as u32).to_le_bytes());
        for id in ids {
            body.extend_from_slice(id);
        }
        body
    }

    fn acquire(
        gw: &mut Gateway,
        device: &SigningKey,
        head: [u8; 32],
        lease_id: [u8; 16],
        nonce: u8,
        now: u64,
    ) -> (u64, u64) {
        let body = signed_at(
            device,
            Operation::LeaseAcquire,
            [0; 32],
            &lease_id,
            head,
            nonce,
            now,
        );
        let GatewayOk::LeaseAcquired {
            sweep_epoch,
            inventory_cutoff,
        } = gw.process(&body, now).unwrap()
        else {
            panic!("lease acquisition failed")
        };
        (sweep_epoch, inventory_cutoff)
    }

    #[allow(clippy::too_many_arguments)]
    fn commit_and_run(
        gw: &mut Gateway,
        device: &SigningKey,
        head: [u8; 32],
        mut plan: GcPlan,
        append_nonce: u8,
        run_nonce: u8,
        now: u64,
    ) -> ([u8; 32], Result<GatewayOk, GatewayError>) {
        plan.plan_digest = plan
            .compute_digest(
                [0xAA; 16],
                gw.state.account_generation,
                device.verifying_key().to_bytes(),
            )
            .unwrap();
        let record = sign_record(
            head,
            plan.chain_seq,
            device,
            RecordBody::GcPlan {
                plan_digest: plan.plan_digest,
                sweep_epoch: plan.sweep_epoch,
                ts: now,
            },
        );
        let record_wire = record_to_bytes(&record);
        let append = signed_at(
            device,
            Operation::ControlHeadCas,
            head,
            &record_wire,
            head,
            append_nonce,
            now,
        );
        gw.process(&append, now).unwrap();
        let new_head = record_hash(&record);
        let plan_body = plan.to_body().unwrap();
        let execute = signed_at(
            device,
            Operation::GcPlanSubmit,
            plan.plan_digest,
            &plan_body,
            new_head,
            run_nonce,
            now,
        );
        (new_head, gw.process(&execute, now))
    }

    #[allow(clippy::too_many_arguments)]
    fn plan(
        gw: &Gateway,
        phase: u8,
        lease_id: [u8; 16],
        sweep_epoch: u64,
        cutoff: u64,
        chain_parent: [u8; 32],
        candidates: Vec<GcCandidate>,
        q_plan_digest: Option<[u8; 32]>,
    ) -> GcPlan {
        GcPlan {
            snapshot_digest: gw.snapshot_digest(lease_id).unwrap_or([0; 32]),
            phase,
            lease_id,
            sweep_epoch,
            inventory_cutoff: cutoff,
            chain_seq: gw.state.chain.len() as u64,
            chain_parent,
            gc_protection_generation: gw.state.gc_protection_generation,
            session_protection_generation: gw.state.session_protection_generation,
            expected_pin_generation: gw.state.pin_generation,
            expected_heads: gw.state.heads.clone(),
            candidates,
            client_live_set_digest: [0x55; 32],
            q_plan_digest,
            plan_digest: [0; 32],
        }
    }

    // The delete-time wedge: an orphaned Live object (finalized, never
    // head_cas'd, reservation lapsed) is in no head closure, so once the
    // reservation lapses GC legitimately collects it. With the Live bytes
    // still counted after expiry, confirm_r2_delete subtracts them exactly
    // once and lands at zero. Under the old unconditional refund used_bytes
    // was already 0 here, so the fail-closed guard tripped CorruptState and
    // the object wedged in pending_r2_delete forever.
    #[test]
    fn expired_reservation_live_bytes_delete_exactly_once() {
        let (mut gw, d, control_head) = fresh_with_genesis();
        let object_id = [0xC9; 16];
        let op = reserve_body_with_uploads(0x49, 0, 0x49, 1000, &[], &[object_id]);
        let body = signed_at(
            &d,
            Operation::ObjectReserve,
            [0; 32],
            &op,
            control_head,
            82,
            100,
        );
        assert_eq!(gw.process(&body, 100).unwrap(), GatewayOk::Reserved);
        assert_eq!(gw.state.used_bytes, 1000);
        // A Chunk so the orphaned Live object is GC-collectible once the
        // reservation lapses (only Chunk/Slab are remotely reclaimable).
        let binding = UploadBinding {
            pub_id: Some([0x49; 16]),
            attempt: 0,
            object_type: ObjectType::Chunk as u8,
            bytes: 1000,
            wire_b3: [9; 32],
        };
        gw.put_claim(0, object_id, binding.clone(), 100).unwrap();
        gw.put_finalize(0, object_id, &binding, 100).unwrap();
        assert!(matches!(
            gw.state.objects[&object_id].state,
            ObjectState::Live
        ));

        // Never head_cas; lapse the reservation. The Live bytes stay counted.
        let expired_now = 100 + 24 * 3600 * 1000 + 1;
        gw.expire_reservations(expired_now).unwrap();
        assert_eq!(gw.state.used_bytes, 1000, "Live bytes survive expiry");

        // Drive the normal two-phase quarantine -> delete -> confirm path.
        let upload_seq = gw.state.objects[&object_id].upload_seq;
        let (q_epoch, q_cutoff) = acquire(&mut gw, &d, control_head, [0x11; 16], 83, expired_now);
        let q = plan(
            &gw,
            1,
            [0x11; 16],
            q_epoch,
            q_cutoff,
            control_head,
            vec![GcCandidate {
                object_id,
                object_type: ObjectType::Chunk as u8,
                upload_seq,
                quarantined_at_ms: None,
                q_plan_digest: None,
            }],
            None,
        );
        let (head_after_q, result) =
            commit_and_run(&mut gw, &d, control_head, q, 84, 85, expired_now);
        assert!(matches!(
            result,
            Ok(GatewayOk::Quarantined { count: 1, .. })
        ));
        let (q_digest, q_at) = match gw.state.objects[&object_id].state {
            ObjectState::Quarantined {
                plan_digest,
                quarantined_at_ms,
            } => (plan_digest, quarantined_at_ms),
            _ => panic!("object not quarantined"),
        };

        let d_now = q_at + GC_GRACE_MS + 1;
        let (d_epoch, d_cutoff) = acquire(&mut gw, &d, head_after_q, [0x12; 16], 86, d_now);
        let d_plan = plan(
            &gw,
            2,
            [0x12; 16],
            d_epoch,
            d_cutoff,
            head_after_q,
            vec![GcCandidate {
                object_id,
                object_type: ObjectType::Chunk as u8,
                upload_seq,
                quarantined_at_ms: Some(q_at),
                q_plan_digest: Some(q_digest),
            }],
            Some(q_digest),
        );
        let (_, result) = commit_and_run(&mut gw, &d, head_after_q, d_plan, 87, 88, d_now);
        assert!(matches!(
            result,
            Ok(GatewayOk::DeletePending { count: 1, .. })
        ));

        let delete_entry = gw.state.pending_r2_delete[&object_id].clone();
        assert_eq!(
            gw.confirm_r2_delete(0, object_id, &delete_entry).unwrap(),
            DeleteConfirmOk::Retired { freed_bytes: 1000 }
        );
        assert_eq!(
            gw.state.used_bytes, 0,
            "delete subtracts the Live bytes exactly once"
        );
    }

    #[test]
    fn manifest_retire_two_phase_batch_binds_generation_and_drains_exact_bytes() {
        let (mut gw, device, mut control_head) = fresh_with_genesis();
        let target_device = [0x01; 16];
        let manifest = [0xB1; 16];
        let chunk = [0xB2; 16];
        gw.state.retention_n = 0;
        gw.state.rank_hi.insert(target_device, 1);
        gw.state
            .retention_registry_generation
            .insert(target_device, 0);
        gw.state.used_bytes = 300;
        gw.state.objects.insert(
            [0xB3; 16],
            ObjectRow {
                bytes: 100,
                pin_count: 0,
                object_type: ObjectType::Manifest as u8,
                upload_seq: 3,
                wire_b3: [3; 32],
                state: ObjectState::Live,
            },
        );
        gw.state.objects.insert(
            manifest,
            ObjectRow {
                bytes: 100,
                pin_count: 0,
                object_type: ObjectType::Manifest as u8,
                upload_seq: 1,
                wire_b3: [1; 32],
                state: ObjectState::Live,
            },
        );
        gw.state.objects.insert(
            chunk,
            ObjectRow {
                bytes: 100,
                pin_count: 0,
                object_type: ObjectType::Chunk as u8,
                upload_seq: 2,
                wire_b3: [2; 32],
                state: ObjectState::Live,
            },
        );
        gw.state.generation_registry.insert(
            (target_device, 1),
            GenerationEntry {
                device: target_device,
                rank: 1,
                manifest_id: [0xB3; 16],
                parent_manifest: [0; 16],
                closure: BTreeSet::from([[0xB3; 16]]),
                closure_bytes: 100,
                state: EntryState::ActiveRetained,
                registered_at_ms: 101,
                quarantined_at_ms: None,
                q_plan_digest: None,
                delete_completion: None,
            },
        );
        gw.state.generation_registry.insert(
            (target_device, 0),
            GenerationEntry {
                device: target_device,
                rank: 0,
                manifest_id: manifest,
                parent_manifest: [0; 16],
                closure: BTreeSet::from([manifest, chunk]),
                closure_bytes: 200,
                state: EntryState::RetirementEligible,
                registered_at_ms: 100,
                quarantined_at_ms: None,
                q_plan_digest: None,
                delete_completion: None,
            },
        );

        let append_record = |gw: &mut Gateway,
                             head: [u8; 32],
                             seq: u64,
                             signer: &SigningKey,
                             now: u64,
                             nonce: u8,
                             sweep_epoch: u64,
                             plan_digest: [u8; 32]| {
            let record = sign_record(
                head,
                seq,
                signer,
                RecordBody::GcPlan {
                    plan_digest,
                    sweep_epoch,
                    ts: now,
                },
            );
            let wire = record_to_bytes(&record);
            let append = signed_at(
                signer,
                Operation::ControlHeadCas,
                head,
                &wire,
                head,
                nonce,
                now,
            );
            gw.process(&append, now).unwrap();
            record_hash(&record)
        };
        let mut context = crate::client_ops::OpContext {
            account_id: [0xAA; 16],
            control_head,
            account_generation: 0,
            expiry_do_ms: 1_000,
        };
        let (q_epoch, q_cutoff) = acquire(&mut gw, &device, control_head, [0xC1; 16], 30, 200);
        let q_chain_parent = control_head;
        let mut q_body = crate::client_ops::manifest_retire(
            &device,
            &context,
            1,
            [0xC1; 16],
            q_epoch,
            q_cutoff,
            1,
            q_chain_parent,
            [0; 32],
            &[crate::client_ops::RetireClaimCandidate {
                device: target_device,
                rank: 0,
                manifest_id: manifest,
                quarantined_at_ms: 0,
                q_plan_digest: [0; 32],
                registry_generation: 0,
            }],
            [32; 24],
        )
        .unwrap();
        let q_request_len = u32::from_le_bytes(q_body[0..4].try_into().unwrap()) as usize;
        let q_request = crate::signed_req::req_from_bytes(&q_body[4..4 + q_request_len]).unwrap();
        let q_claim_digest = q_request.resource_id;
        control_head = append_record(
            &mut gw,
            control_head,
            1,
            &device,
            200,
            31,
            q_epoch,
            q_claim_digest,
        );
        context.control_head = control_head;
        q_body = crate::client_ops::manifest_retire(
            &device,
            &context,
            1,
            [0xC1; 16],
            q_epoch,
            q_cutoff,
            1,
            q_chain_parent,
            [0; 32],
            &[crate::client_ops::RetireClaimCandidate {
                device: target_device,
                rank: 0,
                manifest_id: manifest,
                quarantined_at_ms: 0,
                q_plan_digest: [0; 32],
                registry_generation: 0,
            }],
            [32; 24],
        )
        .unwrap();
        let q_result = gw.process(&q_body, 200);
        assert!(
            matches!(q_result, Ok(GatewayOk::RetireExecuted { phase: 1, .. })),
            "{q_result:?}"
        );
        let q_digest = gw.state.generation_registry[&(target_device, 0)]
            .q_plan_digest
            .unwrap();
        let q_at = gw.state.generation_registry[&(target_device, 0)]
            .quarantined_at_ms
            .unwrap();
        assert_eq!(gw.state.retention_registry_generation[&target_device], 1);

        let d_now = q_at + GC_GRACE_MS + 100;
        let (d_epoch, d_cutoff) = acquire(&mut gw, &device, control_head, [0xC2; 16], 33, d_now);
        let d_chain_parent = control_head;
        context.expiry_do_ms = d_now + 120_000;
        let mut d_body = crate::client_ops::manifest_retire(
            &device,
            &context,
            2,
            [0xC2; 16],
            d_epoch,
            d_cutoff,
            2,
            d_chain_parent,
            q_digest,
            &[crate::client_ops::RetireClaimCandidate {
                device: target_device,
                rank: 0,
                manifest_id: manifest,
                quarantined_at_ms: q_at,
                q_plan_digest: q_digest,
                registry_generation: 1,
            }],
            [35; 24],
        )
        .unwrap();
        let d_request_len = u32::from_le_bytes(d_body[0..4].try_into().unwrap()) as usize;
        let d_request = crate::signed_req::req_from_bytes(&d_body[4..4 + d_request_len]).unwrap();
        let d_claim_digest = d_request.resource_id;
        control_head = append_record(
            &mut gw,
            control_head,
            2,
            &device,
            d_now,
            34,
            d_epoch,
            d_claim_digest,
        );
        context.control_head = control_head;
        d_body = crate::client_ops::manifest_retire(
            &device,
            &context,
            2,
            [0xC2; 16],
            d_epoch,
            d_cutoff,
            2,
            d_chain_parent,
            q_digest,
            &[crate::client_ops::RetireClaimCandidate {
                device: target_device,
                rank: 0,
                manifest_id: manifest,
                quarantined_at_ms: q_at,
                q_plan_digest: q_digest,
                registry_generation: 1,
            }],
            [35; 24],
        )
        .unwrap();
        let d_result = gw.process(&d_body, d_now);
        assert!(
            matches!(d_result, Ok(GatewayOk::RetireExecuted { phase: 2, .. })),
            "{d_result:?}"
        );
        assert_eq!(gw.state.used_bytes, 300);
        assert_eq!(
            gw.state.generation_registry[&(target_device, 0)].delete_completion,
            Some(2)
        );
        let chunk_delete = gw.state.pending_r2_delete[&chunk].clone();
        let manifest_delete = gw.state.pending_r2_delete[&manifest].clone();
        gw.confirm_r2_delete(0, chunk, &chunk_delete).unwrap();
        assert_eq!(gw.state.used_bytes, 200);
        gw.confirm_r2_delete(0, manifest, &manifest_delete).unwrap();
        assert_eq!(gw.state.used_bytes, 100);
        assert_eq!(
            gw.state.generation_registry[&(target_device, 0)].state,
            EntryState::RetiredMetadata
        );
        assert_eq!(
            gw.confirm_r2_delete(0, manifest, &manifest_delete).unwrap(),
            DeleteConfirmOk::AlreadyRetired
        );
    }

    #[test]
    fn manifest_retire_d_keys_own_closure_exclusion_by_entry() {
        let (mut gw, device, control_head) = fresh_with_genesis();
        let target_device = [0x01; 16];
        let target_manifest = [0xD2; 16];
        let other_manifest = [0xD3; 16];
        let shared_chunk = [0xD4; 16];
        let q_digest = [0xE2; 32];
        let q_at = 100;
        let now = q_at + GC_GRACE_MS + 100;
        let shared_closure = BTreeSet::from([target_manifest, other_manifest, shared_chunk]);

        gw.state.retention_n = 0;
        gw.state
            .retention_registry_generation
            .insert(target_device, 1);
        gw.state.rank_hi.insert(target_device, 1);
        live_object(&mut gw, target_manifest, ObjectType::Manifest, 100);
        live_object(&mut gw, other_manifest, ObjectType::Manifest, 100);
        live_object(&mut gw, shared_chunk, ObjectType::Chunk, 100);
        gw.state.objects.get_mut(&target_manifest).unwrap().state = ObjectState::Quarantined {
            plan_digest: q_digest,
            quarantined_at_ms: q_at,
        };
        gw.state.generation_registry.insert(
            (target_device, 0),
            GenerationEntry {
                device: target_device,
                rank: 0,
                manifest_id: target_manifest,
                parent_manifest: [0; 16],
                closure: shared_closure.clone(),
                closure_bytes: 300,
                state: EntryState::Quarantined,
                registered_at_ms: q_at,
                quarantined_at_ms: Some(q_at),
                q_plan_digest: Some(q_digest),
                delete_completion: None,
            },
        );
        gw.state.generation_registry.insert(
            (target_device, 1),
            GenerationEntry {
                device: target_device,
                rank: 1,
                manifest_id: other_manifest,
                parent_manifest: target_manifest,
                closure: shared_closure,
                closure_bytes: 300,
                state: EntryState::ActiveRetained,
                registered_at_ms: q_at,
                quarantined_at_ms: None,
                q_plan_digest: None,
                delete_completion: None,
            },
        );

        let lease_id = [0xD5; 16];
        let (sweep_epoch, cutoff) = acquire(&mut gw, &device, control_head, lease_id, 240, now);
        let candidate = crate::client_ops::RetireClaimCandidate {
            device: target_device,
            rank: 0,
            manifest_id: target_manifest,
            quarantined_at_ms: q_at,
            q_plan_digest: q_digest,
            registry_generation: 1,
        };
        let (_, result) = commit_manifest_retire(
            &mut gw,
            &device,
            control_head,
            2,
            lease_id,
            sweep_epoch,
            cutoff,
            candidate,
            241,
            242,
            now,
        );
        assert!(
            matches!(result, Ok(GatewayOk::RetireExecuted { phase: 2, .. })),
            "{result:?}"
        );
        assert!(matches!(
            gw.state.objects[&target_manifest].state,
            ObjectState::DeletePending
        ));
        assert!(matches!(
            gw.state.objects[&other_manifest].state,
            ObjectState::Live
        ));
        assert!(matches!(
            gw.state.objects[&shared_chunk].state,
            ObjectState::Live
        ));
        assert_eq!(
            gw.state.generation_registry[&(target_device, 0)].delete_completion,
            Some(1)
        );
        assert!(!gw.state.pending_r2_delete.contains_key(&other_manifest));
        assert!(!gw.state.pending_r2_delete.contains_key(&shared_chunk));
    }

    fn assert_protective_index_matches_reference(
        gw: &Gateway,
        index: &ProtectiveIndex,
        members: &[[u8; 16]],
    ) {
        for (entry_key, entry) in &gw.state.generation_registry {
            for member in members {
                let indexed = index.is_protected_outside_entry(*member, *entry_key, &entry.closure);
                let reference = gw.is_protected_outside_entry(*member, *entry_key);
                assert_eq!(
                    indexed, reference,
                    "predicate diverged for member {member:?}, entry {entry_key:?}"
                );

                let indexed_exclusive = matches!(
                    gw.state.objects.get(member),
                    Some(ObjectRow {
                        state: ObjectState::Live,
                        ..
                    })
                ) && !gw.state.delete_attribution.contains_key(member)
                    && !indexed;
                let reference_exclusive = matches!(
                    gw.state.objects.get(member),
                    Some(ObjectRow {
                        state: ObjectState::Live,
                        ..
                    })
                ) && !gw.state.delete_attribution.contains_key(member)
                    && !reference;
                assert_eq!(
                    indexed_exclusive, reference_exclusive,
                    "D exclusivity diverged for member {member:?}, entry {entry_key:?}"
                );
            }
        }
    }

    #[test]
    fn protective_index_matches_reference_through_seeded_d_transitions() {
        const CASES: usize = 384;
        let mut seed = 0xD1FF_EA5E_CAFE_BABEu64;
        let mut next = || {
            seed = seed
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            seed
        };

        for case in 0..CASES {
            let (mut gw, _, _) = fresh_with_genesis();
            let members: Vec<[u8; 16]> = (0..24)
                .map(|slot| {
                    let mut id = [0u8; 16];
                    id[..8].copy_from_slice(&((case * 24 + slot) as u64).to_le_bytes());
                    id[15] = slot as u8;
                    id
                })
                .collect();
            for (slot, member) in members.iter().enumerate() {
                let state = match slot % 4 {
                    0 => ObjectState::DeletePending,
                    1 => ObjectState::UploadPending,
                    _ => ObjectState::Live,
                };
                gw.state.objects.insert(
                    *member,
                    ObjectRow {
                        bytes: 1,
                        pin_count: 0,
                        object_type: ObjectType::Chunk as u8,
                        upload_seq: slot as u64 + 1,
                        wire_b3: [slot as u8; 32],
                        state,
                    },
                );
                if slot % 7 == 0 {
                    gw.state
                        .delete_attribution
                        .insert(*member, ([0xA5; 16], slot as u64));
                }
            }

            for head in 0..3 {
                let closure = members
                    .iter()
                    .enumerate()
                    .filter_map(|(slot, member)| {
                        ((next() & 3) == 0 || slot == head).then_some(*member)
                    })
                    .collect();
                gw.state.head_closures.insert([head as u8; 16], closure);
            }
            for pin in 0..3 {
                let object_ids = members
                    .iter()
                    .filter_map(|member| ((next() & 7) == 0).then_some(*member))
                    .collect();
                gw.state.restore_pins.insert(
                    [pin as u8; 16],
                    RestorePinRow {
                        object_ids,
                        expires_do_ms: u64::MAX,
                    },
                );
            }
            for reservation in 0..4 {
                let upload_ids = members
                    .iter()
                    .filter_map(|member| ((next() & 7) == 0).then_some(*member))
                    .collect();
                let pins = members
                    .iter()
                    .filter_map(|member| ((next() & 7) == 0).then_some(*member))
                    .collect();
                gw.state.reservations.insert(
                    ([reservation as u8; 16], 0),
                    ReservationRow {
                        pub_id: [reservation as u8; 16],
                        attempt: 0,
                        intent_digest: [0; 32],
                        bytes: 0,
                        pins,
                        upload_ids,
                        state: if reservation % 3 == 0 { 0 } else { 1 },
                        expires_do_ms: u64::MAX,
                    },
                );
            }

            for entry_index in 0..10 {
                let mut closure: BTreeSet<[u8; 16]> = members
                    .iter()
                    .filter_map(|member| ((next() & 3) == 0).then_some(*member))
                    .collect();
                closure.insert(members[entry_index % members.len()]);
                if entry_index % 2 == 0 {
                    closure.insert(members[0]);
                }
                let state = match entry_index % 5 {
                    0 => EntryState::ActiveRetained,
                    1 => EntryState::RetirementEligible,
                    2 => EntryState::Quarantined,
                    3 => EntryState::DeletePending,
                    _ => EntryState::RetiredMetadata,
                };
                let device = [entry_index as u8 % 3 + 1; 16];
                let rank = entry_index as u64;
                gw.state.generation_registry.insert(
                    (device, rank),
                    GenerationEntry {
                        device,
                        rank,
                        manifest_id: members[(entry_index + 1) % members.len()],
                        parent_manifest: [0; 16],
                        closure,
                        closure_bytes: 0,
                        state,
                        registered_at_ms: 0,
                        quarantined_at_ms: None,
                        q_plan_digest: None,
                        delete_completion: None,
                    },
                );
            }

            let mut index = ProtectiveIndex::new(&gw.state);
            assert_protective_index_matches_reference(&gw, &index, &members);

            let d_entries: Vec<_> = gw
                .state
                .generation_registry
                .iter()
                .filter(|(_, entry)| entry.state == EntryState::Quarantined)
                .map(|(key, entry)| (*key, entry.closure.clone()))
                .collect();
            for (entry_key, closure) in d_entries {
                for member in &closure {
                    if matches!(
                        gw.state.objects.get(member),
                        Some(ObjectRow {
                            state: ObjectState::Live,
                            ..
                        })
                    ) {
                        gw.state.objects.get_mut(member).unwrap().state =
                            ObjectState::DeletePending;
                        gw.state.delete_attribution.insert(*member, entry_key);
                    }
                }
                gw.state
                    .generation_registry
                    .get_mut(&entry_key)
                    .unwrap()
                    .state = EntryState::DeletePending;
                index.remove_protective_entry(entry_key, &closure);
                assert_protective_index_matches_reference(&gw, &index, &members);
            }
        }
    }

    #[test]
    fn allowlist_and_inventory_cutoff_fail_closed() {
        let (mut gw, device, head) = fresh_with_genesis();
        gw.state
            .objects
            .insert([1; 16], row(ObjectType::Manifest, 1));
        gw.state.objects.insert([2; 16], row(ObjectType::Chunk, 2));
        gw.state.upload_seq_hi = 2;
        let lease_id = [1; 16];
        let (epoch, cutoff) = acquire(&mut gw, &device, head, lease_id, 101, 100);

        let manifest = GcCandidate {
            object_id: [1; 16],
            object_type: ObjectType::Manifest as u8,
            upload_seq: 1,
            quarantined_at_ms: None,
            q_plan_digest: None,
        };
        let q = plan(&gw, 1, lease_id, epoch, cutoff, head, vec![manifest], None);
        let (head, result) = commit_and_run(&mut gw, &device, head, q, 102, 103, 100);
        assert_eq!(
            result,
            Err(GatewayError::Precondition("GC candidate is protected"))
        );
        assert!(matches!(
            gw.state.objects[&[1; 16]].state,
            ObjectState::Live
        ));

        // A registration after lease acquisition is structurally beyond
        // the inventory cutoff, and an actual Q execution refuses it.
        gw.state.objects.insert([3; 16], row(ObjectType::Chunk, 3));
        gw.state.upload_seq_hi = 3;
        let post_cutoff = GcCandidate {
            object_id: [3; 16],
            object_type: ObjectType::Chunk as u8,
            upload_seq: 3,
            quarantined_at_ms: None,
            q_plan_digest: None,
        };
        let q = plan(
            &gw,
            1,
            lease_id,
            epoch,
            cutoff,
            head,
            vec![post_cutoff],
            None,
        );
        let (_, result) = commit_and_run(&mut gw, &device, head, q, 104, 105, 100);
        assert_eq!(
            result,
            Err(GatewayError::Precondition("GC candidate is protected"))
        );
        assert!(matches!(
            gw.state.objects[&[3; 16]].state,
            ObjectState::Live
        ));
    }

    #[test]
    fn gc_q_d_full_cycle_and_sabotaged_resolver_are_fail_closed() {
        let setup = |mut gw: Gateway| {
            let live = [0xA2; 16];
            let dead = [0xD1; 16];
            gw.state.objects.insert(live, row(ObjectType::Chunk, 1));
            gw.state.objects.insert(dead, row(ObjectType::Chunk, 2));
            gw.state.used_bytes = 200;
            gw.state.upload_seq_hi = 2;
            // This is the closure emitted by the second publication. The
            // resolver may omit `live`, but the gateway must still protect it.
            gw.state
                .heads
                .insert([0x01; 16], ([0xE1; 16], [0xE2; 32], 0, 1));
            gw.state.head_closures.insert([0x01; 16], [live].into());
            (gw, live, dead)
        };
        // Reuse the authenticated genesis device and head from a fresh
        // gateway rather than inventing an unauthenticated control root.
        let (fresh, device, head) = fresh_with_genesis();
        let (mut gw, live, dead) = setup(fresh);
        let gen2_payload = b"generation-two-byte-identical-payload".to_vec();
        let dead_payload = b"superseded-generation-one-payload".to_vec();
        let mut simulated_cloud =
            BTreeMap::from([(live, gen2_payload.clone()), (dead, dead_payload)]);

        let (epoch, cutoff) = acquire(&mut gw, &device, head, [0x11; 16], 200, 100);
        let q = plan(
            &gw,
            1,
            [0x11; 16],
            epoch,
            cutoff,
            head,
            vec![GcCandidate {
                object_id: dead,
                object_type: ObjectType::Chunk as u8,
                upload_seq: 2,
                quarantined_at_ms: None,
                q_plan_digest: None,
            }],
            None,
        );
        let (head_after_q, result) = commit_and_run(&mut gw, &device, head, q, 201, 202, 100);
        assert!(matches!(
            result,
            Ok(GatewayOk::Quarantined { count: 1, .. })
        ));
        assert!(matches!(gw.state.objects[&live].state, ObjectState::Live));
        assert!(matches!(
            gw.state.objects[&dead].state,
            ObjectState::Quarantined { .. }
        ));
        let q_digest = match gw.state.objects[&dead].state {
            ObjectState::Quarantined { plan_digest, .. } => plan_digest,
            _ => unreachable!(),
        };

        // A fresh D pass after the grace interval retains the gen2 closure
        // member and moves exactly the superseded chunk to DeletePending.
        let (d_epoch, d_cutoff) = acquire(
            &mut gw,
            &device,
            head_after_q,
            [0x12; 16],
            203,
            GC_GRACE_MS + 200,
        );
        let d = plan(
            &gw,
            2,
            [0x12; 16],
            d_epoch,
            d_cutoff,
            head_after_q,
            vec![GcCandidate {
                object_id: dead,
                object_type: ObjectType::Chunk as u8,
                upload_seq: 2,
                quarantined_at_ms: Some(100),
                q_plan_digest: Some(q_digest),
            }],
            Some(q_digest),
        );
        let (head_after_d, result) = commit_and_run(
            &mut gw,
            &device,
            head_after_q,
            d,
            204,
            205,
            GC_GRACE_MS + 200,
        );
        assert!(matches!(
            result,
            Ok(GatewayOk::DeletePending { count: 1, .. })
        ));
        assert!(matches!(
            gw.state.objects[&dead].state,
            ObjectState::DeletePending
        ));
        assert!(matches!(gw.state.objects[&live].state, ObjectState::Live));
        let delete_entry = gw.state.pending_r2_delete[&dead].clone();
        assert_eq!(gw.state.chain.len(), 3, "genesis + Q + D control records");
        assert_eq!(
            head_after_d,
            record_hash(
                &crate::control::record_from_bytes(gw.state.chain.last().unwrap()).unwrap()
            )
        );
        assert_eq!(
            gw.confirm_r2_delete(0, dead, &delete_entry).unwrap(),
            DeleteConfirmOk::Retired { freed_bytes: 100 }
        );
        assert!(!gw.state.objects.contains_key(&dead));
        simulated_cloud.remove(&dead);
        assert_eq!(
            simulated_cloud.len(),
            1,
            "exactly the dead chunk was deleted"
        );
        assert_eq!(simulated_cloud.get(&live), Some(&gen2_payload));
        assert!(
            gw.state.objects.contains_key(&live),
            "gen2 restore closure survived GC"
        );

        // Sabotage the resolver by naming the live gen2 member as garbage.
        // The structural head closure, not the client walk, is the refusal
        // line that makes this test load-bearing.
        let (fresh, device, head) = fresh_with_genesis();
        let (mut sabotaged, _, _) = setup(fresh);
        let (epoch, cutoff) = acquire(&mut sabotaged, &device, head, [0x13; 16], 206, 100);
        let bad = plan(
            &sabotaged,
            1,
            [0x13; 16],
            epoch,
            cutoff,
            head,
            vec![GcCandidate {
                object_id: live,
                object_type: ObjectType::Chunk as u8,
                upload_seq: 1,
                quarantined_at_ms: None,
                q_plan_digest: None,
            }],
            None,
        );
        let (_, result) = commit_and_run(&mut sabotaged, &device, head, bad, 207, 208, 100);
        assert_eq!(
            result,
            Err(GatewayError::Precondition("GC candidate is protected"))
        );
        assert!(matches!(
            sabotaged.state.objects[&live].state,
            ObjectState::Live
        ));
    }

    #[test]
    fn gc_preview_is_read_only_and_does_not_create_a_lease() {
        let (mut gw, _device, _head) = fresh_with_genesis();
        gw.state
            .objects
            .insert([0x2A; 16], row(ObjectType::Chunk, 1));
        gw.state.upload_seq_hi = 1;
        let before = gw.state.clone();
        let page = gw.gc_preview(None, [0; 32], 16, 100).unwrap();
        assert_eq!(page.total_count, 1);
        // A cursor that is not a row boundary is a typed rejection, not a
        // panic (the route feeds caller-controlled cursors through here).
        assert!(gw.gc_preview(Some([0xEE; 16]), [0; 32], 16, 100).is_err());
        assert_eq!(gw.state, before, "dry-run preview mutated gateway state");
        assert!(gw.state.sweep.lease.is_none(), "preview acquired a lease");
    }

    #[test]
    fn snapshot_middle_page_drop_and_cursor_tamper_fail_closed() {
        let (mut gw, device, head) = fresh_with_genesis();
        for (id, seq) in [([0x31; 16], 1), ([0x32; 16], 2), ([0x33; 16], 3)] {
            gw.state.objects.insert(id, row(ObjectType::Chunk, seq));
        }
        gw.state.upload_seq_hi = 3;
        let lease_id = [0x30; 16];
        acquire(&mut gw, &device, head, lease_id, 209, 100);
        let first = gw.gc_snapshot(lease_id, None, [0; 32], 1, 100).unwrap();
        let second_cursor = first.next_cursor.unwrap();
        let second = gw
            .gc_snapshot(lease_id, Some(second_cursor), first.page_digest, 1, 100)
            .unwrap();
        let third_cursor = second.next_cursor.unwrap();
        let third = gw
            .gc_snapshot(lease_id, Some(third_cursor), second.page_digest, 1, 100)
            .unwrap();
        assert!(third.terminal);

        // A client that drops the middle page chains the third page to the
        // first digest; the mismatch is detected before a plan can be built.
        let dropped = gw
            .gc_snapshot(lease_id, Some(third_cursor), first.page_digest, 1, 100)
            .unwrap();
        assert_ne!(dropped.page_digest, third.page_digest);
        assert_eq!(dropped.snapshot_digest, third.snapshot_digest);
        assert!(matches!(
            gw.gc_snapshot(lease_id, Some([0xFF; 16]), second.page_digest, 1, 100),
            Err(GatewayError::Precondition(
                "snapshot cursor is not a row boundary"
            ))
        ));
    }

    /// Ordered, distinct object ids: BTreeMap key order equals numeric order.
    fn obj_id(i: u64) -> [u8; 16] {
        let mut id = [0u8; 16];
        id[..8].copy_from_slice(&i.to_be_bytes());
        id
    }

    fn obj_row(object_type: u8, upload_seq: u64, state: ObjectState, pin_count: u32) -> ObjectRow {
        ObjectRow {
            bytes: 100 + upload_seq,
            pin_count,
            object_type,
            upload_seq,
            wire_b3: [upload_seq as u8; 32],
            state,
        }
    }

    /// Pre-optimization oracle for `snapshot_page_inner`: collect every
    /// admitted row, re-find the cursor with a linear scan, slice the page,
    /// and hash the whole inventory through the standalone digest material.
    /// The optimized single-pass implementation must reproduce this exactly.
    fn reference_snapshot_page(
        gw: &Gateway,
        lease: Option<[u8; 16]>,
        cursor: Option<[u8; 16]>,
        previous_page_digest: [u8; 32],
        page_size: usize,
        server_now_ms: u64,
    ) -> Result<GcSnapshotPage, GatewayError> {
        let (sweep_epoch, cutoff) = match lease {
            Some(lease_id) => {
                let l = gw
                    .state
                    .sweep
                    .lease
                    .as_ref()
                    .filter(|l| l.lease_id == lease_id && l.expires_do_ms > server_now_ms)
                    .ok_or(GatewayError::Precondition("no matching active GC lease"))?;
                (l.sweep_epoch, l.inventory_cutoff)
            }
            None => (gw.state.sweep.sweep_epoch, gw.state.upload_seq_hi),
        };
        let rows = gw.snapshot_rows(cutoff);
        let page_size = page_size.clamp(1, GC_SNAPSHOT_PAGE_SIZE);
        let start = cursor
            .map(|cursor| {
                let Some(position) = rows.iter().position(|row| row.object_id == cursor) else {
                    return Err(GatewayError::Precondition(
                        "snapshot cursor is not a row boundary",
                    ));
                };
                Ok(position + 1)
            })
            .transpose()?
            .unwrap_or(0);
        let end = (start + page_size).min(rows.len());
        let page_rows = rows[start..end].to_vec();
        let next_cursor = (end < rows.len()).then(|| rows[end - 1].object_id);
        let terminal = next_cursor.is_none();
        let mut page_material = Vec::new();
        page_material.extend_from_slice(b"engram/gc-snapshot-page");
        page_material.extend_from_slice(&previous_page_digest);
        for row in &page_rows {
            page_material.extend_from_slice(&row.object_id);
            page_material.push(row.object_type);
            page_material.extend_from_slice(&row.wire_bytes.to_le_bytes());
            page_material.extend_from_slice(&row.upload_seq.to_le_bytes());
            page_material.push(u8::from(row.gc_protected));
        }
        let page_digest = *blake3::hash(&page_material).as_bytes();
        let snapshot_digest = *blake3::hash(&gw.snapshot_digest_material(
            sweep_epoch,
            cutoff,
            gw.state.pin_generation,
            gw.state.gc_protection_generation,
            gw.state.session_protection_generation,
        ))
        .as_bytes();
        Ok(GcSnapshotPage {
            pin_generation: gw.state.pin_generation,
            gc_protection_generation: gw.state.gc_protection_generation,
            session_protection_generation: gw.state.session_protection_generation,
            sweep_epoch,
            inventory_cutoff: cutoff,
            server_now_ms,
            heads: gw.state.heads.clone(),
            rows: page_rows,
            next_cursor,
            terminal,
            total_count: rows.len() as u64,
            page_digest,
            snapshot_digest,
        })
    }

    /// Seed a gateway with a few hundred objects spanning every object state,
    /// several protection sources, and rows on both sides of the cutoff (plus
    /// upload_seq == 0 rows that the filter drops). Returns the cutoff that a
    /// freshly acquired lease will carry.
    fn seed_paged_inventory(gw: &mut Gateway) -> u64 {
        const CUTOFF: u64 = 500;
        for i in 1..=700u64 {
            let state = match i % 4 {
                0 => ObjectState::Quarantined {
                    plan_digest: [i as u8; 32],
                    quarantined_at_ms: 5000 + i,
                },
                1 => ObjectState::Live,
                2 => ObjectState::UploadPending,
                _ => ObjectState::DeletePending,
            };
            let object_type = (1 + (i % 4)) as u8;
            let pin_count = if i % 11 == 0 { 2 } else { 0 };
            gw.state
                .objects
                .insert(obj_id(i), obj_row(object_type, i, state, pin_count));
        }
        // Rows the cutoff filter must drop: upload_seq == 0 ...
        gw.state
            .objects
            .insert(obj_id(901), obj_row(1, 0, ObjectState::Live, 0));
        gw.state
            .objects
            .insert(obj_id(902), obj_row(2, 0, ObjectState::Live, 0));
        // Protection sources beyond pin_count, mixing ids that are and are not
        // admitted so the protected flag genuinely varies across the snapshot.
        gw.state.head_closures.insert(
            [0xC1; 16],
            std::collections::BTreeSet::from([obj_id(10), obj_id(11)]),
        );
        gw.state.restore_pins.insert(
            [0xC2; 16],
            RestorePinRow {
                object_ids: std::collections::BTreeSet::from([obj_id(12), obj_id(13)]),
                expires_do_ms: 999_999,
            },
        );
        // An OPEN reservation (state 0) protects its pins and upload ids; a
        // non-open one (state 1) must not.
        gw.state.reservations.insert(
            ([0xC3; 16], 0),
            ReservationRow {
                pub_id: [0xC3; 16],
                attempt: 0,
                intent_digest: [0; 32],
                bytes: 0,
                pins: vec![obj_id(14)],
                upload_ids: vec![obj_id(15)],
                state: 0,
                expires_do_ms: 999_999,
            },
        );
        gw.state.reservations.insert(
            ([0xC4; 16], 0),
            ReservationRow {
                pub_id: [0xC4; 16],
                attempt: 0,
                intent_digest: [0; 32],
                bytes: 0,
                pins: vec![obj_id(16)],
                upload_ids: vec![],
                state: 1,
                expires_do_ms: 999_999,
            },
        );
        gw.state
            .journal_intents
            .insert([0xC5; 16], vec![(7, obj_id(17), 0), (8, obj_id(18), 1)]);
        gw.state.session_tail_ledger.insert(
            obj_id(19),
            SessionTailLedgerRow {
                object_id: obj_id(19),
                session_ref: [0; 16],
                claim_seq: 1,
                upload: 0,
                protection: SESSION_PROTECTION_TOKEN_REFERENCED,
            },
        );
        gw.state.session_tail_ledger.insert(
            obj_id(20),
            SessionTailLedgerRow {
                object_id: obj_id(20),
                session_ref: [0; 16],
                claim_seq: 1,
                upload: 0,
                protection: SESSION_PROTECTION_RELEASED,
            },
        );
        gw.state.upload_seq_hi = CUTOFF;
        CUTOFF
    }

    /// Page the whole inventory through the real implementation and the
    /// reference oracle in lockstep, asserting every page is byte-for-byte
    /// identical and that the concatenated rows reproduce the full snapshot.
    fn assert_paging_matches_reference(
        gw: &Gateway,
        lease: Option<[u8; 16]>,
        page_size: usize,
        now: u64,
    ) {
        let cutoff = match lease {
            Some(lease_id) => {
                gw.state
                    .sweep
                    .lease
                    .as_ref()
                    .filter(|l| l.lease_id == lease_id)
                    .unwrap()
                    .inventory_cutoff
            }
            None => gw.state.upload_seq_hi,
        };
        let expected_rows = gw.snapshot_rows(cutoff);
        let expected_total = expected_rows.len() as u64;
        assert!(
            expected_rows.len() > GC_SNAPSHOT_PAGE_SIZE,
            "test inventory must span several pages"
        );

        let mut cursor = None;
        let mut prev_digest = [0u8; 32];
        let mut concatenated: Vec<GcSnapshotRow> = Vec::new();
        let mut snapshot_digest_seen: Option<[u8; 32]> = None;
        let mut pages = 0usize;
        loop {
            let real = match lease {
                Some(lease_id) => gw.gc_snapshot(lease_id, cursor, prev_digest, page_size, now),
                None => gw.gc_preview(cursor, prev_digest, page_size, now),
            }
            .unwrap();
            let reference =
                reference_snapshot_page(gw, lease, cursor, prev_digest, page_size, now).unwrap();
            // Whole-page structural equality covers rows (contents + order),
            // page_digest, snapshot_digest, next_cursor, terminal, total_count
            // and every generation/epoch field at once.
            assert_eq!(real, reference, "page {pages} diverged from the oracle");
            assert_eq!(
                real.total_count, expected_total,
                "total_count on page {pages}"
            );
            match snapshot_digest_seen {
                None => snapshot_digest_seen = Some(real.snapshot_digest),
                Some(digest) => assert_eq!(
                    digest, real.snapshot_digest,
                    "snapshot digest changed between pages"
                ),
            }
            concatenated.extend(real.rows.iter().cloned());
            pages += 1;
            prev_digest = real.page_digest;
            match real.next_cursor {
                Some(next) => {
                    assert!(!real.terminal, "page {pages} has a cursor but is terminal");
                    cursor = Some(next);
                }
                None => {
                    assert!(
                        real.terminal,
                        "page {pages} has no cursor but is not terminal"
                    );
                    break;
                }
            }
        }
        assert!(pages > 1, "inventory should span more than one page");
        assert_eq!(
            concatenated, expected_rows,
            "concatenated pages must reproduce the full ordered snapshot"
        );
    }

    #[test]
    fn snapshot_paging_matches_reference_oracle_byte_for_byte() {
        let (mut gw, device, head) = fresh_with_genesis();
        let cutoff = seed_paged_inventory(&mut gw);
        let lease_id = [0x77; 16];
        let (_epoch, lease_cutoff) = acquire(&mut gw, &device, head, lease_id, 230, 100);
        assert_eq!(
            lease_cutoff, cutoff,
            "lease cutoff must equal upload_seq_hi"
        );

        // Lease-bound sweep path and the dry-run preview path, across page
        // sizes that divide evenly, that do not, and the maximum.
        for page_size in [3usize, 16, 256] {
            assert_paging_matches_reference(&gw, Some(lease_id), page_size, 100);
            assert_paging_matches_reference(&gw, None, page_size, 100);
        }
    }

    #[test]
    fn snapshot_cursor_refusal_preserved_for_non_boundary() {
        let (mut gw, device, head) = fresh_with_genesis();
        let cutoff = seed_paged_inventory(&mut gw);
        let lease_id = [0x78; 16];
        acquire(&mut gw, &device, head, lease_id, 231, 100);

        // An object that exists but is filtered out by the cutoff (upload_seq
        // above the cutoff) is not a row boundary.
        let above_cutoff = obj_id(cutoff + 1);
        assert!(matches!(
            gw.gc_snapshot(lease_id, Some(above_cutoff), [0; 32], 16, 100),
            Err(GatewayError::Precondition(
                "snapshot cursor is not a row boundary"
            ))
        ));
        // An object present with upload_seq == 0 is filtered out too.
        assert!(matches!(
            gw.gc_snapshot(lease_id, Some(obj_id(901)), [0; 32], 16, 100),
            Err(GatewayError::Precondition(
                "snapshot cursor is not a row boundary"
            ))
        ));
        // A nonexistent object id is not a boundary; a binary search must not
        // accept its insertion point as a hit.
        assert!(matches!(
            gw.gc_snapshot(lease_id, Some([0xEE; 16]), [0; 32], 16, 100),
            Err(GatewayError::Precondition(
                "snapshot cursor is not a row boundary"
            ))
        ));
        // The same refusals hold on the lease-free preview path.
        assert!(matches!(
            gw.gc_preview(Some(above_cutoff), [0; 32], 16, 100),
            Err(GatewayError::Precondition(
                "snapshot cursor is not a row boundary"
            ))
        ));

        // An admitted object id IS a boundary: the page begins with the row
        // immediately after it and still matches the oracle.
        let page = gw
            .gc_snapshot(lease_id, Some(obj_id(100)), [0; 32], 16, 100)
            .unwrap();
        assert_eq!(page.rows.first().unwrap().object_id, obj_id(101));
        assert_eq!(
            page,
            reference_snapshot_page(&gw, Some(lease_id), Some(obj_id(100)), [0; 32], 16, 100)
                .unwrap()
        );
    }

    #[test]
    fn snapshot_page_boundary_cases_match_reference() {
        // Empty inventory: one terminal, empty page.
        let (mut gw, device, head) = fresh_with_genesis();
        let lease_id = [0x79; 16];
        acquire(&mut gw, &device, head, lease_id, 232, 100);
        let page = gw.gc_snapshot(lease_id, None, [0; 32], 16, 100).unwrap();
        assert_eq!(page.total_count, 0);
        assert!(page.rows.is_empty());
        assert!(page.terminal);
        assert_eq!(page.next_cursor, None);
        assert_eq!(
            page,
            reference_snapshot_page(&gw, Some(lease_id), None, [0; 32], 16, 100).unwrap()
        );

        // Exactly one full page (page_size rows): terminal, no next cursor.
        let (mut gw, _, _) = fresh_with_genesis();
        for i in 1..=16u64 {
            gw.state
                .objects
                .insert(obj_id(i), obj_row(1, i, ObjectState::Live, 0));
        }
        gw.state.upload_seq_hi = 16;
        let page = gw.gc_preview(None, [0; 32], 16, 100).unwrap();
        assert_eq!(page.total_count, 16);
        assert_eq!(page.rows.len(), 16);
        assert!(page.terminal);
        assert_eq!(page.next_cursor, None);
        assert_eq!(
            page,
            reference_snapshot_page(&gw, None, None, [0; 32], 16, 100).unwrap()
        );

        // A partially filled last page: 7 rows at page_size 3 -> 3 + 3 + 1.
        let (mut gw, _, _) = fresh_with_genesis();
        for i in 1..=7u64 {
            gw.state
                .objects
                .insert(obj_id(i), obj_row(1, i, ObjectState::Live, 0));
        }
        gw.state.upload_seq_hi = 7;
        let mut cursor = None;
        let mut prev_digest = [0u8; 32];
        let mut sizes = Vec::new();
        loop {
            let page = gw.gc_preview(cursor, prev_digest, 3, 100).unwrap();
            assert_eq!(
                page,
                reference_snapshot_page(&gw, None, cursor, prev_digest, 3, 100).unwrap()
            );
            sizes.push(page.rows.len());
            prev_digest = page.page_digest;
            match page.next_cursor {
                Some(next) => cursor = Some(next),
                None => {
                    assert!(page.terminal);
                    break;
                }
            }
        }
        assert_eq!(sizes, vec![3, 3, 1], "expected a partial last page");
    }

    #[test]
    fn m5_rescue_between_q_and_d_invalidates_stale_cycle() {
        let (mut gw, device, head) = fresh_with_genesis();
        let object_id = [0xB7; 16];
        gw.state
            .objects
            .insert(object_id, row(ObjectType::Chunk, 1));
        gw.state.upload_seq_hi = 1;
        let (epoch, cutoff) = acquire(&mut gw, &device, head, [0x21; 16], 210, 100);
        let q = plan(
            &gw,
            1,
            [0x21; 16],
            epoch,
            cutoff,
            head,
            vec![GcCandidate {
                object_id,
                object_type: ObjectType::Chunk as u8,
                upload_seq: 1,
                quarantined_at_ms: None,
                q_plan_digest: None,
            }],
            None,
        );
        let (head_after_q, result) = commit_and_run(&mut gw, &device, head, q, 211, 212, 100);
        assert!(matches!(result, Ok(GatewayOk::Quarantined { .. })));
        let q_digest = match gw.state.objects[&object_id].state {
            ObjectState::Quarantined { plan_digest, .. } => plan_digest,
            _ => unreachable!(),
        };

        let mut rescue_body = Vec::new();
        rescue_body.extend_from_slice(&1u32.to_le_bytes());
        rescue_body.extend_from_slice(&object_id);
        let rescue = signed(
            &device,
            Operation::GcUnquarantine,
            [0; 32],
            &rescue_body,
            head_after_q,
            213,
        );
        assert_eq!(
            gw.process(&rescue, 100).unwrap(),
            GatewayOk::Unquarantined { count: 1 }
        );

        // The client may still hold the old D candidate, but the server binds
        // every D row to the exact Q cycle and refuses the rescued object.
        let (d_epoch, d_cutoff) = acquire(
            &mut gw,
            &device,
            head_after_q,
            [0x22; 16],
            214,
            GC_GRACE_MS + 200,
        );
        let d = plan(
            &gw,
            2,
            [0x22; 16],
            d_epoch,
            d_cutoff,
            head_after_q,
            vec![GcCandidate {
                object_id,
                object_type: ObjectType::Chunk as u8,
                upload_seq: 1,
                quarantined_at_ms: Some(100),
                q_plan_digest: Some(q_digest),
            }],
            Some(q_digest),
        );
        let (_, result) = commit_and_run(
            &mut gw,
            &device,
            head_after_q,
            d,
            215,
            216,
            GC_GRACE_MS + 200,
        );
        assert_eq!(
            result,
            Err(GatewayError::Precondition("GC lifecycle mismatch"))
        );
        assert!(matches!(
            gw.state.objects[&object_id].state,
            ObjectState::Live
        ));
    }

    #[test]
    fn grace_queue_callback_and_retired_id_are_irreversible() {
        let (mut gw, device, mut head) = fresh_with_genesis();
        let id = [0xA1; 16];
        gw.state.objects.insert(id, row(ObjectType::Chunk, 1));
        gw.state.upload_seq_hi = 1;
        gw.state.used_bytes = 100;

        let q_lease = [1; 16];
        let (q_epoch, q_cutoff) = acquire(&mut gw, &device, head, q_lease, 10, 100);
        let candidate = GcCandidate {
            object_id: id,
            object_type: ObjectType::Chunk as u8,
            upload_seq: 1,
            quarantined_at_ms: None,
            q_plan_digest: None,
        };
        let mut q = plan(
            &gw,
            1,
            q_lease,
            q_epoch,
            q_cutoff,
            head,
            vec![candidate],
            None,
        );
        q.plan_digest = q
            .compute_digest([0xAA; 16], 0, device.verifying_key().to_bytes())
            .unwrap();
        let q_digest = q.plan_digest;
        let (next, result) = commit_and_run(&mut gw, &device, head, q, 11, 12, 100);
        head = next;
        assert!(matches!(result, Ok(GatewayOk::Quarantined { .. })));
        let q_at = match gw.state.objects[&id].state {
            ObjectState::Quarantined {
                quarantined_at_ms, ..
            } => quarantined_at_ms,
            _ => panic!("not quarantined"),
        };

        let d_lease = [2; 16];
        let early = 100 + GC_GRACE_MS - 1;
        let (d_epoch, d_cutoff) = acquire(&mut gw, &device, head, d_lease, 13, early);
        let d_candidate = GcCandidate {
            object_id: id,
            object_type: ObjectType::Chunk as u8,
            upload_seq: 1,
            quarantined_at_ms: Some(q_at),
            q_plan_digest: Some(q_digest),
        };
        let d = plan(
            &gw,
            2,
            d_lease,
            d_epoch,
            d_cutoff,
            head,
            vec![d_candidate],
            Some(q_digest),
        );
        let (d_head, early_result) = commit_and_run(&mut gw, &device, head, d, 14, 15, early);
        assert_eq!(
            early_result,
            Err(GatewayError::Precondition("GC grace has not elapsed"))
        );
        assert!(!gw.state.pending_r2_delete.contains_key(&id));

        // The early D record remains in the chain. Release its failed
        // plan's lease, then acquire a fresh lease for a fresh D plan.
        head = d_head;
        let release = signed_at(
            &device,
            Operation::LeaseRelease,
            [0; 32],
            &d_lease,
            head,
            16,
            early,
        );
        assert_eq!(
            gw.process(&release, early).unwrap(),
            GatewayOk::LeaseReleased
        );
        let now = 100 + GC_GRACE_MS;
        let d_lease = [3; 16];
        let (d_epoch, d_cutoff) = acquire(&mut gw, &device, head, d_lease, 17, now);
        let d_candidate = GcCandidate {
            object_id: id,
            object_type: ObjectType::Chunk as u8,
            upload_seq: 1,
            quarantined_at_ms: Some(q_at),
            q_plan_digest: Some(q_digest),
        };
        let d = plan(
            &gw,
            2,
            d_lease,
            d_epoch,
            d_cutoff,
            head,
            vec![d_candidate],
            Some(q_digest),
        );
        let (_, result) = commit_and_run(&mut gw, &device, head, d, 18, 19, now);
        assert!(matches!(
            result,
            Ok(GatewayOk::DeletePending { count: 1, .. })
        ));
        assert_eq!(
            gw.state.used_bytes, 100,
            "quota follows R2 truth until callback"
        );
        let entry = gw.state.pending_r2_delete[&id].clone();
        assert!(gw.validate_delete_token(0, id, &entry).is_ok());
        assert_eq!(
            gw.confirm_r2_delete(0, id, &entry).unwrap(),
            DeleteConfirmOk::Retired { freed_bytes: 100 }
        );
        assert_eq!(gw.state.used_bytes, 0);
        assert!(gw.state.retired_ids.contains(&id));
        assert_eq!(
            gw.put_claim(
                0,
                id,
                UploadBinding {
                    pub_id: None,
                    attempt: 0,
                    object_type: ObjectType::JournalIntent as u8,
                    bytes: 100,
                    wire_b3: [9; 32],
                },
                100,
            ),
            Err(GatewayError::Precondition(
                "object id is permanently retired"
            ))
        );
        assert_eq!(
            gw.confirm_r2_delete(0, id, &entry).unwrap(),
            DeleteConfirmOk::AlreadyRetired
        );
    }

    #[test]
    fn restore_pin_expiry_and_pending_delete_admission_are_non_vacuous() {
        let (mut gw, device, head) = fresh_with_genesis();
        let id = [0xD4; 16];
        gw.state.objects.insert(id, row(ObjectType::Chunk, 1));
        gw.state.upload_seq_hi = 1;
        let pin_id = [7; 16];
        let op = pin_body(0, pin_id, 3_600_000, &[id]);
        let body = signed(&device, Operation::RestorePin, [0; 32], &op, head, 21);
        assert!(matches!(
            gw.process(&body, 100),
            Ok(GatewayOk::PinSet { pin_id: got, .. }) if got == pin_id
        ));
        assert_eq!(gw.state.objects[&id].pin_count, 1);

        let generation_before = gw.state.gc_protection_generation;
        let other = [0xD5; 16];
        gw.state.objects.insert(other, row(ObjectType::Chunk, 2));
        gw.state.upload_seq_hi = 2;
        let op = pin_body(0, [8; 16], 3_600_000, &[other]);
        let body = signed_at(
            &device,
            Operation::RestorePin,
            [0; 32],
            &op,
            head,
            22,
            3_600_101,
        );
        gw.process(&body, 3_600_101).unwrap();
        assert_eq!(gw.state.objects[&id].pin_count, 0);
        assert!(gw.state.gc_protection_generation > generation_before);

        gw.state.objects.get_mut(&id).unwrap().state = ObjectState::DeletePending;
        gw.state.pending_r2_delete.insert(
            id,
            DeleteQueueEntry {
                account_generation: 0,
                delete_token: [3; 16],
                object_type: ObjectType::Chunk as u8,
                bytes: 100,
                wire_b3: [1; 32],
            },
        );
        let op = pin_body(0, [9; 16], 3_600_000, &[other]);
        let body = signed_at(
            &device,
            Operation::RestorePin,
            [0; 32],
            &op,
            head,
            23,
            3_600_102,
        );
        assert_eq!(
            gw.process(&body, 3_600_102),
            Err(GatewayError::Precondition("delete_pending_reuse"))
        );
        assert_eq!(
            gw.state.objects[&other].pin_count, 1,
            "failed set made no new pin"
        );
    }

    // ====================================================================
    // Retention registry reclamation tests (spec §13 test obligations)
    // ====================================================================

    /// A pre-finalize row must never enter a GC inventory page.
    ///
    /// This is not a null-filter test. `upload_seq != 0` in `snapshot_rows` is
    /// the ONLY thing keeping pre-finalize rows out of the projection, and two
    /// non-GC mutators (`abort_session_claim`, `expire_reservations`) are safe
    /// against an in-flight walk solely because the rows they touch are never
    /// projected. If `upload_seq` is ever assigned at claim time instead of
    /// finalize, or the clause is relaxed, both arguments break at once and a
    /// walk starts projecting rows that ordinary session traffic deletes
    /// underneath it. This test is that boundary's alarm.
    #[test]
    fn a_pre_finalize_row_is_never_projected_into_a_gc_page() {
        let state = GatewayState::from_hydration(GatewayHydration {
            quota_bytes: 1 << 30,
            ..Default::default()
        });
        let mut gw = Gateway::load(state).unwrap();
        let finalized = [1u8; 16];
        let pre_finalize = [2u8; 16];

        live_object(&mut gw, finalized, ObjectType::Chunk, 100);

        // The shape `put_claim` leaves behind before `put_finalize` runs:
        // present in the map, carrying no upload sequence.
        gw.state.objects.insert(
            pre_finalize,
            ObjectRow {
                bytes: 100,
                pin_count: 0,
                object_type: ObjectType::Chunk as u8,
                upload_seq: 0,
                wire_b3: [2u8; 32],
                state: ObjectState::UploadPending,
            },
        );

        let rows = gw.snapshot_rows(u64::MAX);
        let ids: Vec<[u8; 16]> = rows.iter().map(|row| row.object_id).collect();

        // CONTROL: the fixture can express the positive case, so an empty
        // projection cannot pass this test vacuously.
        assert!(
            ids.contains(&finalized),
            "CONTROL: a finalized row must be projected, else this test proves \
             nothing about the pre-finalize one"
        );
        assert!(
            !ids.contains(&pre_finalize),
            "THE BOUNDARY: a row with upload_seq == 0 must not be projected -- \
             abort_session_claim and expire_reservations depend on it"
        );
    }

    /// Build a live object row directly in gateway state (test-only).
    fn live_object(gw: &mut Gateway, id: [u8; 16], object_type: ObjectType, bytes: u64) {
        gw.state.objects.insert(
            id,
            ObjectRow {
                bytes,
                pin_count: 0,
                object_type: object_type as u8,
                upload_seq: 1,
                wire_b3: [id[0]; 32],
                state: ObjectState::Live,
            },
        );
        gw.mark_object(id);
    }

    fn publish_generation(
        gw: &mut Gateway,
        device: &SigningKey,
        control_head: [u8; 32],
        pub_id: u8,
        nonce: u8,
        expected: Option<u8>,
    ) -> ([u8; 16], [u8; 16]) {
        publish_generation_at(gw, device, control_head, pub_id, nonce, expected, 100)
    }

    fn publish_generation_at(
        gw: &mut Gateway,
        device: &SigningKey,
        control_head: [u8; 32],
        pub_id: u8,
        nonce: u8,
        expected: Option<u8>,
        now: u64,
    ) -> ([u8; 16], [u8; 16]) {
        let manifest_id = [pub_id; 16];
        let chunk_id = [pub_id ^ 0x80; 16];
        let op = reserve_body_with_uploads(pub_id, 0, pub_id, 1000, &[], &[manifest_id, chunk_id]);
        let body = signed(
            device,
            Operation::ObjectReserve,
            [0; 32],
            &op,
            control_head,
            nonce,
        );
        assert_eq!(gw.process(&body, now).unwrap(), GatewayOk::Reserved);
        let m_binding = UploadBinding {
            pub_id: Some([pub_id; 16]),
            attempt: 0,
            object_type: ObjectType::Manifest as u8,
            bytes: 500,
            wire_b3: [pub_id; 32],
        };
        gw.put_claim(0, manifest_id, m_binding.clone(), now)
            .unwrap();
        gw.put_finalize(0, manifest_id, &m_binding, now).unwrap();
        let c_binding = UploadBinding {
            pub_id: Some([pub_id; 16]),
            attempt: 0,
            object_type: ObjectType::Chunk as u8,
            bytes: 500,
            wire_b3: [pub_id ^ 0x80; 32],
        };
        gw.put_claim(0, chunk_id, c_binding.clone(), now).unwrap();
        gw.put_finalize(0, chunk_id, &c_binding, now).unwrap();
        let cas = cas_body([0x01; 16], pub_id, 0, expected, pub_id);
        let body = signed(
            device,
            Operation::ManifestHeadCas,
            [0; 32],
            &cas,
            control_head,
            nonce + 1,
        );
        assert_eq!(gw.process(&body, now).unwrap(), GatewayOk::HeadCasOk);
        (manifest_id, chunk_id)
    }

    type HistoricalBodyEntry = ([u8; 16], [u8; 16], BTreeSet<[u8; 16]>);

    fn historical_body(device: [u8; 16], entries: &[HistoricalBodyEntry]) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&device);
        body.extend_from_slice(&(entries.len() as u32).to_le_bytes());
        for (manifest, parent, closure) in entries {
            body.extend_from_slice(manifest);
            body.extend_from_slice(parent);
            body.extend_from_slice(&(closure.len() as u32).to_le_bytes());
            for member in closure {
                body.extend_from_slice(member);
            }
        }
        body
    }

    /// Build a ManifestRetire op body for a batch of candidates.
    #[allow(clippy::too_many_arguments, clippy::type_complexity)]
    fn retire_body(
        phase: u8,
        plan_digest: [u8; 32],
        lease_id: [u8; 16],
        sweep_epoch: u64,
        inventory_cutoff: u64,
        chain_seq: u64,
        chain_parent: [u8; 32],
        q_plan_digest: [u8; 32],
        candidates: &[([u8; 16], u64, [u8; 16], u64, [u8; 32], u64)],
    ) -> Vec<u8> {
        let mut op = Vec::new();
        op.push(phase);
        op.extend_from_slice(&plan_digest);
        op.extend_from_slice(&lease_id);
        op.extend_from_slice(&sweep_epoch.to_le_bytes());
        op.extend_from_slice(&inventory_cutoff.to_le_bytes());
        op.extend_from_slice(&chain_seq.to_le_bytes());
        op.extend_from_slice(&chain_parent);
        op.extend_from_slice(&q_plan_digest);
        op.extend_from_slice(&(candidates.len() as u32).to_le_bytes());
        for (device, rank, manifest, q_at, q_digest, registry_generation) in candidates {
            op.extend_from_slice(device);
            op.extend_from_slice(&rank.to_le_bytes());
            op.extend_from_slice(manifest);
            op.extend_from_slice(&q_at.to_le_bytes());
            op.extend_from_slice(q_digest);
            op.extend_from_slice(&registry_generation.to_le_bytes());
        }
        op
    }

    #[allow(clippy::too_many_arguments)]
    fn commit_manifest_retire(
        gw: &mut Gateway,
        device: &SigningKey,
        head: [u8; 32],
        phase: u8,
        lease_id: [u8; 16],
        sweep_epoch: u64,
        cutoff: u64,
        candidate: crate::client_ops::RetireClaimCandidate,
        append_nonce: u8,
        run_nonce: u8,
        now: u64,
    ) -> ([u8; 32], Result<GatewayOk, GatewayError>) {
        let context = crate::client_ops::OpContext {
            account_id: [0xAA; 16],
            control_head: head,
            account_generation: gw.state.account_generation,
            expiry_do_ms: now.saturating_add(120_000),
        };
        let q_plan_digest = candidate.q_plan_digest;
        let mut body = crate::client_ops::manifest_retire(
            device,
            &context,
            phase,
            lease_id,
            sweep_epoch,
            cutoff,
            gw.state.chain.len() as u64,
            head,
            q_plan_digest,
            &[candidate],
            [run_nonce; 24],
        )
        .unwrap();
        let request_len = u32::from_le_bytes(body[0..4].try_into().unwrap()) as usize;
        let request = crate::signed_req::req_from_bytes(&body[4..4 + request_len]).unwrap();
        let plan_digest = request.resource_id;
        let record = sign_record(
            head,
            gw.state.chain.len() as u64,
            device,
            RecordBody::GcPlan {
                plan_digest,
                sweep_epoch,
                ts: now,
            },
        );
        let record_wire = record_to_bytes(&record);
        let append = signed_at(
            device,
            Operation::ControlHeadCas,
            head,
            &record_wire,
            head,
            append_nonce,
            now,
        );
        gw.process(&append, now).unwrap();
        let new_head = record_hash(&record);
        let context = crate::client_ops::OpContext {
            control_head: new_head,
            ..context
        };
        body = crate::client_ops::manifest_retire(
            device,
            &context,
            phase,
            lease_id,
            sweep_epoch,
            cutoff,
            gw.state.chain.len() as u64 - 1,
            head,
            q_plan_digest,
            &[candidate],
            [run_nonce; 24],
        )
        .unwrap();
        (new_head, gw.process(&body, now))
    }

    #[test]
    fn head_reuse_reservation_blocks_q_until_expiry() {
        let (mut gw, device, control_head) = fresh_with_genesis();
        gw.state.retention_n = 0;
        let (manifest, _) = publish_generation(&mut gw, &device, control_head, 0xA0, 30, None);
        publish_generation(&mut gw, &device, control_head, 0xA1, 32, Some(0xA0));
        assert_eq!(
            gw.state.generation_registry[&([0x01; 16], 0)].state,
            EntryState::RetirementEligible
        );

        let reservation = reserve_body_with_uploads(0xB0, 0, 0xB0, 100, &[], &[manifest]);
        let reserve = signed(
            &device,
            Operation::ObjectReserve,
            [0; 32],
            &reservation,
            control_head,
            40,
        );
        assert_eq!(gw.process(&reserve, 200).unwrap(), GatewayOk::Reserved);
        let (epoch, cutoff) = acquire(&mut gw, &device, control_head, [0xB1; 16], 41, 200);
        let candidate = crate::client_ops::RetireClaimCandidate {
            device: [0x01; 16],
            rank: 0,
            manifest_id: manifest,
            quarantined_at_ms: 0,
            q_plan_digest: [0; 32],
            registry_generation: gw.state.retention_registry_generation[&[0x01; 16]],
        };
        let (head_after_refusal, refused) = commit_manifest_retire(
            &mut gw,
            &device,
            control_head,
            1,
            [0xB1; 16],
            epoch,
            cutoff,
            candidate,
            42,
            43,
            200,
        );
        assert_eq!(
            refused,
            Err(GatewayError::Precondition(
                "retire candidate has an open reservation"
            ))
        );

        let release = signed_at(
            &device,
            Operation::LeaseRelease,
            [0; 32],
            &[0xB1; 16],
            head_after_refusal,
            44,
            201,
        );
        assert_eq!(gw.process(&release, 201).unwrap(), GatewayOk::LeaseReleased);
        gw.expire_reservations(201 + 24 * 60 * 60 * 1000 + 1)
            .unwrap();
        let (epoch, cutoff) = acquire(
            &mut gw,
            &device,
            head_after_refusal,
            [0xB2; 16],
            45,
            201 + 24 * 60 * 60 * 1000 + 1,
        );
        let (_, admitted) = commit_manifest_retire(
            &mut gw,
            &device,
            head_after_refusal,
            1,
            [0xB2; 16],
            epoch,
            cutoff,
            candidate,
            46,
            47,
            201 + 24 * 60 * 60 * 1000 + 1,
        );
        assert!(matches!(
            admitted,
            Ok(GatewayOk::RetireExecuted { phase: 1, .. })
        ));
    }

    /// Test 11: Window boundary — genesis retains {0}; head_rank=1,N=1
    /// retains {0,1}; N=0 head-only; head never demoted.
    #[test]
    fn retention_window_boundary_basics() {
        let (mut gw, d, control_head) = fresh_with_genesis();
        // First publication: rank 0, head_rank=0, N=1 retains {0}.
        let (m0, _c0) = publish_generation(&mut gw, &d, control_head, 0xA0, 30, None);
        let entry0 = &gw.state.generation_registry[&([0x01; 16], 0)];
        assert_eq!(entry0.rank, 0);
        assert_eq!(entry0.state, EntryState::ActiveRetained);
        assert_eq!(entry0.manifest_id, m0);
        assert!(gw.in_window([0x01; 16], 0, 1));

        // Second publication: rank 1, head_rank=1, N=1 retains {0,1}.
        let (_m1, _c1) = publish_generation(&mut gw, &d, control_head, 0xA1, 32, Some(0xA0));
        let entry1 = &gw.state.generation_registry[&([0x01; 16], 1)];
        assert_eq!(entry1.rank, 1);
        assert_eq!(entry1.state, EntryState::ActiveRetained);
        // rank 0 is still in-window (head_rank=1, N=1, threshold=0).
        let entry0_after = &gw.state.generation_registry[&([0x01; 16], 0)];
        assert_eq!(
            entry0_after.state,
            EntryState::ActiveRetained,
            "rank 0 stays in-window at N=1"
        );
        assert!(gw.in_window([0x01; 16], 0, 1));
        assert!(gw.in_window([0x01; 16], 1, 1));

        // Third publication: rank 2, head_rank=2, N=1 retains {1,2}.
        // rank 0 demotes to RetirementEligible.
        let (_m2, _c2) = publish_generation(&mut gw, &d, control_head, 0xA2, 34, Some(0xA1));
        let entry0_demoted = &gw.state.generation_registry[&([0x01; 16], 0)];
        assert_eq!(
            entry0_demoted.state,
            EntryState::RetirementEligible,
            "rank 0 demotes out-of-window at N=1"
        );
        // Head (rank 2) never demoted.
        let entry2 = &gw.state.generation_registry[&([0x01; 16], 2)];
        assert_eq!(entry2.state, EntryState::ActiveRetained);
        // rank 1 still in-window.
        let entry1_after = &gw.state.generation_registry[&([0x01; 16], 1)];
        assert_eq!(entry1_after.state, EntryState::ActiveRetained);
    }

    /// Test 11b: N=0 means head-only; the prior entry demotes immediately.
    #[test]
    fn retention_n_zero_is_head_only() {
        let (mut gw, d, control_head) = fresh_with_genesis();
        // Set N=0.
        let body = signed(
            &d,
            Operation::RetentionPolicySet,
            [0; 32],
            &[0],
            control_head,
            40,
        );
        assert_eq!(
            gw.process(&body, 100).unwrap(),
            GatewayOk::RetentionPolicySet { retention_n: 0 }
        );
        // First publication: rank 0.
        publish_generation(&mut gw, &d, control_head, 0xB0, 41, None);
        // Second publication: rank 1, N=0 retains only {1}; rank 0 demotes.
        publish_generation(&mut gw, &d, control_head, 0xB1, 43, Some(0xB0));
        let entry0 = &gw.state.generation_registry[&([0x01; 16], 0)];
        assert_eq!(
            entry0.state,
            EntryState::RetirementEligible,
            "N=0 demotes the prior immediately"
        );
        let entry1 = &gw.state.generation_registry[&([0x01; 16], 1)];
        assert_eq!(entry1.state, EntryState::ActiveRetained);
    }

    /// Test 5: Registry backpressure — steady-state publication at 64
    /// entries refuses typed; retiring re-admits.
    #[test]
    fn registry_backpressure_at_64_entries() {
        let (mut gw, d, control_head) = fresh_with_genesis();
        // Publish 64 generations (ranks 0..63). N=1 so only the last 2 are
        // in-window; the rest are RetirementEligible.
        let mut expected: Option<u8> = None;
        for i in 0..MAX_REGISTRY_ENTRIES_PER_DEVICE {
            let pub_id = 0x80 + i as u8;
            publish_generation(
                &mut gw,
                &d,
                control_head,
                pub_id,
                50 + i as u8 * 2,
                expected,
            );
            expected = Some(pub_id);
        }
        assert_eq!(
            gw.state.generation_registry.len(),
            MAX_REGISTRY_ENTRIES_PER_DEVICE
        );
        // The 65th publication must refuse with the cap message.
        let op = reserve_body_with_uploads(0xFF, 0, 0xFF, 1000, &[], &[[0xFF; 16], [0x7F; 16]]);
        let body = signed(
            &d,
            Operation::ObjectReserve,
            [0; 32],
            &op,
            control_head,
            200,
        );
        assert_eq!(gw.process(&body, 100).unwrap(), GatewayOk::Reserved);
        let m_binding = UploadBinding {
            pub_id: Some([0xFF; 16]),
            attempt: 0,
            object_type: ObjectType::Manifest as u8,
            bytes: 500,
            wire_b3: [0xFF; 32],
        };
        gw.put_claim(0, [0xFF; 16], m_binding.clone(), 100).unwrap();
        gw.put_finalize(0, [0xFF; 16], &m_binding, 100).unwrap();
        let c_binding = UploadBinding {
            pub_id: Some([0xFF; 16]),
            attempt: 0,
            object_type: ObjectType::Chunk as u8,
            bytes: 500,
            wire_b3: [0x7F; 32],
        };
        gw.put_claim(0, [0x7F; 16], c_binding.clone(), 100).unwrap();
        gw.put_finalize(0, [0x7F; 16], &c_binding, 100).unwrap();
        let cas = cas_body([0x01; 16], 0xFF, 0, expected, 0xFF);
        let body = signed(
            &d,
            Operation::ManifestHeadCas,
            [0; 32],
            &cas,
            control_head,
            201,
        );
        assert_eq!(
            gw.process(&body, 100),
            Err(GatewayError::Precondition(
                "registry entry cap reached; retire before publishing"
            ))
        );
    }

    #[test]
    fn organic_overage_progress_window_admits_then_stalls() {
        let (mut gw, device, control_head) = fresh_with_genesis();
        let target = [0x01; 16];
        let mut expected = None;
        for i in 0..MAX_REGISTRY_ENTRIES_PER_DEVICE {
            let pub_id = 0x80 + i as u8;
            publish_generation(
                &mut gw,
                &device,
                control_head,
                pub_id,
                50 + i as u8 * 2,
                expected,
            );
            expected = Some(pub_id);
        }

        let registry_generation = gw.state.retention_registry_generation[&target];
        let (q_epoch, q_cutoff) = acquire(&mut gw, &device, control_head, [0xC1; 16], 200, 100);
        let q_candidate = crate::client_ops::RetireClaimCandidate {
            device: target,
            rank: 0,
            manifest_id: [0x80; 16],
            quarantined_at_ms: 0,
            q_plan_digest: [0; 32],
            registry_generation,
        };
        let (control_head, q_result) = commit_manifest_retire(
            &mut gw,
            &device,
            control_head,
            1,
            [0xC1; 16],
            q_epoch,
            q_cutoff,
            q_candidate,
            201,
            202,
            100,
        );
        assert!(matches!(
            q_result,
            Ok(GatewayOk::RetireExecuted { phase: 1, .. })
        ));
        assert_eq!(gw.state.last_retire_executed_at_ms.get(&target), Some(&100));

        // The registry reached the cap through ordinary publication alone. A
        // recent successful retirement admits another publication while drain
        // work is active.
        publish_generation_at(&mut gw, &device, control_head, 0xD0, 203, expected, 100);

        // Once the progress window elapses, the still-over-cap registry is no
        // longer admitted without another successful retirement.
        let stale_now = 100 + OVERAGE_PROGRESS_WINDOW_MS + 1;
        let stale_pub =
            reserve_body_with_uploads(0xD1, 0, 0xD1, 1000, &[], &[[0xD1; 16], [0x51; 16]]);
        let reserve = signed_at(
            &device,
            Operation::ObjectReserve,
            [0; 32],
            &stale_pub,
            control_head,
            205,
            stale_now,
        );
        assert_eq!(
            gw.process(&reserve, stale_now).unwrap(),
            GatewayOk::Reserved
        );
        let manifest_binding = UploadBinding {
            pub_id: Some([0xD1; 16]),
            attempt: 0,
            object_type: ObjectType::Manifest as u8,
            bytes: 500,
            wire_b3: [0xD1; 32],
        };
        gw.put_claim(0, [0xD1; 16], manifest_binding.clone(), stale_now)
            .unwrap();
        gw.put_finalize(0, [0xD1; 16], &manifest_binding, stale_now)
            .unwrap();
        let chunk_binding = UploadBinding {
            pub_id: Some([0xD1; 16]),
            attempt: 0,
            object_type: ObjectType::Chunk as u8,
            bytes: 500,
            wire_b3: [0x51; 32],
        };
        gw.put_claim(0, [0x51; 16], chunk_binding.clone(), stale_now)
            .unwrap();
        gw.put_finalize(0, [0x51; 16], &chunk_binding, stale_now)
            .unwrap();
        let stale_cas = signed_at(
            &device,
            Operation::ManifestHeadCas,
            [0; 32],
            &cas_body(target, 0xD1, 0, Some(0xD0), 0xD1),
            control_head,
            206,
            stale_now,
        );
        assert_eq!(
            gw.process(&stale_cas, stale_now),
            Err(GatewayError::Precondition(
                "registry entry cap reached; retire before publishing"
            ))
        );
    }

    #[test]
    fn future_retire_timestamp_is_refused_without_panicking() {
        let now = 100;
        let request = HeadCasRequest {
            pseudonym: [0x01; 16],
            pub_id: [0x02; 16],
            attempt: 0,
            expected: None,
            new_ref: ([0x03; 16], [0x04; 32], 0, 1),
        };
        let input = HeadCasFenceInput {
            reservation: Some(PutReservationFence {
                bytes: 1,
                state: 0,
                expires_do_ms: now + 1,
            }),
            new_head_is_upload: true,
            publication_members_registered: true,
            publication_member_bindings_match: true,
            publication_members_live: true,
            reuse_pins_held: true,
            current_head: None,
            pin_generation: 0,
            gc_protection_generation: 0,
            pin_count: 0,
            closure_count: 1,
            migration_pending: false,
            new_head_object_type: Some(ObjectType::Manifest as u8),
            closure_members_present: true,
            closure_members_collectible: true,
            rank_hi: Some(MAX_REGISTRY_ENTRIES_PER_DEVICE as u64 - 1),
            registry_entry_count: MAX_REGISTRY_ENTRIES_PER_DEVICE as u64,
            last_retire_executed_at_ms: Some(now + 1),
            retention_registry_generation: 0,
            retention_n: 1,
        };

        assert_eq!(
            verify_head_cas_fences(&input, &request, now),
            Err(GatewayError::Precondition(
                "registry entry cap reached; retire before publishing"
            ))
        );
    }

    /// Test 10: Bump exhaustiveness — every registry mutation bumps the
    /// device generation strictly upward.
    #[test]
    fn registry_generation_bump_is_monotonic() {
        let (mut gw, d, control_head) = fresh_with_genesis();
        let dev = [0x01; 16];
        // Before any publication, generation is 0 (or absent).
        let gen0 = gw
            .state
            .retention_registry_generation
            .get(&dev)
            .copied()
            .unwrap_or(0);
        publish_generation(&mut gw, &d, control_head, 0xD0, 60, None);
        let gen1 = gw.state.retention_registry_generation[&dev];
        assert!(gen1 > gen0, "publication must bump generation");
        publish_generation(&mut gw, &d, control_head, 0xD1, 62, Some(0xD0));
        let gen2 = gw.state.retention_registry_generation[&dev];
        assert!(gen2 > gen1, "second publication must bump again");
    }

    /// Test 9 (partial): non-Chunk/Slab closure member refuses at head_cas.
    #[test]
    fn closure_type_restriction_refuses_non_chunk_slab_at_cas() {
        let (mut gw, d, control_head) = fresh_with_genesis();
        // Reserve a publication with a manifest + a HeaderArchive member.
        let manifest_id = [0xE0; 16];
        let archive_id = [0x60; 16];
        let op = reserve_body_with_uploads(0xE0, 0, 0xE0, 1000, &[], &[manifest_id, archive_id]);
        let body = signed(&d, Operation::ObjectReserve, [0; 32], &op, control_head, 70);
        assert_eq!(gw.process(&body, 100).unwrap(), GatewayOk::Reserved);
        // Claim + finalize manifest.
        let m_binding = UploadBinding {
            pub_id: Some([0xE0; 16]),
            attempt: 0,
            object_type: ObjectType::Manifest as u8,
            bytes: 500,
            wire_b3: [0xE0; 32],
        };
        gw.put_claim(0, manifest_id, m_binding.clone(), 100)
            .unwrap();
        gw.put_finalize(0, manifest_id, &m_binding, 100).unwrap();
        // Claim + finalize the HeaderArchive (type 3, not Chunk/Slab).
        let a_binding = UploadBinding {
            pub_id: Some([0xE0; 16]),
            attempt: 0,
            object_type: ObjectType::HeaderArchive as u8,
            bytes: 500,
            wire_b3: [0x60; 32],
        };
        gw.put_claim(0, archive_id, a_binding.clone(), 100).unwrap();
        gw.put_finalize(0, archive_id, &a_binding, 100).unwrap();
        // Head CAS must refuse: HeaderArchive is not Chunk/Slab.
        let cas = cas_body([0x01; 16], 0xE0, 0, None, 0xE0);
        let body = signed(
            &d,
            Operation::ManifestHeadCas,
            [0; 32],
            &cas,
            control_head,
            71,
        );
        assert_eq!(
            gw.process(&body, 100),
            Err(GatewayError::Precondition(
                "closure member is not a closure-member type"
            ))
        );
    }

    #[test]
    fn retained_registry_closure_is_filtered_before_q_while_dead_chunk_enters_q() {
        let (mut gw, device, control_head) = fresh_with_genesis();
        assert_eq!(
            gw.state.retention_n, 1,
            "the shipped default must be exercised"
        );
        let (_older_manifest, older_chunk) =
            publish_generation(&mut gw, &device, control_head, 0x30, 180, None);
        let (_head_manifest, _head_chunk) =
            publish_generation(&mut gw, &device, control_head, 0x31, 182, Some(0x30));
        let dead_chunk = [0xD0; 16];
        live_object(&mut gw, dead_chunk, ObjectType::Chunk, 100);
        assert_eq!(
            gw.state.generation_registry[&([0x01; 16], 0)].state,
            EntryState::ActiveRetained
        );
        assert!(
            !gw.state.head_closures[&[0x01; 16]].contains(&older_chunk),
            "the older unique chunk must rely on registry protection alone"
        );

        let lease_id = [0x41; 16];
        let (epoch, cutoff) = acquire(&mut gw, &device, control_head, lease_id, 184, 100);
        let snapshot = gw.gc_snapshot(lease_id, None, [0; 32], 256, 100).unwrap();
        let protected = snapshot
            .rows
            .iter()
            .filter(|row| row.gc_protected)
            .map(|row| row.object_id)
            .collect::<BTreeSet<_>>();
        assert!(protected.contains(&older_chunk));
        let candidates = snapshot
            .rows
            .iter()
            .filter(|row| {
                matches!(row.state, ObjectState::Live)
                    && ObjectType::is_gc_collectible_u8(row.object_type)
                    && !row.gc_protected
            })
            .map(|row| GcCandidate {
                object_id: row.object_id,
                object_type: row.object_type,
                upload_seq: row.upload_seq,
                quarantined_at_ms: None,
                q_plan_digest: None,
            })
            .collect::<Vec<_>>();
        assert_eq!(
            candidates
                .iter()
                .map(|row| row.object_id)
                .collect::<Vec<_>>(),
            vec![dead_chunk],
            "selection must skip the retained unique chunk and keep genuine garbage"
        );
        let q = plan(
            &gw,
            1,
            lease_id,
            epoch,
            cutoff,
            control_head,
            candidates,
            None,
        );
        let (_, result) = commit_and_run(&mut gw, &device, control_head, q, 185, 186, 100);
        assert!(matches!(
            result,
            Ok(GatewayOk::Quarantined { count: 1, .. })
        ));
        assert!(matches!(
            gw.state.objects[&dead_chunk].state,
            ObjectState::Quarantined { .. }
        ));
        assert!(matches!(
            gw.state.objects[&older_chunk].state,
            ObjectState::Live
        ));
    }

    #[test]
    fn quarantined_registry_closure_is_filtered_before_d_while_dead_chunk_enters_d() {
        let (mut gw, device, control_head) = fresh_with_genesis();
        let protected_chunk = [0xB0; 16];
        let dead_chunk = [0xD0; 16];
        let q_digest = [0x71; 32];
        for (object_id, upload_seq) in [(protected_chunk, 1), (dead_chunk, 2)] {
            gw.state.objects.insert(
                object_id,
                ObjectRow {
                    bytes: 100,
                    pin_count: 0,
                    object_type: ObjectType::Chunk as u8,
                    upload_seq,
                    wire_b3: [object_id[0]; 32],
                    state: ObjectState::Quarantined {
                        plan_digest: q_digest,
                        quarantined_at_ms: 100,
                    },
                },
            );
        }
        gw.state.upload_seq_hi = 2;
        gw.state.generation_registry.insert(
            ([0x01; 16], 0),
            GenerationEntry {
                device: [0x01; 16],
                rank: 0,
                manifest_id: [0xA0; 16],
                parent_manifest: [0; 16],
                closure: BTreeSet::from([protected_chunk]),
                closure_bytes: 100,
                state: EntryState::Quarantined,
                registered_at_ms: 1,
                quarantined_at_ms: Some(100),
                q_plan_digest: Some(q_digest),
                delete_completion: None,
            },
        );

        let now = GC_GRACE_MS + 200;
        let lease_id = [0x42; 16];
        let (epoch, cutoff) = acquire(&mut gw, &device, control_head, lease_id, 187, now);
        let snapshot = gw.gc_snapshot(lease_id, None, [0; 32], 256, now).unwrap();
        let candidates = snapshot
            .rows
            .iter()
            .filter(|row| {
                matches!(row.state, ObjectState::Quarantined { .. })
                    && !row.gc_protected
                    && row.delete_not_before_ms.is_some_and(|at| now >= at)
                    && row.q_plan_digest == Some(q_digest)
            })
            .map(|row| GcCandidate {
                object_id: row.object_id,
                object_type: row.object_type,
                upload_seq: row.upload_seq,
                quarantined_at_ms: row.quarantined_at_ms,
                q_plan_digest: row.q_plan_digest,
            })
            .collect::<Vec<_>>();
        assert_eq!(
            candidates
                .iter()
                .map(|row| row.object_id)
                .collect::<Vec<_>>(),
            vec![dead_chunk],
            "D selection must skip the registry-owned quarantine and keep the dead row"
        );
        let d = plan(
            &gw,
            2,
            lease_id,
            epoch,
            cutoff,
            control_head,
            candidates,
            Some(q_digest),
        );
        let (_, result) = commit_and_run(&mut gw, &device, control_head, d, 188, 189, now);
        assert!(matches!(
            result,
            Ok(GatewayOk::DeletePending { count: 1, .. })
        ));
        assert!(matches!(
            gw.state.objects[&dead_chunk].state,
            ObjectState::DeletePending
        ));
        assert!(matches!(
            gw.state.objects[&protected_chunk].state,
            ObjectState::Quarantined { .. }
        ));
    }

    #[test]
    fn registry_generic_gc_protection_states_match_revalidation_contract() {
        assert!(state::registry_state_protects_generic_gc(
            EntryState::ActiveRetained
        ));
        assert!(state::registry_state_protects_generic_gc(
            EntryState::RetirementEligible
        ));
        assert!(state::registry_state_protects_generic_gc(
            EntryState::Quarantined
        ));
        assert!(!state::registry_state_protects_generic_gc(
            EntryState::DeletePending
        ));
        assert!(!state::registry_state_protects_generic_gc(
            EntryState::RetiredMetadata
        ));
    }

    /// Test 15: registered closure member refuses generic GC immediately.
    #[test]
    fn registered_closure_member_refuses_generic_gc() {
        let (mut gw, d, control_head) = fresh_with_genesis();
        let (_m, chunk) = publish_generation(&mut gw, &d, control_head, 0xF0, 80, None);
        // The chunk is in the head closure (protected). Verify the registry
        // protects it via the registry_protected_ids set.
        let protected = gw.registry_protected_ids();
        assert!(
            protected.contains(&chunk),
            "registered chunk must be in the registry-protected set"
        );
    }

    /// Test 22: generic unquarantine on a manifest refuses.
    #[test]
    fn generic_unquarantine_refuses_manifest_typed() {
        let (mut gw, d, control_head) = fresh_with_genesis();
        let (manifest, _chunk) = publish_generation(&mut gw, &d, control_head, 0x10, 90, None);
        // Manually quarantine the manifest to set up the test.
        gw.state.objects.get_mut(&manifest).unwrap().state = ObjectState::Quarantined {
            plan_digest: [0xAB; 32],
            quarantined_at_ms: 100,
        };
        // Attempt generic unquarantine on the manifest.
        let mut op = Vec::new();
        op.extend_from_slice(&1u32.to_le_bytes());
        op.extend_from_slice(&manifest);
        let body = signed(
            &d,
            Operation::GcUnquarantine,
            [0; 32],
            &op,
            control_head,
            95,
        );
        assert_eq!(
            gw.process(&body, 100),
            Err(GatewayError::Precondition(
                "manifest-typed objects require ManifestRescue"
            ))
        );
    }

    /// Test 14: RetentionPolicySet validates range and applies.
    #[test]
    fn retention_policy_set_admits_and_validates_range() {
        let (mut gw, d, control_head) = fresh_with_genesis();
        // N=3 is valid.
        let body = signed(
            &d,
            Operation::RetentionPolicySet,
            [0; 32],
            &[3],
            control_head,
            95,
        );
        assert_eq!(
            gw.process(&body, 100).unwrap(),
            GatewayOk::RetentionPolicySet { retention_n: 3 }
        );
        assert_eq!(gw.state.retention_n, 3);
        // N=9 is out of range (max 8).
        let body = signed(
            &d,
            Operation::RetentionPolicySet,
            [0; 32],
            &[9],
            control_head,
            96,
        );
        assert_eq!(
            gw.process(&body, 100),
            Err(GatewayError::Precondition("retention N out of range"))
        );
        // N=0 is valid (head-only).
        let body = signed(
            &d,
            Operation::RetentionPolicySet,
            [0; 32],
            &[0],
            control_head,
            97,
        );
        assert_eq!(
            gw.process(&body, 100).unwrap(),
            GatewayOk::RetentionPolicySet { retention_n: 0 }
        );
    }

    #[test]
    fn ordinary_migration_seeds_every_roster_device_and_waits_for_both() {
        let (mut gw, first, initial_head) = fresh_with_genesis();
        let second = key(2);
        let control_head = add_second_roster_device(&mut gw, &first, &second, initial_head, 101);
        let first_device = [0x01; 16];
        let second_device = [0x02; 16];
        let first_manifest = [0x31; 16];
        let second_manifest = [0x32; 16];
        for manifest in [first_manifest, second_manifest] {
            live_object(&mut gw, manifest, ObjectType::Manifest, 100);
        }
        gw.state
            .heads
            .insert(first_device, (first_manifest, [0x41; 32], 0, 1));
        gw.state
            .heads
            .insert(second_device, (second_manifest, [0x42; 32], 0, 1));

        let first_history = historical_body(
            first_device,
            &[(first_manifest, [0; 16], BTreeSet::from([first_manifest]))],
        );
        let request = signed(
            &first,
            Operation::RegisterHistorical,
            [0; 32],
            &first_history,
            control_head,
            102,
        );
        assert_eq!(
            gw.process(&request, 100).unwrap(),
            GatewayOk::RegisterHistorical { registered: 1 }
        );
        assert_eq!(
            gw.state.migration_pending_devices,
            BTreeSet::from([first_device, second_device]),
            "the first ordinary registration must seed the complete active roster"
        );

        let complete = signed(
            &first,
            Operation::RegistrationComplete,
            [0; 32],
            &first_device,
            control_head,
            103,
        );
        assert_eq!(
            gw.process(&complete, 100).unwrap(),
            GatewayOk::RegistrationComplete {
                device: first_device,
                migration_complete: false,
            }
        );
        assert!(gw.state.retention_migration_pending);

        let second_history = historical_body(
            second_device,
            &[(second_manifest, [0; 16], BTreeSet::from([second_manifest]))],
        );
        let request = signed(
            &second,
            Operation::RegisterHistorical,
            [0; 32],
            &second_history,
            control_head,
            104,
        );
        gw.process(&request, 100).unwrap();
        let complete = signed(
            &second,
            Operation::RegistrationComplete,
            [0; 32],
            &second_device,
            control_head,
            105,
        );
        assert_eq!(
            gw.process(&complete, 100).unwrap(),
            GatewayOk::RegistrationComplete {
                device: second_device,
                migration_complete: true,
            }
        );
        assert!(!gw.state.retention_migration_pending);
        assert!(gw.state.migration_pending_devices.is_empty());
    }

    #[test]
    fn ordinary_migration_freeze_survives_first_completion_and_protects_second_history() {
        let (mut gw, first, initial_head) = fresh_with_genesis();
        let second = key(2);
        let control_head = add_second_roster_device(&mut gw, &first, &second, initial_head, 106);
        let first_device = [0x01; 16];
        let second_device = [0x02; 16];
        let first_manifest = [0x33; 16];
        let second_head = [0x34; 16];
        let second_previous = [0x35; 16];
        let shared = [0xB5; 16];
        for (id, kind) in [
            (first_manifest, ObjectType::Manifest),
            (second_head, ObjectType::Manifest),
            (second_previous, ObjectType::Manifest),
            (shared, ObjectType::Chunk),
        ] {
            live_object(&mut gw, id, kind, 100);
        }
        gw.state
            .heads
            .insert(first_device, (first_manifest, [0x43; 32], 0, 1));
        gw.state
            .heads
            .insert(second_device, (second_head, [0x44; 32], 0, 1));
        let first_history = historical_body(
            first_device,
            &[(
                first_manifest,
                [0; 16],
                BTreeSet::from([first_manifest, shared]),
            )],
        );
        let request = signed(
            &first,
            Operation::RegisterHistorical,
            [0; 32],
            &first_history,
            control_head,
            107,
        );
        gw.process(&request, 100).unwrap();
        let complete = signed(
            &first,
            Operation::RegistrationComplete,
            [0; 32],
            &first_device,
            control_head,
            108,
        );
        assert!(matches!(
            gw.process(&complete, 100).unwrap(),
            GatewayOk::RegistrationComplete {
                migration_complete: false,
                ..
            }
        ));
        assert!(!gw
            .state
            .generation_registry
            .keys()
            .any(|(device, _)| *device == second_device));

        let candidate = [(
            first_device,
            0,
            first_manifest,
            0,
            [0; 32],
            gw.state.retention_registry_generation[&first_device],
        )];
        let retire = retire_body(
            2, [0xA5; 32], [0xA6; 16], 0, 0, 0, [0; 32], [0; 32], &candidate,
        );
        let request = signed(
            &first,
            Operation::ManifestRetire,
            [0xA5; 32],
            &retire,
            control_head,
            109,
        );
        assert_eq!(
            gw.process(&request, 100),
            Err(GatewayError::Precondition(
                "retire refused while migration is pending"
            ))
        );
        assert!(matches!(gw.state.objects[&shared].state, ObjectState::Live));
        assert!(!gw.state.pending_r2_delete.contains_key(&shared));
    }

    /// Test 16 / 8.6: head_cas refuses mid-registration; the migration
    /// freeze blocks publication.
    #[test]
    fn migration_publication_serialization_refuses_mid_registration() {
        let (mut gw, d, control_head) = fresh_with_genesis();
        let dev = [0x01; 16];
        // Simulate: the device has started migration (is in the pending set).
        gw.state.migration_pending_devices.insert(dev);
        gw.state.retention_migration_pending = true;
        // Attempt to publish — must refuse.
        let op = reserve_body_with_uploads(0x11, 0, 0x11, 1000, &[], &[[0x11; 16], [0x91; 16]]);
        let body = signed(
            &d,
            Operation::ObjectReserve,
            [0; 32],
            &op,
            control_head,
            110,
        );
        assert_eq!(gw.process(&body, 100).unwrap(), GatewayOk::Reserved);
        let m_binding = UploadBinding {
            pub_id: Some([0x11; 16]),
            attempt: 0,
            object_type: ObjectType::Manifest as u8,
            bytes: 500,
            wire_b3: [0x11; 32],
        };
        gw.put_claim(0, [0x11; 16], m_binding.clone(), 100).unwrap();
        gw.put_finalize(0, [0x11; 16], &m_binding, 100).unwrap();
        let c_binding = UploadBinding {
            pub_id: Some([0x11; 16]),
            attempt: 0,
            object_type: ObjectType::Chunk as u8,
            bytes: 500,
            wire_b3: [0x91; 32],
        };
        gw.put_claim(0, [0x91; 16], c_binding.clone(), 100).unwrap();
        gw.put_finalize(0, [0x91; 16], &c_binding, 100).unwrap();
        let cas = cas_body(dev, 0x11, 0, None, 0x11);
        let body = signed(
            &d,
            Operation::ManifestHeadCas,
            [0; 32],
            &cas,
            control_head,
            111,
        );
        assert_eq!(
            gw.process(&body, 100),
            Err(GatewayError::Precondition(
                "complete migration registration first"
            ))
        );
    }

    /// Test 3: Rescue voids the pending D-claim (device generation bump) and
    /// clears Q metadata; entry lands ActiveRetained if in-window/pinned else
    /// RetirementEligible.
    #[test]
    fn manifest_rescue_restores_quarantined_entry() {
        let (mut gw, d, control_head) = fresh_with_genesis();
        let dev = [0x01; 16];
        // Publish two generations so rank 0 is in-window at N=1 (head_rank=1,
        // threshold=0, rank 0 >= 0).
        let (m0, _c0) = publish_generation(&mut gw, &d, control_head, 0x20, 120, None);
        let (_m1, _c1) = publish_generation(&mut gw, &d, control_head, 0x21, 122, Some(0x20));
        let gen_before = gw.state.retention_registry_generation[&dev];
        // Manually quarantine entry 0 (simulate a Q execution).
        let q_digest = [0x11; 32];
        let entry0 = gw.state.generation_registry.get_mut(&(dev, 0)).unwrap();
        entry0.state = EntryState::Quarantined;
        entry0.quarantined_at_ms = Some(100);
        entry0.q_plan_digest = Some(q_digest);
        gw.state.objects.get_mut(&m0).unwrap().state = ObjectState::Quarantined {
            plan_digest: q_digest,
            quarantined_at_ms: 100,
        };
        // Rescue: rank 0 is in-window at N=1, so it lands ActiveRetained.
        let mut op = Vec::new();
        op.extend_from_slice(&dev);
        op.extend_from_slice(&0u64.to_le_bytes());
        op.extend_from_slice(&m0);
        let body = signed(
            &d,
            Operation::ManifestRescue,
            [0; 32],
            &op,
            control_head,
            130,
        );
        assert_eq!(
            gw.process(&body, 100).unwrap(),
            GatewayOk::ManifestRescued {
                device: dev,
                rank: 0
            }
        );
        // Entry 0 is back to ActiveRetained (in-window).
        let entry0 = &gw.state.generation_registry[&(dev, 0)];
        assert_eq!(entry0.state, EntryState::ActiveRetained);
        assert_eq!(entry0.quarantined_at_ms, None);
        assert_eq!(entry0.q_plan_digest, None);
        // Manifest is Live again.
        assert!(matches!(gw.state.objects[&m0].state, ObjectState::Live));
        // Device generation bumped (voids pending D-claims).
        let gen_after = gw.state.retention_registry_generation[&dev];
        assert!(gen_after > gen_before);
    }

    /// Test 20: Receipt lifetime — D receipt replay returns idempotently.
    #[test]
    fn retire_receipt_replay_is_idempotent() {
        let (mut gw, d, control_head) = fresh_with_genesis();
        // Insert a durable receipt manually.
        let candidates = [([0x01; 16], 0u64, [0; 16], 0u64, [0; 32], 0u64)];
        let body_without_digest =
            retire_body(2, [0; 32], [0; 16], 0, 0, 0, [0; 32], [0; 32], &candidates);
        let digest = manifest_retire_plan_digest(
            [0xAA; 16],
            0,
            d.verifying_key().to_bytes(),
            &body_without_digest,
        )
        .unwrap();
        gw.state.retire_receipts.insert(
            digest,
            RetireReceipt {
                phase: 2,
                candidate_count: 1,
                recorded_at_ms: 100,
            },
        );
        // Build a retire body with the same digest — replay must return
        // RetireAlreadyApplied without executing.
        let candidates = [([0x01; 16], 0u64, [0; 16], 0u64, [0; 32], 0u64)];
        let body = retire_body(2, digest, [0; 16], 0, 0, 0, [0; 32], [0; 32], &candidates);
        let body = signed(
            &d,
            Operation::ManifestRetire,
            digest,
            &body,
            control_head,
            140,
        );
        assert_eq!(
            gw.process(&body, 100).unwrap(),
            GatewayOk::RetireAlreadyApplied {
                phase: 2,
                candidate_count: 1,
            }
        );
    }

    #[test]
    fn manifest_retire_rejects_legacy_80_byte_candidates() {
        let (mut gw, device, control_head) = fresh_with_genesis();
        let candidates = [([0x01; 16], 0u64, [0xD0; 16], 0u64, [0; 32], 0u64)];
        let full_body = retire_body(
            1,
            [0xE1; 32],
            [0xD1; 16],
            0,
            0,
            0,
            [0; 32],
            [0; 32],
            &candidates,
        );
        let legacy_body = &full_body[..full_body.len() - 8];
        assert_eq!(
            manifest_retire_plan_digest(
                [0xAA; 16],
                0,
                device.verifying_key().to_bytes(),
                legacy_body,
            ),
            Err(GatewayError::Malformed)
        );

        let body = signed(
            &device,
            Operation::ManifestRetire,
            [0xE1; 32],
            legacy_body,
            control_head,
            149,
        );
        assert_eq!(gw.process(&body, 100), Err(GatewayError::Malformed));
    }

    /// Test 8.3 freeze: while migration is pending, ManifestRetire and
    /// ManifestRescue and RetentionPolicySet are refused.
    #[test]
    fn migration_freeze_refuses_retire_rescue_policy() {
        let (mut gw, d, control_head) = fresh_with_genesis();
        gw.state.retention_migration_pending = true;
        // Retire refuses.
        let candidates = [([0x01; 16], 0u64, [0; 16], 0u64, [0; 32], 0u64)];
        let body = retire_body(
            1,
            [0xF1; 32],
            [0; 16],
            0,
            0,
            0,
            [0; 32],
            [0; 32],
            &candidates,
        );
        let body = signed(
            &d,
            Operation::ManifestRetire,
            [0xF1; 32],
            &body,
            control_head,
            150,
        );
        assert_eq!(
            gw.process(&body, 100),
            Err(GatewayError::Precondition(
                "retire refused while migration is pending"
            ))
        );
        // Rescue refuses.
        let mut op = Vec::new();
        op.extend_from_slice(&[0x01; 16]);
        op.extend_from_slice(&0u64.to_le_bytes());
        op.extend_from_slice(&[0; 16]);
        let body = signed(
            &d,
            Operation::ManifestRescue,
            [0; 32],
            &op,
            control_head,
            151,
        );
        assert_eq!(
            gw.process(&body, 100),
            Err(GatewayError::Precondition(
                "rescue refused while migration is pending"
            ))
        );
        // PolicySet refuses.
        let body = signed(
            &d,
            Operation::RetentionPolicySet,
            [0; 32],
            &[2],
            control_head,
            152,
        );
        assert_eq!(
            gw.process(&body, 100),
            Err(GatewayError::Precondition(
                "policy change refused while migration is pending"
            ))
        );
    }

    /// Test 4: Identical-root re-publication gets a fresh rank, no refusal.
    #[test]
    fn identical_root_republication_gets_fresh_rank() {
        let (mut gw, d, control_head) = fresh_with_genesis();
        let dev = [0x01; 16];
        // Publish with manifest id [0x30; 16].
        publish_generation(&mut gw, &d, control_head, 0x30, 160, None);
        let entry0_manifest = gw.state.generation_registry[&(dev, 0)].manifest_id;
        let entry0_rank = gw.state.generation_registry[&(dev, 0)].rank;
        assert_eq!(entry0_rank, 0);
        // Manually insert a second entry with the same manifest (simulating
        // head_reuse: same manifest object, fresh rank). The registry keyed
        // by (device, rank) allows this.
        let closure = gw.state.generation_registry[&(dev, 0)].closure.clone();
        gw.state.generation_registry.insert(
            (dev, 1),
            GenerationEntry {
                device: dev,
                rank: 1,
                manifest_id: entry0_manifest,
                parent_manifest: entry0_manifest,
                closure,
                closure_bytes: 100,
                state: EntryState::ActiveRetained,
                registered_at_ms: 100,
                quarantined_at_ms: None,
                q_plan_digest: None,
                delete_completion: None,
            },
        );
        gw.state.rank_hi.insert(dev, 1);
        // Both entries root the same manifest. Neither is exclusive (shared root).
        assert!(!gw.root_is_exclusive(dev, 0, entry0_manifest));
        assert!(!gw.root_is_exclusive(dev, 1, entry0_manifest));
    }

    #[test]
    fn ordinary_migration_second_device_exclusion_clears_freeze() {
        let (mut gw, first, initial_head) = fresh_with_genesis();
        let second = key(2);
        let control_head = add_second_roster_device(&mut gw, &first, &second, initial_head, 165);
        let first_device = [0x01; 16];
        let second_device = [0x02; 16];
        let first_manifest = [0x71; 16];
        live_object(&mut gw, first_manifest, ObjectType::Manifest, 100);
        gw.state
            .heads
            .insert(first_device, (first_manifest, [0x72; 32], 0, 1));
        let history = historical_body(
            first_device,
            &[(first_manifest, [0; 16], BTreeSet::from([first_manifest]))],
        );
        let register = signed(
            &first,
            Operation::RegisterHistorical,
            [0; 32],
            &history,
            control_head,
            166,
        );
        gw.process(&register, 100).unwrap();
        let complete = signed(
            &first,
            Operation::RegistrationComplete,
            [0; 32],
            &first_device,
            control_head,
            167,
        );
        assert!(matches!(
            gw.process(&complete, 100).unwrap(),
            GatewayOk::RegistrationComplete {
                migration_complete: false,
                ..
            }
        ));
        assert_eq!(
            gw.state.migration_pending_devices,
            BTreeSet::from([second_device])
        );

        let recovery = key(9);
        let exclude = signed(
            &recovery,
            Operation::MigrationExclude,
            [0; 32],
            &second_device,
            control_head,
            168,
        );
        assert_eq!(
            gw.process(&exclude, 100).unwrap(),
            GatewayOk::MigrationExcluded {
                device: second_device,
                migration_complete: true,
            }
        );
        assert!(!gw.state.retention_migration_pending);
        assert!(gw.state.migration_pending_devices.is_empty());
    }

    #[test]
    fn migration_exclude_clears_reseed_registry_freeze() {
        let (mut gw, device, control_head) = fresh_with_genesis();
        let survivor = [0x01; 16];
        let unreachable = [0x02; 16];
        // do_reseed initializes both independent fences for every roster device.
        gw.state.migration_pending_devices = BTreeSet::from([survivor, unreachable]);
        gw.state.registry_incomplete = BTreeSet::from([survivor, unreachable]);
        gw.state.retention_migration_pending = true;
        let survivor_head = [0x81; 16];
        live_object(&mut gw, survivor_head, ObjectType::Manifest, 100);
        gw.state
            .heads
            .insert(survivor, (survivor_head, [0x82; 32], 0, 1));
        let history = historical_body(
            survivor,
            &[(survivor_head, [0; 16], BTreeSet::from([survivor_head]))],
        );
        let register = signed(
            &device,
            Operation::RegisterHistorical,
            [0; 32],
            &history,
            control_head,
            169,
        );
        gw.process(&register, 100).unwrap();

        let complete = signed(
            &device,
            Operation::RegistrationComplete,
            [0; 32],
            &survivor,
            control_head,
            170,
        );
        assert_eq!(
            gw.process(&complete, 100).unwrap(),
            GatewayOk::RegistrationComplete {
                device: survivor,
                migration_complete: false,
            }
        );
        assert_eq!(gw.state.registry_incomplete, BTreeSet::from([unreachable]));

        let recovery = key(9);
        let exclude = signed(
            &recovery,
            Operation::MigrationExclude,
            [0; 32],
            &unreachable,
            control_head,
            171,
        );
        assert_eq!(
            gw.process(&exclude, 100).unwrap(),
            GatewayOk::MigrationExcluded {
                device: unreachable,
                migration_complete: true,
            }
        );
        assert!(!gw.state.retention_migration_pending);
        assert!(gw.state.migration_pending_devices.is_empty());
        assert!(gw.state.registry_incomplete.is_empty());

        let gc = signed(
            &device,
            Operation::GcPlanSubmit,
            [0; 32],
            b"not-a-plan",
            control_head,
            172,
        );
        assert_eq!(gw.process(&gc, 100), Err(GatewayError::Malformed));
        let retire = signed(
            &device,
            Operation::ManifestRetire,
            [0; 32],
            b"not-a-retire-claim",
            control_head,
            173,
        );
        assert_eq!(gw.process(&retire, 100), Err(GatewayError::Malformed));
    }

    #[test]
    fn migration_exclude_last_revalidates_before_unfreezing() {
        let (mut gw, _device, control_head) = fresh_with_genesis();
        let survivor = [0x01; 16];
        let unreachable = [0x02; 16];
        let missing_member = [0xD0; 16];
        gw.state.migration_pending_devices.insert(unreachable);
        gw.state.registry_incomplete.insert(unreachable);
        gw.state.retention_migration_pending = true;
        gw.state.generation_registry.insert(
            (survivor, 0),
            GenerationEntry {
                device: survivor,
                rank: 0,
                manifest_id: [0xD1; 16],
                parent_manifest: [0; 16],
                closure: BTreeSet::from([missing_member]),
                closure_bytes: 100,
                state: EntryState::ActiveRetained,
                registered_at_ms: 100,
                quarantined_at_ms: None,
                q_plan_digest: None,
                delete_completion: None,
            },
        );

        let recovery = key(9);
        let exclude = signed(
            &recovery,
            Operation::MigrationExclude,
            [0; 32],
            &unreachable,
            control_head,
            174,
        );
        assert_eq!(
            gw.process(&exclude, 100),
            Err(GatewayError::Precondition(
                "migration completion revalidation failed: closure member not live"
            ))
        );
        assert!(gw.state.retention_migration_pending);
        assert!(gw.state.migration_pending_devices.contains(&unreachable));
        assert!(gw.state.registry_incomplete.contains(&unreachable));
        assert!(!gw
            .state
            .retention_registry_generation
            .contains_key(&unreachable));
    }

    #[test]
    fn mixed_registry_migration_advances_frontier_across_parent_links() {
        let (mut gw, device_key, control_head) = fresh_with_genesis();
        let device = [0x01; 16];
        let manifests = (1u8..=115).map(|seed| [seed; 16]).collect::<Vec<_>>();
        for manifest in &manifests {
            live_object(&mut gw, *manifest, ObjectType::Manifest, 100);
        }
        let current_head = manifests[114];
        gw.state
            .heads
            .insert(device, (current_head, [0x73; 32], 0, 1));

        // The 44 oldest generations were created before registry tracking
        // existed. Each of the 71 newer head moves registered its generation,
        // so the current head is already among the newer registry rows.
        for (rank, manifest) in manifests[44..].iter().enumerate() {
            let parent_manifest = if rank == 0 {
                manifests[43]
            } else {
                manifests[44 + rank - 1]
            };
            gw.state.generation_registry.insert(
                (device, rank as u64),
                GenerationEntry {
                    device,
                    rank: rank as u64,
                    manifest_id: *manifest,
                    parent_manifest,
                    closure: BTreeSet::from([*manifest]),
                    closure_bytes: 100,
                    state: EntryState::ActiveRetained,
                    registered_at_ms: rank as u64,
                    quarantined_at_ms: None,
                    q_plan_digest: None,
                    delete_completion: None,
                },
            );
        }
        gw.state.rank_hi.insert(device, 70);
        // The steady-state registry cap permits an over-cap publication only
        // while retirement has made recent progress. Set that timestamp so the
        // post-migration publish reaches its head move instead of unrelated
        // registry backpressure.
        gw.state.last_retire_executed_at_ms.insert(device, 100);
        assert_eq!(
            gw.state
                .generation_registry
                .values()
                .filter(|entry| entry.device == device)
                .count(),
            71
        );
        assert!(gw
            .state
            .generation_registry
            .values()
            .any(|entry| entry.device == device && entry.manifest_id == current_head));

        let missing_history = manifests[..44]
            .iter()
            .enumerate()
            .map(|(index, manifest)| {
                (
                    *manifest,
                    index
                        .checked_sub(1)
                        .map(|parent| manifests[parent])
                        .unwrap_or([0; 16]),
                    BTreeSet::from([*manifest]),
                )
            })
            .collect::<Vec<_>>();
        let request = signed(
            &device_key,
            Operation::RegisterHistorical,
            [0; 32],
            &historical_body(device, &missing_history),
            control_head,
            201,
        );
        assert_eq!(
            gw.process(&request, 100).unwrap(),
            GatewayOk::RegisterHistorical { registered: 44 }
        );
        let rows = gw
            .state
            .generation_registry
            .values()
            .filter(|entry| entry.device == device)
            .collect::<Vec<_>>();
        assert_eq!(rows.len(), 115);
        assert_eq!(
            rows.iter()
                .map(|entry| entry.manifest_id)
                .collect::<BTreeSet<_>>()
                .len(),
            115,
            "migration must not create a shadow row for the registered head"
        );

        assert_eq!(
            gw.state.migration_registration_frontiers[&device], current_head,
            "the frontier may advance through the existing parent-linked suffix"
        );
        gw.state.upload_seq_hi = 1;
        let reloaded = Gateway::load(GatewayState::from_hydration(gw.snapshot())).unwrap();
        assert_eq!(
            reloaded.snapshot().migration_registration_frontiers[&device],
            current_head,
            "the advanced frontier must survive durable-state hydration"
        );
        let complete = signed(
            &device_key,
            Operation::RegistrationComplete,
            [0; 32],
            &device,
            control_head,
            202,
        );
        assert_eq!(
            gw.process(&complete, 100).unwrap(),
            GatewayOk::RegistrationComplete {
                device,
                migration_complete: true,
            }
        );
        assert!(!gw.state.retention_migration_pending);
        assert!(gw.state.migration_pending_devices.is_empty());
        assert!(!gw
            .state
            .migration_registration_frontiers
            .contains_key(&device));
        assert_eq!(gw.state.generation_registry.len(), 115);
    }

    #[test]
    fn registration_complete_refuses_registered_head_separated_by_parent_gap() {
        let (mut gw, device_key, control_head) = fresh_with_genesis();
        let device = [0x01; 16];
        let accepted_tail = [0x51; 16];
        let current_head = [0x52; 16];
        for manifest in [accepted_tail, current_head] {
            live_object(&mut gw, manifest, ObjectType::Manifest, 100);
        }
        gw.state
            .heads
            .insert(device, (current_head, [0x53; 32], 0, 1));
        gw.state.generation_registry.insert(
            (device, 0),
            GenerationEntry {
                device,
                rank: 0,
                manifest_id: current_head,
                parent_manifest: [0x99; 16],
                closure: BTreeSet::from([current_head]),
                closure_bytes: 100,
                state: EntryState::ActiveRetained,
                registered_at_ms: 1,
                quarantined_at_ms: None,
                q_plan_digest: None,
                delete_completion: None,
            },
        );
        gw.state.rank_hi.insert(device, 0);
        let batch = historical_body(
            device,
            &[(accepted_tail, [0; 16], BTreeSet::from([accepted_tail]))],
        );
        let register = signed(
            &device_key,
            Operation::RegisterHistorical,
            [0; 32],
            &batch,
            control_head,
            203,
        );
        assert_eq!(
            gw.process(&register, 100).unwrap(),
            GatewayOk::RegisterHistorical { registered: 1 }
        );
        assert!(gw
            .state
            .generation_registry
            .values()
            .any(|entry| entry.device == device && entry.manifest_id == current_head));
        assert_eq!(
            gw.state.migration_registration_frontiers[&device], accepted_tail,
            "head membership alone must not advance the completeness frontier"
        );

        let complete = signed(
            &device_key,
            Operation::RegistrationComplete,
            [0; 32],
            &device,
            control_head,
            204,
        );
        assert_eq!(
            gw.process(&complete, 100),
            Err(GatewayError::Precondition(
                "historical registration has not reached the current head"
            ))
        );
        assert!(gw.state.retention_migration_pending);
        assert!(gw.state.migration_pending_devices.contains(&device));
    }

    #[test]
    fn nonfinal_historical_batch_commits_and_partial_completion_refuses() {
        let (mut gw, device_key, control_head) = fresh_with_genesis();
        let device = [0x01; 16];
        let first_manifest = [0x61; 16];
        let current_head = [0x62; 16];
        for manifest in [first_manifest, current_head] {
            live_object(&mut gw, manifest, ObjectType::Manifest, 100);
        }
        gw.state
            .heads
            .insert(device, (current_head, [0x63; 32], 0, 1));
        let first_batch = historical_body(
            device,
            &[(first_manifest, [0; 16], BTreeSet::from([first_manifest]))],
        );
        let register = signed(
            &device_key,
            Operation::RegisterHistorical,
            [0; 32],
            &first_batch,
            control_head,
            205,
        );

        assert_eq!(
            gw.process(&register, 100).unwrap(),
            GatewayOk::RegisterHistorical { registered: 1 }
        );
        assert_eq!(gw.state.rank_hi[&device], 0);
        assert_eq!(
            gw.state.generation_registry[&(device, 0)].manifest_id,
            first_manifest
        );
        assert_eq!(
            gw.state.migration_registration_frontiers[&device],
            first_manifest
        );
        assert!(gw.state.retention_migration_pending);
        assert!(gw.state.migration_pending_devices.contains(&device));

        let complete = signed(
            &device_key,
            Operation::RegistrationComplete,
            [0; 32],
            &device,
            control_head,
            206,
        );
        assert_eq!(
            gw.process(&complete, 100),
            Err(GatewayError::Precondition(
                "historical registration has not reached the current head"
            ))
        );
        assert!(gw.state.retention_migration_pending);
        assert!(gw.state.migration_pending_devices.contains(&device));
        assert_eq!(
            gw.state.migration_registration_frontiers[&device],
            first_manifest
        );
    }

    #[test]
    fn historical_batches_require_tail_continuation_and_complete_at_head() {
        let (mut gw, device_key, control_head) = fresh_with_genesis();
        let device = [0x01; 16];
        let first_manifest = [0x71; 16];
        let current_head = [0x72; 16];
        let discontinuous_manifest = [0x73; 16];
        for manifest in [first_manifest, current_head, discontinuous_manifest] {
            live_object(&mut gw, manifest, ObjectType::Manifest, 100);
        }
        gw.state
            .heads
            .insert(device, (current_head, [0x74; 32], 0, 1));

        let first_batch = historical_body(
            device,
            &[(first_manifest, [0; 16], BTreeSet::from([first_manifest]))],
        );
        let register = signed(
            &device_key,
            Operation::RegisterHistorical,
            [0; 32],
            &first_batch,
            control_head,
            207,
        );
        gw.process(&register, 100).unwrap();

        let discontinuous_batch = historical_body(
            device,
            &[(
                discontinuous_manifest,
                [0; 16],
                BTreeSet::from([discontinuous_manifest]),
            )],
        );
        let register = signed(
            &device_key,
            Operation::RegisterHistorical,
            [0; 32],
            &discontinuous_batch,
            control_head,
            208,
        );
        assert_eq!(
            gw.process(&register, 100),
            Err(GatewayError::Precondition(
                "historical registration does not continue the accepted migration tail"
            ))
        );
        assert_eq!(gw.state.generation_registry.len(), 1);
        assert_eq!(gw.state.rank_hi[&device], 0);
        assert_eq!(
            gw.state.migration_registration_frontiers[&device],
            first_manifest
        );

        let final_batch = historical_body(
            device,
            &[(current_head, first_manifest, BTreeSet::from([current_head]))],
        );
        let register = signed(
            &device_key,
            Operation::RegisterHistorical,
            [0; 32],
            &final_batch,
            control_head,
            209,
        );
        assert_eq!(
            gw.process(&register, 100).unwrap(),
            GatewayOk::RegisterHistorical { registered: 1 }
        );
        assert_eq!(gw.state.rank_hi[&device], 1);
        assert_eq!(
            gw.state
                .generation_registry
                .iter()
                .map(|((_, rank), entry)| (*rank, entry.manifest_id))
                .collect::<Vec<_>>(),
            vec![(0, first_manifest), (1, current_head)]
        );
        assert_eq!(
            gw.state.migration_registration_frontiers[&device],
            current_head
        );

        let complete = signed(
            &device_key,
            Operation::RegistrationComplete,
            [0; 32],
            &device,
            control_head,
            210,
        );
        assert_eq!(
            gw.process(&complete, 100).unwrap(),
            GatewayOk::RegistrationComplete {
                device,
                migration_complete: true,
            }
        );
        assert!(!gw.state.retention_migration_pending);
        assert!(gw.state.migration_pending_devices.is_empty());
        assert!(!gw
            .state
            .migration_registration_frontiers
            .contains_key(&device));
    }

    /// Test 17 (partial): gap-tolerant linearity — interior lost generation
    /// omitted; chain validates via declared parent fields.
    #[test]
    fn register_historical_gap_tolerant_linearity() {
        let (mut gw, d, control_head) = fresh_with_genesis();
        let dev = [0x01; 16];
        // Set up: the device has a current head (manifest [0x50; 16]).
        let (head_manifest, head_chunk) =
            publish_generation(&mut gw, &d, control_head, 0x50, 180, None);
        // Clear the registry (simulate pre-spec: no historical entries).
        gw.state.generation_registry.clear();
        gw.state.rank_hi.clear();
        // Register two historical entries with a gap: entry 0 (manifest A,
        // parent genesis), entry 1 (manifest = head, parent = a dropped
        // ancestor, NOT manifest A). This is gap-tolerant.
        let manifest_a = [0x51; 16];
        let chunk_a = [0x52; 16];
        live_object(&mut gw, manifest_a, ObjectType::Manifest, 100);
        live_object(&mut gw, chunk_a, ObjectType::Chunk, 100);
        let dropped_ancestor = [0x99; 16]; // declared dropped

        let mut op = Vec::new();
        op.extend_from_slice(&dev);
        op.extend_from_slice(&2u32.to_le_bytes()); // 2 entries
                                                   // Entry 0: manifest_a, parent = genesis [0;16], closure = {manifest_a, chunk_a}
        op.extend_from_slice(&manifest_a);
        op.extend_from_slice(&[0u8; 16]); // genesis parent
        op.extend_from_slice(&2u32.to_le_bytes()); // closure count
        op.extend_from_slice(&manifest_a);
        op.extend_from_slice(&chunk_a);
        // Entry 1: head_manifest, parent = dropped_ancestor (gap), closure = {head_manifest, head_chunk}
        op.extend_from_slice(&head_manifest);
        op.extend_from_slice(&dropped_ancestor);
        op.extend_from_slice(&2u32.to_le_bytes());
        op.extend_from_slice(&head_manifest);
        op.extend_from_slice(&head_chunk);

        let body = signed(
            &d,
            Operation::RegisterHistorical,
            [0; 32],
            &op,
            control_head,
            185,
        );
        let result = gw.process(&body, 100).unwrap();
        assert!(matches!(
            result,
            GatewayOk::RegisterHistorical { registered: 2 }
        ));

        // Entries are registered with dense ranks 0, 1.
        assert!(gw.state.generation_registry.contains_key(&(dev, 0)));
        assert!(gw.state.generation_registry.contains_key(&(dev, 1)));
        // Migration is pending (device in pending set).
        assert!(gw.state.migration_pending_devices.contains(&dev));
        assert!(gw.state.retention_migration_pending);

        // Complete registration.
        let body = signed(
            &d,
            Operation::RegistrationComplete,
            [0; 32],
            &dev,
            control_head,
            186,
        );
        assert_eq!(
            gw.process(&body, 100).unwrap(),
            GatewayOk::RegistrationComplete {
                device: dev,
                migration_complete: true,
            }
        );
        assert!(!gw.state.retention_migration_pending);
    }

    /// Test 23 (partial): type-restriction — a historical entry with a
    /// non-Chunk/Slab closure member refuses.
    #[test]
    fn register_historical_refuses_non_chunk_slab_member() {
        let (mut gw, d, control_head) = fresh_with_genesis();
        let dev = [0x01; 16];
        let (head_manifest, _head_chunk) =
            publish_generation(&mut gw, &d, control_head, 0x60, 190, None);
        gw.state.generation_registry.clear();
        gw.state.rank_hi.clear();
        // Create a HeaderArchive object as a "closure member".
        let archive_id = [0x61; 16];
        live_object(&mut gw, archive_id, ObjectType::HeaderArchive, 100);

        let mut op = Vec::new();
        op.extend_from_slice(&dev);
        op.extend_from_slice(&1u32.to_le_bytes());
        op.extend_from_slice(&head_manifest);
        op.extend_from_slice(&[0u8; 16]); // genesis parent
        op.extend_from_slice(&2u32.to_le_bytes());
        op.extend_from_slice(&head_manifest);
        op.extend_from_slice(&archive_id); // HeaderArchive — must refuse

        let body = signed(
            &d,
            Operation::RegisterHistorical,
            [0; 32],
            &op,
            control_head,
            195,
        );
        assert_eq!(
            gw.process(&body, 100),
            Err(GatewayError::Precondition(
                "historical closure member is not a closure-member type"
            ))
        );
    }

    /// Registry projection: paginated, claim-construction fields.
    #[test]
    fn registry_projection_is_paginated() {
        let (mut gw, d, control_head) = fresh_with_genesis();
        let dev = [0x01; 16];
        // Publish 3 generations.
        publish_generation(&mut gw, &d, control_head, 0x70, 200, None);
        publish_generation(&mut gw, &d, control_head, 0x71, 202, Some(0x70));
        publish_generation(&mut gw, &d, control_head, 0x72, 204, Some(0x71));
        // Page 1: limit 2.
        let GatewayOk::RegistryProjection { entries, next_rank } =
            gw.registry_projection(dev, None, 2).unwrap()
        else {
            panic!("projection failed");
        };
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].rank, 0);
        assert_eq!(entries[1].rank, 1);
        assert_eq!(next_rank, Some(1));
        // Page 2: after rank 1.
        let GatewayOk::RegistryProjection { entries, next_rank } =
            gw.registry_projection(dev, Some(1), 2).unwrap()
        else {
            panic!("projection page 2 failed");
        };
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].rank, 2);
        assert_eq!(next_rank, None);
    }

    /// Test 1 (partial): root exclusivity — the root_is_exclusive helper
    /// correctly identifies shared roots. This is covered by
    /// identical_root_republication_gets_fresh_rank above.
    /// Test 7 (partial): Retire receipt replay returns idempotently for Q
    /// phase too.
    #[test]
    fn retire_q_receipt_replay_is_idempotent() {
        let (mut gw, d, control_head) = fresh_with_genesis();
        let candidates = [
            ([0x01; 16], 0u64, [0; 16], 0u64, [0; 32], 0u64),
            ([0x01; 16], 1u64, [0; 16], 0u64, [0; 32], 0u64),
        ];
        let body_without_digest =
            retire_body(1, [0; 32], [0; 16], 0, 0, 0, [0; 32], [0; 32], &candidates);
        let digest = manifest_retire_plan_digest(
            [0xAA; 16],
            0,
            d.verifying_key().to_bytes(),
            &body_without_digest,
        )
        .unwrap();
        gw.state.retire_receipts.insert(
            digest,
            RetireReceipt {
                phase: 1,
                candidate_count: 2,
                recorded_at_ms: 100,
            },
        );
        let body = retire_body(1, digest, [0; 16], 0, 0, 0, [0; 32], [0; 32], &candidates);
        let body = signed(
            &d,
            Operation::ManifestRetire,
            digest,
            &body,
            control_head,
            220,
        );
        let result = gw.process(&body, 100);
        assert_eq!(
            result,
            Ok(GatewayOk::RetireAlreadyApplied {
                phase: 1,
                candidate_count: 2,
            })
        );
    }

    /// Test 4.3.4 drain: confirm_r2_delete decrements delete_completion; at
    /// 0 the entry -> RetiredMetadata.
    #[test]
    fn delete_completion_drain_reaches_retired_metadata() {
        let (mut gw, d, control_head) = fresh_with_genesis();
        let dev = [0x01; 16];
        // Publish, then manually set up a DeletePending entry with
        // delete_completion = 2 (manifest + 1 chunk).
        let (manifest, chunk) = publish_generation(&mut gw, &d, control_head, 0x90, 230, None);
        // Publish a second generation so rank 0 is out-of-window (N=1).
        publish_generation(&mut gw, &d, control_head, 0x91, 232, Some(0x90));
        // Manually transition entry 0 to DeletePending with completion = 2.
        let entry = gw.state.generation_registry.get_mut(&(dev, 0)).unwrap();
        entry.state = EntryState::DeletePending;
        entry.delete_completion = Some(2);
        // Set up attribution + pending deletes for manifest and chunk.
        gw.state.delete_attribution.insert(manifest, (dev, 0));
        gw.state.delete_attribution.insert(chunk, (dev, 0));
        gw.state.objects.get_mut(&manifest).unwrap().state = ObjectState::DeletePending;
        gw.state.objects.get_mut(&chunk).unwrap().state = ObjectState::DeletePending;
        let mk_entry = |id: [u8; 16]| DeleteQueueEntry {
            account_generation: 0,
            delete_token: [id[0]; 16],
            object_type: if id == manifest {
                ObjectType::Manifest as u8
            } else {
                ObjectType::Chunk as u8
            },
            bytes: 100,
            wire_b3: [id[0]; 32],
        };
        gw.state
            .pending_r2_delete
            .insert(manifest, mk_entry(manifest));
        gw.state.pending_r2_delete.insert(chunk, mk_entry(chunk));

        // Confirm the chunk delete: completion 2 -> 1.
        gw.confirm_r2_delete(0, chunk, &mk_entry(chunk)).unwrap();
        let entry = &gw.state.generation_registry[&(dev, 0)];
        assert_eq!(entry.state, EntryState::DeletePending);
        assert_eq!(entry.delete_completion, Some(1));

        // Confirm the manifest delete: completion 1 -> 0 -> RetiredMetadata.
        gw.confirm_r2_delete(0, manifest, &mk_entry(manifest))
            .unwrap();
        let entry = &gw.state.generation_registry[&(dev, 0)];
        assert_eq!(entry.state, EntryState::RetiredMetadata);
        assert_eq!(entry.delete_completion, None);
        // Closure is cleared.
        assert!(entry.closure.is_empty());
    }

    /// Register one quarantined entry directly, for the shared-closure
    /// retirement tests. The manifest object is left to the caller so a test
    /// can place it in a non-default state.
    #[allow(clippy::too_many_arguments)]
    fn quarantined_entry(
        gw: &mut Gateway,
        device: [u8; 16],
        rank: u64,
        manifest_id: [u8; 16],
        closure: BTreeSet<[u8; 16]>,
        closure_bytes: u64,
        q_digest: [u8; 32],
        q_at: u64,
    ) {
        gw.state.generation_registry.insert(
            (device, rank),
            GenerationEntry {
                device,
                rank,
                manifest_id,
                parent_manifest: [0; 16],
                closure,
                closure_bytes,
                state: EntryState::Quarantined,
                registered_at_ms: q_at,
                quarantined_at_ms: Some(q_at),
                q_plan_digest: Some(q_digest),
                delete_completion: None,
            },
        );
    }

    /// Drive one MANIFEST_RETIRE claim carrying SEVERAL candidates through the
    /// chain-anchor handshake, mirroring `commit_manifest_retire` for batches.
    #[allow(clippy::too_many_arguments)]
    fn commit_manifest_retire_batch(
        gw: &mut Gateway,
        device: &SigningKey,
        head: [u8; 32],
        phase: u8,
        lease_id: [u8; 16],
        sweep_epoch: u64,
        cutoff: u64,
        candidates: &[crate::client_ops::RetireClaimCandidate],
        append_nonce: u8,
        run_nonce: u8,
        now: u64,
    ) -> ([u8; 32], Result<GatewayOk, GatewayError>) {
        let context = crate::client_ops::OpContext {
            account_id: [0xAA; 16],
            control_head: head,
            account_generation: gw.state.account_generation,
            expiry_do_ms: now.saturating_add(120_000),
        };
        let q_plan_digest = candidates[0].q_plan_digest;
        let mut body = crate::client_ops::manifest_retire(
            device,
            &context,
            phase,
            lease_id,
            sweep_epoch,
            cutoff,
            gw.state.chain.len() as u64,
            head,
            q_plan_digest,
            candidates,
            [run_nonce; 24],
        )
        .unwrap();
        let request_len = u32::from_le_bytes(body[0..4].try_into().unwrap()) as usize;
        let request = crate::signed_req::req_from_bytes(&body[4..4 + request_len]).unwrap();
        let plan_digest = request.resource_id;
        let record = sign_record(
            head,
            gw.state.chain.len() as u64,
            device,
            RecordBody::GcPlan {
                plan_digest,
                sweep_epoch,
                ts: now,
            },
        );
        let record_wire = record_to_bytes(&record);
        let append = signed_at(
            device,
            Operation::ControlHeadCas,
            head,
            &record_wire,
            head,
            append_nonce,
            now,
        );
        gw.process(&append, now).unwrap();
        let new_head = record_hash(&record);
        let context = crate::client_ops::OpContext {
            control_head: new_head,
            ..context
        };
        body = crate::client_ops::manifest_retire(
            device,
            &context,
            phase,
            lease_id,
            sweep_epoch,
            cutoff,
            gw.state.chain.len() as u64 - 1,
            head,
            q_plan_digest,
            candidates,
            [run_nonce; 24],
        )
        .unwrap();
        (new_head, gw.process(&body, now))
    }

    /// A chunk shared by several retiring generations is claimed by exactly ONE
    /// of them, and each entry's completion counter counts only the members it
    /// transitioned itself. Draining the queue out of order and stopping partway
    /// — the shape a crashed or partitioned R2 drain produces — must still land
    /// `used_bytes` exactly and retire every entry, with no member deleted or
    /// subtracted twice.
    ///
    /// The protective index is mutated as candidates execute within the batch,
    /// so a shared member stays protected until the last holder transitions and
    /// is then claimed by that holder alone.
    #[test]
    fn manifest_retire_d_shared_member_survives_interrupted_drain() {
        let (mut gw, device, control_head) = fresh_with_genesis();
        let target_device = [0x01; 16];
        let manifest_a = [0xA1; 16];
        let manifest_b = [0xA2; 16];
        let manifest_c = [0xA3; 16];
        let own_a = [0xB1; 16];
        let own_b = [0xB2; 16];
        let own_c = [0xB3; 16];
        let head_manifest = [0xA4; 16];
        let shared = [0xC9; 16];
        let q_digest = [0xE7; 32];
        let q_at = 100;
        let now = q_at + GC_GRACE_MS + 100;

        gw.state.retention_n = 0;
        gw.state
            .retention_registry_generation
            .insert(target_device, 1);
        gw.state.rank_hi.insert(target_device, 3);
        for (id, kind) in [
            (head_manifest, ObjectType::Manifest),
            (manifest_a, ObjectType::Manifest),
            (manifest_b, ObjectType::Manifest),
            (manifest_c, ObjectType::Manifest),
            (own_a, ObjectType::Chunk),
            (own_b, ObjectType::Chunk),
            (own_c, ObjectType::Chunk),
            (shared, ObjectType::Chunk),
        ] {
            live_object(&mut gw, id, kind, 100);
        }
        for id in [manifest_a, manifest_b, manifest_c] {
            gw.state.objects.get_mut(&id).unwrap().state = ObjectState::Quarantined {
                plan_digest: q_digest,
                quarantined_at_ms: q_at,
            };
        }
        // Charge the eight objects so the drain's fail-closed floor has real
        // bytes to subtract from.
        gw.state.used_bytes = 800;
        let used_before = gw.state.used_bytes;

        // The retention window is measured against the highest registered rank,
        // so a retained head entry must exist above the retiring ones. Its
        // closure is disjoint: a head that shared members would protect them
        // forever, which is a different test.
        gw.state.generation_registry.insert(
            (target_device, 3),
            GenerationEntry {
                device: target_device,
                rank: 3,
                manifest_id: head_manifest,
                parent_manifest: manifest_c,
                closure: BTreeSet::from([head_manifest]),
                closure_bytes: 100,
                state: EntryState::ActiveRetained,
                registered_at_ms: q_at,
                quarantined_at_ms: None,
                q_plan_digest: None,
                delete_completion: None,
            },
        );

        for (rank, manifest_id, own) in [
            (0u64, manifest_a, own_a),
            (1, manifest_b, own_b),
            (2, manifest_c, own_c),
        ] {
            quarantined_entry(
                &mut gw,
                target_device,
                rank,
                manifest_id,
                BTreeSet::from([manifest_id, own, shared]),
                300,
                q_digest,
                q_at,
            );
        }

        let lease_id = [0xD9; 16];
        let (sweep_epoch, cutoff) = acquire(&mut gw, &device, control_head, lease_id, 60, now);
        let candidates: Vec<_> = [(0u64, manifest_a), (1, manifest_b), (2, manifest_c)]
            .into_iter()
            .map(
                |(rank, manifest_id)| crate::client_ops::RetireClaimCandidate {
                    device: target_device,
                    rank,
                    manifest_id,
                    quarantined_at_ms: q_at,
                    q_plan_digest: q_digest,
                    registry_generation: 1,
                },
            )
            .collect();
        let (_, result) = commit_manifest_retire_batch(
            &mut gw,
            &device,
            control_head,
            2,
            lease_id,
            sweep_epoch,
            cutoff,
            &candidates,
            61,
            62,
            now,
        );
        assert!(
            matches!(result, Ok(GatewayOk::RetireExecuted { phase: 2, .. })),
            "{result:?}"
        );

        // The shared chunk is claimed exactly once, by the last holder to
        // transition; the earlier two saw it protected by a still-retained
        // sibling and left it alone.
        assert_eq!(
            gw.state.delete_attribution.get(&shared).copied(),
            Some((target_device, 2)),
            "shared member must be attributed to exactly one entry"
        );
        assert_eq!(
            gw.state.generation_registry[&(target_device, 0)].delete_completion,
            Some(2),
            "an entry counts only the members it transitioned itself"
        );
        assert_eq!(
            gw.state.generation_registry[&(target_device, 1)].delete_completion,
            Some(2)
        );
        assert_eq!(
            gw.state.generation_registry[&(target_device, 2)].delete_completion,
            Some(3),
            "the claiming entry counts the shared member exactly once"
        );
        // DeletePending is an accounting state, not physical deletion: nothing
        // is freed until the R2 drain confirms.
        assert_eq!(gw.state.used_bytes, used_before);

        // Interrupted drain: confirm a subset in an order that crosses entries,
        // leaving the shared member outstanding.
        for member in [own_a, own_b, manifest_a] {
            let queued = gw.state.pending_r2_delete[&member].clone();
            gw.confirm_r2_delete(0, member, &queued).unwrap();
        }
        assert_eq!(gw.state.used_bytes, used_before - 300);
        assert_eq!(
            gw.state.generation_registry[&(target_device, 0)].state,
            EntryState::RetiredMetadata,
            "an entry whose own members all drained retires without waiting on a sibling"
        );
        assert_eq!(
            gw.state.generation_registry[&(target_device, 1)].delete_completion,
            Some(1),
            "a partially drained entry keeps its outstanding count"
        );
        assert_eq!(
            gw.state.generation_registry[&(target_device, 2)].delete_completion,
            Some(3),
            "an untouched entry's counter is unchanged by another entry's drain"
        );
        assert!(
            gw.state.pending_r2_delete.contains_key(&shared),
            "the shared member stays queued under its single owner"
        );

        // A confirmation replayed after the interruption must not subtract a
        // second time: the retired-id short circuit answers before any
        // arithmetic runs.
        let replay = DeleteQueueEntry {
            account_generation: 0,
            delete_token: [0; 16],
            object_type: ObjectType::Chunk as u8,
            bytes: 100,
            wire_b3: [own_a[0]; 32],
        };
        assert_eq!(
            gw.confirm_r2_delete(0, own_a, &replay).unwrap(),
            DeleteConfirmOk::AlreadyRetired
        );
        assert_eq!(gw.state.used_bytes, used_before - 300);

        // Resume the drain to completion.
        for member in [manifest_b, own_c, shared, manifest_c] {
            let queued = gw.state.pending_r2_delete[&member].clone();
            gw.confirm_r2_delete(0, member, &queued).unwrap();
        }
        assert_eq!(gw.state.used_bytes, used_before - 700);
        for rank in 0..=2u64 {
            assert_eq!(
                gw.state.generation_registry[&(target_device, rank)].state,
                EntryState::RetiredMetadata
            );
            assert_eq!(
                gw.state.generation_registry[&(target_device, rank)].delete_completion,
                None
            );
        }
        assert!(gw.state.delete_attribution.is_empty());
        assert!(gw.state.pending_r2_delete.is_empty());
    }

    #[test]
    fn partial_account_device_registration_repairs_d_phase_protection() {
        let (mut gw, first, initial_head) = fresh_with_genesis();
        let second = key(2);
        let control_head = add_second_roster_device(&mut gw, &first, &second, initial_head, 71);
        let first_device = [0x01; 16];
        let second_device = [0x02; 16];
        let retiring_manifest = [0xD1; 16];
        let first_head = [0xD2; 16];
        let second_previous = [0xD3; 16];
        let second_head = [0xD4; 16];
        let shared = [0xD5; 16];
        let q_digest = [0xD6; 32];
        let q_at = 100;
        let now = q_at + GC_GRACE_MS + 100;
        for (id, kind) in [
            (retiring_manifest, ObjectType::Manifest),
            (first_head, ObjectType::Manifest),
            (second_previous, ObjectType::Manifest),
            (second_head, ObjectType::Manifest),
            (shared, ObjectType::Chunk),
        ] {
            live_object(&mut gw, id, kind, 100);
        }
        gw.state.objects.get_mut(&retiring_manifest).unwrap().state = ObjectState::Quarantined {
            plan_digest: q_digest,
            quarantined_at_ms: q_at,
        };
        gw.state
            .heads
            .insert(first_device, (first_head, [0x51; 32], 0, 1));
        gw.state
            .heads
            .insert(second_device, (second_head, [0x52; 32], 0, 1));
        gw.state.retention_n = 0;
        gw.state.rank_hi.insert(first_device, 1);
        gw.state
            .retention_registry_generation
            .insert(first_device, 1);
        gw.state.generation_registry.insert(
            (first_device, 0),
            GenerationEntry {
                device: first_device,
                rank: 0,
                manifest_id: retiring_manifest,
                parent_manifest: [0; 16],
                closure: BTreeSet::from([retiring_manifest, shared]),
                closure_bytes: 200,
                state: EntryState::Quarantined,
                registered_at_ms: 1,
                quarantined_at_ms: Some(q_at),
                q_plan_digest: Some(q_digest),
                delete_completion: None,
            },
        );
        gw.state.generation_registry.insert(
            (first_device, 1),
            GenerationEntry {
                device: first_device,
                rank: 1,
                manifest_id: first_head,
                parent_manifest: retiring_manifest,
                closure: BTreeSet::from([first_head]),
                closure_bytes: 100,
                state: EntryState::ActiveRetained,
                registered_at_ms: 2,
                quarantined_at_ms: None,
                q_plan_digest: None,
                delete_completion: None,
            },
        );
        // This is the state left by the old bug: one device has a complete
        // registry, the account freeze is clear, and the second device has no
        // registry rows at all.
        assert!(!gw.state.retention_migration_pending);
        assert!(!gw
            .state
            .generation_registry
            .keys()
            .any(|(device, _)| *device == second_device));

        let second_history = historical_body(
            second_device,
            &[
                (
                    second_previous,
                    [0; 16],
                    BTreeSet::from([second_previous, shared]),
                ),
                (second_head, second_previous, BTreeSet::from([second_head])),
            ],
        );
        let request = signed(
            &second,
            Operation::RegisterHistorical,
            [0; 32],
            &second_history,
            control_head,
            72,
        );
        assert_eq!(
            gw.process(&request, 100).unwrap(),
            GatewayOk::RegisterHistorical { registered: 2 }
        );
        assert_eq!(
            gw.state.migration_pending_devices,
            BTreeSet::from([second_device]),
            "repair must not make the already-registered device pending again"
        );
        let complete = signed(
            &second,
            Operation::RegistrationComplete,
            [0; 32],
            &second_device,
            control_head,
            73,
        );
        assert!(matches!(
            gw.process(&complete, 100).unwrap(),
            GatewayOk::RegistrationComplete {
                migration_complete: true,
                ..
            }
        ));

        let lease_id = [0xD7; 16];
        let (sweep_epoch, cutoff) = acquire(&mut gw, &first, control_head, lease_id, 74, now);
        let candidate = crate::client_ops::RetireClaimCandidate {
            device: first_device,
            rank: 0,
            manifest_id: retiring_manifest,
            quarantined_at_ms: q_at,
            q_plan_digest: q_digest,
            registry_generation: 1,
        };
        let (_, result) = commit_manifest_retire_batch(
            &mut gw,
            &first,
            control_head,
            2,
            lease_id,
            sweep_epoch,
            cutoff,
            &[candidate],
            75,
            76,
            now,
        );
        assert!(matches!(
            result,
            Ok(GatewayOk::RetireExecuted { phase: 2, .. })
        ));
        assert!(matches!(gw.state.objects[&shared].state, ObjectState::Live));
        assert!(!gw.state.pending_r2_delete.contains_key(&shared));
        assert!(!gw.state.delete_attribution.contains_key(&shared));
    }

    /// Defence in depth for torn persistence: a member queued under an
    /// interrupted DeletePending entry while also sitting in a still-selectable
    /// quarantined entry's closure must not be re-queued, re-attributed, or
    /// counted toward the second entry's completion.
    ///
    /// Two guards refuse it — the member is no longer `Live`, and it already
    /// carries a delete attribution — and either alone is sufficient. The
    /// attribution guard is isolated by
    /// `manifest_retire_d_refuses_live_but_attributed_member`, which reaches a
    /// state the object-state guard would otherwise mask.
    #[test]
    fn manifest_retire_d_refuses_member_attributed_to_interrupted_entry() {
        let (mut gw, device, control_head) = fresh_with_genesis();
        let target_device = [0x01; 16];
        let stalled_manifest = [0xA6; 16];
        let target_manifest = [0xA7; 16];
        let own_chunk = [0xB7; 16];
        let head_manifest = [0xA8; 16];
        let shared = [0xC7; 16];
        let q_digest = [0xE8; 32];
        let q_at = 100;
        let now = q_at + GC_GRACE_MS + 100;

        gw.state.retention_n = 0;
        gw.state
            .retention_registry_generation
            .insert(target_device, 1);
        gw.state.rank_hi.insert(target_device, 2);
        for (id, kind) in [
            (stalled_manifest, ObjectType::Manifest),
            (target_manifest, ObjectType::Manifest),
            (own_chunk, ObjectType::Chunk),
            (shared, ObjectType::Chunk),
            (head_manifest, ObjectType::Manifest),
        ] {
            live_object(&mut gw, id, kind, 100);
        }
        gw.state.used_bytes = 500;
        let used_before = gw.state.used_bytes;

        // A retained head entry above both ranks, with a disjoint closure, so
        // the retiring entry is outside the retention window.
        gw.state.generation_registry.insert(
            (target_device, 2),
            GenerationEntry {
                device: target_device,
                rank: 2,
                manifest_id: head_manifest,
                parent_manifest: target_manifest,
                closure: BTreeSet::from([head_manifest]),
                closure_bytes: 100,
                state: EntryState::ActiveRetained,
                registered_at_ms: q_at,
                quarantined_at_ms: None,
                q_plan_digest: None,
                delete_completion: None,
            },
        );

        // Rank 0 is mid-drain: its manifest and the shared chunk are already
        // DeletePending, queued, and attributed to it, with both confirmations
        // still outstanding.
        let account_generation = gw.state.account_generation;
        for id in [stalled_manifest, shared] {
            gw.state.objects.get_mut(&id).unwrap().state = ObjectState::DeletePending;
            gw.state.pending_r2_delete.insert(
                id,
                DeleteQueueEntry {
                    account_generation,
                    delete_token: [0xF0; 16],
                    object_type: ObjectType::Chunk as u8,
                    bytes: 100,
                    wire_b3: [id[0]; 32],
                },
            );
            gw.state.delete_attribution.insert(id, (target_device, 0));
        }
        gw.state.generation_registry.insert(
            (target_device, 0),
            GenerationEntry {
                device: target_device,
                rank: 0,
                manifest_id: stalled_manifest,
                parent_manifest: [0; 16],
                closure: BTreeSet::from([stalled_manifest, shared]),
                closure_bytes: 200,
                state: EntryState::DeletePending,
                registered_at_ms: q_at,
                quarantined_at_ms: None,
                q_plan_digest: None,
                delete_completion: Some(2),
            },
        );

        // Rank 1 is still quarantined with its grace elapsed, and its closure
        // overlaps the stalled entry on `shared`.
        gw.state.objects.get_mut(&target_manifest).unwrap().state = ObjectState::Quarantined {
            plan_digest: q_digest,
            quarantined_at_ms: q_at,
        };
        quarantined_entry(
            &mut gw,
            target_device,
            1,
            target_manifest,
            BTreeSet::from([target_manifest, own_chunk, shared]),
            300,
            q_digest,
            q_at,
        );

        let lease_id = [0xDA; 16];
        let (sweep_epoch, cutoff) = acquire(&mut gw, &device, control_head, lease_id, 70, now);
        let (_, result) = commit_manifest_retire(
            &mut gw,
            &device,
            control_head,
            2,
            lease_id,
            sweep_epoch,
            cutoff,
            crate::client_ops::RetireClaimCandidate {
                device: target_device,
                rank: 1,
                manifest_id: target_manifest,
                quarantined_at_ms: q_at,
                q_plan_digest: q_digest,
                registry_generation: 1,
            },
            71,
            72,
            now,
        );
        assert!(
            matches!(result, Ok(GatewayOk::RetireExecuted { phase: 2, .. })),
            "{result:?}"
        );

        // The shared member keeps its original owner and its original queue
        // entry: a later claim must not overwrite either.
        assert_eq!(
            gw.state.delete_attribution.get(&shared).copied(),
            Some((target_device, 0)),
            "an attributed member keeps its owner"
        );
        assert_eq!(
            gw.state.pending_r2_delete[&shared].delete_token, [0xF0; 16],
            "the queue entry must not be overwritten by the second claim"
        );
        assert_eq!(
            gw.state.generation_registry[&(target_device, 0)].delete_completion,
            Some(2),
            "the interrupted entry's accounting is untouched by a later retire"
        );
        assert_eq!(
            gw.state.generation_registry[&(target_device, 1)].delete_completion,
            Some(2),
            "the later entry counts only its own chunk and manifest"
        );

        // Draining everything lands used_bytes exactly, with no member freed
        // twice and both entries retired.
        for member in [shared, stalled_manifest, own_chunk, target_manifest] {
            let queued = gw.state.pending_r2_delete[&member].clone();
            gw.confirm_r2_delete(gw.state.account_generation, member, &queued)
                .unwrap();
        }
        assert_eq!(gw.state.used_bytes, used_before - 400);
        assert_eq!(
            gw.state.generation_registry[&(target_device, 0)].state,
            EntryState::RetiredMetadata
        );
        assert_eq!(
            gw.state.generation_registry[&(target_device, 1)].state,
            EntryState::RetiredMetadata
        );
        assert!(gw.state.delete_attribution.is_empty());
        assert!(gw.state.pending_r2_delete.is_empty());
    }

    /// Isolates the attribution guard from the object-state guard.
    ///
    /// A delete transition writes three rows — object state, delete queue,
    /// delete attribution — and a torn persistence can land the attribution
    /// while the object row still reads `Live`. In that state the state guard
    /// admits the member, so only `!delete_attribution.contains_key(member)`
    /// stands between a second entry and a member another entry already owns.
    /// Claiming it would enqueue one object under two completion counters and
    /// subtract its bytes twice at drain.
    #[test]
    fn manifest_retire_d_refuses_live_but_attributed_member() {
        let (mut gw, device, control_head) = fresh_with_genesis();
        let target_device = [0x01; 16];
        let stalled_manifest = [0xAA; 16];
        let target_manifest = [0xAB; 16];
        let head_manifest = [0xAC; 16];
        let own_chunk = [0xBB; 16];
        let shared = [0xCB; 16];
        let q_digest = [0xE9; 32];
        let q_at = 100;
        let now = q_at + GC_GRACE_MS + 100;

        gw.state.retention_n = 0;
        gw.state
            .retention_registry_generation
            .insert(target_device, 1);
        gw.state.rank_hi.insert(target_device, 2);
        for (id, kind) in [
            (stalled_manifest, ObjectType::Manifest),
            (target_manifest, ObjectType::Manifest),
            (head_manifest, ObjectType::Manifest),
            (own_chunk, ObjectType::Chunk),
            (shared, ObjectType::Chunk),
        ] {
            live_object(&mut gw, id, kind, 100);
        }
        gw.state.used_bytes = 500;

        // Torn persistence: `shared` is attributed to the stalled entry and
        // queued, but its object row never took the DeletePending flip.
        gw.state
            .delete_attribution
            .insert(shared, (target_device, 0));
        let account_generation = gw.state.account_generation;
        gw.state.pending_r2_delete.insert(
            shared,
            DeleteQueueEntry {
                account_generation,
                delete_token: [0xF1; 16],
                object_type: ObjectType::Chunk as u8,
                bytes: 100,
                wire_b3: [shared[0]; 32],
            },
        );
        assert!(
            matches!(gw.state.objects[&shared].state, ObjectState::Live),
            "the state guard must be inactive for this test to isolate attribution"
        );
        gw.state.generation_registry.insert(
            (target_device, 0),
            GenerationEntry {
                device: target_device,
                rank: 0,
                manifest_id: stalled_manifest,
                parent_manifest: [0; 16],
                closure: BTreeSet::from([stalled_manifest, shared]),
                closure_bytes: 200,
                state: EntryState::DeletePending,
                registered_at_ms: q_at,
                quarantined_at_ms: None,
                q_plan_digest: None,
                delete_completion: Some(1),
            },
        );

        gw.state.objects.get_mut(&target_manifest).unwrap().state = ObjectState::Quarantined {
            plan_digest: q_digest,
            quarantined_at_ms: q_at,
        };
        quarantined_entry(
            &mut gw,
            target_device,
            1,
            target_manifest,
            BTreeSet::from([target_manifest, own_chunk, shared]),
            300,
            q_digest,
            q_at,
        );
        gw.state.generation_registry.insert(
            (target_device, 2),
            GenerationEntry {
                device: target_device,
                rank: 2,
                manifest_id: head_manifest,
                parent_manifest: target_manifest,
                closure: BTreeSet::from([head_manifest]),
                closure_bytes: 100,
                state: EntryState::ActiveRetained,
                registered_at_ms: q_at,
                quarantined_at_ms: None,
                q_plan_digest: None,
                delete_completion: None,
            },
        );

        let lease_id = [0xDB; 16];
        let (sweep_epoch, cutoff) = acquire(&mut gw, &device, control_head, lease_id, 80, now);
        let (_, result) = commit_manifest_retire(
            &mut gw,
            &device,
            control_head,
            2,
            lease_id,
            sweep_epoch,
            cutoff,
            crate::client_ops::RetireClaimCandidate {
                device: target_device,
                rank: 1,
                manifest_id: target_manifest,
                quarantined_at_ms: q_at,
                q_plan_digest: q_digest,
                registry_generation: 1,
            },
            81,
            82,
            now,
        );
        assert!(
            matches!(result, Ok(GatewayOk::RetireExecuted { phase: 2, .. })),
            "{result:?}"
        );

        assert_eq!(
            gw.state.delete_attribution.get(&shared).copied(),
            Some((target_device, 0)),
            "an attributed member keeps its owner even while its row still reads Live"
        );
        assert_eq!(
            gw.state.pending_r2_delete[&shared].delete_token, [0xF1; 16],
            "the existing queue entry must not be overwritten"
        );
        assert_eq!(
            gw.state.generation_registry[&(target_device, 1)].delete_completion,
            Some(2),
            "the retiring entry counts only its own chunk and manifest"
        );
        assert_eq!(
            gw.state.generation_registry[&(target_device, 0)].delete_completion,
            Some(1),
            "the owning entry's counter is untouched"
        );
    }
}

#[cfg(test)]
mod quarantine_view_property_tests {
    use super::*;

    /// A PROPERTY, not an equivalence. The narrow SQL reader is proven
    /// field-by-field equal to the hydration reader -- and both carried this
    /// defect, because the oracle was written by transcribing the
    /// implementation. An oracle built that way can only catch a DIVERGENCE
    /// between two readers, never a mistake they share, so agreement was
    /// reported as correctness for as long as both were wrong.
    ///
    /// The invariant is about the state itself: a pending delete is a lapsed
    /// upload claim that reservation expiry cleans up. Nothing quarantined it,
    /// no plan authored it, and no grace window protects it. Any reader that
    /// says otherwise is wrong regardless of what the other reader says.
    #[test]
    fn a_pending_delete_never_reports_quarantine_fields() {
        let view = QuarantineView::pending_delete([7; 16], 1, Some([9; 16]));
        assert_eq!(view.lifecycle, "pending_deletion");
        assert_eq!(
            view.plan_digest, None,
            "no plan authors a pending delete; a zero digest reads as one that did"
        );
        assert_eq!(
            view.quarantined_at_ms, None,
            "it was never quarantined, and 0 is a valid timestamp"
        );
        assert_eq!(
            view.delete_not_before_ms, None,
            "no grace window applies, and 0 reads as deletable immediately"
        );
        assert_eq!(
            view.delete_token,
            Some([9; 16]),
            "the token is the delete's provenance and the only honest answer to what authorized it"
        );

        // Control: the quarantined constructor must populate exactly the fields
        // the other one leaves absent, or the assertions above would also pass
        // on a view type that can never carry them.
        let quarantined = QuarantineView::quarantined([7; 16], 1, [3; 32], 1_000);
        assert_eq!(quarantined.lifecycle, "quarantined");
        assert_eq!(quarantined.plan_digest, Some([3; 32]));
        assert_eq!(quarantined.quarantined_at_ms, Some(1_000));
        assert_eq!(
            quarantined.delete_not_before_ms,
            Some(1_000 + GC_GRACE_MS),
            "a quarantine's grace window is measured from when it was quarantined"
        );
        assert_eq!(
            quarantined.delete_token, None,
            "a quarantine is authorized by its plan, not by a delete token"
        );
    }
}
