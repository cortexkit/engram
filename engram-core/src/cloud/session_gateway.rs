//! Pure session-DO state machine for lease, token, and settlement protocol
//! rules. `SessionGateway` owns sealed durable state and emits a coalesced
//! `PreparedDrain`, just like the account gateway. It never performs I/O: the
//! Worker/DO shell persists the drain and delivers settlement entries.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::cloud::token::{
    AncestryHeader, FoldMarker, TokenBlob, TokenError, HEADER_INTERVAL_LIMIT,
    MAX_CUMULATIVE_ARCHIVES, MAX_PROTECTED_UNION,
};
use crate::commit::ObjRef;
use crate::signed_req::{
    parse_token_head_cas_body, req_from_bytes, req_to_bytes, Operation, SignedReq,
    TokenHeadCasSubtype,
};

pub const LEASE_TTL_MS: u64 = 60_000;
pub const SESSION_HANDLE_TTL_MS: u64 = 60_000;
pub const FORCE_RETIRE_DELAY_MS: u64 = 7 * 24 * 60 * 60 * 1000;
pub const BATCH_WINDOW_MS: u64 = 16_000;
pub const BATCH_NOVEL_LIMIT: usize = 8;
pub const OUTBOX_MAX: usize = 256;
const BURNED_HANDLE_PRUNE_BATCH: usize = 256;
pub const EXECUTION_ACK_RETENTION_MS: u64 = 24 * 60 * 60 * 1000;
pub const ACQUIRE_RETENTION_MS: u64 = 30 * 24 * 60 * 60 * 1000;

/// Index-membership registration status pushed by the account to the session.
/// A delayed declaration cannot undo the account's completed finalization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IndexMembershipState {
    Declared,
    Finalized,
}

pub const OP_CLASS_TOKEN_CAS: u8 = 1;
pub const OP_CLASS_REGISTER: u8 = 2;
pub const OP_CLASS_VOLUNTARY_RETIRE: u8 = 3;
pub const OP_CLASS_FORCED_RETIRE: u8 = 4;
pub const OP_CLASS_LEASE_ACQUIRE: u8 = Operation::LeaseAcquire as u8;
pub const OP_CLASS_LEASE_RENEW: u8 = Operation::LeaseRenew as u8;
pub const OP_CLASS_LEASE_RELEASE: u8 = Operation::LeaseRelease as u8;

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SessionRegisters {
    pub account_id: [u8; 16],
    pub session_ref: [u8; 16],
    pub term: u64,
    pub holder: [u8; 16],
    pub expiry_do_ms: u64,
    pub account_generation: u32,
    pub handle_key_generation: u32,
    pub handle_verifying_key: [u8; 32],
    pub fence_epoch: u64,
    pub token_seq: u64,
    pub current_blob_b3: [u8; 32],
    pub predecessor_blob_b3: [u8; 32],
    pub current_header_hash: [u8; 32],
    /// The holder-signed plaintext closure for the current token.
    /// The DO cannot derive it from the opaque encrypted blob.
    pub current_protected_union: Vec<[u8; 16]>,
    pub predecessor_protected_union: Vec<[u8; 16]>,
    pub cumulative_archive_index: Vec<[u8; 16]>,
    pub last_cas_was_fold: bool,
    pub retired: bool,
    /// Highest account-issued claim sequence known to this session DO. The
    /// settlement cutoff remains conservative until the account's
    /// claim-watermark push arrives.
    #[serde(default)]
    pub covered_claim_seq: u64,
    /// Account-confirmed index membership determines whether a token may protect
    /// each index, independently of the index list supplied by the token-CAS caller.
    #[serde(default)]
    pub index_membership: BTreeMap<[u8; 16], IndexMembershipState>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BurnedHandle {
    pub authorization_seq: u64,
    pub signer_pseudonym: [u8; 16],
    pub burned_at_do_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutionLedgerRow {
    pub authorization_seq: u64,
    pub session_ref: [u8; 16],
    pub op_class: u8,
    pub signer_pseudonym: [u8; 16],
    pub signer_pubkey: [u8; 32],
    pub request_digest: [u8; 32],
    pub result: SessionResult,
    pub acknowledged: bool,
    pub recorded_at_do_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AcquireLedgerRow {
    pub acquire_id: [u8; 16],
    pub signer_pseudonym: [u8; 16],
    pub granted_term: Option<u64>,
    pub denied_held: bool,
    pub force: bool,
    pub created_at_do_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettlementOutboxEntry {
    pub session_ref: [u8; 16],
    pub token_seq: u64,
    pub covered_claim_seq: u64,
    pub protected_union: Vec<[u8; 16]>,
    pub term: u64,
}

/// A finalized retirement waiting for the account DO to apply it. The
/// terminal root is derived from the session DO's visible header chain:
/// current header hash (32 bytes), followed by eight zero bytes and the
/// terminal token sequence as a big-endian u64 (16 bytes total).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionRetiredOutboxEntry {
    pub session_ref: [u8; 16],
    pub do_derived_terminal_root: Vec<u8>,
    pub token_seq: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SessionResult {
    TokenCasAccepted { token_seq: u64 },
    LeaseAcquired { term: u64 },
    LeaseHeld,
    LeaseRenewed { expiry_do_ms: u64 },
    LeaseReleased { term: u64 },
    Registered,
    VoluntaryRetired,
    ForcedRetired,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionError {
    Malformed,
    InvalidDeviceSignature,
    InvalidHandleSignature,
    HandleBindingMismatch,
    HandleExpired,
    HandleGenerationMismatch,
    HandleKeyGenerationMismatch,
    HandleBurned,
    NotRegistered,
    LedgerBindingMismatch,
    DuplicateUnresolvedOperation,
    /// Relative milliseconds until the oldest token leaves the batch window.
    BatchFloor {
        retry_after_do_ms: u64,
    },
    Precondition(&'static str),
    Conflict,
    Token(TokenError),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionHandle {
    pub handle_id: [u8; 16],
    pub authorization_seq: u64,
    pub signer_pseudonym: [u8; 16],
    pub account_generation: u32,
    pub op_class: u8,
    pub session_ref: [u8; 16],
    pub request_digest: [u8; 32],
    pub expiry_do_ms: u64,
    pub handle_key_generation: u32,
    pub sig: [u8; 64],
}

impl SessionHandle {
    fn field_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(16 + 8 + 16 + 4 + 1 + 16 + 32 + 8 + 4);
        out.extend_from_slice(&self.handle_id);
        out.extend_from_slice(&self.authorization_seq.to_le_bytes());
        out.extend_from_slice(&self.signer_pseudonym);
        out.extend_from_slice(&self.account_generation.to_le_bytes());
        out.push(self.op_class);
        out.extend_from_slice(&self.session_ref);
        out.extend_from_slice(&self.request_digest);
        out.extend_from_slice(&self.expiry_do_ms.to_le_bytes());
        out.extend_from_slice(&self.handle_key_generation.to_le_bytes());
        out
    }

    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(24 + 16 + 8 + 16 + 4 + 1 + 16 + 32 + 8 + 4);
        out.extend_from_slice(b"engram/v1/session-handle");
        out.extend_from_slice(&self.field_bytes());
        out
    }

    pub fn sign(mut unsigned: Self, key: &ed25519_dalek::SigningKey) -> Self {
        let digest = *blake3::hash(&unsigned.signing_bytes()).as_bytes();
        unsigned.sig = ed25519_dalek::Signer::sign(key, &digest).to_bytes();
        unsigned
    }

    pub fn verify(&self, key: &VerifyingKey) -> bool {
        let Ok(sig) = Signature::from_slice(&self.sig) else {
            return false;
        };
        let digest = *blake3::hash(&self.signing_bytes()).as_bytes();
        key.verify(&digest, &sig).is_ok()
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = self.field_bytes();
        out.extend_from_slice(&self.sig);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, SessionError> {
        decode_handle(bytes)
    }

    pub fn digest_for(req: &SignedReq, op_body: &[u8]) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(b"engram/v1/session-authz");
        h.update(&req_to_bytes(req));
        h.update(op_body);
        *h.finalize().as_bytes()
    }
}

pub fn request_wire(req: &SignedReq, handle: &SessionHandle, op_body: &[u8]) -> Vec<u8> {
    let handle_bytes = handle.to_bytes();
    let mut body = Vec::with_capacity(4 + handle_bytes.len() + op_body.len());
    body.extend_from_slice(&(handle_bytes.len() as u32).to_le_bytes());
    body.extend_from_slice(&handle_bytes);
    body.extend_from_slice(op_body);
    let req_bytes = req_to_bytes(req);
    let mut wire = Vec::with_capacity(4 + req_bytes.len() + body.len());
    wire.extend_from_slice(&(req_bytes.len() as u32).to_le_bytes());
    wire.extend_from_slice(&req_bytes);
    wire.extend_from_slice(&body);
    wire
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenCasRequest {
    pub expected_term: u64,
    pub expected_blob_b3: [u8; 32],
    pub new_blob: TokenBlob,
    pub ancestry_header: AncestryHeader,
    pub fold_marker: Option<FoldMarker>,
    /// Authenticated closure of the token's tails, folded commit, and
    /// archive-index objects.  The DO stores this because it cannot decrypt.
    pub protected_union: Vec<[u8; 16]>,
}

impl TokenCasRequest {
    /// Build the authenticated closure from the plaintext token fields and
    /// the fold marker. Object ids are sorted so the request has one wire
    /// representation regardless of the order in which refs were gathered.
    pub fn protected_union_for(
        body: &crate::cloud::token::TokenBody,
        fold_marker: Option<&FoldMarker>,
    ) -> Result<Vec<[u8; 16]>, SessionError> {
        Self::protected_union_with_index_ids(body, fold_marker, &[])
    }

    /// Include index objects in the authenticated closure without flattening
    /// their slab and archive children into the token's protected union.
    pub fn protected_union_with_index_ids(
        body: &crate::cloud::token::TokenBody,
        fold_marker: Option<&FoldMarker>,
        index_ids: &[[u8; 16]],
    ) -> Result<Vec<[u8; 16]>, SessionError> {
        let mut ids = BTreeSet::new();
        ids.extend(index_ids.iter().copied());
        ids.extend(body.tails.iter().map(|reference| reference.object_id));
        if let Some(commit) = &body.folded_commit {
            ids.insert(commit.object_id);
        }
        if let Some(marker) = fold_marker {
            ids.insert(marker.archive.object_id);
            ids.extend(
                marker
                    .cumulative_index
                    .iter()
                    .map(|reference| reference.object_id),
            );
        }
        let ids: Vec<[u8; 16]> = ids.into_iter().collect();
        validate_protected_union(&ids)?;
        Ok(ids)
    }

    fn encode_fields(&self) -> Result<Vec<u8>, SessionError> {
        let blob = self.new_blob.encoded();
        let header = self
            .ancestry_header
            .canonical_bytes()
            .map_err(SessionError::Token)?;
        let fold = self
            .fold_marker
            .as_ref()
            .map(FoldMarker::canonical_bytes)
            .transpose()
            .map_err(SessionError::Token)?;
        let mut out = Vec::with_capacity(1 + 8 + 32 + 4 + blob.len() + 4 + header.len() + 1);
        out.extend_from_slice(&self.expected_term.to_le_bytes());
        out.extend_from_slice(&self.expected_blob_b3);
        put_u32(&mut out, blob.len() as u32);
        out.extend_from_slice(&blob);
        put_u32(&mut out, header.len() as u32);
        out.extend_from_slice(&header);
        match fold {
            None => out.push(0),
            Some(bytes) => {
                out.push(1);
                out.extend_from_slice(&bytes);
            }
        }
        validate_protected_union(&self.protected_union)?;
        put_u32(&mut out, self.protected_union.len() as u32);
        for object_id in &self.protected_union {
            out.extend_from_slice(object_id);
        }
        put_u32(&mut out, 0);
        Ok(out)
    }

    /// Encode the account-declared index ids alongside the opaque token closure.
    /// The list is authenticated by the same request signature as the union.
    pub fn encode_with_index_ids(&self, index_ids: &[[u8; 16]]) -> Result<Vec<u8>, SessionError> {
        validate_protected_union(index_ids)?;
        let mut out = self.encode()?;
        out.truncate(out.len() - 4);
        put_u32(&mut out, index_ids.len() as u32);
        for id in index_ids {
            out.extend_from_slice(id);
        }
        Ok(out)
    }

    /// Encode the complete TokenHeadCas token-CAS body, including subtype 1.
    pub fn encode(&self) -> Result<Vec<u8>, SessionError> {
        let mut out = vec![TokenHeadCasSubtype::TokenCas as u8];
        out.extend_from_slice(&self.encode_fields()?);
        Ok(out)
    }

    /// Encode the frozen request plus the signer acknowledgement trailer.
    pub fn encode_with_ack(&self, ack_through_seq: u64) -> Result<Vec<u8>, SessionError> {
        let mut out = self.encode()?;
        out.extend_from_slice(&ack_through_seq.to_le_bytes());
        Ok(out)
    }

    pub fn ack_through_seq(body: &[u8]) -> Result<u64, SessionError> {
        if body.first() != Some(&(TokenHeadCasSubtype::TokenCas as u8)) {
            return Err(SessionError::Malformed);
        }
        if body.len() < 1 + std::mem::size_of::<u64>() {
            return Self::decode_fields(&body[1..]).map(|_| 0);
        }
        // The canonical request length is found by decoding without a
        // trailer; the only accepted trailer is the final eight bytes.
        let without = &body[1..body.len() - 8];
        let trailer = Self::decode_fields(without).is_ok();
        let complete = Self::decode_fields(&body[1..]).is_ok();
        if trailer && complete {
            return Err(SessionError::Malformed);
        }
        if trailer {
            return Ok(u64::from_le_bytes(
                body[body.len() - 8..].try_into().unwrap(),
            ));
        }
        Self::decode_fields(&body[1..]).map(|_| 0)
    }

    fn decode_fields(body: &[u8]) -> Result<Self, SessionError> {
        Self::decode_fields_and_indexes(body).map(|(request, _)| request)
    }

    fn decode_fields_and_indexes(body: &[u8]) -> Result<(Self, Vec<[u8; 16]>), SessionError> {
        let mut c = Cursor::new(body);
        let expected_term = c.u64()?;
        let expected_blob_b3 = c.fixed()?;
        let blob_len = c.u32()? as usize;
        if blob_len == 0 || blob_len > crate::cloud::token::MAX_TOKEN_BLOB_BYTES {
            return Err(SessionError::Malformed);
        }
        let new_blob = TokenBlob::decode(c.bytes_exact(blob_len)?).map_err(SessionError::Token)?;
        let header_len = c.u32()? as usize;
        if header_len == 0 || header_len > crate::cloud::token::MAX_HEADER_BYTES {
            return Err(SessionError::Malformed);
        }
        let ancestry_header =
            AncestryHeader::decode(c.bytes_exact(header_len)?).map_err(SessionError::Token)?;
        let fold_marker = match c.u8()? {
            0 => None,
            1 => Some(decode_fold_marker(&mut c)?),
            _ => return Err(SessionError::Malformed),
        };
        let union_count = c.u32()? as usize;
        if union_count > MAX_PROTECTED_UNION {
            return Err(SessionError::Token(TokenError::OverCap));
        }
        let mut protected_union = Vec::with_capacity(union_count);
        for _ in 0..union_count {
            protected_union.push(c.fixed()?);
        }
        validate_protected_union(&protected_union)?;
        let index_count = c.u32()? as usize;
        if index_count > MAX_PROTECTED_UNION {
            return Err(SessionError::Token(TokenError::OverCap));
        }
        let mut index_ids = Vec::with_capacity(index_count);
        for _ in 0..index_count {
            index_ids.push(c.fixed()?);
        }
        validate_protected_union(&index_ids)?;
        if !c.done() {
            return Err(SessionError::Malformed);
        }
        Ok((
            Self {
                expected_term,
                expected_blob_b3,
                new_blob,
                ancestry_header,
                fold_marker,
                protected_union,
            },
            index_ids,
        ))
    }

    pub fn decode(body: &[u8]) -> Result<Self, SessionError> {
        if body.first() != Some(&(TokenHeadCasSubtype::TokenCas as u8)) {
            return Err(SessionError::Malformed);
        }
        Self::decode_fields(&body[1..])
    }

    /// Decode a TokenHeadCas token-CAS body with or without its signer
    /// acknowledgement trailer: the form the session object keeps in its
    /// settlement outbox.
    pub fn decode_with_optional_ack(body: &[u8]) -> Result<Self, SessionError> {
        Self::decode_with_indexes_and_optional_ack(body).map(|(request, _)| request)
    }

    /// Read the authenticated index list with or without a signer acknowledgement.
    pub fn index_ids_with_optional_ack(body: &[u8]) -> Result<Vec<[u8; 16]>, SessionError> {
        Self::decode_with_indexes_and_optional_ack(body).map(|(_, ids)| ids)
    }

    fn decode_with_indexes_and_optional_ack(
        body: &[u8],
    ) -> Result<(Self, Vec<[u8; 16]>), SessionError> {
        if body.first() != Some(&(TokenHeadCasSubtype::TokenCas as u8)) {
            return Err(SessionError::Malformed);
        }
        if body.len() > std::mem::size_of::<u64>() {
            let without = &body[1..body.len() - 8];
            let trailer = Self::decode_fields(without).is_ok();
            let complete = Self::decode_fields(&body[1..]).is_ok();
            if trailer && complete {
                return Err(SessionError::Malformed);
            }
            if trailer {
                return Self::decode_fields_and_indexes(without);
            }
        }
        Self::decode_fields_and_indexes(&body[1..])
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseAcquireRequest {
    pub acquire_id: [u8; 16],
    pub force: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseRenewRequest {
    pub expected_term: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseReleaseRequest {
    pub expected_term: u64,
}

pub mod state {
    use super::*;
    use serde::{Deserialize, Serialize};

    /// Coalesced persistence intent for live and retained ancestry headers.
    ///
    /// The worker uses this delta to persist only newly appended interval rows
    /// and newly sealed archives, and delete archives omitted by the retained
    /// index, while the gateway remains free of storage I/O.
    #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
    pub struct HeaderDelta {
        /// Earliest live-interval ordinal appended since the previous drain.
        pub interval_appended_from: Option<u32>,
        /// Set when a fold operation replaces the durable live interval, so the
        /// worker persists the replacement instead of appending rows to the old one.
        pub interval_replaced: bool,
        /// Immutable archives created since the previous drain.
        pub archives_added: BTreeSet<[u8; 16]>,
        /// Previously persisted archives omitted by the latest fold index.
        #[serde(default)]
        pub archives_removed: BTreeSet<[u8; 16]>,
    }

    impl HeaderDelta {
        pub fn is_empty(&self) -> bool {
            self.interval_appended_from.is_none()
                && !self.interval_replaced
                && self.archives_added.is_empty()
                && self.archives_removed.is_empty()
        }

        pub(super) fn append_interval(&mut self, ordinal: u32) {
            if !self.interval_replaced {
                self.interval_appended_from = Some(
                    self.interval_appended_from
                        .map_or(ordinal, |from| from.min(ordinal)),
                );
            }
        }

        pub(super) fn replace_interval_with_fold(&mut self, archive_id: [u8; 16]) {
            self.interval_appended_from = None;
            self.interval_replaced = true;
            self.archives_added.insert(archive_id);
        }
    }

    #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
    pub struct DirtySet {
        pub registers: bool,
        pub device_keys: bool,
        pub batch_timestamps: bool,
        pub current_token: bool,
        pub predecessor_token: bool,
        pub headers: HeaderDelta,
        pub burned_handles: BTreeSet<[u8; 16]>,
        pub execution_ledger: BTreeSet<u64>,
        pub acquire_ledger: BTreeSet<[u8; 16]>,
        pub settlement_outbox: BTreeSet<u64>,
        pub retirement_outbox: BTreeSet<u64>,
        pub bulk_reset: bool,
    }

    impl DirtySet {
        pub fn is_empty(&self) -> bool {
            !self.bulk_reset
                && !self.registers
                && !self.device_keys
                && !self.batch_timestamps
                && !self.current_token
                && !self.predecessor_token
                && self.headers.is_empty()
                && self.burned_handles.is_empty()
                && self.execution_ledger.is_empty()
                && self.acquire_ledger.is_empty()
                && self.settlement_outbox.is_empty()
                && self.retirement_outbox.is_empty()
        }
    }

    #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
    pub struct Hydration {
        pub registers: SessionRegisters,
        pub current_blob: Option<Vec<u8>>,
        pub predecessor_blob: Option<Vec<u8>>,
        pub current_header: Option<Vec<u8>>,
        pub predecessor_header: Option<Vec<u8>>,
        pub header_interval: Vec<Vec<u8>>,
        pub header_archives: BTreeMap<[u8; 16], Vec<Vec<u8>>>,
        pub burned_handles: BTreeMap<[u8; 16], BurnedHandle>,
        pub execution_ledger: BTreeMap<u64, ExecutionLedgerRow>,
        pub acquire_ledger: BTreeMap<[u8; 16], AcquireLedgerRow>,
        pub settlement_outbox: BTreeMap<u64, SettlementOutboxEntry>,
        pub retirement_outbox: BTreeMap<u64, SessionRetiredOutboxEntry>,
        pub device_keys: BTreeMap<[u8; 16], [u8; 32]>,
        pub batch_timestamps: VecDeque<u64>,
        pub last_do_ms: u64,
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct PreparedDrain {
        pub snapshot: Hydration,
        pub dirty: DirtySet,
        pub register_payload: Vec<u8>,
    }

    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct SessionState {
        pub(super) snapshot: Hydration,
        pub(super) dirty: DirtySet,
    }

    impl std::ops::Deref for SessionState {
        type Target = Hydration;
        fn deref(&self) -> &Self::Target {
            &self.snapshot
        }
    }

    impl std::ops::DerefMut for SessionState {
        fn deref_mut(&mut self) -> &mut Self::Target {
            &mut self.snapshot
        }
    }

    impl SessionState {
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

        pub(super) fn prepared_drain(&self) -> PreparedDrain {
            PreparedDrain {
                snapshot: self.snapshot.clone(),
                dirty: self.dirty.clone(),
                register_payload: encode_registers(&self.snapshot.registers),
            }
        }

        pub(super) fn clear_dirty(&mut self) {
            self.dirty = DirtySet::default();
        }
    }

    fn encode_registers(registers: &SessionRegisters) -> Vec<u8> {
        let mut out = Vec::with_capacity(256);
        out.extend_from_slice(b"engram-session-registers-v1\0");
        out.extend_from_slice(&registers.account_id);
        out.extend_from_slice(&registers.session_ref);
        out.extend_from_slice(&registers.term.to_le_bytes());
        out.extend_from_slice(&registers.holder);
        out.extend_from_slice(&registers.expiry_do_ms.to_le_bytes());
        out.extend_from_slice(&registers.account_generation.to_le_bytes());
        out.extend_from_slice(&registers.handle_key_generation.to_le_bytes());
        out.extend_from_slice(&registers.handle_verifying_key);
        out.extend_from_slice(&registers.fence_epoch.to_le_bytes());
        out.extend_from_slice(&registers.token_seq.to_le_bytes());
        out.extend_from_slice(&registers.current_blob_b3);
        out.extend_from_slice(&registers.predecessor_blob_b3);
        out.extend_from_slice(&registers.current_header_hash);
        out.extend_from_slice(&(registers.current_protected_union.len() as u32).to_le_bytes());
        for object_id in &registers.current_protected_union {
            out.extend_from_slice(object_id);
        }
        out.extend_from_slice(&(registers.predecessor_protected_union.len() as u32).to_le_bytes());
        for object_id in &registers.predecessor_protected_union {
            out.extend_from_slice(object_id);
        }
        out.extend_from_slice(&(registers.cumulative_archive_index.len() as u32).to_le_bytes());
        for object_id in &registers.cumulative_archive_index {
            out.extend_from_slice(object_id);
        }
        out.push(u8::from(registers.retired));
        out.extend_from_slice(&registers.covered_claim_seq.to_le_bytes());
        out.extend_from_slice(&(registers.index_membership.len() as u32).to_le_bytes());
        for (id, status) in &registers.index_membership {
            out.extend_from_slice(id);
            out.push(u8::from(*status == IndexMembershipState::Finalized));
        }
        out
    }
}

pub use state::{DirtySet, HeaderDelta, Hydration, PreparedDrain, SessionState};
pub type SessionSessionState = SessionState;
pub type SessionHydration = Hydration;

pub struct SessionGateway {
    state: SessionState,
}

pub type Gateway = SessionGateway;

impl SessionGateway {
    pub fn load(state: SessionState) -> Result<Self, SessionError> {
        if state.header_interval.len() > HEADER_INTERVAL_LIMIT
            || state.header_archives.len() > MAX_CUMULATIVE_ARCHIVES
            || state.settlement_outbox.len() + state.retirement_outbox.len() > OUTBOX_MAX
        {
            return Err(SessionError::Precondition(
                "session state exceeds a hard bound",
            ));
        }
        if state.registers.retired && state.registers.holder != [0; 16] {
            return Err(SessionError::Precondition(
                "retired session still has a holder",
            ));
        }
        validate_protected_union(&state.registers.current_protected_union)?;
        validate_protected_union(&state.registers.predecessor_protected_union)?;
        if state.registers.cumulative_archive_index.len() > MAX_CUMULATIVE_ARCHIVES
            || state
                .registers
                .cumulative_archive_index
                .windows(2)
                .any(|pair| pair[0] >= pair[1])
        {
            return Err(SessionError::Precondition(
                "cumulative archive index is invalid",
            ));
        }
        let mut unresolved = BTreeSet::new();
        for (seq, row) in &state.execution_ledger {
            if *seq != row.authorization_seq {
                return Err(SessionError::Precondition("execution ledger key mismatch"));
            }
            if !row.acknowledged && !unresolved.insert((row.signer_pseudonym, row.op_class)) {
                return Err(SessionError::Precondition(
                    "more than one unresolved operation for a signer",
                ));
            }
        }
        for (seq, entry) in &state.settlement_outbox {
            if *seq != entry.token_seq
                || entry.session_ref != state.registers.session_ref
                || entry.protected_union.len() > 2 * MAX_PROTECTED_UNION
                || entry
                    .protected_union
                    .windows(2)
                    .any(|pair| pair[0] >= pair[1])
            {
                return Err(SessionError::Precondition("invalid settlement outbox row"));
            }
        }
        for (seq, entry) in &state.retirement_outbox {
            if *seq != entry.token_seq
                || entry.session_ref != state.registers.session_ref
                || entry.do_derived_terminal_root.len() != 48
                || entry.do_derived_terminal_root[..32] != state.registers.current_header_hash
                || entry.do_derived_terminal_root[32..40] != [0; 8]
                || entry.do_derived_terminal_root[40..48] != entry.token_seq.to_be_bytes()
            {
                return Err(SessionError::Precondition("invalid retirement outbox row"));
            }
        }
        for bytes in &state.header_interval {
            AncestryHeader::decode(bytes).map_err(SessionError::Token)?;
        }
        for archive in state.header_archives.values() {
            if archive.len() > HEADER_INTERVAL_LIMIT + 1 {
                return Err(SessionError::Precondition("header archive is over cap"));
            }
            for bytes in archive {
                AncestryHeader::decode(bytes).map_err(SessionError::Token)?;
            }
        }
        if let Some(bytes) = &state.current_header {
            let header = AncestryHeader::decode(bytes).map_err(SessionError::Token)?;
            if header.hash().map_err(SessionError::Token)? != state.registers.current_header_hash {
                return Err(SessionError::Precondition("current header hash mismatch"));
            }
        }
        if let Some(bytes) = &state.current_blob {
            let blob = TokenBlob::decode(bytes).map_err(SessionError::Token)?;
            if blob.wire_b3() != state.registers.current_blob_b3 {
                return Err(SessionError::Precondition(
                    "current token blob hash mismatch",
                ));
            }
        }
        Ok(Self { state })
    }

    pub fn fresh() -> Self {
        Self {
            state: SessionState::from_hydration(Hydration::default()),
        }
    }

    pub fn snapshot(&self) -> Hydration {
        self.state.snapshot()
    }

    pub fn prepared_drain(&self) -> PreparedDrain {
        self.state.prepared_drain()
    }

    pub fn drain_committed(&mut self) {
        self.state.clear_dirty();
    }

    pub fn state(&self) -> &SessionState {
        &self.state
    }

    /// Advance the DO-monotonic clock without issuing a network operation.
    /// The Worker uses this for timer delivery and tests use it to model
    /// sliding-window expiry deterministically.
    pub fn advance_do_clock(&mut self, now_do_ms: u64) {
        self.advance_clock(now_do_ms);
    }

    /// Install the generation/key fence sent by the account DO.  Repeating
    /// the same push is idempotent; an older generation is rejected.
    pub fn install_handle_key(
        &mut self,
        generation: u32,
        key_generation: u32,
        verifying_key: [u8; 32],
    ) -> Result<(), SessionError> {
        VerifyingKey::from_bytes(&verifying_key)
            .map_err(|_| SessionError::Precondition("invalid handle verifying key"))?;
        if generation < self.state.registers.account_generation
            || key_generation < self.state.registers.handle_key_generation
        {
            return Err(SessionError::Precondition("handle key fence regressed"));
        }
        self.state.registers.account_generation = generation;
        self.state.registers.handle_key_generation = key_generation;
        self.state.registers.handle_verifying_key = verifying_key;
        self.state.dirty.registers = true;
        Ok(())
    }

    /// Record the account's monotonic claim watermark.  Replayed or delayed
    /// pushes cannot move it backwards, which keeps settlement conservative.
    pub fn note_claim_seq(&mut self, claim_seq: u64) -> Result<(), SessionError> {
        if claim_seq > self.state.registers.covered_claim_seq {
            self.state.registers.covered_claim_seq = claim_seq;
            self.state.dirty.registers = true;
        }
        Ok(())
    }

    /// Apply an account push on the same durable register path as claim watermarks.
    /// Finalization is monotonic so reordered retries never reopen membership.
    pub fn note_index_membership(
        &mut self,
        index_id: [u8; 16],
        status: IndexMembershipState,
    ) -> Result<(), SessionError> {
        let old = self
            .state
            .registers
            .index_membership
            .get(&index_id)
            .copied();
        if old != Some(IndexMembershipState::Finalized) && old != Some(status) {
            self.state
                .registers
                .index_membership
                .insert(index_id, status);
            self.state.dirty.registers = true;
        }
        Ok(())
    }

    pub fn register_device(
        &mut self,
        pseudonym: [u8; 16],
        verifying_key: [u8; 32],
    ) -> Result<(), SessionError> {
        if pseudonym == [0; 16] {
            return Err(SessionError::Precondition("device pseudonym is null"));
        }
        if let Some(old) = self.state.device_keys.get(&pseudonym) {
            if *old != verifying_key {
                return Err(SessionError::Precondition(
                    "device pseudonym is already bound",
                ));
            }
            return Ok(());
        }
        if self.state.device_keys.len() >= 16 {
            return Err(SessionError::Precondition("device roster is full"));
        }
        self.insert_device_key(pseudonym, verifying_key);
        Ok(())
    }

    pub fn register_session(
        &mut self,
        account_id: [u8; 16],
        session_ref: [u8; 16],
        generation: u32,
        key_generation: u32,
        handle_key: [u8; 32],
    ) -> Result<(), SessionError> {
        VerifyingKey::from_bytes(&handle_key)
            .map_err(|_| SessionError::Precondition("invalid handle verifying key"))?;
        if session_ref == [0; 16] {
            return Err(SessionError::Precondition("session is already registered"));
        }
        if self.state.registers.session_ref != [0; 16] {
            if self.state.registers.account_id == account_id
                && self.state.registers.session_ref == session_ref
                && self.state.registers.account_generation == generation
                && self.state.registers.handle_key_generation == key_generation
                && self.state.registers.handle_verifying_key == handle_key
                && !self.state.registers.retired
            {
                return Ok(());
            }
            return Err(SessionError::Precondition("session is already registered"));
        }
        self.state.registers.account_id = account_id;
        self.state.registers.session_ref = session_ref;
        self.state.registers.account_generation = generation;
        self.state.registers.handle_key_generation = key_generation;
        self.state.registers.handle_verifying_key = handle_key;
        self.state.dirty.registers = true;
        Ok(())
    }

    pub fn acquire(
        &mut self,
        acquire_id: [u8; 16],
        holder: [u8; 16],
        force: bool,
        now_do_ms: u64,
    ) -> Result<SessionResult, SessionError> {
        self.advance_clock(now_do_ms);
        let now = self.state.last_do_ms;
        if let Some(previous) = self.state.acquire_ledger.get(&acquire_id) {
            return Ok(match previous.granted_term {
                Some(term) => SessionResult::LeaseAcquired { term },
                None => SessionResult::LeaseHeld,
            });
        }
        let held = self.state.registers.holder != [0; 16]
            && self.state.registers.expiry_do_ms > self.state.last_do_ms;
        if held && !force {
            self.state.acquire_ledger.insert(
                acquire_id,
                AcquireLedgerRow {
                    acquire_id,
                    signer_pseudonym: holder,
                    granted_term: None,
                    denied_held: true,
                    force,
                    created_at_do_ms: now,
                },
            );
            self.state.dirty.acquire_ledger.insert(acquire_id);
            return Ok(SessionResult::LeaseHeld);
        }
        self.state.registers.term = self
            .state
            .registers
            .term
            .checked_add(1)
            .ok_or(SessionError::Precondition("lease term exhausted"))?;
        self.state.registers.holder = holder;
        self.state.registers.expiry_do_ms = self.state.last_do_ms + LEASE_TTL_MS;
        let term = self.state.registers.term;
        self.state.acquire_ledger.insert(
            acquire_id,
            AcquireLedgerRow {
                acquire_id,
                signer_pseudonym: holder,
                granted_term: Some(term),
                denied_held: false,
                force,
                created_at_do_ms: now,
            },
        );
        self.state.dirty.acquire_ledger.insert(acquire_id);
        self.state.dirty.registers = true;
        self.prune_acquire_ledger();
        Ok(SessionResult::LeaseAcquired { term })
    }

    pub fn renew(
        &mut self,
        holder: [u8; 16],
        term: u64,
        now_do_ms: u64,
    ) -> Result<SessionResult, SessionError> {
        self.advance_clock(now_do_ms);
        if self.state.registers.holder != holder
            || self.state.registers.term != term
            || self.state.registers.expiry_do_ms <= self.state.last_do_ms
        {
            return Err(SessionError::Conflict);
        }
        self.state.registers.expiry_do_ms = self.state.last_do_ms + LEASE_TTL_MS;
        self.state.dirty.registers = true;
        Ok(SessionResult::LeaseRenewed {
            expiry_do_ms: self.state.registers.expiry_do_ms,
        })
    }

    pub fn release(
        &mut self,
        holder: [u8; 16],
        term: u64,
        now_do_ms: u64,
    ) -> Result<SessionResult, SessionError> {
        self.advance_clock(now_do_ms);
        if self.state.registers.holder != holder || self.state.registers.term != term {
            return Err(SessionError::Conflict);
        }
        self.state.registers.holder = [0; 16];
        self.state.registers.expiry_do_ms = 0;
        self.state.dirty.registers = true;
        Ok(SessionResult::LeaseReleased {
            term: self.state.registers.term,
        })
    }

    pub fn ack_settlement(&mut self, token_seq: u64) -> Result<(), SessionError> {
        let entry =
            self.state
                .settlement_outbox
                .remove(&token_seq)
                .ok_or(SessionError::Precondition(
                    "settlement entry does not exist",
                ))?;
        if entry.token_seq != token_seq {
            return Err(SessionError::Precondition("settlement sequence mismatch"));
        }
        self.state.dirty.settlement_outbox.insert(token_seq);
        Ok(())
    }

    pub fn ack_retirement(&mut self, token_seq: u64) -> Result<(), SessionError> {
        self.state
            .retirement_outbox
            .remove(&token_seq)
            .ok_or(SessionError::Precondition(
                "retirement entry does not exist",
            ))?;
        self.state.dirty.retirement_outbox.insert(token_seq);
        Ok(())
    }

    pub fn outbox(&self) -> &BTreeMap<u64, SettlementOutboxEntry> {
        &self.state.settlement_outbox
    }

    pub fn retirement_outbox(&self) -> &BTreeMap<u64, SessionRetiredOutboxEntry> {
        &self.state.retirement_outbox
    }

    pub fn process(
        &mut self,
        wire: &[u8],
        platform_now_ms: u64,
    ) -> Result<SessionResult, SessionError> {
        self.advance_clock(platform_now_ms);
        if wire.len() < 4 {
            return Err(SessionError::Malformed);
        }
        let req_len = u32::from_le_bytes(wire[..4].try_into().unwrap()) as usize;
        let rest = wire.get(4..).ok_or(SessionError::Malformed)?;
        let req_wire = rest.get(..req_len).ok_or(SessionError::Malformed)?;
        let op_body = rest.get(req_len..).ok_or(SessionError::Malformed)?;
        let req = req_from_bytes(req_wire).ok_or(SessionError::Malformed)?;
        let key = VerifyingKey::from_bytes(&req.signer_pubkey)
            .map_err(|_| SessionError::InvalidDeviceSignature)?;
        let handle_len = u32::from_le_bytes(
            op_body
                .get(..4)
                .ok_or(SessionError::Malformed)?
                .try_into()
                .unwrap(),
        ) as usize;
        let handle_bytes = op_body
            .get(4..4 + handle_len)
            .ok_or(SessionError::Malformed)?;
        let handle = decode_handle(handle_bytes)?;
        let exact_body = op_body
            .get(4 + handle_len..)
            .ok_or(SessionError::Malformed)?;
        let ack_through_seq = if req.operation == Operation::TokenHeadCas
            && exact_body.first() == Some(&(TokenHeadCasSubtype::TokenCas as u8))
        {
            TokenCasRequest::ack_through_seq(exact_body)?
        } else {
            0
        };
        self.execute(&req, exact_body, &handle, &key, ack_through_seq)
    }

    pub fn execute(
        &mut self,
        req: &SignedReq,
        op_body: &[u8],
        handle: &SessionHandle,
        device_key: &VerifyingKey,
        ack_through_seq: u64,
    ) -> Result<SessionResult, SessionError> {
        let op_class = operation_class(req.operation, op_body)?;
        if self.state.registers.session_ref == [0; 16] && op_class != OP_CLASS_REGISTER {
            return Err(SessionError::NotRegistered);
        }
        // This check is intentionally before every ledger lookup.  A device
        // signature is attribution and proof of the exact request bytes; it
        // must never be skipped on an idempotent replay.
        self.verify_device_signature(req, op_body, device_key)?;
        let request_digest = SessionHandle::digest_for(req, op_body);
        self.acknowledge(req.signer_pubkey, op_class, ack_through_seq);

        if let Some(row) = self.state.execution_ledger.get(&handle.authorization_seq) {
            if row.signer_pubkey != req.signer_pubkey
                || row.signer_pseudonym != self.pseudonym_for(req.signer_pubkey)
                || row.signer_pseudonym != handle.signer_pseudonym
                || row.session_ref != handle.session_ref
                || row.op_class != op_class
                || row.request_digest != request_digest
            {
                return Err(SessionError::LedgerBindingMismatch);
            }
            return Ok(row.result.clone());
        }
        let lease_operation = matches!(
            op_class,
            OP_CLASS_LEASE_ACQUIRE | OP_CLASS_LEASE_RENEW | OP_CLASS_LEASE_RELEASE
        );
        if !lease_operation
            && self.state.execution_ledger.values().any(|row| {
                !row.acknowledged
                    && row.signer_pubkey == req.signer_pubkey
                    && row.op_class == op_class
            })
        {
            return Err(SessionError::DuplicateUnresolvedOperation);
        }
        if self.state.burned_handles.contains_key(&handle.handle_id) {
            return Err(SessionError::HandleBurned);
        }
        self.verify_handle(req, op_body, handle, op_class, request_digest)?;

        // A batch-floor rejection is pre-effect: no handle burn and no
        // execution row are written.  Retries remain ordinary novel calls.
        if op_class == OP_CLASS_TOKEN_CAS {
            self.check_batch_floor(self.state.last_do_ms)?;
        }
        let result = self.apply_operation(req, op_body, handle, op_class)?;
        if lease_operation {
            // Lease bodies have no acknowledgement field. A successful fresh
            // authorized lease operation supersedes prior results of its class.
            let acknowledged: Vec<u64> = self
                .state
                .execution_ledger
                .iter_mut()
                .filter_map(|(seq, row)| {
                    if row.signer_pubkey == req.signer_pubkey
                        && row.op_class == op_class
                        && *seq < handle.authorization_seq
                    {
                        row.acknowledged = true;
                        Some(*seq)
                    } else {
                        None
                    }
                })
                .collect();
            self.state.dirty.execution_ledger.extend(acknowledged);
        }
        let now = self.state.last_do_ms;
        self.state.burned_handles.insert(
            handle.handle_id,
            BurnedHandle {
                authorization_seq: handle.authorization_seq,
                signer_pseudonym: handle.signer_pseudonym,
                burned_at_do_ms: now,
            },
        );
        self.state.dirty.burned_handles.insert(handle.handle_id);
        self.state.execution_ledger.insert(
            handle.authorization_seq,
            ExecutionLedgerRow {
                authorization_seq: handle.authorization_seq,
                session_ref: handle.session_ref,
                op_class,
                signer_pseudonym: handle.signer_pseudonym,
                signer_pubkey: req.signer_pubkey,
                request_digest,
                result: result.clone(),
                acknowledged: false,
                recorded_at_do_ms: now,
            },
        );
        self.state
            .dirty
            .execution_ledger
            .insert(handle.authorization_seq);
        Ok(result)
    }

    fn verify_device_signature(
        &self,
        req: &SignedReq,
        op_body: &[u8],
        device_key: &VerifyingKey,
    ) -> Result<(), SessionError> {
        if req.signer_pubkey != device_key.to_bytes()
            || *blake3::hash(op_body).as_bytes() != req.body_digest
        {
            return Err(SessionError::InvalidDeviceSignature);
        }
        let bytes = req_to_bytes(req);
        if bytes.len() < 64 {
            return Err(SessionError::InvalidDeviceSignature);
        }
        let signed_part = &bytes[..bytes.len() - 64];
        let signature =
            Signature::from_slice(&req.sig).map_err(|_| SessionError::InvalidDeviceSignature)?;
        let digest = {
            let mut h = blake3::Hasher::new();
            h.update(b"engram/v1/req");
            h.update(signed_part);
            *h.finalize().as_bytes()
        };
        device_key
            .verify(&digest, &signature)
            .map_err(|_| SessionError::InvalidDeviceSignature)
    }

    fn verify_handle(
        &self,
        req: &SignedReq,
        _op_body: &[u8],
        handle: &SessionHandle,
        op_class: u8,
        request_digest: [u8; 32],
    ) -> Result<(), SessionError> {
        if handle.session_ref != self.state.registers.session_ref
            || handle.account_generation != self.state.registers.account_generation
            || handle.op_class != op_class
            || handle.request_digest != request_digest
        {
            return Err(SessionError::HandleBindingMismatch);
        }
        if handle.expiry_do_ms <= self.state.last_do_ms {
            return Err(SessionError::HandleExpired);
        }
        if req.account_generation != self.state.registers.account_generation {
            return Err(SessionError::HandleGenerationMismatch);
        }
        if handle.handle_key_generation != self.state.registers.handle_key_generation {
            return Err(SessionError::HandleKeyGenerationMismatch);
        }
        if handle.signer_pseudonym != self.pseudonym_for(req.signer_pubkey) {
            return Err(SessionError::HandleBindingMismatch);
        }
        if op_class == OP_CLASS_TOKEN_CAS && handle.signer_pseudonym != self.state.registers.holder
        {
            return Err(SessionError::Precondition(
                "token CAS requires the current holder",
            ));
        }
        let key = VerifyingKey::from_bytes(&self.state.registers.handle_verifying_key)
            .map_err(|_| SessionError::InvalidHandleSignature)?;
        if !handle.verify(&key) {
            return Err(SessionError::InvalidHandleSignature);
        }
        Ok(())
    }

    fn pseudonym_for(&self, key: [u8; 32]) -> [u8; 16] {
        self.state
            .device_keys
            .iter()
            .find_map(|(pseudonym, candidate)| (*candidate == key).then_some(*pseudonym))
            .unwrap_or_else(|| {
                let digest = blake3::hash(&key);
                digest.as_bytes()[..16].try_into().unwrap()
            })
    }

    fn apply_operation(
        &mut self,
        req: &SignedReq,
        op_body: &[u8],
        handle: &SessionHandle,
        op_class: u8,
    ) -> Result<SessionResult, SessionError> {
        match req.operation {
            Operation::TokenHeadCas => match TokenHeadCasSubtype::from_u8(op_body[0]) {
                Some(TokenHeadCasSubtype::TokenCas) => self.apply_token_cas(op_body),
                Some(TokenHeadCasSubtype::Register) => self.apply_register(op_body),
                Some(TokenHeadCasSubtype::VoluntaryRetire) => {
                    self.apply_voluntary_retire(op_body, handle.signer_pseudonym)
                }
                Some(TokenHeadCasSubtype::ForcedRetire) => {
                    self.apply_forced_retire(handle.signer_pseudonym)
                }
                None => Err(SessionError::Malformed),
            },
            Operation::LeaseAcquire => {
                let body = op_body.get(1..).ok_or(SessionError::Malformed)?;
                if op_body.first() != Some(&0) || body.len() != 17 {
                    return Err(SessionError::Malformed);
                }
                let acquire_id = body[..16].try_into().unwrap();
                let force = match body[16] {
                    0 => false,
                    1 => true,
                    _ => return Err(SessionError::Malformed),
                };
                if op_class != OP_CLASS_LEASE_ACQUIRE {
                    return Err(SessionError::Malformed);
                }
                self.acquire(
                    acquire_id,
                    handle.signer_pseudonym,
                    force,
                    self.state.last_do_ms,
                )
            }
            Operation::LeaseRenew => {
                if op_body.len() != 9 || op_body[0] != 0 {
                    return Err(SessionError::Malformed);
                }
                self.renew(
                    handle.signer_pseudonym,
                    u64::from_le_bytes(op_body[1..9].try_into().unwrap()),
                    self.state.last_do_ms,
                )
            }
            Operation::LeaseRelease => {
                if op_body.len() != 9 || op_body[0] != 0 {
                    return Err(SessionError::Malformed);
                }
                self.release(
                    handle.signer_pseudonym,
                    u64::from_le_bytes(op_body[1..9].try_into().unwrap()),
                    self.state.last_do_ms,
                )
            }
            _ => Err(SessionError::Precondition(
                "operation is not a session operation",
            )),
        }
    }

    fn apply_register(&mut self, body: &[u8]) -> Result<SessionResult, SessionError> {
        if body.len() < 1 + 16 + 16 + 4 + 4 + 32 || body[0] != 2 {
            return Err(SessionError::Malformed);
        }
        self.register_session(
            body[1..17].try_into().unwrap(),
            body[17..33].try_into().unwrap(),
            u32::from_le_bytes(body[33..37].try_into().unwrap()),
            u32::from_le_bytes(body[37..41].try_into().unwrap()),
            body[41..73].try_into().unwrap(),
        )?;
        Ok(SessionResult::Registered)
    }

    fn apply_token_cas(&mut self, body: &[u8]) -> Result<SessionResult, SessionError> {
        let (request, index_ids) = TokenCasRequest::decode_with_indexes_and_optional_ack(body)?;
        let header = &request.ancestry_header;
        let registers = &self.state.registers;
        if registers.retired || request.expected_term != registers.term {
            return Err(SessionError::Conflict);
        }
        if registers.holder == [0; 16] || header.body.holder != registers.holder {
            return Err(SessionError::Conflict);
        }
        if request.expected_blob_b3 != registers.current_blob_b3 {
            return Err(SessionError::Conflict);
        }
        let blob_b3 = request.new_blob.wire_b3();
        if header.token_blob_b3 != blob_b3 {
            return Err(SessionError::Token(TokenError::InvalidSignature));
        }
        let fold_b3 = request
            .fold_marker
            .as_ref()
            .map(FoldMarker::digest)
            .transpose()
            .map_err(SessionError::Token)?
            .unwrap_or([0; 32]);
        if header.fold_b3 != fold_b3 {
            return Err(SessionError::Token(TokenError::InvalidFold));
        }
        validate_protected_union(&request.protected_union)?;
        if request
            .protected_union
            .iter()
            .any(|id| registers.index_membership.get(id) == Some(&IndexMembershipState::Declared))
            || index_ids.iter().any(|id| {
                registers.index_membership.get(id) != Some(&IndexMembershipState::Finalized)
            })
        {
            return Err(SessionError::Precondition("index_membership_unrecorded"));
        }
        if let Some(marker) = &request.fold_marker {
            if !request.protected_union.contains(&marker.archive.object_id)
                || marker
                    .cumulative_index
                    .iter()
                    .any(|reference| !request.protected_union.contains(&reference.object_id))
            {
                return Err(SessionError::Precondition(
                    "fold archive is absent from the protected union",
                ));
            }
        }
        if let Some(commit) = &header.body.folded_commit {
            if !request.protected_union.contains(&commit.object_id) {
                return Err(SessionError::Precondition(
                    "folded commit is absent from the protected union",
                ));
            }
        }
        if header.body.account_id != registers.account_id
            || header.body.session_ref != registers.session_ref
            || header.body.account_generation != registers.account_generation
            || header.body.term != registers.term
            || header.body.token_seq != registers.token_seq.saturating_add(1)
            || header.body.predecessor_header_hash != registers.current_header_hash
        {
            return Err(SessionError::Conflict);
        }
        let key_bytes = self
            .state
            .device_keys
            .get(&header.body.holder)
            .ok_or(SessionError::Precondition("token holder is not enrolled"))?;
        let key = VerifyingKey::from_bytes(key_bytes)
            .map_err(|_| SessionError::Token(TokenError::InvalidSignature))?;
        if !header.verify(&key) {
            return Err(SessionError::Token(TokenError::InvalidSignature));
        }
        if self.state.header_interval.len() >= HEADER_INTERVAL_LIMIT
            && request.fold_marker.is_none()
        {
            return Err(SessionError::Precondition(
                "header interval requires a fold before the next token",
            ));
        }
        if let Some(marker) = &request.fold_marker {
            if marker.cumulative_index.len() > MAX_CUMULATIVE_ARCHIVES
                || !marker
                    .cumulative_index
                    .iter()
                    .any(|reference| reference.object_id == marker.archive.object_id)
                || self
                    .state
                    .header_archives
                    .contains_key(&marker.archive.object_id)
            {
                return Err(SessionError::Token(TokenError::InvalidFold));
            }
        }
        if self.state.settlement_outbox.len() >= OUTBOX_MAX {
            return Err(SessionError::Precondition("settlement outbox is full"));
        }
        let old_blob = self.state.current_blob.take();
        self.state.predecessor_blob = old_blob;
        self.state.predecessor_header = self.state.current_header.take();
        self.state.current_blob = Some(request.new_blob.encoded());
        self.state.current_header = Some(header.canonical_bytes().map_err(SessionError::Token)?);
        self.state.registers.predecessor_blob_b3 = self.state.registers.current_blob_b3;
        self.state.registers.predecessor_protected_union =
            self.state.registers.current_protected_union.clone();
        self.state.registers.current_protected_union = request.protected_union.clone();
        self.state.registers.current_blob_b3 = blob_b3;
        self.state.registers.current_header_hash = header.hash().map_err(SessionError::Token)?;
        self.state.registers.token_seq = header.body.token_seq;
        self.state.registers.fence_epoch = header.body.fence_epoch;
        self.state.registers.last_cas_was_fold = request.fold_marker.is_some();
        let header_bytes = header.canonical_bytes().map_err(SessionError::Token)?;
        let next_interval_ordinal = self.state.header_interval.len() as u32;
        if let Some(marker) = request.fold_marker {
            self.state.registers.cumulative_archive_index = marker
                .cumulative_index
                .iter()
                .map(|reference| reference.object_id)
                .collect();
            // The archive stops before the fold header. Including that header
            // would make the sealed archive self-referential because the
            // header's fold binding authenticates this archive object.
            let archived_interval = self.state.header_interval.clone();
            self.state
                .header_archives
                .insert(marker.archive.object_id, archived_interval);
            self.state
                .dirty
                .headers
                .replace_interval_with_fold(marker.archive.object_id);
            // The cumulative index is the retained archive set, not a history
            // of every archive ever produced. Prune both memory and the next
            // persistence delta so a bounded session remains reloadable.
            let retained: BTreeSet<_> = marker
                .cumulative_index
                .iter()
                .map(|reference| reference.object_id)
                .collect();
            let removed: Vec<_> = self
                .state
                .header_archives
                .keys()
                .filter(|id| !retained.contains(*id))
                .copied()
                .collect();
            for id in removed {
                self.state.header_archives.remove(&id);
                if !self.state.dirty.headers.archives_added.remove(&id) {
                    self.state.dirty.headers.archives_removed.insert(id);
                }
            }
            self.state.header_interval.clear();
            self.state.header_interval.push(header_bytes);
        } else {
            self.state.header_interval.push(header_bytes);
            self.state
                .dirty
                .headers
                .append_interval(next_interval_ordinal);
        }
        self.state.dirty.current_token = true;
        self.state.dirty.predecessor_token = true;
        self.state.dirty.registers = true;
        let current_union = self.state.registers.current_protected_union.clone();
        let predecessor_union = self.state.registers.predecessor_protected_union.clone();
        self.append_settlement(
            header.body.token_seq,
            header.body.term,
            &current_union,
            &predecessor_union,
        )?;
        let now = self.state.last_do_ms;
        self.record_batch_timestamp(now);
        Ok(SessionResult::TokenCasAccepted {
            token_seq: header.body.token_seq,
        })
    }

    fn insert_device_key(&mut self, pseudonym: [u8; 16], verifying_key: [u8; 32]) {
        self.state.device_keys.insert(pseudonym, verifying_key);
        self.state.dirty.device_keys = true;
    }

    fn record_batch_timestamp(&mut self, now: u64) {
        self.state.batch_timestamps.push_back(now);
        while self.state.batch_timestamps.len() > BATCH_NOVEL_LIMIT {
            self.state.batch_timestamps.pop_front();
        }
        self.state.dirty.batch_timestamps = true;
    }

    fn append_settlement(
        &mut self,
        token_seq: u64,
        term: u64,
        current_union: &[[u8; 16]],
        predecessor_union: &[[u8; 16]],
    ) -> Result<(), SessionError> {
        let session_ref = self.state.registers.session_ref;
        let covered_claim_seq = self.state.registers.covered_claim_seq;
        let mut protected_union = BTreeSet::new();
        protected_union.extend(current_union.iter().copied());
        protected_union.extend(predecessor_union.iter().copied());
        // Each authenticated token union is capped at MAX_PROTECTED_UNION;
        // merging current and predecessor can therefore transiently reach
        // twice that size, but never beyond it. Keep the account-side bound
        // explicit so a future parser cannot turn this into an unbounded set.
        if protected_union.len() > 2 * MAX_PROTECTED_UNION {
            return Err(SessionError::Precondition(
                "settlement protected union exceeds merged bound",
            ));
        }
        self.state.settlement_outbox.insert(
            token_seq,
            SettlementOutboxEntry {
                session_ref,
                token_seq,
                covered_claim_seq,
                protected_union: protected_union.into_iter().collect(),
                term,
            },
        );
        self.state.dirty.settlement_outbox.insert(token_seq);
        Ok(())
    }

    fn apply_voluntary_retire(
        &mut self,
        body: &[u8],
        signer_pseudonym: [u8; 16],
    ) -> Result<SessionResult, SessionError> {
        if body.len() < 1 + 8 + 32 + 4 || body[0] != 3 {
            return Err(SessionError::Malformed);
        }
        let term = u64::from_le_bytes(body[1..9].try_into().unwrap());
        let root: [u8; 32] = body[9..41].try_into().unwrap();
        let count = u32::from_le_bytes(body[41..45].try_into().unwrap()) as usize;
        if body.len() != 45 + 16 * count || count > MAX_CUMULATIVE_ARCHIVES {
            return Err(SessionError::Malformed);
        }
        let archive_index: Vec<[u8; 16]> = (0..count)
            .map(|index| body[45 + index * 16..61 + index * 16].try_into().unwrap())
            .collect();
        if archive_index.windows(2).any(|pair| pair[0] >= pair[1]) {
            return Err(SessionError::Malformed);
        }
        if signer_pseudonym != self.state.registers.holder
            || term != self.state.registers.term
            || self.state.registers.expiry_do_ms <= self.state.last_do_ms
            || self.state.registers.current_header_hash == [0; 32]
            || root != self.state.registers.current_header_hash
            || !self.state.registers.last_cas_was_fold
            || archive_index != self.state.registers.cumulative_archive_index
            || self.state.header_interval.len() > HEADER_INTERVAL_LIMIT
        {
            return Err(SessionError::Conflict);
        }
        self.emit_retirement()?;
        self.state.registers.retired = true;
        self.state.registers.holder = [0; 16];
        self.state.registers.expiry_do_ms = 0;
        self.state.dirty.registers = true;
        Ok(SessionResult::VoluntaryRetired)
    }

    fn apply_forced_retire(
        &mut self,
        signer_pseudonym: [u8; 16],
    ) -> Result<SessionResult, SessionError> {
        if self.state.registers.holder == [0; 16]
            || self.state.last_do_ms
                < self
                    .state
                    .registers
                    .expiry_do_ms
                    .saturating_add(FORCE_RETIRE_DELAY_MS)
            || !self.state.device_keys.contains_key(&signer_pseudonym)
            || self.state.registers.current_header_hash == [0; 32]
        {
            return Err(SessionError::Conflict);
        }
        self.emit_retirement()?;
        self.state.registers.retired = true;
        self.state.registers.holder = [0; 16];
        self.state.registers.expiry_do_ms = 0;
        self.state.dirty.registers = true;
        Ok(SessionResult::ForcedRetired)
    }

    fn terminal_root(&self) -> Vec<u8> {
        let mut root = Vec::with_capacity(48);
        root.extend_from_slice(&self.state.registers.current_header_hash);
        root.extend_from_slice(&[0; 8]);
        root.extend_from_slice(&self.state.registers.token_seq.to_be_bytes());
        root
    }

    fn emit_retirement(&mut self) -> Result<(), SessionError> {
        let token_seq = self.state.registers.token_seq;
        if self.state.settlement_outbox.len() + self.state.retirement_outbox.len() >= OUTBOX_MAX {
            return Err(SessionError::Precondition("retirement outbox is full"));
        }
        let session_ref = self.state.registers.session_ref;
        let terminal_root = self.terminal_root();
        self.state.retirement_outbox.insert(
            token_seq,
            SessionRetiredOutboxEntry {
                session_ref,
                do_derived_terminal_root: terminal_root,
                token_seq,
            },
        );
        self.state.dirty.retirement_outbox.insert(token_seq);
        Ok(())
    }

    fn check_batch_floor(&self, now: u64) -> Result<(), SessionError> {
        let mut recent = self
            .state
            .batch_timestamps
            .iter()
            .copied()
            .filter(|timestamp| now.saturating_sub(*timestamp) < BATCH_WINDOW_MS);
        let Some(oldest) = recent.next() else {
            return Ok(());
        };
        if recent.count() + 1 < BATCH_NOVEL_LIMIT {
            return Ok(());
        }
        if now.saturating_sub(oldest) < BATCH_WINDOW_MS {
            return Err(SessionError::BatchFloor {
                retry_after_do_ms: oldest.saturating_add(BATCH_WINDOW_MS).saturating_sub(now),
            });
        }
        Ok(())
    }

    fn advance_clock(&mut self, now: u64) {
        self.state.last_do_ms = self.state.last_do_ms.max(now);
        self.state.dirty.registers = true;
        self.prune_expired_burned_handles();
    }

    fn prune_expired_burned_handles(&mut self) {
        // The burn lookup runs before handle verification. Removing a tombstone
        // is safe only after the credential itself is expired: handles are
        // minted for SESSION_HANDLE_TTL_MS, and a burn cannot precede its mint,
        // so burned_at + TTL is never earlier than that handle's own expiry.
        // Once the session clock is strictly past this conservative bound, a
        // replay falls through the burn lookup but verify_handle still returns
        // HandleExpired.
        //
        // Inspect only a fixed prefix on each clock advance. Any unexamined or
        // not-yet-expired tombstone remains redundant but safe, and later clock
        // advances revisit the remainder without making one request absorb an
        // arbitrarily large historical backlog.
        let expired: Vec<[u8; 16]> = self
            .state
            .burned_handles
            .iter()
            .take(BURNED_HANDLE_PRUNE_BATCH)
            .filter_map(|(handle_id, row)| {
                (row.burned_at_do_ms.saturating_add(SESSION_HANDLE_TTL_MS) < self.state.last_do_ms)
                    .then_some(*handle_id)
            })
            .collect();
        for handle_id in expired {
            self.state.burned_handles.remove(&handle_id);
            self.state.dirty.burned_handles.insert(handle_id);
        }
    }

    fn acknowledge(&mut self, signer_pubkey: [u8; 32], op_class: u8, ack: u64) {
        let acknowledged: Vec<u64> = self
            .state
            .execution_ledger
            .iter_mut()
            .filter_map(|(seq, row)| {
                if row.signer_pubkey == signer_pubkey && row.authorization_seq <= ack {
                    row.acknowledged = true;
                    Some(*seq)
                } else {
                    None
                }
            })
            .collect();
        self.state.dirty.execution_ledger.extend(acknowledged);
        let old: Vec<u64> = self
            .state
            .execution_ledger
            .iter()
            .filter(|(_, row)| {
                row.acknowledged
                    && row.op_class == op_class
                    && self.state.last_do_ms.saturating_sub(row.recorded_at_do_ms)
                        >= EXECUTION_ACK_RETENTION_MS
            })
            .map(|(seq, _)| *seq)
            .collect();
        for seq in old {
            self.state.execution_ledger.remove(&seq);
            self.state.dirty.execution_ledger.insert(seq);
        }
    }

    fn prune_acquire_ledger(&mut self) {
        let current_term = self.state.registers.term;
        let newest_ambiguous = self
            .state
            .acquire_ledger
            .values()
            .filter(|row| row.granted_term.is_none())
            .map(|row| row.created_at_do_ms)
            .max();
        let remove: Vec<[u8; 16]> = self
            .state
            .acquire_ledger
            .iter()
            .filter(|(_, row)| {
                let has_newer_acquire = self
                    .state
                    .acquire_ledger
                    .values()
                    .any(|newer| newer.created_at_do_ms > row.created_at_do_ms);
                let older_than_floor = self.state.last_do_ms.saturating_sub(row.created_at_do_ms)
                    >= ACQUIRE_RETENTION_MS;
                let superseded = row.granted_term.is_some_and(|term| term < current_term)
                    || (row.denied_held && has_newer_acquire);
                superseded && newest_ambiguous != Some(row.created_at_do_ms) && older_than_floor
            })
            .map(|(id, _)| *id)
            .collect();
        for id in remove {
            self.state.acquire_ledger.remove(&id);
            self.state.dirty.acquire_ledger.insert(id);
        }
    }
}

fn decode_fold_marker(c: &mut Cursor<'_>) -> Result<FoldMarker, SessionError> {
    let archive = ObjRef {
        object_id: c.fixed()?,
        digest: c.fixed()?,
        encoding_id: c.u8()?,
        key_epoch: c.u32()?,
        raw_len: c.u64()?,
        wire_len: c.u64()?,
        wire_b3: c.fixed()?,
    };
    let count = c.u32()? as usize;
    if count == 0 || count > MAX_CUMULATIVE_ARCHIVES {
        return Err(SessionError::Token(TokenError::OverCap));
    }
    let mut cumulative_index = Vec::with_capacity(count);
    for _ in 0..count {
        cumulative_index.push(ObjRef {
            object_id: c.fixed()?,
            digest: c.fixed()?,
            encoding_id: c.u8()?,
            key_epoch: c.u32()?,
            raw_len: c.u64()?,
            wire_len: c.u64()?,
            wire_b3: c.fixed()?,
        });
    }
    let marker = FoldMarker {
        archive,
        cumulative_index_len: count as u32,
        cumulative_index,
    };
    marker
        .canonical_bytes()
        .map_err(SessionError::Token)
        .map(|_| marker)
}

fn validate_protected_union(union: &[[u8; 16]]) -> Result<(), SessionError> {
    if union.len() > MAX_PROTECTED_UNION || union.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err(SessionError::Token(TokenError::OverCap));
    }
    Ok(())
}

fn operation_class(operation: Operation, body: &[u8]) -> Result<u8, SessionError> {
    match operation {
        Operation::TokenHeadCas => match parse_token_head_cas_body(body)
            .map_err(|_| SessionError::Malformed)?
            .subtype
        {
            TokenHeadCasSubtype::TokenCas => Ok(OP_CLASS_TOKEN_CAS),
            TokenHeadCasSubtype::Register => Ok(OP_CLASS_REGISTER),
            TokenHeadCasSubtype::VoluntaryRetire => Ok(OP_CLASS_VOLUNTARY_RETIRE),
            TokenHeadCasSubtype::ForcedRetire => Ok(OP_CLASS_FORCED_RETIRE),
        },
        Operation::LeaseAcquire => Ok(OP_CLASS_LEASE_ACQUIRE),
        Operation::LeaseRenew => Ok(OP_CLASS_LEASE_RENEW),
        Operation::LeaseRelease => Ok(OP_CLASS_LEASE_RELEASE),
        _ => Err(SessionError::Precondition(
            "operation is not a session operation",
        )),
    }
}

fn decode_handle(bytes: &[u8]) -> Result<SessionHandle, SessionError> {
    const LEN: usize = 16 + 8 + 16 + 4 + 1 + 16 + 32 + 8 + 4 + 64;
    if bytes.len() != LEN {
        return Err(SessionError::Malformed);
    }
    let mut at = 0;
    let take = |at: &mut usize, n: usize| {
        let value = &bytes[*at..*at + n];
        *at += n;
        value
    };
    Ok(SessionHandle {
        handle_id: take(&mut at, 16).try_into().unwrap(),
        authorization_seq: u64::from_le_bytes(take(&mut at, 8).try_into().unwrap()),
        signer_pseudonym: take(&mut at, 16).try_into().unwrap(),
        account_generation: u32::from_le_bytes(take(&mut at, 4).try_into().unwrap()),
        op_class: take(&mut at, 1)[0],
        session_ref: take(&mut at, 16).try_into().unwrap(),
        request_digest: take(&mut at, 32).try_into().unwrap(),
        expiry_do_ms: u64::from_le_bytes(take(&mut at, 8).try_into().unwrap()),
        handle_key_generation: u32::from_le_bytes(take(&mut at, 4).try_into().unwrap()),
        sig: take(&mut at, 64).try_into().unwrap(),
    })
}

fn put_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_le_bytes());
}

struct Cursor<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, at: 0 }
    }
    fn done(&self) -> bool {
        self.at == self.bytes.len()
    }
    fn bytes_exact(&mut self, len: usize) -> Result<&'a [u8], SessionError> {
        let end = self.at.checked_add(len).ok_or(SessionError::Malformed)?;
        let value = self
            .bytes
            .get(self.at..end)
            .ok_or(SessionError::Malformed)?;
        self.at = end;
        Ok(value)
    }
    fn u8(&mut self) -> Result<u8, SessionError> {
        Ok(self.bytes_exact(1)?[0])
    }
    fn u32(&mut self) -> Result<u32, SessionError> {
        Ok(u32::from_le_bytes(self.bytes_exact(4)?.try_into().unwrap()))
    }
    fn u64(&mut self) -> Result<u64, SessionError> {
        Ok(u64::from_le_bytes(self.bytes_exact(8)?.try_into().unwrap()))
    }
    fn fixed<const N: usize>(&mut self) -> Result<[u8; N], SessionError> {
        self.bytes_exact(N)?
            .try_into()
            .map_err(|_| SessionError::Malformed)
    }
}

// These reduced-width names keep older callers source-compatible while new
// callers use SessionGateway above. They are retained here so there is one
// cloud session module rather than a second implementation.
mod legacy {
    use crate::cloud::types::DeviceId;
    use std::collections::BTreeMap;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Token {
        pub term: u64,
        pub token_seq: u64,
        pub holder: DeviceId,
        pub predecessor_hash: u64,
        pub last_seq: u64,
        pub hash: u64,
    }

    #[derive(Debug, Clone, Default)]
    pub struct SessionDo {
        pub term: u64,
        pub holder: Option<DeviceId>,
        pub expiry: u64,
        pub current: Option<Token>,
        pub predecessor: Option<Token>,
        pub header_interval: Vec<Token>,
        pub clock: u64,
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
        pub fn acquire(&mut self, id: u64, device: DeviceId, force: bool) -> AcquireResult {
            if let Some(result) = self.acquire_ledger.get(&id) {
                return *result;
            }
            let held = self.holder.is_some() && self.expiry > self.clock;
            let result = if held && !force {
                AcquireResult::HeldUnexpired
            } else {
                self.term += 1;
                self.holder = Some(device);
                self.expiry = self.clock + 6;
                AcquireResult::Ok { term: self.term }
            };
            self.acquire_ledger.insert(id, result);
            result
        }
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
            if self.current.map(|token| token.hash) != expected_hash {
                return CasResult::Conflict;
            }
            if let Some(current) = self.current {
                self.header_interval.push(current);
            }
            self.predecessor = self.current;
            self.current = Some(new);
            CasResult::Ok
        }
        pub fn fold(&mut self, device: DeviceId, term: u64) -> Option<Vec<Token>> {
            if self.holder != Some(device) || self.term != term {
                return None;
            }
            Some(std::mem::take(&mut self.header_interval))
        }
        pub fn verify_descent(&self, anchor_hash: u64, archives: &[Vec<Token>]) -> bool {
            let mut chain = Vec::new();
            for archive in archives {
                chain.extend_from_slice(archive);
            }
            chain.extend_from_slice(&self.header_interval);
            if let Some(predecessor) = self.predecessor {
                if chain.last().map(|token| token.hash) != Some(predecessor.hash) {
                    chain.push(predecessor);
                }
            }
            if let Some(current) = self.current {
                chain.push(current);
            }
            let Some(start) = chain.iter().position(|token| token.hash == anchor_hash) else {
                return false;
            };
            chain[start..]
                .windows(2)
                .all(|pair| pair[1].predecessor_hash == pair[0].hash)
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

    #[derive(Debug, Clone)]
    pub struct LeaseClient {
        pub device: DeviceId,
        pub state: LeaseState,
        pub term: u64,
        pub last_token: Option<Token>,
        pub inflight_acquire: Option<u64>,
        pub local_seq: u64,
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
        pub fn unpublished_tail(&self) -> bool {
            self.local_seq > self.published_seq
        }
    }
}

pub use legacy::{AcquireResult, CasResult, LeaseClient, LeaseState, SessionDo, Token};

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn full_device_roster() -> SessionGateway {
        let mut gateway = SessionGateway::fresh();
        for seed in 1..=16 {
            gateway
                .register_device([seed; 16], key(seed).verifying_key().to_bytes())
                .unwrap();
        }
        gateway
    }

    fn lease_renew_process_fixture(stored_clock: u64) -> (SessionGateway, Vec<u8>) {
        use crate::signed_req::sign_req;

        let device = key(1);
        let handle_key = key(9);
        let account_id = [1; 16];
        let session_ref = [2; 16];
        let holder = [3; 16];
        let handle_expiry = stored_clock.saturating_add(2 * SESSION_HANDLE_TTL_MS);
        let mut gateway = SessionGateway::fresh();
        gateway
            .register_session(
                account_id,
                session_ref,
                1,
                1,
                handle_key.verifying_key().to_bytes(),
            )
            .unwrap();
        gateway
            .register_device(holder, device.verifying_key().to_bytes())
            .unwrap();
        gateway
            .acquire([8; 16], holder, false, stored_clock)
            .unwrap();

        let mut op_body = vec![0];
        op_body.extend_from_slice(&1u64.to_le_bytes());
        let request = sign_req(
            &device,
            account_id,
            Operation::LeaseRenew,
            [0; 32],
            &op_body,
            [4; 16],
            [5; 24],
            handle_expiry,
            [0; 32],
            1,
        );
        let handle = SessionHandle::sign(
            SessionHandle {
                handle_id: [6; 16],
                authorization_seq: 1,
                signer_pseudonym: holder,
                account_generation: 1,
                op_class: OP_CLASS_LEASE_RENEW,
                session_ref,
                request_digest: SessionHandle::digest_for(&request, &op_body),
                expiry_do_ms: handle_expiry,
                handle_key_generation: 1,
                sig: [0; 64],
            },
            &handle_key,
        );
        (gateway, request_wire(&request, &handle, &op_body))
    }

    #[test]
    fn second_lease_renew_with_fresh_handle_is_not_wedged() {
        let (mut gateway, wire) = lease_renew_process_fixture(50_000);
        gateway.process(&wire, 50_000).unwrap();
        let req_len = u32::from_le_bytes(wire[..4].try_into().unwrap()) as usize;
        let req = req_from_bytes(&wire[4..4 + req_len]).unwrap();
        let op = &wire[4 + req_len..];
        let handle_len = u32::from_le_bytes(op[..4].try_into().unwrap()) as usize;
        let mut handle = decode_handle(&op[4..4 + handle_len]).unwrap();
        handle.authorization_seq = 2;
        handle.handle_id = [7; 16];
        handle = SessionHandle::sign(handle, &key(9));
        let novel = request_wire(&req, &handle, &op[4 + handle_len..]);
        assert!(gateway.process(&novel, 50_001).is_ok());
    }

    #[test]
    fn batch_floor_waits_for_oldest_not_newest_timestamp() {
        let mut gateway = SessionGateway::fresh();
        gateway.state.batch_timestamps = (0..8).map(|n| n * 1000).collect();
        assert_eq!(
            gateway.check_batch_floor(8000),
            Err(SessionError::BatchFloor {
                retry_after_do_ms: 8000
            })
        );
    }

    #[test]
    fn process_advances_clock_when_platform_time_is_ahead() {
        let stored_clock = 50_000;
        let platform_now = stored_clock + 1_000;
        let (mut gateway, wire) = lease_renew_process_fixture(stored_clock);

        gateway.process(&wire, platform_now).unwrap();

        assert_eq!(gateway.state().last_do_ms, platform_now);
    }

    #[test]
    fn process_does_not_move_clock_backward_when_platform_time_is_behind() {
        let stored_clock = 50_000;
        let platform_now = stored_clock - 1_000;
        let (mut gateway, wire) = lease_renew_process_fixture(stored_clock);

        gateway.process(&wire, platform_now).unwrap();

        assert_eq!(gateway.state().last_do_ms, stored_clock);
    }

    #[test]
    fn full_roster_reregisters_an_identical_device() {
        let mut gateway = full_device_roster();
        assert_eq!(
            gateway.register_device([1; 16], key(1).verifying_key().to_bytes()),
            Ok(())
        );
    }

    #[test]
    fn register_device_marks_only_the_device_projection_dirty() {
        let mut gateway = SessionGateway::fresh();
        gateway.drain_committed();

        gateway
            .register_device([1; 16], key(1).verifying_key().to_bytes())
            .unwrap();

        let dirty = gateway.prepared_drain().dirty;
        assert!(dirty.device_keys);
        assert!(!dirty.registers);
        assert!(!dirty.batch_timestamps);
    }

    #[test]
    fn full_roster_still_refuses_a_new_device() {
        let mut gateway = full_device_roster();
        assert_eq!(
            gateway.register_device([17; 16], key(17).verifying_key().to_bytes()),
            Err(SessionError::Precondition("device roster is full"))
        );
    }

    #[test]
    fn full_roster_reports_a_conflicting_existing_binding() {
        let mut gateway = full_device_roster();
        assert_eq!(
            gateway.register_device([1; 16], key(17).verifying_key().to_bytes()),
            Err(SessionError::Precondition(
                "device pseudonym is already bound"
            ))
        );
    }

    #[test]
    fn full_roster_reports_a_null_pseudonym_separately() {
        let mut gateway = full_device_roster();
        assert_eq!(
            gateway.register_device([0; 16], key(17).verifying_key().to_bytes()),
            Err(SessionError::Precondition("device pseudonym is null"))
        );
    }

    #[test]
    fn dirty_drain_is_sealed_and_batch_floor_is_pre_effect() {
        let mut gateway = SessionGateway::fresh();
        gateway
            .register_session([1; 16], [2; 16], 1, 1, key(9).verifying_key().to_bytes())
            .unwrap();
        assert!(!gateway.prepared_drain().dirty.is_empty());
        gateway.drain_committed();
        assert!(gateway.prepared_drain().dirty.is_empty());
    }

    #[test]
    fn burned_handle_replays_stay_rejected_before_and_after_tombstone_expiry() {
        use crate::signed_req::sign_req;

        let device = key(1);
        let handle_key = key(9);
        let account_id = [1; 16];
        let session_ref = [2; 16];
        let holder = [3; 16];
        let handle_id = [4; 16];
        let authorization_seq = 1;
        let minted_at = 10_000;
        let handle_expiry = minted_at + SESSION_HANDLE_TTL_MS;
        let mut gateway = SessionGateway::fresh();
        gateway
            .register_session(
                account_id,
                session_ref,
                1,
                1,
                handle_key.verifying_key().to_bytes(),
            )
            .unwrap();
        gateway
            .register_device(holder, device.verifying_key().to_bytes())
            .unwrap();
        gateway.acquire([8; 16], holder, false, minted_at).unwrap();

        let mut op_body = vec![0];
        op_body.extend_from_slice(&1u64.to_le_bytes());
        let req = sign_req(
            &device,
            account_id,
            Operation::LeaseRenew,
            [0; 32],
            &op_body,
            [5; 16],
            [6; 24],
            handle_expiry,
            [0; 32],
            1,
        );
        let handle = SessionHandle::sign(
            SessionHandle {
                handle_id,
                authorization_seq,
                signer_pseudonym: holder,
                account_generation: 1,
                op_class: OP_CLASS_LEASE_RENEW,
                session_ref,
                request_digest: SessionHandle::digest_for(&req, &op_body),
                expiry_do_ms: handle_expiry,
                handle_key_generation: 1,
                sig: [0; 64],
            },
            &handle_key,
        );
        assert_eq!(
            gateway.execute(&req, &op_body, &handle, &device.verifying_key(), 0),
            Ok(SessionResult::LeaseRenewed {
                expiry_do_ms: minted_at + LEASE_TTL_MS,
            })
        );

        // Model the replay-protection tombstone outliving the idempotency row.
        let mut hydration = gateway.snapshot();
        hydration.execution_ledger.remove(&authorization_seq);
        gateway = SessionGateway::load(SessionState::from_hydration(hydration)).unwrap();
        assert_eq!(
            gateway.execute(&req, &op_body, &handle, &device.verifying_key(), 0),
            Err(SessionError::HandleBurned)
        );

        gateway.advance_do_clock(minted_at + SESSION_HANDLE_TTL_MS / 2);
        assert_eq!(
            gateway.execute(&req, &op_body, &handle, &device.verifying_key(), 0),
            Err(SessionError::HandleBurned)
        );
        assert!(gateway.snapshot().burned_handles.contains_key(&handle_id));

        gateway.advance_do_clock(minted_at + SESSION_HANDLE_TTL_MS + 1);
        assert!(!gateway.snapshot().burned_handles.contains_key(&handle_id));
        assert!(gateway
            .prepared_drain()
            .dirty
            .burned_handles
            .contains(&handle_id));
        assert_eq!(
            gateway.execute(&req, &op_body, &handle, &device.verifying_key(), 0),
            Err(SessionError::HandleExpired)
        );
    }

    #[test]
    fn burned_handle_pruning_caps_each_pass_and_revisits_remainder() {
        let mut gateway = SessionGateway::fresh();
        for index in 0..=BURNED_HANDLE_PRUNE_BATCH {
            gateway.state.burned_handles.insert(
                (index as u128).to_be_bytes(),
                BurnedHandle {
                    authorization_seq: index as u64,
                    signer_pseudonym: [1; 16],
                    burned_at_do_ms: 0,
                },
            );
        }

        gateway.advance_do_clock(SESSION_HANDLE_TTL_MS + 1);
        assert_eq!(gateway.state.burned_handles.len(), 1);
        assert_eq!(
            gateway.state.dirty.burned_handles.len(),
            BURNED_HANDLE_PRUNE_BATCH
        );

        gateway.advance_do_clock(SESSION_HANDLE_TTL_MS + 1);
        assert!(gateway.state.burned_handles.is_empty());
    }

    #[test]
    fn merged_settlement_union_survives_sealed_snapshot_reload() {
        let mut gateway = SessionGateway::fresh();
        let current: Vec<[u8; 16]> = (1..=MAX_PROTECTED_UNION as u128)
            .map(u128::to_be_bytes)
            .collect();
        let predecessor: Vec<[u8; 16]> = ((MAX_PROTECTED_UNION as u128 + 1)
            ..=(2 * MAX_PROTECTED_UNION) as u128)
            .map(u128::to_be_bytes)
            .collect();

        gateway
            .append_settlement(1, 1, &current, &predecessor)
            .unwrap();
        let sealed = gateway.prepared_drain();
        assert_eq!(
            sealed.snapshot.settlement_outbox[&1].protected_union.len(),
            2 * MAX_PROTECTED_UNION
        );
        SessionGateway::load(SessionState::from_hydration(sealed.snapshot)).unwrap();
    }

    #[test]
    fn token_cas_uses_header_binding_and_journals_settlement() {
        use crate::cloud::token::{TokenBody, TokenHints, TOKEN_FMT};
        use crate::envelope::{Encoding, ObjectContext, ObjectType};
        use crate::signed_req::sign_req;

        let device = key(1);
        let handle_key = key(9);
        let holder = [3; 16];
        let mut gateway = SessionGateway::fresh();
        gateway
            .register_session(
                [1; 16],
                [2; 16],
                1,
                1,
                handle_key.verifying_key().to_bytes(),
            )
            .unwrap();
        gateway
            .register_device(holder, device.verifying_key().to_bytes())
            .unwrap();
        gateway.acquire([8; 16], holder, false, 10).unwrap();

        let body = TokenBody {
            fmt: TOKEN_FMT,
            account_id: [1; 16],
            session_ref: [2; 16],
            term: 1,
            account_generation: 1,
            holder,
            token_seq: 1,
            predecessor_token_hash: [0; 32],
            control_head: [4; 32],
            lineage_id: [5; 16],
            last_seq: 10,
            fence_epoch: 1,
            folded_commit: None,
            tails: Vec::new(),
            hints: TokenHints {
                segment_id: [6; 16],
                end_offset: 10,
                end_hash: [7; 32],
            },
        };
        let signed = body.sign(&device).unwrap();
        let object_id = [9; 16];
        let context = ObjectContext {
            account_id: [1; 16],
            keyset_id: [2; 16],
            key_epoch: 1,
            object_type: ObjectType::Token,
            object_id,
            encoding: Encoding::Raw,
        };
        let blob = TokenBlob::seal(object_id, &[0; 32], &context, &[8; 24], &signed).unwrap();
        let header =
            AncestryHeader::sign(body.header_body().unwrap(), blob.wire_b3(), None, &device)
                .unwrap();
        let op_body = TokenCasRequest {
            expected_term: 1,
            expected_blob_b3: [0; 32],
            new_blob: blob,
            ancestry_header: header,
            fold_marker: None,
            protected_union: Vec::new(),
        }
        .encode()
        .unwrap();
        let req = sign_req(
            &device,
            [1; 16],
            Operation::TokenHeadCas,
            [2; 32],
            &op_body,
            [3; 16],
            [4; 24],
            100_000,
            [4; 32],
            1,
        );
        let handle = SessionHandle::sign(
            SessionHandle {
                handle_id: [5; 16],
                authorization_seq: 1,
                signer_pseudonym: holder,
                account_generation: 1,
                op_class: OP_CLASS_TOKEN_CAS,
                session_ref: [2; 16],
                request_digest: SessionHandle::digest_for(&req, &op_body),
                expiry_do_ms: 100_000,
                handle_key_generation: 1,
                sig: [0; 64],
            },
            &handle_key,
        );
        let result = gateway.execute(&req, &op_body, &handle, &device.verifying_key(), 0);
        assert_eq!(result, Ok(SessionResult::TokenCasAccepted { token_seq: 1 }));
        let drain = gateway.prepared_drain();
        assert!(drain.dirty.batch_timestamps);
        let header_delta = &drain.dirty.headers;
        assert_eq!(header_delta.interval_appended_from, Some(0));
        assert!(!header_delta.interval_replaced);
        assert!(header_delta.archives_added.is_empty());
        assert_eq!(
            gateway.process(&request_wire(&req, &handle, &op_body), 20),
            Ok(SessionResult::TokenCasAccepted { token_seq: 1 })
        );
        assert_eq!(gateway.outbox().len(), 1);
        assert!(gateway.snapshot().burned_handles.contains_key(&[5; 16]));
        SessionGateway::load(SessionState::from_hydration(gateway.snapshot())).unwrap();
    }

    fn fold_request(
        protected_union: Vec<[u8; 16]>,
    ) -> (SessionGateway, TokenCasRequest, [u8; 16], Vec<u8>) {
        use crate::cloud::token::{FoldMarker, ObjRef, TokenBody, TokenHints, TOKEN_FMT};
        use crate::envelope::{Encoding, ObjectContext, ObjectType};

        let device = key(1);
        let handle_key = key(9);
        let holder = [3; 16];
        let mut gateway = SessionGateway::fresh();
        gateway
            .register_session(
                [1; 16],
                [2; 16],
                1,
                1,
                handle_key.verifying_key().to_bytes(),
            )
            .unwrap();
        gateway
            .register_device(holder, device.verifying_key().to_bytes())
            .unwrap();
        gateway.acquire([8; 16], holder, false, 10).unwrap();

        let old_body = TokenBody {
            fmt: TOKEN_FMT,
            account_id: [1; 16],
            session_ref: [2; 16],
            term: 1,
            account_generation: 1,
            holder,
            token_seq: 0,
            predecessor_token_hash: [0; 32],
            control_head: [4; 32],
            lineage_id: [5; 16],
            last_seq: 0,
            fence_epoch: 1,
            folded_commit: None,
            tails: Vec::new(),
            hints: TokenHints {
                segment_id: [6; 16],
                end_offset: 0,
                end_hash: [7; 32],
            },
        };
        let archived_header =
            AncestryHeader::sign(old_body.header_body().unwrap(), [8; 32], None, &device)
                .unwrap()
                .canonical_bytes()
                .unwrap();
        gateway.state.header_interval.push(archived_header.clone());

        let body = TokenBody {
            token_seq: 1,
            last_seq: 10,
            ..old_body
        };
        let blob = TokenBlob::seal(
            [9; 16],
            &[0; 32],
            &ObjectContext {
                account_id: [1; 16],
                keyset_id: [2; 16],
                key_epoch: 1,
                object_type: ObjectType::Token,
                object_id: [9; 16],
                encoding: Encoding::Raw,
            },
            &[8; 24],
            &body.sign(&device).unwrap(),
        )
        .unwrap();
        let archive_id = [0xAA; 16];
        let marker = FoldMarker::new(
            ObjRef {
                object_id: archive_id,
                digest: [0xBB; 32],
                encoding_id: Encoding::Raw as u8,
                key_epoch: 1,
                raw_len: 123,
                wire_len: 123,
                wire_b3: [0; 32],
            },
            vec![ObjRef {
                object_id: archive_id,
                digest: [0xBB; 32],
                encoding_id: Encoding::Raw as u8,
                key_epoch: 1,
                raw_len: 123,
                wire_len: 123,
                wire_b3: [0; 32],
            }],
        )
        .unwrap();
        let header = AncestryHeader::sign(
            body.header_body_with_predecessor_hash([0; 32]).unwrap(),
            blob.wire_b3(),
            Some(&marker),
            &device,
        )
        .unwrap();
        let request = TokenCasRequest {
            expected_term: 1,
            expected_blob_b3: [0; 32],
            new_blob: blob,
            ancestry_header: header,
            fold_marker: Some(marker),
            protected_union,
        };
        (gateway, request, archive_id, archived_header)
    }

    #[test]
    fn omitted_index_cas_refuses_declared_union_member() {
        let id = [0xAB; 16];
        let (mut gateway, request, _, _) = fold_request(vec![[0xAA; 16], id]);
        gateway
            .note_index_membership(id, IndexMembershipState::Declared)
            .unwrap();
        let before = gateway.snapshot();
        assert_eq!(
            gateway.apply_token_cas(&request.encode().unwrap()),
            Err(SessionError::Precondition("index_membership_unrecorded"))
        );
        assert_eq!(gateway.snapshot(), before);
        gateway
            .note_index_membership(id, IndexMembershipState::Finalized)
            .unwrap();
        assert_eq!(
            gateway.apply_token_cas(&request.encode().unwrap()),
            Ok(SessionResult::TokenCasAccepted { token_seq: 1 })
        );
    }

    #[test]
    fn listed_index_cas_requires_finalization_even_outside_union() {
        let id = [0xAB; 16];
        let (mut gateway, request, _, _) = fold_request(vec![[0xAA; 16]]);
        let mut wire = request.encode_with_index_ids(&[id]).unwrap();
        wire.extend_from_slice(&7u64.to_le_bytes());
        assert_eq!(TokenCasRequest::ack_through_seq(&wire), Ok(7));
        assert_eq!(
            TokenCasRequest::index_ids_with_optional_ack(&wire),
            Ok(vec![id])
        );
        for status in [None, Some(IndexMembershipState::Declared)] {
            if let Some(status) = status {
                gateway.note_index_membership(id, status).unwrap();
            }
            assert_eq!(
                gateway.apply_token_cas(&wire),
                Err(SessionError::Precondition("index_membership_unrecorded"))
            );
        }
        gateway
            .note_index_membership(id, IndexMembershipState::Finalized)
            .unwrap();
        assert_eq!(
            gateway.apply_token_cas(&wire),
            Ok(SessionResult::TokenCasAccepted { token_seq: 1 })
        );
    }

    #[test]
    fn index_pushes_are_durable_monotonic_and_independent_of_claim_watermark() {
        let (mut gateway, _, _, _) = fold_request(vec![[0xAA; 16]]);
        gateway.state.clear_dirty();
        let id = [0xAB; 16];
        let initial_payload = gateway.prepared_drain().register_payload;
        gateway.note_claim_seq(42).unwrap();
        gateway
            .note_index_membership(id, IndexMembershipState::Declared)
            .unwrap();
        let declared = gateway.prepared_drain();
        assert!(declared.dirty.registers);
        assert_ne!(declared.register_payload, initial_payload);
        let mut gateway =
            SessionGateway::load(SessionState::from_hydration(declared.snapshot)).unwrap();
        assert_eq!(
            gateway.snapshot().registers.index_membership.get(&id),
            Some(&IndexMembershipState::Declared)
        );
        gateway
            .note_index_membership(id, IndexMembershipState::Finalized)
            .unwrap();
        let finalized = gateway.prepared_drain();
        assert!(finalized.dirty.registers);
        assert_ne!(finalized.register_payload, declared.register_payload);
        let mut gateway =
            SessionGateway::load(SessionState::from_hydration(finalized.snapshot)).unwrap();
        gateway
            .note_index_membership(id, IndexMembershipState::Declared)
            .unwrap();
        gateway
            .note_index_membership(id, IndexMembershipState::Finalized)
            .unwrap();
        gateway.note_claim_seq(41).unwrap();
        assert!(!gateway.prepared_drain().dirty.registers);
        assert_eq!(gateway.snapshot().registers.covered_claim_seq, 42);
        assert_eq!(
            gateway.snapshot().registers.index_membership.get(&id),
            Some(&IndexMembershipState::Finalized)
        );
    }

    #[test]
    fn token_cas_accepts_451_protected_ids() {
        let mut union: Vec<_> = (0u128..450).map(u128::to_be_bytes).collect();
        union.push([0xAA; 16]);
        let (mut gateway, request, _, _) = fold_request(union);
        assert_eq!(MAX_PROTECTED_UNION, 512);
        assert_eq!(request.protected_union.len(), 451);
        assert_eq!(
            gateway.apply_token_cas(&request.encode().unwrap()),
            Ok(SessionResult::TokenCasAccepted { token_seq: 1 })
        );
    }

    #[test]
    fn fold_refuses_reused_archive_and_prunes_omitted_archive_rows() {
        let (mut gateway, request, archive_id, archived_header) = fold_request(vec![[0xAA; 16]]);
        gateway
            .state
            .header_archives
            .insert(archive_id, vec![archived_header.clone()]);
        assert_eq!(
            gateway.apply_token_cas(&request.encode().unwrap()),
            Err(SessionError::Token(TokenError::InvalidFold))
        );
        gateway.state.header_archives.remove(&archive_id);
        let omitted = [0xAC; 16];
        gateway
            .state
            .header_archives
            .insert(omitted, vec![archived_header]);
        assert_eq!(
            gateway.apply_token_cas(&request.encode().unwrap()),
            Ok(SessionResult::TokenCasAccepted { token_seq: 1 })
        );
        assert!(!gateway.snapshot().header_archives.contains_key(&omitted));
        assert!(gateway
            .prepared_drain()
            .dirty
            .headers
            .archives_removed
            .contains(&omitted));
        assert_eq!(
            gateway.snapshot().registers.cumulative_archive_index,
            vec![archive_id]
        );
    }

    #[test]
    fn fold_archives_only_prior_interval_and_starts_a_new_one() {
        let archive_id = [0xAA; 16];
        let (mut gateway, request, returned_archive_id, archived_header) =
            fold_request(vec![archive_id]);
        assert_eq!(archive_id, returned_archive_id);
        let new_header = request.ancestry_header.canonical_bytes().unwrap();
        assert_eq!(
            gateway.apply_token_cas(&request.encode().unwrap()),
            Ok(SessionResult::TokenCasAccepted { token_seq: 1 })
        );
        let snapshot = gateway.snapshot();
        assert_eq!(
            snapshot.header_archives.get(&archive_id),
            Some(&vec![archived_header])
        );
        assert_eq!(snapshot.header_interval, vec![new_header]);
        let header_delta = &gateway.prepared_drain().dirty.headers;
        assert_eq!(header_delta.interval_appended_from, None);
        assert!(header_delta.interval_replaced);
        assert_eq!(header_delta.archives_added, BTreeSet::from([archive_id]));
        SessionGateway::load(SessionState::from_hydration(snapshot)).unwrap();
    }

    #[test]
    fn handle_digest_is_byte_exact() {
        let signing = key(1);
        let req = crate::signed_req::sign_req(
            &signing,
            [1; 16],
            Operation::LeaseRenew,
            [0; 32],
            &[0, 0, 0, 0, 0, 0, 0, 0, 0],
            [1; 16],
            [2; 24],
            100,
            [3; 32],
            1,
        );
        let a = SessionHandle::digest_for(&req, &[0; 9]);
        let b = SessionHandle::digest_for(&req, &[0; 8]);
        assert_ne!(a, b);
    }
}
