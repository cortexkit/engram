//! Client-side builders for the §2A mutating operations: each function
//! produces the exact two-part wire body (`req_len u32 || signed_req
//! wire || op body`) the account-DO gateway decodes. One encoding,
//! defined once, used by both sides — the gateway tests already prove
//! the decode; these builders prove the encode by round-tripping
//! through it.
//!
//! Freshness material (nonce) comes from the caller's CSPRNG; expiry
//! is DO-time-relative (the caller reads its clock offset from the
//! Worker's response headers — clock plumbing is module-layer).

use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};

use crate::signed_req::{req_to_bytes, sign_req, Operation, SignedReq};

/// Everything an op builder needs about the account context.
pub struct OpContext {
    pub account_id: [u8; 16],
    pub control_head: [u8; 32],
    pub account_generation: u32,
    pub expiry_do_ms: u64,
}

/// One binding in a v2 publication claim batch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishClaim {
    pub object_id: [u8; 16],
    pub object_type: u8,
    pub wire_len: u64,
    pub wire_b3: [u8; 32],
}

/// Server-authenticated reservation authority returned by `Reserve`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReservationToken {
    pub account_id: [u8; 16],
    pub account_generation: u64,
    pub pub_id: [u8; 16],
    pub expires_at: u64,
    pub mac: [u8; 32],
}

/// Server-authenticated authority for one exact publication claim batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReceiptDomain {
    Publish,
    Session,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimReceipt {
    pub domain: ReceiptDomain,
    pub account_id: [u8; 16],
    pub account_generation: u64,
    pub reservation_token_digest: [u8; 32],
    pub batch_seq: u64,
    pub claims_b3: [u8; 32],
    pub expires_at: u64,
    pub mac: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimClassification {
    pub object_id: [u8; 16],
    pub upload: bool,
}

/// Response set for the v2 `/publish` family.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "ok", rename_all = "snake_case")]
pub enum PublishRouteReply {
    Reserved {
        reservation_token: ReservationToken,
    },
    Claimed {
        classifications: Vec<ClaimClassification>,
        claim_receipt: ClaimReceipt,
    },
    HeadCasBegun,
    HeadCasPageReady {
        next_cursor: u64,
    },
    HeadCasCommitted,
    JournalAppended,
}

const RESERVATION_RECEIPT_DOMAIN: &[u8] = b"engram/v2/reservation-receipt\0";
const CLAIM_RECEIPT_DOMAIN: &[u8] = b"engram/v2/claim-receipt\0";
const CLAIM_BATCH_DOMAIN: &[u8] = b"engram/v2/claim-batch\0";
const RESERVATION_TOKEN_DOMAIN: &[u8] = b"engram/v2/reservation-token\0";

fn reservation_payload(
    account_id: &[u8; 16],
    account_generation: u64,
    pub_id: &[u8; 16],
    expires_at: u64,
) -> Vec<u8> {
    let mut payload = Vec::with_capacity(RESERVATION_RECEIPT_DOMAIN.len() + 48);
    payload.extend_from_slice(RESERVATION_RECEIPT_DOMAIN);
    payload.extend_from_slice(account_id);
    payload.extend_from_slice(&account_generation.to_be_bytes());
    payload.extend_from_slice(pub_id);
    payload.extend_from_slice(&expires_at.to_be_bytes());
    payload
}

fn claim_receipt_payload(
    domain: ReceiptDomain,
    account_id: &[u8; 16],
    account_generation: u64,
    reservation_token_digest: &[u8; 32],
    batch_seq: u64,
    claims_b3: &[u8; 32],
    expires_at: u64,
) -> Vec<u8> {
    let mut payload = Vec::with_capacity(CLAIM_RECEIPT_DOMAIN.len() + 112);
    payload.extend_from_slice(CLAIM_RECEIPT_DOMAIN);
    payload.extend_from_slice(match domain {
        ReceiptDomain::Publish => b"publish",
        ReceiptDomain::Session => b"session",
    });
    payload.push(0);
    payload.extend_from_slice(account_id);
    payload.extend_from_slice(&account_generation.to_be_bytes());
    payload.extend_from_slice(reservation_token_digest);
    payload.extend_from_slice(&batch_seq.to_be_bytes());
    payload.extend_from_slice(claims_b3);
    payload.extend_from_slice(&expires_at.to_be_bytes());
    payload
}

fn mac_matches(actual: &[u8; 32], expected: &[u8; 32]) -> bool {
    actual
        .iter()
        .zip(expected)
        .fold(0u8, |difference, (left, right)| difference | (left ^ right))
        == 0
}

impl ReservationToken {
    pub fn sign(
        key: &[u8; 32],
        account_id: [u8; 16],
        account_generation: u64,
        pub_id: [u8; 16],
        expires_at: u64,
    ) -> Self {
        let payload = reservation_payload(&account_id, account_generation, &pub_id, expires_at);
        let mac = *blake3::keyed_hash(key, &payload).as_bytes();
        Self {
            account_id,
            account_generation,
            pub_id,
            expires_at,
            mac,
        }
    }

    pub fn verify(&self, key: &[u8; 32]) -> bool {
        let payload = reservation_payload(
            &self.account_id,
            self.account_generation,
            &self.pub_id,
            self.expires_at,
        );
        let expected = *blake3::keyed_hash(key, &payload).as_bytes();
        mac_matches(&self.mac, &expected)
    }

    pub fn digest(&self) -> [u8; 32] {
        let mut payload = Vec::with_capacity(RESERVATION_TOKEN_DOMAIN.len() + 80);
        payload.extend_from_slice(RESERVATION_TOKEN_DOMAIN);
        payload.extend_from_slice(&self.account_id);
        payload.extend_from_slice(&self.account_generation.to_be_bytes());
        payload.extend_from_slice(&self.pub_id);
        payload.extend_from_slice(&self.expires_at.to_be_bytes());
        payload.extend_from_slice(&self.mac);
        *blake3::hash(&payload).as_bytes()
    }
}

impl ClaimReceipt {
    pub fn sign(
        key: &[u8; 32],
        domain: ReceiptDomain,
        account_id: [u8; 16],
        account_generation: u64,
        reservation_token_digest: [u8; 32],
        batch_seq: u64,
        claims_b3: [u8; 32],
        expires_at: u64,
    ) -> Self {
        let payload = claim_receipt_payload(
            domain,
            &account_id,
            account_generation,
            &reservation_token_digest,
            batch_seq,
            &claims_b3,
            expires_at,
        );
        let mac = *blake3::keyed_hash(key, &payload).as_bytes();
        Self {
            domain,
            account_id,
            account_generation,
            reservation_token_digest,
            batch_seq,
            claims_b3,
            expires_at,
            mac,
        }
    }

    pub fn verify(&self, key: &[u8; 32]) -> bool {
        let payload = claim_receipt_payload(
            self.domain,
            &self.account_id,
            self.account_generation,
            &self.reservation_token_digest,
            self.batch_seq,
            &self.claims_b3,
            self.expires_at,
        );
        let expected = *blake3::keyed_hash(key, &payload).as_bytes();
        mac_matches(&self.mac, &expected)
    }
}

/// Hash the exact ordered claim batch carried alongside an object PUT.
pub fn publish_claims_digest(claims: &[PublishClaim]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(CLAIM_BATCH_DOMAIN);
    hasher.update(&(claims.len() as u32).to_be_bytes());
    for claim in claims {
        hasher.update(&claim.object_id);
        hasher.update(&[claim.object_type]);
        hasher.update(&claim.wire_len.to_be_bytes());
        hasher.update(&claim.wire_b3);
    }
    *hasher.finalize().as_bytes()
}

pub const PUBLICATION_ENTRY_CAP: usize = 4_096;
pub const PUBLICATION_OBJECT_CAP: usize = 65_536;
pub const PUBLICATION_SUPPORT_CAP: usize = 1 << 20;
pub const PUBLICATION_PAGE_CAP: usize = 256;

/// Capture metadata for one pseudonymous entry. Membership is declared separately
/// so a page of support edges has a bound independent of an entry's object count.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicationEntry {
    pub entry_pseudonym: [u8; 16],
    pub disposition: PublicationDisposition,
    pub object_count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "detail", rename_all = "snake_case")]
pub enum PublicationDisposition {
    Captured,
    Skipped(String),
    Excluded(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicationSupport {
    pub entry_pseudonym: [u8; 16],
    pub object_id: [u8; 16],
}

/// The complete immutable input to a staged publication. The signed request
/// authenticates this declaration before any of its row effects are installed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicationDeclaration {
    pub entries: Vec<PublicationEntry>,
    pub closure: Vec<PublishClaim>,
    pub support: Vec<PublicationSupport>,
}

/// Ordered row input carried by a settlement page. Entries precede objects,
/// and objects precede support edges, so every edge's endpoints already exist
/// when its page is installed under the staged generation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "row", rename_all = "snake_case")]
pub enum PublicationRecord {
    Entry(PublicationEntry),
    Object(PublishClaim),
    Support(PublicationSupport),
}

impl PublicationDeclaration {
    pub fn len(&self) -> usize {
        self.entries.len() + self.closure.len() + self.support.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty() && self.closure.is_empty() && self.support.is_empty()
    }

    /// Read the exact next slice without expanding the entire declaration into
    /// a second record vector. The cursor counts records, not just object ids:
    /// a high-multiplicity support graph therefore requires additional pages.
    pub fn page(&self, cursor: u64) -> Result<Vec<PublicationRecord>, &'static str> {
        let start = usize::try_from(cursor).map_err(|_| "invalid_publication_cursor")?;
        if start > self.len() {
            return Err("invalid_publication_cursor");
        }
        let end = start.saturating_add(PUBLICATION_PAGE_CAP).min(self.len());
        Ok((start..end)
            .map(|index| {
                if index < self.entries.len() {
                    PublicationRecord::Entry(self.entries[index].clone())
                } else if index < self.entries.len() + self.closure.len() {
                    PublicationRecord::Object(self.closure[index - self.entries.len()].clone())
                } else {
                    PublicationRecord::Support(
                        self.support[index - self.entries.len() - self.closure.len()].clone(),
                    )
                }
            })
            .collect())
    }

    /// Require exactly the declaration's records at the requested cursor, with
    /// no changes, omissions, or additions. To prevent skipping pages, the
    /// caller must also atomically compare this cursor with stored progress.
    pub fn verify_page(
        &self,
        cursor: u64,
        records: &[PublicationRecord],
    ) -> Result<(), &'static str> {
        let expected = self.page(cursor)?;
        if expected.is_empty() || expected != records {
            return Err("publication_page_mismatch");
        }
        Ok(())
    }

    /// Validate cardinalities and the membership graph before accepting Begin.
    /// Duplicate edges cannot inflate multiplicity, and every declared count must
    /// agree with the immutable graph used later for retirement and rescue.
    pub fn validate(&self) -> Result<(), &'static str> {
        use std::collections::{BTreeMap, BTreeSet};

        if self.entries.len() > PUBLICATION_ENTRY_CAP {
            return Err("publication_entry_cap");
        }
        if self.closure.len() > PUBLICATION_OBJECT_CAP {
            return Err("publication_object_cap");
        }
        if self.support.len() > PUBLICATION_SUPPORT_CAP {
            return Err("publication_support_cap");
        }
        let mut entries = BTreeMap::new();
        for entry in &self.entries {
            if entries
                .insert(entry.entry_pseudonym, (entry, 0u64))
                .is_some()
            {
                return Err("duplicate_publication_entry");
            }
        }
        let mut objects = BTreeSet::new();
        for member in &self.closure {
            if !objects.insert(member.object_id) {
                return Err("duplicate_publication_object");
            }
        }
        let mut edges = BTreeSet::new();
        let mut supported = BTreeSet::new();
        for edge in &self.support {
            if !edges.insert((edge.entry_pseudonym, edge.object_id)) {
                return Err("duplicate_publication_support");
            }
            let Some((entry, count)) = entries.get_mut(&edge.entry_pseudonym) else {
                return Err("publication_support_entry_missing");
            };
            if !objects.contains(&edge.object_id) {
                return Err("publication_support_object_missing");
            }
            if !matches!(entry.disposition, PublicationDisposition::Captured) {
                return Err("publication_support_not_captured");
            }
            *count += 1;
            supported.insert(edge.object_id);
        }
        if entries
            .values()
            .any(|(entry, count)| entry.object_count != *count)
        {
            return Err("publication_entry_count_mismatch");
        }
        if supported != objects {
            return Err("publication_object_without_support");
        }
        Ok(())
    }
}

/// Closed request set for `POST /account/:id/publish`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum PublishRequest {
    Reserve {
        pub_id: [u8; 16],
        bytes: u64,
        expires_at: u64,
    },
    ClaimBatch {
        pub_id: [u8; 16],
        batch_seq: u64,
        claims: Vec<PublishClaim>,
    },
    HeadCasBegin {
        declaration: PublicationDeclaration,
        pub_id: [u8; 16],
        device: [u8; 16],
        rank: u64,
        manifest_id: [u8; 16],
        expected_manifest_id: Option<[u8; 16]>,
        head_hash: [u8; 32],
    },
    HeadCasPage {
        pub_id: [u8; 16],
        cursor: u64,
        records: Vec<PublicationRecord>,
    },
    HeadCasCommit {
        pub_id: [u8; 16],
        device: [u8; 16],
        rank: u64,
        manifest_id: [u8; 16],
        head_hash: [u8; 32],
    },
    JournalAppend {
        device: [u8; 16],
        seq: u64,
        object_id: [u8; 16],
        kind: u8,
        body_hash: [u8; 32],
    },
}

impl PublishRequest {
    pub fn signed_operation(&self) -> Operation {
        match self {
            Self::Reserve { .. } => Operation::QuotaReserve,
            Self::ClaimBatch { .. } => Operation::ObjectReserve,
            Self::HeadCasBegin { .. } | Self::HeadCasPage { .. } | Self::HeadCasCommit { .. } => {
                Operation::ManifestHeadCas
            }
            Self::JournalAppend { .. } => Operation::JournalIntentAppend,
        }
    }
}

/// A publication request bound to the exact account control head observed by
/// the device that minted its short-lived Worker token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishEnvelope {
    pub control_head: [u8; 32],
    #[serde(flatten)]
    pub request: PublishRequest,
}

/// Encode one exact-head-fenced request for the v2 publish capability route.
pub fn publish_request(request: &PublishEnvelope) -> Result<Vec<u8>, serde_json::Error> {
    serde_json::to_vec(request)
}

/// Sign the canonical publication body using the shared request framing.
/// The body contains the publication or journal identity, while the operation
/// tag prevents replaying the same signature on a different route family.
pub fn signed_publish_request(
    key: &SigningKey,
    ctx: &OpContext,
    request: &PublishEnvelope,
    nonce: [u8; 24],
) -> Result<Vec<u8>, serde_json::Error> {
    let idempotency_key = match &request.request {
        PublishRequest::Reserve { pub_id, .. }
        | PublishRequest::ClaimBatch { pub_id, .. }
        | PublishRequest::HeadCasBegin { pub_id, .. }
        | PublishRequest::HeadCasPage { pub_id, .. }
        | PublishRequest::HeadCasCommit { pub_id, .. } => *pub_id,
        PublishRequest::JournalAppend { device, .. } => *device,
    };
    Ok(build(
        key,
        ctx,
        request.request.signed_operation(),
        [0; 32],
        publish_request(request)?,
        idempotency_key,
        nonce,
    ))
}

fn assemble(req: &SignedReq, op_body: &[u8]) -> Vec<u8> {
    let req_wire = req_to_bytes(req);
    let mut b = (req_wire.len() as u32).to_le_bytes().to_vec();
    b.extend_from_slice(&req_wire);
    b.extend_from_slice(op_body);
    b
}

#[allow(clippy::too_many_arguments)]
fn build(
    key: &SigningKey,
    ctx: &OpContext,
    op: Operation,
    resource_id: [u8; 32],
    op_body: Vec<u8>,
    idempotency_key: [u8; 16],
    nonce: [u8; 24],
) -> Vec<u8> {
    let req = sign_req(
        key,
        ctx.account_id,
        op,
        resource_id,
        &op_body,
        idempotency_key,
        nonce,
        ctx.expiry_do_ms,
        ctx.control_head,
        ctx.account_generation,
    );
    assemble(&req, &op_body)
}

/// DEVICE_AUTH (§2A): body = aud_suffix_len u8 || ASCII audience suffix ||
/// requested TTL seconds as little-endian u32. The idempotency key is caller
/// chosen because a retry must be distinguishable from a fresh mint.
pub fn device_auth(
    key: &SigningKey,
    ctx: &OpContext,
    aud_suffix: &str,
    requested_ttl_s: u32,
    idempotency_key: [u8; 16],
    nonce: [u8; 24],
) -> Vec<u8> {
    let suffix = aud_suffix.as_bytes();
    assert!(suffix.len() <= u8::MAX as usize && suffix.is_ascii());
    let mut body = Vec::with_capacity(1 + suffix.len() + 4);
    body.push(suffix.len() as u8);
    body.extend_from_slice(suffix);
    body.extend_from_slice(&requested_ttl_s.to_le_bytes());
    build(
        key,
        ctx,
        Operation::DeviceAuth,
        [0; 32],
        body,
        idempotency_key,
        nonce,
    )
}

/// GENESIS_CREATE: op body = the genesis control record's wire bytes.
pub fn genesis_create(
    key: &SigningKey,
    ctx: &OpContext,
    genesis_record_wire: Vec<u8>,
    nonce: [u8; 24],
) -> Vec<u8> {
    build(
        key,
        ctx,
        Operation::GenesisCreate,
        [0; 32],
        genesis_record_wire,
        [0; 16],
        nonce,
    )
}

/// CONTROL_HEAD_CAS: append one control record; resource_id = the
/// expected current head (CAS serialization).
pub fn control_append(
    key: &SigningKey,
    ctx: &OpContext,
    record_wire: Vec<u8>,
    nonce: [u8; 24],
) -> Vec<u8> {
    build(
        key,
        ctx,
        Operation::ControlHeadCas,
        ctx.control_head,
        record_wire,
        [0; 16],
        nonce,
    )
}

/// OBJECT_RESERVE (§7 RESERVED).
#[allow(clippy::too_many_arguments)]
pub fn object_reserve(
    key: &SigningKey,
    ctx: &OpContext,
    pub_id: [u8; 16],
    attempt: u32,
    intent_digest: [u8; 32],
    total_bytes: u64,
    pins: &[[u8; 16]],
    upload_ids: &[[u8; 16]],
    nonce: [u8; 24],
) -> Vec<u8> {
    let mut op = Vec::with_capacity(68 + (pins.len() + upload_ids.len()) * 16);
    op.extend_from_slice(&pub_id);
    op.extend_from_slice(&attempt.to_le_bytes());
    op.extend_from_slice(&intent_digest);
    op.extend_from_slice(&total_bytes.to_le_bytes());
    op.extend_from_slice(&(pins.len() as u32).to_le_bytes());
    for p in pins {
        op.extend_from_slice(p);
    }
    // Authorized upload set (audit #2b): the object-ids the DO admits
    // for a publication-class PUT under this reservation.
    op.extend_from_slice(&(upload_ids.len() as u32).to_le_bytes());
    for u in upload_ids {
        op.extend_from_slice(u);
    }
    build(
        key,
        ctx,
        Operation::ObjectReserve,
        [0; 32],
        op,
        pub_id,
        nonce,
    )
}

/// A CommitRef as the head-CAS wire encodes it.
pub struct WireRef {
    pub object_id: [u8; 16],
    pub commit_hash: [u8; 32],
    pub key_epoch: u32,
    pub encoding_id: u8,
}

fn push_ref(op: &mut Vec<u8>, r: &WireRef) {
    op.extend_from_slice(&r.object_id);
    op.extend_from_slice(&r.commit_hash);
    op.extend_from_slice(&r.key_epoch.to_le_bytes());
    op.push(r.encoding_id);
}

/// MANIFEST_HEAD_CAS + atomic finalize (§7 PUBLISHING).
#[allow(clippy::too_many_arguments)]
pub fn manifest_head_cas(
    key: &SigningKey,
    ctx: &OpContext,
    pseudonym: [u8; 16],
    pub_id: [u8; 16],
    attempt: u32,
    expected: Option<&WireRef>,
    new_head: &WireRef,
    nonce: [u8; 24],
) -> Vec<u8> {
    let mut op = Vec::new();
    op.extend_from_slice(&pseudonym);
    op.extend_from_slice(&pub_id);
    op.extend_from_slice(&attempt.to_le_bytes());
    match expected {
        None => op.push(0),
        Some(r) => {
            op.push(1);
            push_ref(&mut op, r);
        }
    }
    push_ref(&mut op, new_head);
    build(
        key,
        ctx,
        Operation::ManifestHeadCas,
        [0; 32],
        op,
        pub_id,
        nonce,
    )
}

/// JOURNAL_INTENT_APPEND (§12.4): register one journal-record object
/// in the device's gapless index chain.
#[allow(clippy::too_many_arguments)]
pub fn journal_intent_append(
    key: &SigningKey,
    ctx: &OpContext,
    pseudonym: [u8; 16],
    intent_seq: u64,
    object_id: [u8; 16],
    kind: u8,
    nonce: [u8; 24],
) -> Vec<u8> {
    let mut op = Vec::with_capacity(41);
    op.extend_from_slice(&pseudonym);
    op.extend_from_slice(&intent_seq.to_le_bytes());
    op.extend_from_slice(&object_id);
    op.push(kind);
    build(
        key,
        ctx,
        Operation::JournalIntentAppend,
        [0; 32],
        op,
        object_id,
        nonce,
    )
}

/// ACCOUNT_PURGE_REQUEST (§13): flip the terminal purge flag. The op
/// body is the fixed confirmation string the gateway demands.
pub fn account_purge_request(key: &SigningKey, ctx: &OpContext, nonce: [u8; 24]) -> Vec<u8> {
    build(
        key,
        ctx,
        Operation::AccountPurgeRequest,
        [0; 32],
        b"purge-this-account-permanently".to_vec(),
        [0; 16],
        nonce,
    )
}

/// Set the account's data quota to a new byte count (arm-(a) bridge
/// primitive). Op body = `new_quota_bytes` (u64 LE). Roster-device-signed
/// (same authority class as purge); the gateway enforces the monotonic
/// floor (a lower below current `used_bytes` is refused).
pub fn quota_adjust(
    key: &SigningKey,
    ctx: &OpContext,
    new_quota_bytes: u64,
    nonce: [u8; 24],
) -> Vec<u8> {
    build(
        key,
        ctx,
        Operation::QuotaAdjust,
        [0; 32],
        new_quota_bytes.to_le_bytes().to_vec(),
        [0; 16],
        nonce,
    )
}

/// Set an explicit-closure restore pin. The caller pins the manifest
/// alone before its first cloud GET, then releases that pin and installs
/// a second pin over the resolved payload closure before payload reads.
#[allow(clippy::too_many_arguments)]
pub fn restore_pin_set(
    key: &SigningKey,
    ctx: &OpContext,
    pin_id: [u8; 16],
    ttl_ms: u64,
    object_ids: &[[u8; 16]],
    nonce: [u8; 24],
) -> Vec<u8> {
    restore_pin_action(key, ctx, 0, pin_id, ttl_ms, object_ids, nonce)
}

#[allow(clippy::too_many_arguments)]
pub fn restore_pin_renew(
    key: &SigningKey,
    ctx: &OpContext,
    pin_id: [u8; 16],
    ttl_ms: u64,
    object_ids: &[[u8; 16]],
    nonce: [u8; 24],
) -> Vec<u8> {
    restore_pin_action(key, ctx, 1, pin_id, ttl_ms, object_ids, nonce)
}

#[allow(clippy::too_many_arguments)]
fn restore_pin_action(
    key: &SigningKey,
    ctx: &OpContext,
    action: u8,
    pin_id: [u8; 16],
    ttl_ms: u64,
    object_ids: &[[u8; 16]],
    nonce: [u8; 24],
) -> Vec<u8> {
    let mut op = vec![action];
    op.extend_from_slice(&pin_id);
    op.extend_from_slice(&ttl_ms.to_le_bytes());
    op.extend_from_slice(&(object_ids.len() as u32).to_le_bytes());
    for id in object_ids {
        op.extend_from_slice(id);
    }
    build(key, ctx, Operation::RestorePin, [0; 32], op, pin_id, nonce)
}

pub fn restore_pin_release(
    key: &SigningKey,
    ctx: &OpContext,
    pin_id: [u8; 16],
    nonce: [u8; 24],
) -> Vec<u8> {
    build(
        key,
        ctx,
        Operation::RestorePinRelease,
        [0; 32],
        pin_id.to_vec(),
        pin_id,
        nonce,
    )
}

/// SESSION_ROOTS_ATTEST: bind the device's canonical local root set after
/// reseed inventory reconstruction. The roots digest is both the resource
/// identity and the idempotency key source.
pub fn session_roots_attest(
    key: &SigningKey,
    ctx: &OpContext,
    roots: Vec<u8>,
    nonce: [u8; 24],
) -> Vec<u8> {
    let digest = *blake3::hash(&roots).as_bytes();
    build(
        key,
        ctx,
        Operation::SessionRootsAttest,
        digest,
        roots,
        digest[..16].try_into().unwrap(),
        nonce,
    )
}

/// GC_UNQUARANTINE: explicit rescue during quarantine grace.
pub fn gc_unquarantine(
    key: &SigningKey,
    ctx: &OpContext,
    ids: &[[u8; 16]],
    nonce: [u8; 24],
) -> Vec<u8> {
    let mut op = (ids.len() as u32).to_le_bytes().to_vec();
    for id in ids {
        op.extend_from_slice(id);
    }
    build(
        key,
        ctx,
        Operation::GcUnquarantine,
        [0; 32],
        op,
        [0; 16],
        nonce,
    )
}

pub fn token_head_cas(
    key: &SigningKey,
    ctx: &OpContext,
    body: Vec<u8>,
    nonce: [u8; 24],
) -> Vec<u8> {
    build(
        key,
        ctx,
        Operation::TokenHeadCas,
        [0; 32],
        body,
        [0; 16],
        nonce,
    )
}

pub fn session_register(
    key: &SigningKey,
    ctx: &OpContext,
    session_ref: [u8; 16],
    nonce: [u8; 24],
) -> Vec<u8> {
    let mut body = vec![crate::signed_req::TokenHeadCasSubtype::Register as u8];
    body.extend_from_slice(&session_ref);
    build(
        key,
        ctx,
        Operation::TokenHeadCas,
        [0; 32],
        body,
        session_ref,
        nonce,
    )
}

/// Session-DO lease operations use the fixed leading action byte expected
/// by `SessionGateway`; the older `lease_*` builders below remain the account
/// GC lease wire for backwards compatibility.
pub fn session_lease_acquire(
    key: &SigningKey,
    ctx: &OpContext,
    acquire_id: [u8; 16],
    force: bool,
    nonce: [u8; 24],
) -> Vec<u8> {
    let mut body = vec![0u8];
    body.extend_from_slice(&acquire_id);
    body.push(u8::from(force));
    build(
        key,
        ctx,
        Operation::LeaseAcquire,
        [0; 32],
        body,
        acquire_id,
        nonce,
    )
}

pub fn session_lease_renew(
    key: &SigningKey,
    ctx: &OpContext,
    expected_term: u64,
    nonce: [u8; 24],
) -> Vec<u8> {
    let mut body = vec![0u8];
    body.extend_from_slice(&expected_term.to_le_bytes());
    build(
        key,
        ctx,
        Operation::LeaseRenew,
        [0; 32],
        body,
        [0; 16],
        nonce,
    )
}

pub fn session_lease_release(
    key: &SigningKey,
    ctx: &OpContext,
    expected_term: u64,
    nonce: [u8; 24],
) -> Vec<u8> {
    let mut body = vec![0u8];
    body.extend_from_slice(&expected_term.to_le_bytes());
    build(
        key,
        ctx,
        Operation::LeaseRelease,
        [0; 32],
        body,
        [0; 16],
        nonce,
    )
}

pub fn lease_acquire(
    key: &SigningKey,
    ctx: &OpContext,
    lease_id: [u8; 16],
    nonce: [u8; 24],
) -> Vec<u8> {
    build(
        key,
        ctx,
        Operation::LeaseAcquire,
        [0; 32],
        lease_id.to_vec(),
        lease_id,
        nonce,
    )
}

pub fn lease_renew(
    key: &SigningKey,
    ctx: &OpContext,
    lease_id: [u8; 16],
    nonce: [u8; 24],
) -> Vec<u8> {
    build(
        key,
        ctx,
        Operation::LeaseRenew,
        [0; 32],
        lease_id.to_vec(),
        lease_id,
        nonce,
    )
}

pub fn lease_release(
    key: &SigningKey,
    ctx: &OpContext,
    lease_id: [u8; 16],
    nonce: [u8; 24],
) -> Vec<u8> {
    build(
        key,
        ctx,
        Operation::LeaseRelease,
        [0; 32],
        lease_id.to_vec(),
        lease_id,
        nonce,
    )
}

pub fn gc_plan(
    key: &SigningKey,
    ctx: &OpContext,
    plan: &crate::cloud::gateway::GcPlan,
    nonce: [u8; 24],
) -> Result<Vec<u8>, crate::cloud::gateway::GatewayError> {
    let op = plan.to_body()?;
    Ok(build(
        key,
        ctx,
        Operation::GcPlanSubmit,
        plan.plan_digest,
        op,
        plan.lease_id,
        nonce,
    ))
}

/// One ordered candidate in a batched ManifestRetire claim. The registry
/// generation is captured per target device, so activity on another device
/// cannot starve this claim while activity on its owner invalidates it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetireClaimCandidate {
    pub device: [u8; 16],
    pub rank: u64,
    pub manifest_id: [u8; 16],
    pub quarantined_at_ms: u64,
    pub q_plan_digest: [u8; 32],
    pub registry_generation: u64,
}

/// Build a domain-separated, generation-bound ManifestRetire Q or D claim.
/// The digest is calculated over the body with its digest field zeroed, then
/// inserted into both the signed resource id and the body.
#[allow(clippy::too_many_arguments)]
pub fn manifest_retire(
    key: &SigningKey,
    ctx: &OpContext,
    phase: u8,
    lease_id: [u8; 16],
    sweep_epoch: u64,
    inventory_cutoff: u64,
    chain_seq: u64,
    chain_parent: [u8; 32],
    q_plan_digest: [u8; 32],
    candidates: &[RetireClaimCandidate],
    nonce: [u8; 24],
) -> Result<Vec<u8>, crate::cloud::gateway::GatewayError> {
    if !matches!(phase, 1 | 2)
        || candidates.is_empty()
        || candidates.len() > crate::cloud::gateway::MAX_RETIRE_BATCH
    {
        return Err(crate::cloud::gateway::GatewayError::Malformed);
    }
    let mut body = Vec::with_capacity(141 + candidates.len() * 88);
    body.push(phase);
    body.extend_from_slice(&[0; 32]);
    body.extend_from_slice(&lease_id);
    body.extend_from_slice(&sweep_epoch.to_le_bytes());
    body.extend_from_slice(&inventory_cutoff.to_le_bytes());
    body.extend_from_slice(&chain_seq.to_le_bytes());
    body.extend_from_slice(&chain_parent);
    body.extend_from_slice(&q_plan_digest);
    body.extend_from_slice(&(candidates.len() as u32).to_le_bytes());
    for candidate in candidates {
        body.extend_from_slice(&candidate.device);
        body.extend_from_slice(&candidate.rank.to_le_bytes());
        body.extend_from_slice(&candidate.manifest_id);
        body.extend_from_slice(&candidate.quarantined_at_ms.to_le_bytes());
        body.extend_from_slice(&candidate.q_plan_digest);
        body.extend_from_slice(&candidate.registry_generation.to_le_bytes());
    }
    let digest = crate::cloud::gateway::manifest_retire_plan_digest(
        ctx.account_id,
        ctx.account_generation,
        key.verifying_key().to_bytes(),
        &body,
    )?;
    body[1..33].copy_from_slice(&digest);
    Ok(build(
        key,
        ctx,
        Operation::ManifestRetire,
        digest,
        body,
        lease_id,
        nonce,
    ))
}

pub fn manifest_rescue(
    key: &SigningKey,
    ctx: &OpContext,
    device: [u8; 16],
    rank: u64,
    manifest_id: [u8; 16],
    nonce: [u8; 24],
) -> Vec<u8> {
    let mut body = Vec::with_capacity(40);
    body.extend_from_slice(&device);
    body.extend_from_slice(&rank.to_le_bytes());
    body.extend_from_slice(&manifest_id);
    build(
        key,
        ctx,
        Operation::ManifestRescue,
        [0; 32],
        body,
        manifest_id,
        nonce,
    )
}

pub fn retention_policy_set(
    key: &SigningKey,
    ctx: &OpContext,
    retention_n: u8,
    nonce: [u8; 24],
) -> Vec<u8> {
    build(
        key,
        ctx,
        Operation::RetentionPolicySet,
        [0; 32],
        vec![retention_n],
        [retention_n; 16],
        nonce,
    )
}

/// One client-attested historical generation for the retention migration.
/// The server validates every object and assigns the dense rank; the module
/// supplies only the authenticated manifest identity and closure membership.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoricalEntry {
    pub manifest_id: [u8; 16],
    pub parent_manifest: [u8; 16],
    pub closure: Vec<[u8; 16]>,
}

/// REGISTER_HISTORICAL (Operation 25): oldest-first migration batch.
pub fn register_historical(
    key: &SigningKey,
    ctx: &OpContext,
    device: [u8; 16],
    entries: &[HistoricalEntry],
    nonce: [u8; 24],
) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&device);
    body.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    for entry in entries {
        body.extend_from_slice(&entry.manifest_id);
        body.extend_from_slice(&entry.parent_manifest);
        body.extend_from_slice(&(entry.closure.len() as u32).to_le_bytes());
        for object_id in &entry.closure {
            body.extend_from_slice(object_id);
        }
    }
    build(
        key,
        ctx,
        Operation::RegisterHistorical,
        [0; 32],
        body,
        [0; 16],
        nonce,
    )
}

/// REGISTRATION_COMPLETE (Operation 26): finish one device's migration.
pub fn registration_complete(
    key: &SigningKey,
    ctx: &OpContext,
    device: [u8; 16],
    nonce: [u8; 24],
) -> Vec<u8> {
    build(
        key,
        ctx,
        Operation::RegistrationComplete,
        [0; 32],
        device.to_vec(),
        [0; 16],
        nonce,
    )
}

/// MIGRATION_EXCLUDE (Operation 27): recovery-authority exclusion of an
/// unreachable device. The module normally uses the registration path; this
/// builder remains available to the recovery ceremony.
pub fn migration_exclude(
    recovery_key: &SigningKey,
    ctx: &OpContext,
    device: [u8; 16],
    nonce: [u8; 24],
) -> Vec<u8> {
    build(
        recovery_key,
        ctx,
        Operation::MigrationExclude,
        [0; 32],
        device.to_vec(),
        [0; 16],
        nonce,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::{record_to_bytes, sign_record, RecordBody};
    use crate::signed_req::{req_from_bytes, Operation};

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn split(wire: &[u8]) -> (crate::signed_req::SignedReq, &[u8]) {
        let request_len = u32::from_le_bytes(wire[..4].try_into().unwrap()) as usize;
        let signed = req_from_bytes(&wire[4..4 + request_len]).unwrap();
        (signed, &wire[4 + request_len..])
    }

    #[test]
    fn receipt_macs_bind_reservation_and_exact_ordered_claim_batch() {
        let key = [0x41; 32];
        let reservation = ReservationToken::sign(&key, [1; 16], 2, [3; 16], 4);
        assert!(reservation.verify(&key));
        let mut forged_reservation = reservation.clone();
        forged_reservation.expires_at += 1;
        assert!(!forged_reservation.verify(&key));

        let claims = vec![PublishClaim {
            object_id: [5; 16],
            object_type: 1,
            wire_len: 6,
            wire_b3: [7; 32],
        }];
        let receipt = ClaimReceipt::sign(
            &key,
            ReceiptDomain::Publish,
            reservation.account_id,
            reservation.account_generation,
            reservation.digest(),
            8,
            publish_claims_digest(&claims),
            reservation.expires_at,
        );
        assert!(receipt.verify(&key));
        let mut changed_claims = claims;
        changed_claims[0].wire_len += 1;
        assert_ne!(receipt.claims_b3, publish_claims_digest(&changed_claims));
        let mut forged_receipt = receipt.clone();
        forged_receipt.batch_seq += 1;
        assert!(!forged_receipt.verify(&key));
        let mut cross_domain = receipt;
        cross_domain.domain = ReceiptDomain::Session;
        assert!(!cross_domain.verify(&key));
    }

    #[test]
    fn legacy_builders_keep_their_signed_operation_and_body_framing() {
        let device = key(1);
        let recovery = key(9);
        let context = OpContext {
            account_id: [0xaa; 16],
            control_head: [0; 32],
            account_generation: 0,
            expiry_do_ms: 120_000,
        };
        let genesis = sign_record(
            [0; 32],
            0,
            &device,
            RecordBody::Genesis {
                account_id: context.account_id,
                keyset_id: [0xbb; 16],
                device_pseudonym: [1; 16],
                recovery_authority_pubkey: recovery.verifying_key().to_bytes(),
                bmk_commitment: [0; 32],
                wrapper_locator: [0xcc; 32],
                ts: 1,
            },
        );
        let genesis_body = record_to_bytes(&genesis);
        let wire = genesis_create(&device, &context, genesis_body.clone(), [1; 24]);
        let (signed, body) = split(&wire);
        assert_eq!(signed.operation, Operation::GenesisCreate);
        assert_eq!(body, genesis_body);

        let reserve = object_reserve(
            &device,
            &context,
            [0x10; 16],
            0,
            [0x77; 32],
            4096,
            &[],
            &[[0x20; 16]],
            [2; 24],
        );
        assert_eq!(split(&reserve).0.operation, Operation::ObjectReserve);
        let head = WireRef {
            object_id: [0x20; 16],
            commit_hash: [0x21; 32],
            key_epoch: 0,
            encoding_id: 1,
        };
        let cas = manifest_head_cas(
            &device, &context, [1; 16], [0x10; 16], 0, None, &head, [3; 24],
        );
        assert_eq!(split(&cas).0.operation, Operation::ManifestHeadCas);
        let set = restore_pin_set(
            &device,
            &context,
            [0x44; 16],
            3_600_000,
            &[[0x20; 16]],
            [4; 24],
        );
        assert_eq!(split(&set).0.operation, Operation::RestorePin);
        let release = restore_pin_release(&device, &context, [0x44; 16], [5; 24]);
        assert_eq!(split(&release).0.operation, Operation::RestorePinRelease);
    }
}
