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
    #[serde(with = "crate::wire_hex")]
    pub object_id: [u8; 16],
    pub object_type: u8,
    pub wire_len: u64,
    #[serde(with = "crate::wire_hex")]
    pub wire_b3: [u8; 32],
}

/// Server-authenticated reservation authority returned by `Reserve`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReservationToken {
    #[serde(with = "crate::wire_hex")]
    pub account_id: [u8; 16],
    pub account_generation: u64,
    #[serde(with = "crate::wire_hex")]
    pub pub_id: [u8; 16],
    pub expires_at: u64,
    #[serde(with = "crate::wire_hex")]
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
    #[serde(with = "crate::wire_hex")]
    pub account_id: [u8; 16],
    pub account_generation: u64,
    #[serde(with = "crate::wire_hex")]
    pub reservation_token_digest: [u8; 32],
    pub batch_seq: u64,
    #[serde(with = "crate::wire_hex")]
    pub claims_b3: [u8; 32],
    pub expires_at: u64,
    #[serde(with = "crate::wire_hex")]
    pub mac: [u8; 32],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimClassification {
    #[serde(with = "crate::wire_hex")]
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
    #[allow(clippy::too_many_arguments)]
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

/// The largest request body the Worker accepts on its signed-operation and
/// publish routes: 16 MiB plus 64 bytes, the same as the largest object PUT.
/// The Worker rejects anything larger with HTTP 413 before reading it, and the
/// module refuses to start a publication whose `HeadCasBegin` body would not
/// fit, so both sides read this one value.
pub const MAX_SIGNED_OP_BYTES: u64 = 16 * 1024 * 1024 + 64;

/// The largest closure whose `HeadCasBegin` body fits under
/// [`MAX_SIGNED_OP_BYTES`]. `HeadCasBegin` carries the whole
/// [`PublicationDeclaration`] in one request, so the closure is bounded by the
/// declaration's encoded size as well as by [`PUBLICATION_OBJECT_CAP`].
///
/// Measured, not computed by hand: the test
/// `head_cas_begin_body_capacity_matches_the_signed_op_cap` in
/// `engram-core/tests/publish_v2.rs` serializes a declaration of exactly this
/// many objects and asserts it fits while one more object does not, so a
/// change to the encoding fails that test instead of silently moving the
/// limit. The measured shape is deliberately pessimistic: 300 entries, one
/// support edge per object plus one more for every hundredth object, and
/// every object's `wire_len` at the largest wire size any object can have.
/// A declaration that is larger than this shape predicts is still caught
/// exactly by the module's pre-upload size check.
pub const PUBLICATION_DECLARATION_OBJECT_CAPACITY: usize = 63_181;

/// The closure size a generation can actually publish: the smaller of the
/// declaration's object cap and the object count whose declaration still fits
/// in one `HeadCasBegin` body. The capture gate and
/// `backup.status.generationClosure` both use this limit (through
/// `reference_budget::GENERATION_CLOSURE_LIMIT`), so a generation the gate
/// admits is one the Worker can accept.
pub const PUBLICATION_EFFECTIVE_OBJECT_LIMIT: usize =
    if PUBLICATION_DECLARATION_OBJECT_CAPACITY < PUBLICATION_OBJECT_CAP {
        PUBLICATION_DECLARATION_OBJECT_CAPACITY
    } else {
        PUBLICATION_OBJECT_CAP
    };

/// Capture metadata for one pseudonymous entry. Membership is declared separately
/// so a page of support edges has a bound independent of an entry's object count.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicationEntry {
    #[serde(with = "crate::wire_hex")]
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
    #[serde(with = "crate::wire_hex")]
    pub entry_pseudonym: [u8; 16],
    #[serde(with = "crate::wire_hex")]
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
        #[serde(with = "crate::wire_hex")]
        pub_id: [u8; 16],
        bytes: u64,
        expires_at: u64,
    },
    ClaimBatch {
        #[serde(with = "crate::wire_hex")]
        pub_id: [u8; 16],
        batch_seq: u64,
        claims: Vec<PublishClaim>,
    },
    HeadCasBegin {
        declaration: PublicationDeclaration,
        #[serde(with = "crate::wire_hex")]
        pub_id: [u8; 16],
        #[serde(with = "crate::wire_hex")]
        device: [u8; 16],
        rank: u64,
        #[serde(with = "crate::wire_hex")]
        manifest_id: [u8; 16],
        #[serde(with = "crate::wire_hex::option")]
        expected_manifest_id: Option<[u8; 16]>,
        #[serde(with = "crate::wire_hex")]
        head_hash: [u8; 32],
    },
    HeadCasPage {
        #[serde(with = "crate::wire_hex")]
        pub_id: [u8; 16],
        cursor: u64,
        records: Vec<PublicationRecord>,
    },
    HeadCasCommit {
        #[serde(with = "crate::wire_hex")]
        pub_id: [u8; 16],
        #[serde(with = "crate::wire_hex")]
        device: [u8; 16],
        rank: u64,
        #[serde(with = "crate::wire_hex")]
        manifest_id: [u8; 16],
        #[serde(with = "crate::wire_hex")]
        head_hash: [u8; 32],
    },
    JournalAppend {
        #[serde(with = "crate::wire_hex")]
        device: [u8; 16],
        seq: u64,
        #[serde(with = "crate::wire_hex")]
        object_id: [u8; 16],
        kind: u8,
        #[serde(with = "crate::wire_hex")]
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
    #[serde(with = "crate::wire_hex")]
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

#[cfg(test)]
mod tests {
    use super::*;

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

    /// Every fixed-size byte field on the publish wire travels as lowercase
    /// hex and decodes back to the same bytes, so a receipt MAC or claim
    /// digest recomputed from the decoded value matches the sender's.
    #[test]
    fn publish_wire_byte_fields_are_lowercase_hex_and_round_trip() {
        let key = [0x41; 32];
        let claim = PublishClaim {
            object_id: [0xa1; 16],
            object_type: 3,
            wire_len: 9,
            wire_b3: [0xb2; 32],
        };
        let json = serde_json::to_value(&claim).unwrap();
        assert_eq!(json["object_id"], "a1".repeat(16));
        assert_eq!(json["wire_b3"], "b2".repeat(32));
        let decoded: PublishClaim = serde_json::from_value(json).unwrap();
        assert_eq!(decoded, claim);
        assert_eq!(
            publish_claims_digest(std::slice::from_ref(&decoded)),
            publish_claims_digest(std::slice::from_ref(&claim))
        );

        let token = ReservationToken::sign(&key, [0xc3; 16], 2, [0xd4; 16], 5);
        let json = serde_json::to_value(&token).unwrap();
        assert_eq!(json["mac"], hex(&token.mac));
        let decoded: ReservationToken = serde_json::from_value(json).unwrap();
        assert!(decoded.verify(&key));
        assert_eq!(decoded.digest(), token.digest());

        let receipt = ClaimReceipt::sign(
            &key,
            ReceiptDomain::Publish,
            [0xc3; 16],
            2,
            token.digest(),
            0,
            publish_claims_digest(std::slice::from_ref(&claim)),
            5,
        );
        let json = serde_json::to_value(&receipt).unwrap();
        assert_eq!(json["claims_b3"], hex(&receipt.claims_b3));
        assert_eq!(json["reservation_token_digest"], hex(&token.digest()));
        let decoded: ClaimReceipt = serde_json::from_value(json).unwrap();
        assert!(decoded.verify(&key));

        let envelope = PublishEnvelope {
            control_head: [0xe5; 32],
            request: PublishRequest::HeadCasBegin {
                declaration: PublicationDeclaration {
                    entries: vec![PublicationEntry {
                        entry_pseudonym: [0xf6; 16],
                        disposition: PublicationDisposition::Captured,
                        object_count: 1,
                    }],
                    closure: vec![claim.clone()],
                    support: vec![PublicationSupport {
                        entry_pseudonym: [0xf6; 16],
                        object_id: claim.object_id,
                    }],
                },
                pub_id: [0x17; 16],
                device: [0x28; 16],
                rank: 1,
                manifest_id: [0x39; 16],
                expected_manifest_id: None,
                head_hash: [0x4a; 32],
            },
        };
        let wire = publish_request(&envelope).unwrap();
        let text = std::str::from_utf8(&wire).unwrap();
        // No byte field is left in the number-array spelling.
        assert!(
            !text
                .as_bytes()
                .windows(2)
                .any(|pair| pair[0] == b'[' && pair[1].is_ascii_digit()),
            "{text}"
        );
        assert!(text.contains(&format!("\"head_hash\":\"{}\"", "4a".repeat(32))));
        assert_eq!(
            serde_json::from_slice::<PublishEnvelope>(&wire).unwrap(),
            envelope
        );
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }
}
