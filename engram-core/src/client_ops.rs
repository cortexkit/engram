//! Client-side builders for the mutating operations: each function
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

/// An object's immutable upload binding, shared by publication planning and v3.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishClaim {
    #[serde(with = "crate::wire_hex")]
    pub object_id: [u8; 16],
    pub object_type: u8,
    pub wire_len: u64,
    #[serde(with = "crate::wire_hex")]
    pub wire_b3: [u8; 32],
}

pub const PUBLICATION_ENTRY_CAP: usize = 4_096;
/// Most objects one generation may reference, counting its manifest. Capture
/// planning, the declaration format, commit admission and the number of claim
/// batches a reservation may hold all take their limit from here.
pub const PUBLICATION_OBJECT_CAP: usize = 131_072;
/// Most objects one claim batch may name.
pub const CLAIM_BATCH_OBJECT_CAP: usize = 4_096;
pub const PUBLICATION_SUPPORT_CAP: usize = 1 << 20;
/// Longest skip or exclusion reason a declaration entry may carry.
pub const PUBLICATION_REASON_CAP: usize = 32 * 1024;

/// The largest request body the Worker accepts on its signed-operation and
/// publish routes: 16 MiB plus 64 bytes, the same as the largest object PUT.
/// The Worker rejects anything larger with HTTP 413 before reading it.
pub const MAX_SIGNED_OP_BYTES: u64 = 16 * 1024 * 1024 + 64;

/// Maximum closure occupancy accepted by capture planning and v3 publication.
pub const PUBLICATION_EFFECTIVE_OBJECT_LIMIT: usize = PUBLICATION_OBJECT_CAP;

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

/// Immutable local publication plan. The v3 client converts it to a GenSet
/// declaration and uploaded-object receipts before sending it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicationDeclaration {
    pub entries: Vec<PublicationEntry>,
    pub closure: Vec<PublishClaim>,
    pub support: Vec<PublicationSupport>,
}

impl PublicationDeclaration {
    pub fn len(&self) -> usize {
        self.entries.len() + self.closure.len() + self.support.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty() && self.closure.is_empty() && self.support.is_empty()
    }

    /// Put every section in canonical order: entries by pseudonym, objects
    /// by id, support edges by (entry, object). The builder sorts only the
    /// closure, and a plan journaled by an older binary may hold any order,
    /// so the client normalises the copy it sends, not only what it builds.
    pub fn normalize(&mut self) {
        self.entries.sort_by_key(|entry| entry.entry_pseudonym);
        self.closure.sort_by_key(|claim| claim.object_id);
        self.support
            .sort_by_key(|edge| (edge.entry_pseudonym, edge.object_id));
    }

    /// Require strictly increasing keys within every section, which is what
    /// the Worker enforces record by record. Strictness also rules out
    /// duplicates.
    pub fn check_canonical_order(&self) -> Result<(), &'static str> {
        if !self
            .entries
            .windows(2)
            .all(|w| w[0].entry_pseudonym < w[1].entry_pseudonym)
            || !self
                .closure
                .windows(2)
                .all(|w| w[0].object_id < w[1].object_id)
            || !self.support.windows(2).all(|w| {
                (w[0].entry_pseudonym, w[0].object_id) < (w[1].entry_pseudonym, w[1].object_id)
            })
        {
            return Err("publication_order_not_canonical");
        }
        Ok(())
    }

    /// Validate the local membership graph before building a v3 declaration.
    /// Duplicate edges cannot inflate multiplicity, and declared counts must
    /// agree with the graph.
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
            if matches!(&entry.disposition, PublicationDisposition::Skipped(reason) | PublicationDisposition::Excluded(reason) if reason.len() > PUBLICATION_REASON_CAP)
            {
                return Err("publication_reason_too_long");
            }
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

/// DEVICE_AUTH: body = aud_suffix_len u8 || ASCII audience suffix ||
/// requested TTL seconds as little-endian u32. The idempotency key is caller
/// chosen because a retry must be distinguishable from a fresh mint.
pub fn device_auth(
    key: &SigningKey,
    ctx: &OpContext,
    aud_suffix: &str,
    requested_ttl_s: u32,
    idempotency_key: [u8; 16],
    nonce: [u8; 24],
) -> Result<Vec<u8>, &'static str> {
    let suffix = aud_suffix.as_bytes();
    if suffix.len() > u8::MAX as usize || !suffix.is_ascii() {
        return Err("invalid_audience_suffix");
    }
    let mut body = Vec::with_capacity(1 + suffix.len() + 4);
    body.push(suffix.len() as u8);
    body.extend_from_slice(suffix);
    body.extend_from_slice(&requested_ttl_s.to_le_bytes());
    Ok(build(
        key,
        ctx,
        Operation::DeviceAuth,
        [0; 32],
        body,
        idempotency_key,
        nonce,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_auth_invalid_input_returns_error() {
        let context = OpContext {
            account_id: [0; 16],
            control_head: [0; 32],
            account_generation: 0,
            expiry_do_ms: 1,
        };
        for suffix in ["x".repeat(256), "é".into()] {
            assert!(device_auth(
                &SigningKey::from_bytes(&[1; 32]),
                &context,
                &suffix,
                900,
                [0; 16],
                [0; 24]
            )
            .is_err());
        }
    }

    #[test]
    fn publish_claim_wire_byte_fields_are_lowercase_hex_and_round_trip() {
        let claim = PublishClaim {
            object_id: [0xab; 16],
            object_type: 0,
            wire_len: 100,
            wire_b3: [0xcd; 32],
        };
        let json = serde_json::to_value(&claim).unwrap();
        assert_eq!(json["object_id"], "ab".repeat(16));
        assert_eq!(json["wire_b3"], "cd".repeat(32));
        assert_eq!(serde_json::from_value::<PublishClaim>(json).unwrap(), claim);
    }
}
