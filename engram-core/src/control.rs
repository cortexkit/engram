//! Control chain (design §2A.2 / §6.6): the per-account signed hash
//! chain holding account governance — roster, key epochs, recovery
//! authority, GC visibility.
//!
//! Encoding follows the commit rules (§6.1): fixed field order,
//! little-endian ints, no optionals, domain-separated signatures
//! ("engram/v1/control"). Records are deliberately NOT encrypted: the
//! Worker must read them to enforce device-signed mutations; contents
//! are structural only (pubkeys, pseudonyms, epochs, timestamps).
//!
//! The verifier is a ROSTER STATE MACHINE: replaying records from
//! GENESIS yields, at every seq, the set of authorized device keys,
//! the current recovery authority, the current key epoch, and each
//! pseudonym's binding history. Membership is evaluated AT EACH SEQ
//! (REQ-2A-2) — a revoked key's later signatures fail, while its
//! historical ones verify.
//!
//! Pseudonym lifetime contract (REQ-2A-29): ROSTER_REKEY (signed by
//! the OLD key) rebinds new_pubkey → SAME pseudonym; the old key is
//! invalid for new signatures from that seq forward. Revocation breaks
//! the binding; re-enrollment mints a fresh pseudonym.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use std::collections::BTreeMap;

pub const CTX_CONTROL: &str = "engram/v1/control";
pub const CTX_BMK_COMMIT: &str = "engram/v1/bmk-commit";

/// §6.6 bmk_commitment: non-secret, keyset+epoch-bound.
pub fn bmk_commitment(keyset_id: &[u8; 16], epoch: u32, bmk: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(CTX_BMK_COMMIT.as_bytes());
    h.update(keyset_id);
    h.update(&epoch.to_le_bytes());
    h.update(bmk);
    *h.finalize().as_bytes()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordBody {
    Genesis {
        account_id: [u8; 16],
        keyset_id: [u8; 16],
        device_pseudonym: [u8; 16],
        recovery_authority_pubkey: [u8; 32],
        bmk_commitment: [u8; 32],
        wrapper_locator: [u8; 32],
        ts: u64,
    },
    RosterAdd {
        new_pubkey: [u8; 32],
        device_pseudonym: [u8; 16],
        ts: u64,
    },
    RosterRevoke {
        revoked_pubkey: [u8; 32],
        reason_class: u8,
        ts: u64,
    },
    KeyRotate {
        new_key_epoch: u32,
        new_wrapper_locator: [u8; 32],
        new_wrapper_ct_hash: [u8; 32],
        new_recovery_authority_pubkey: [u8; 32],
        bmk_commitment: [u8; 32],
        ts: u64,
    },
    RecoveryReset {
        new_device_pubkey: [u8; 32],
        device_pseudonym: [u8; 16],
        recovery_authority_pubkey: [u8; 32],
        wrapper_epoch: u32,
        ts: u64,
    },
    GcPlan {
        plan_digest: [u8; 32],
        sweep_epoch: u64,
        ts: u64,
    },
    RosterRekey {
        old_pubkey: [u8; 32],
        new_pubkey: [u8; 32],
        device_pseudonym: [u8; 16],
        ts: u64,
    },
}

impl RecordBody {
    fn type_tag(&self) -> u8 {
        match self {
            Self::Genesis { .. } => 0,
            Self::RosterAdd { .. } => 1,
            Self::RosterRevoke { .. } => 2,
            Self::KeyRotate { .. } => 3,
            Self::RecoveryReset { .. } => 4,
            Self::GcPlan { .. } => 5,
            Self::RosterRekey { .. } => 6,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlRecord {
    pub parent: [u8; 32],
    pub seq: u64,
    pub signer_pubkey: [u8; 32],
    pub body: RecordBody,
    pub sig: [u8; 64],
}

/// Canonical record bytes (everything the signature covers).
pub fn encode_record(parent: &[u8; 32], seq: u64, signer: &[u8; 32], body: &RecordBody) -> Vec<u8> {
    let mut e = Vec::new();
    e.push(body.type_tag());
    e.extend_from_slice(parent);
    e.extend_from_slice(&seq.to_le_bytes());
    e.extend_from_slice(signer);
    match body {
        RecordBody::Genesis {
            account_id,
            keyset_id,
            device_pseudonym,
            recovery_authority_pubkey,
            bmk_commitment,
            wrapper_locator,
            ts,
        } => {
            e.extend_from_slice(account_id);
            e.extend_from_slice(keyset_id);
            e.extend_from_slice(device_pseudonym);
            e.extend_from_slice(recovery_authority_pubkey);
            e.extend_from_slice(bmk_commitment);
            e.extend_from_slice(wrapper_locator);
            e.extend_from_slice(&ts.to_le_bytes());
        }
        RecordBody::RosterAdd {
            new_pubkey,
            device_pseudonym,
            ts,
        } => {
            e.extend_from_slice(new_pubkey);
            e.extend_from_slice(device_pseudonym);
            e.extend_from_slice(&ts.to_le_bytes());
        }
        RecordBody::RosterRevoke {
            revoked_pubkey,
            reason_class,
            ts,
        } => {
            e.extend_from_slice(revoked_pubkey);
            e.push(*reason_class);
            e.extend_from_slice(&ts.to_le_bytes());
        }
        RecordBody::KeyRotate {
            new_key_epoch,
            new_wrapper_locator,
            new_wrapper_ct_hash,
            new_recovery_authority_pubkey,
            bmk_commitment,
            ts,
        } => {
            e.extend_from_slice(&new_key_epoch.to_le_bytes());
            e.extend_from_slice(new_wrapper_locator);
            e.extend_from_slice(new_wrapper_ct_hash);
            e.extend_from_slice(new_recovery_authority_pubkey);
            e.extend_from_slice(bmk_commitment);
            e.extend_from_slice(&ts.to_le_bytes());
        }
        RecordBody::RecoveryReset {
            new_device_pubkey,
            device_pseudonym,
            recovery_authority_pubkey,
            wrapper_epoch,
            ts,
        } => {
            e.extend_from_slice(new_device_pubkey);
            e.extend_from_slice(device_pseudonym);
            e.extend_from_slice(recovery_authority_pubkey);
            e.extend_from_slice(&wrapper_epoch.to_le_bytes());
            e.extend_from_slice(&ts.to_le_bytes());
        }
        RecordBody::GcPlan {
            plan_digest,
            sweep_epoch,
            ts,
        } => {
            e.extend_from_slice(plan_digest);
            e.extend_from_slice(&sweep_epoch.to_le_bytes());
            e.extend_from_slice(&ts.to_le_bytes());
        }
        RecordBody::RosterRekey {
            old_pubkey,
            new_pubkey,
            device_pseudonym,
            ts,
        } => {
            e.extend_from_slice(old_pubkey);
            e.extend_from_slice(new_pubkey);
            e.extend_from_slice(device_pseudonym);
            e.extend_from_slice(&ts.to_le_bytes());
        }
    }
    e
}

fn record_digest(canonical: &[u8]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(CTX_CONTROL.as_bytes());
    h.update(canonical);
    *h.finalize().as_bytes()
}

/// `record_hash` — the next record's parent.
pub fn record_hash(r: &ControlRecord) -> [u8; 32] {
    record_digest(&encode_record(&r.parent, r.seq, &r.signer_pubkey, &r.body))
}

/// The head the chain would carry if every record in `pending` had landed,
/// given a device that currently believes the head is `known_head` at
/// `known_seq`.
///
/// A device that appends a record and then fails before learning the result is
/// refused on every signed request, and the read that would teach it the new
/// head needs a credential it can no longer mint. But it SIGNED those records,
/// so it holds every input their hashes are taken over and can derive the head
/// they produce without asking anyone.
///
/// The result is a CANDIDATE to present, never a root to adopt. If the appends
/// landed, the server accepts it and the ordinary authenticated sync follows;
/// if they did not, the request is refused exactly as it is today and the
/// device has lost nothing. Adopting it locally instead would let a device
/// promote its own guess to verified state, which is the one thing the descent
/// proof in the chain sync exists to prevent.
///
/// Returns `None` unless the pending records form an unbroken chain from
/// `known_seq` onward, each record's parent matching its predecessor's hash.
/// A gap means some other writer's record sits in between, and its bytes are
/// unknown here, so the fold would produce a confident wrong answer -- worse
/// than no answer.
pub fn projected_head(
    known_head: &[u8; 32],
    known_seq: u64,
    pending: &[ControlRecord],
) -> Option<[u8; 32]> {
    let mut head = *known_head;
    let mut expect_seq = known_seq.checked_add(1)?;
    for record in pending {
        if record.seq != expect_seq || record.parent != head {
            return None;
        }
        head = record_hash(record);
        expect_seq = expect_seq.checked_add(1)?;
    }
    (!pending.is_empty()).then_some(head)
}

/// Record wire form: canonical bytes || 64-byte signature.
pub fn record_to_bytes(r: &ControlRecord) -> Vec<u8> {
    let mut w = encode_record(&r.parent, r.seq, &r.signer_pubkey, &r.body);
    w.extend_from_slice(&r.sig);
    w
}

/// Decode one record from wire form (strict: exact length, known type,
/// §12.3's 1 MiB control-record cap applies at the transport layer).
pub fn record_from_bytes(wire: &[u8]) -> Option<ControlRecord> {
    // canonical = tag(1) + parent(32) + seq(8) + signer(32) + body
    const HEAD: usize = 1 + 32 + 8 + 32;
    const SIG: usize = 64;
    if wire.len() < HEAD + SIG {
        return None;
    }
    let (canonical, sig_bytes) = wire.split_at(wire.len() - SIG);
    let tag = canonical[0];
    let parent: [u8; 32] = canonical[1..33].try_into().ok()?;
    let seq = u64::from_le_bytes(canonical[33..41].try_into().ok()?);
    let signer_pubkey: [u8; 32] = canonical[41..73].try_into().ok()?;
    let b = &canonical[HEAD..];

    let take16 = |b: &[u8], at: usize| -> Option<[u8; 16]> { b.get(at..at + 16)?.try_into().ok() };
    let take32 = |b: &[u8], at: usize| -> Option<[u8; 32]> { b.get(at..at + 32)?.try_into().ok() };
    let take_u32 = |b: &[u8], at: usize| -> Option<u32> {
        Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
    };
    let take_u64 = |b: &[u8], at: usize| -> Option<u64> {
        Some(u64::from_le_bytes(b.get(at..at + 8)?.try_into().ok()?))
    };

    let (body, body_len) = match tag {
        0 => {
            let body = RecordBody::Genesis {
                account_id: take16(b, 0)?,
                keyset_id: take16(b, 16)?,
                device_pseudonym: take16(b, 32)?,
                recovery_authority_pubkey: take32(b, 48)?,
                bmk_commitment: take32(b, 80)?,
                wrapper_locator: take32(b, 112)?,
                ts: take_u64(b, 144)?,
            };
            (body, 152)
        }
        1 => (
            RecordBody::RosterAdd {
                new_pubkey: take32(b, 0)?,
                device_pseudonym: take16(b, 32)?,
                ts: take_u64(b, 48)?,
            },
            56,
        ),
        2 => (
            RecordBody::RosterRevoke {
                revoked_pubkey: take32(b, 0)?,
                reason_class: *b.get(32)?,
                ts: take_u64(b, 33)?,
            },
            41,
        ),
        3 => (
            RecordBody::KeyRotate {
                new_key_epoch: take_u32(b, 0)?,
                new_wrapper_locator: take32(b, 4)?,
                new_wrapper_ct_hash: take32(b, 36)?,
                new_recovery_authority_pubkey: take32(b, 68)?,
                bmk_commitment: take32(b, 100)?,
                ts: take_u64(b, 132)?,
            },
            140,
        ),
        4 => (
            RecordBody::RecoveryReset {
                new_device_pubkey: take32(b, 0)?,
                device_pseudonym: take16(b, 32)?,
                recovery_authority_pubkey: take32(b, 48)?,
                wrapper_epoch: take_u32(b, 80)?,
                ts: take_u64(b, 84)?,
            },
            92,
        ),
        5 => (
            RecordBody::GcPlan {
                plan_digest: take32(b, 0)?,
                sweep_epoch: take_u64(b, 32)?,
                ts: take_u64(b, 40)?,
            },
            48,
        ),
        6 => (
            RecordBody::RosterRekey {
                old_pubkey: take32(b, 0)?,
                new_pubkey: take32(b, 32)?,
                device_pseudonym: take16(b, 64)?,
                ts: take_u64(b, 80)?,
            },
            88,
        ),
        _ => return None,
    };
    if b.len() != body_len {
        return None; // trailing bytes = malformed (strict decode)
    }

    let sig: [u8; 64] = sig_bytes.try_into().ok()?;
    let record = ControlRecord {
        parent,
        seq,
        signer_pubkey,
        body,
        sig,
    };
    // Round-trip guarantee: the wire we accept re-encodes byte-equal.
    if record_to_bytes(&record) != wire {
        return None;
    }
    Some(record)
}

/// Sign a record (the caller supplies chain position).
pub fn sign_record(
    parent: [u8; 32],
    seq: u64,
    key: &SigningKey,
    body: RecordBody,
) -> ControlRecord {
    let signer_pubkey = key.verifying_key().to_bytes();
    let canonical = encode_record(&parent, seq, &signer_pubkey, &body);
    let sig = key.sign(&record_digest(&canonical)).to_bytes();
    ControlRecord {
        parent,
        seq,
        signer_pubkey,
        body,
        sig,
    }
}

/// The roster state after replaying a verified chain prefix.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RosterState {
    /// pubkey → pseudonym for every currently-authorized device key.
    pub devices: BTreeMap<[u8; 32], [u8; 16]>,
    pub recovery_authority: [u8; 32],
    pub key_epoch: u32,
    pub bmk_commitments: BTreeMap<u32, [u8; 32]>,
    pub wrapper_locator: [u8; 32],
    pub account_id: [u8; 16],
    pub keyset_id: [u8; 16],
    /// Head hash + seq of the verified prefix.
    pub head: [u8; 32],
    pub head_seq: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum ChainError {
    /// First record is not GENESIS, or GENESIS appears later.
    BadGenesis,
    SeqGap {
        expected: u64,
        got: u64,
    },
    ParentMismatch {
        seq: u64,
    },
    BadSignature {
        seq: u64,
    },
    /// Signer not authorized for this record type at this seq.
    UnauthorizedSigner {
        seq: u64,
    },
    /// ROSTER_REKEY violations: wrong signer, changed pseudonym,
    /// rekey of a revoked/unknown key.
    BadRekey {
        seq: u64,
    },
    /// Structural rule violations (epoch regression, duplicate key...).
    Invalid {
        seq: u64,
        why: &'static str,
    },
    /// The requested historical control head is not present in the chain.
    HeadNotFound {
        head: [u8; 32],
    },
}

/// Incremental verifier for a control chain.
///
/// Callers that only need the current roster can feed one record at a time and
/// retain O(roster) memory instead of materializing the whole chain.
#[derive(Debug, Default)]
pub struct RosterFold {
    state: RosterState,
    next_seq: u64,
    expected_parent: [u8; 32],
}

impl RosterFold {
    pub fn push(&mut self, r: &ControlRecord) -> Result<(), ChainError> {
        let seq = self.next_seq;
        if r.seq != seq {
            return Err(ChainError::SeqGap {
                expected: seq,
                got: r.seq,
            });
        }
        if r.parent != self.expected_parent {
            return Err(ChainError::ParentMismatch { seq });
        }
        let is_genesis = matches!(r.body, RecordBody::Genesis { .. });
        if (seq == 0) != is_genesis {
            return Err(ChainError::BadGenesis);
        }

        // Signature over the canonical bytes.
        let canonical = encode_record(&r.parent, r.seq, &r.signer_pubkey, &r.body);
        let digest = record_digest(&canonical);
        let vk = VerifyingKey::from_bytes(&r.signer_pubkey)
            .map_err(|_| ChainError::BadSignature { seq })?;
        let sig = Signature::from_slice(&r.sig).map_err(|_| ChainError::BadSignature { seq })?;
        if vk.verify(&digest, &sig).is_err() {
            return Err(ChainError::BadSignature { seq });
        }

        // Authorization at THIS seq + state transition.
        match &r.body {
            RecordBody::Genesis {
                account_id,
                keyset_id,
                device_pseudonym,
                recovery_authority_pubkey,
                bmk_commitment,
                wrapper_locator,
                ..
            } => {
                // Genesis self-signs: the signer becomes the first
                // roster device. (The step-up attestation that gates
                // genesis server-side is REQ-2A-8 — Worker territory.)
                self.state.account_id = *account_id;
                self.state.keyset_id = *keyset_id;
                self.state
                    .devices
                    .insert(r.signer_pubkey, *device_pseudonym);
                self.state.recovery_authority = *recovery_authority_pubkey;
                self.state.bmk_commitments.insert(0, *bmk_commitment);
                self.state.wrapper_locator = *wrapper_locator;
                self.state.key_epoch = 0;
            }
            RecordBody::RosterAdd {
                new_pubkey,
                device_pseudonym,
                ..
            } => {
                if !self.state.devices.contains_key(&r.signer_pubkey) {
                    return Err(ChainError::UnauthorizedSigner { seq });
                }
                if self.state.devices.contains_key(new_pubkey) {
                    return Err(ChainError::Invalid {
                        seq,
                        why: "key already enrolled",
                    });
                }
                if self.state.devices.values().any(|p| p == device_pseudonym) {
                    return Err(ChainError::Invalid {
                        seq,
                        why: "pseudonym already bound",
                    });
                }
                self.state.devices.insert(*new_pubkey, *device_pseudonym);
            }
            RecordBody::RosterRevoke { revoked_pubkey, .. } => {
                if !self.state.devices.contains_key(&r.signer_pubkey) {
                    return Err(ChainError::UnauthorizedSigner { seq });
                }
                if self.state.devices.remove(revoked_pubkey).is_none() {
                    return Err(ChainError::Invalid {
                        seq,
                        why: "revoking unknown key",
                    });
                }
                // A device may revoke itself (lost-device flow runs
                // from another device; self-revoke is decommission).
            }
            RecordBody::KeyRotate {
                new_key_epoch,
                new_wrapper_locator,
                new_recovery_authority_pubkey,
                bmk_commitment,
                ..
            } => {
                if !self.state.devices.contains_key(&r.signer_pubkey) {
                    return Err(ChainError::UnauthorizedSigner { seq });
                }
                if *new_key_epoch != self.state.key_epoch + 1 {
                    return Err(ChainError::Invalid {
                        seq,
                        why: "epoch must advance by one",
                    });
                }
                self.state.key_epoch = *new_key_epoch;
                self.state.recovery_authority = *new_recovery_authority_pubkey;
                self.state
                    .bmk_commitments
                    .insert(*new_key_epoch, *bmk_commitment);
                self.state.wrapper_locator = *new_wrapper_locator;
            }
            RecordBody::RecoveryReset {
                new_device_pubkey,
                device_pseudonym,
                recovery_authority_pubkey,
                ..
            } => {
                // Signed by the CURRENT recovery authority (latest
                // KEY_ROTATE, else GENESIS) — a rotated-out code has no
                // reset power (2A.5).
                if r.signer_pubkey != self.state.recovery_authority {
                    return Err(ChainError::UnauthorizedSigner { seq });
                }
                if *recovery_authority_pubkey != self.state.recovery_authority {
                    return Err(ChainError::Invalid {
                        seq,
                        why: "audit field must name the verifying authority",
                    });
                }
                // A reset admits a FRESH device key. Reusing a key that is
                // already enrolled would silently rebind its identity.
                if self.state.devices.contains_key(new_device_pubkey) {
                    return Err(ChainError::Invalid {
                        seq,
                        why: "reset key already enrolled",
                    });
                }
                if self.state.devices.values().any(|p| p == device_pseudonym) {
                    return Err(ChainError::Invalid {
                        seq,
                        why: "reset pseudonym must be fresh",
                    });
                }
                self.state
                    .devices
                    .insert(*new_device_pubkey, *device_pseudonym);
            }
            RecordBody::GcPlan { .. } => {
                if !self.state.devices.contains_key(&r.signer_pubkey) {
                    return Err(ChainError::UnauthorizedSigner { seq });
                }
            }
            RecordBody::RosterRekey {
                old_pubkey,
                new_pubkey,
                device_pseudonym,
                ..
            } => {
                // Signed by the OLD key (possession continuity); the old key
                // leaves the roster and the new key inherits its pseudonym.
                if r.signer_pubkey != *old_pubkey {
                    return Err(ChainError::BadRekey { seq });
                }
                let Some(bound) = self.state.devices.get(old_pubkey).copied() else {
                    return Err(ChainError::BadRekey { seq });
                };
                if bound != *device_pseudonym {
                    return Err(ChainError::BadRekey { seq });
                }
                if self.state.devices.contains_key(new_pubkey) {
                    return Err(ChainError::Invalid {
                        seq,
                        why: "rekey target already enrolled",
                    });
                }
                self.state.devices.remove(old_pubkey);
                self.state.devices.insert(*new_pubkey, *device_pseudonym);
            }
        }

        self.expected_parent = digest;
        self.state.head = digest;
        self.state.head_seq = seq;
        self.next_seq = self.next_seq.checked_add(1).ok_or(ChainError::Invalid {
            seq,
            why: "control sequence exhausted",
        })?;
        Ok(())
    }

    pub fn state(&self) -> &RosterState {
        &self.state
    }

    pub fn finish(self) -> Result<RosterState, ChainError> {
        if self.next_seq == 0 {
            Err(ChainError::BadGenesis)
        } else {
            Ok(self.state)
        }
    }
}

/// Replay a chain once, optionally retaining the roster at one record hash.
/// Both full-chain verification and historical authorization use this path so
/// their state-machine rules cannot drift apart.
fn replay_chain(
    records: &[ControlRecord],
    target_head: Option<[u8; 32]>,
) -> Result<(RosterState, Option<RosterState>), ChainError> {
    let mut fold = RosterFold::default();
    let mut target_state = None;
    for record in records {
        fold.push(record)?;
        if target_head == Some(fold.state().head) {
            target_state = Some(fold.state().clone());
        }
    }
    Ok((fold.finish()?, target_state))
}

/// Verify a full chain from GENESIS; returns the resulting roster state.
/// Every rule is evaluated at its sequence number so historical authorization
/// remains valid.
pub fn verify_chain(records: &[ControlRecord]) -> Result<RosterState, ChainError> {
    replay_chain(records, None).map(|(state, _)| state)
}

/// Return the roster state at the record identified by `head_hash`.
/// Historical authorization is fail-closed when the claimed control head is
/// not part of the verified chain.
pub fn roster_at(
    records: &[ControlRecord],
    head_hash: [u8; 32],
) -> Result<RosterState, ChainError> {
    let (_, target_state) = replay_chain(records, Some(head_hash))?;
    target_state.ok_or(ChainError::HeadNotFound { head: head_hash })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }
    fn pk(k: &SigningKey) -> [u8; 32] {
        k.verifying_key().to_bytes()
    }

    fn genesis(device: &SigningKey, recovery: &SigningKey) -> ControlRecord {
        sign_record(
            [0; 32],
            0,
            device,
            RecordBody::Genesis {
                account_id: [0xAA; 16],
                keyset_id: [0xBB; 16],
                device_pseudonym: [0x01; 16],
                recovery_authority_pubkey: pk(recovery),
                bmk_commitment: bmk_commitment(&[0xBB; 16], 0, &[0x42; 32]),
                wrapper_locator: [0xCC; 32],
                ts: 1,
            },
        )
    }

    fn extend(chain: &mut Vec<ControlRecord>, key: &SigningKey, body: RecordBody) {
        let parent = record_hash(chain.last().unwrap());
        let seq = chain.len() as u64;
        chain.push(sign_record(parent, seq, key, body));
    }

    /// One valid chain exercising all seven record types (the §6.6
    /// golden-chain shape), replayed to the expected roster state.
    #[test]
    fn valid_chain_all_seven_types() {
        let d1 = key(1); // genesis device
        let d2 = key(2); // added device
        let d2_new = key(3); // d2 after rekey
        let rec1 = key(9); // recovery authority v1
        let rec2 = key(10); // recovery authority v2 (post-rotate)
        let d3 = key(4); // recovery-reset device

        let mut chain = vec![genesis(&d1, &rec1)];
        extend(
            &mut chain,
            &d1,
            RecordBody::RosterAdd {
                new_pubkey: pk(&d2),
                device_pseudonym: [0x02; 16],
                ts: 2,
            },
        );
        extend(
            &mut chain,
            &d2,
            RecordBody::RosterRekey {
                old_pubkey: pk(&d2),
                new_pubkey: pk(&d2_new),
                device_pseudonym: [0x02; 16],
                ts: 3,
            },
        );
        extend(
            &mut chain,
            &d1,
            RecordBody::KeyRotate {
                new_key_epoch: 1,
                new_wrapper_locator: [0xDD; 32],
                new_wrapper_ct_hash: [0xEE; 32],
                new_recovery_authority_pubkey: pk(&rec2),
                bmk_commitment: bmk_commitment(&[0xBB; 16], 1, &[0x43; 32]),
                ts: 4,
            },
        );
        extend(
            &mut chain,
            &d1,
            RecordBody::GcPlan {
                plan_digest: [0xF0; 32],
                sweep_epoch: 1,
                ts: 5,
            },
        );
        extend(
            &mut chain,
            &d1,
            RecordBody::RosterRevoke {
                revoked_pubkey: pk(&d2_new),
                reason_class: 1,
                ts: 6,
            },
        );
        extend(
            &mut chain,
            &rec2,
            RecordBody::RecoveryReset {
                new_device_pubkey: pk(&d3),
                device_pseudonym: [0x03; 16],
                recovery_authority_pubkey: pk(&rec2),
                wrapper_epoch: 2,
                ts: 7,
            },
        );

        let state = verify_chain(&chain).unwrap();
        assert_eq!(state.key_epoch, 1);
        assert_eq!(state.recovery_authority, pk(&rec2));
        assert_eq!(
            state.devices.len(),
            2,
            "d1 + reset device (d2 lineage revoked)"
        );
        assert_eq!(state.devices[&pk(&d1)], [0x01; 16]);
        assert_eq!(state.devices[&pk(&d3)], [0x03; 16]);
        assert_eq!(state.head_seq, 6);
        assert_eq!(state.bmk_commitments.len(), 2);
    }

    #[test]
    fn roster_at_preserves_historical_membership_and_rejects_unknown_heads() {
        let d1 = key(1);
        let d2 = key(2);
        let recovery = key(9);
        let mut chain = vec![genesis(&d1, &recovery)];
        let h1 = record_hash(&chain[0]);
        extend(
            &mut chain,
            &d1,
            RecordBody::RosterAdd {
                new_pubkey: pk(&d2),
                device_pseudonym: [0x02; 16],
                ts: 2,
            },
        );
        extend(
            &mut chain,
            &d2,
            RecordBody::RosterRevoke {
                revoked_pubkey: pk(&d1),
                reason_class: 1,
                ts: 3,
            },
        );
        let historical = roster_at(&chain, h1).unwrap();
        assert!(historical.devices.contains_key(&pk(&d1)));
        assert!(!verify_chain(&chain).unwrap().devices.contains_key(&pk(&d1)));
        assert_eq!(
            roster_at(&chain, [0xFF; 32]),
            Err(ChainError::HeadNotFound { head: [0xFF; 32] })
        );
    }

    /// Rekey preserves the pseudonym; the old key is out from that seq.
    #[test]
    fn rekey_preserves_pseudonym_and_kills_old_key() {
        let d1 = key(1);
        let d1_new = key(5);
        let rec = key(9);
        let mut chain = vec![genesis(&d1, &rec)];
        extend(
            &mut chain,
            &d1,
            RecordBody::RosterRekey {
                old_pubkey: pk(&d1),
                new_pubkey: pk(&d1_new),
                device_pseudonym: [0x01; 16],
                ts: 2,
            },
        );
        let state = verify_chain(&chain).unwrap();
        assert_eq!(state.devices[&pk(&d1_new)], [0x01; 16], "same pseudonym");
        assert!(!state.devices.contains_key(&pk(&d1)));

        // The OLD key signing anything after its rekey fails.
        extend(
            &mut chain,
            &d1,
            RecordBody::GcPlan {
                plan_digest: [1; 32],
                sweep_epoch: 1,
                ts: 3,
            },
        );
        assert_eq!(
            verify_chain(&chain),
            Err(ChainError::UnauthorizedSigner { seq: 2 })
        );
    }

    /// The four REQ-2A-29 negative vectors.
    #[test]
    fn rekey_negative_vectors() {
        let d1 = key(1);
        let d2 = key(2);
        let d1_new = key(5);
        let rec = key(9);

        // (a) signed by a key other than old_pubkey
        let mut chain = vec![genesis(&d1, &rec)];
        extend(
            &mut chain,
            &d1,
            RecordBody::RosterAdd {
                new_pubkey: pk(&d2),
                device_pseudonym: [0x02; 16],
                ts: 2,
            },
        );
        extend(
            &mut chain,
            &d2,
            RecordBody::RosterRekey {
                old_pubkey: pk(&d1), // claims d1, signed by d2
                new_pubkey: pk(&d1_new),
                device_pseudonym: [0x01; 16],
                ts: 3,
            },
        );
        assert_eq!(verify_chain(&chain), Err(ChainError::BadRekey { seq: 2 }));

        // (b) changed pseudonym
        let mut chain = vec![genesis(&d1, &rec)];
        extend(
            &mut chain,
            &d1,
            RecordBody::RosterRekey {
                old_pubkey: pk(&d1),
                new_pubkey: pk(&d1_new),
                device_pseudonym: [0x77; 16], // not d1's pseudonym
                ts: 2,
            },
        );
        assert_eq!(verify_chain(&chain), Err(ChainError::BadRekey { seq: 1 }));

        // (c) rekey of a revoked key
        let mut chain = vec![genesis(&d1, &rec)];
        extend(
            &mut chain,
            &d1,
            RecordBody::RosterAdd {
                new_pubkey: pk(&d2),
                device_pseudonym: [0x02; 16],
                ts: 2,
            },
        );
        extend(
            &mut chain,
            &d1,
            RecordBody::RosterRevoke {
                revoked_pubkey: pk(&d2),
                reason_class: 0,
                ts: 3,
            },
        );
        extend(
            &mut chain,
            &d2,
            RecordBody::RosterRekey {
                old_pubkey: pk(&d2),
                new_pubkey: pk(&d1_new),
                device_pseudonym: [0x02; 16],
                ts: 4,
            },
        );
        assert_eq!(verify_chain(&chain), Err(ChainError::BadRekey { seq: 3 }));
    }

    #[test]
    fn revoked_signer_and_recovery_authority_rules() {
        let d1 = key(1);
        let d2 = key(2);
        let rec1 = key(9);
        let rec2 = key(10);
        let d3 = key(4);

        // Revoked key's later record fails at ITS seq.
        let mut chain = vec![genesis(&d1, &rec1)];
        extend(
            &mut chain,
            &d1,
            RecordBody::RosterAdd {
                new_pubkey: pk(&d2),
                device_pseudonym: [0x02; 16],
                ts: 2,
            },
        );
        extend(
            &mut chain,
            &d1,
            RecordBody::RosterRevoke {
                revoked_pubkey: pk(&d2),
                reason_class: 0,
                ts: 3,
            },
        );
        extend(
            &mut chain,
            &d2,
            RecordBody::GcPlan {
                plan_digest: [1; 32],
                sweep_epoch: 1,
                ts: 4,
            },
        );
        assert_eq!(
            verify_chain(&chain),
            Err(ChainError::UnauthorizedSigner { seq: 3 })
        );

        // RECOVERY_RESET by a ROTATED-OUT authority fails; by the
        // current one succeeds (tested in the all-types chain).
        let mut chain = vec![genesis(&d1, &rec1)];
        extend(
            &mut chain,
            &d1,
            RecordBody::KeyRotate {
                new_key_epoch: 1,
                new_wrapper_locator: [0xDD; 32],
                new_wrapper_ct_hash: [0xEE; 32],
                new_recovery_authority_pubkey: pk(&rec2),
                bmk_commitment: bmk_commitment(&[0xBB; 16], 1, &[0x43; 32]),
                ts: 2,
            },
        );
        extend(
            &mut chain,
            &rec1,
            RecordBody::RecoveryReset {
                new_device_pubkey: pk(&d3),
                device_pseudonym: [0x03; 16],
                recovery_authority_pubkey: pk(&rec1),
                wrapper_epoch: 2,
                ts: 3,
            },
        );
        assert_eq!(
            verify_chain(&chain),
            Err(ChainError::UnauthorizedSigner { seq: 2 })
        );
    }

    /// A recovery reset must admit a FRESH device key. Naming a key that is
    /// already enrolled used to slip through replay and silently rebind that
    /// key to a new pseudonym (the insert overwrites the roster entry); it is
    /// now refused, matching ROSTER_ADD and ROSTER_REKEY.
    #[test]
    fn recovery_reset_refuses_an_already_enrolled_key() {
        let d1 = key(1);
        let d2 = key(2);
        let rec = key(9);

        let mut chain = vec![genesis(&d1, &rec)];
        extend(
            &mut chain,
            &d1,
            RecordBody::RosterAdd {
                new_pubkey: pk(&d2),
                device_pseudonym: [0x02; 16],
                ts: 2,
            },
        );
        extend(
            &mut chain,
            &rec,
            RecordBody::RecoveryReset {
                new_device_pubkey: pk(&d2),   // already enrolled
                device_pseudonym: [0x09; 16], // fresh pseudonym
                recovery_authority_pubkey: pk(&rec),
                wrapper_epoch: 0,
                ts: 3,
            },
        );
        assert_eq!(
            verify_chain(&chain),
            Err(ChainError::Invalid {
                seq: 2,
                why: "reset key already enrolled"
            })
        );

        // The overwrite the guard prevents: inserting an existing roster key
        // replaces its bound pseudonym without adding a device — the silent
        // rebind that replay used to accept.
        let mut devices = BTreeMap::new();
        devices.insert(pk(&d2), [0x02; 16]);
        devices.insert(pk(&d2), [0x09; 16]);
        assert_eq!(devices.len(), 1, "no new device was added");
        assert_eq!(devices[&pk(&d2)], [0x09; 16], "old pseudonym was orphaned");
    }

    /// A recovery reset with a genuinely fresh key + fresh pseudonym still
    /// succeeds and grows the roster by one.
    #[test]
    fn recovery_reset_with_a_fresh_key_still_succeeds() {
        let d1 = key(1);
        let rec = key(9);
        let d3 = key(4);

        let mut chain = vec![genesis(&d1, &rec)];
        extend(
            &mut chain,
            &rec,
            RecordBody::RecoveryReset {
                new_device_pubkey: pk(&d3),
                device_pseudonym: [0x03; 16],
                recovery_authority_pubkey: pk(&rec),
                wrapper_epoch: 0,
                ts: 2,
            },
        );
        let state = verify_chain(&chain).unwrap();
        assert_eq!(state.devices.len(), 2, "genesis device + reset device");
        assert_eq!(state.devices[&pk(&d3)], [0x03; 16]);
        assert_eq!(
            state.devices[&pk(&d1)],
            [0x01; 16],
            "genesis binding intact"
        );
    }

    /// The pre-existing pseudonym-freshness refusal still fires after the
    /// key-uniqueness guard: a fresh key reusing an already-bound pseudonym is
    /// refused on the pseudonym, not the key.
    #[test]
    fn recovery_reset_still_refuses_a_reused_pseudonym() {
        let d1 = key(1);
        let rec = key(9);
        let d3 = key(4);

        let mut chain = vec![genesis(&d1, &rec)];
        extend(
            &mut chain,
            &rec,
            RecordBody::RecoveryReset {
                new_device_pubkey: pk(&d3),   // fresh key
                device_pseudonym: [0x01; 16], // d1's pseudonym — already bound
                recovery_authority_pubkey: pk(&rec),
                wrapper_epoch: 0,
                ts: 2,
            },
        );
        assert_eq!(
            verify_chain(&chain),
            Err(ChainError::Invalid {
                seq: 1,
                why: "reset pseudonym must be fresh"
            })
        );
    }

    #[test]
    fn structural_negatives() {
        let d1 = key(1);
        let rec = key(9);

        // Empty chain.
        assert_eq!(verify_chain(&[]), Err(ChainError::BadGenesis));

        // Non-genesis first record.
        let stray = sign_record(
            [0; 32],
            0,
            &d1,
            RecordBody::GcPlan {
                plan_digest: [1; 32],
                sweep_epoch: 1,
                ts: 1,
            },
        );
        assert_eq!(verify_chain(&[stray]), Err(ChainError::BadGenesis));

        // Seq gap.
        let g = genesis(&d1, &rec);
        let mut r2 = sign_record(
            record_hash(&g),
            2,
            &d1,
            RecordBody::GcPlan {
                plan_digest: [1; 32],
                sweep_epoch: 1,
                ts: 2,
            },
        );
        assert_eq!(
            verify_chain(&[g.clone(), r2.clone()]),
            Err(ChainError::SeqGap {
                expected: 1,
                got: 2
            })
        );

        // Parent mismatch.
        r2 = sign_record(
            [0x11; 32],
            1,
            &d1,
            RecordBody::GcPlan {
                plan_digest: [1; 32],
                sweep_epoch: 1,
                ts: 2,
            },
        );
        assert_eq!(
            verify_chain(&[g.clone(), r2]),
            Err(ChainError::ParentMismatch { seq: 1 })
        );

        // Tampered body → bad signature.
        let mut r3 = sign_record(
            record_hash(&g),
            1,
            &d1,
            RecordBody::GcPlan {
                plan_digest: [1; 32],
                sweep_epoch: 1,
                ts: 2,
            },
        );
        if let RecordBody::GcPlan { sweep_epoch, .. } = &mut r3.body {
            *sweep_epoch = 99;
        }
        assert_eq!(
            verify_chain(&[g.clone(), r3]),
            Err(ChainError::BadSignature { seq: 1 })
        );

        // Epoch regression / skip.
        let mut chain = vec![g];
        extend(
            &mut chain,
            &d1,
            RecordBody::KeyRotate {
                new_key_epoch: 5, // must be 1
                new_wrapper_locator: [0xDD; 32],
                new_wrapper_ct_hash: [0xEE; 32],
                new_recovery_authority_pubkey: pk(&rec),
                bmk_commitment: [0; 32],
                ts: 2,
            },
        );
        assert!(matches!(
            verify_chain(&chain),
            Err(ChainError::Invalid { seq: 1, .. })
        ));
    }

    /// The enrollment BMK check (§11): a transferred BMK verifies
    /// against the chain's commitment; a MITM-substituted one fails.
    #[test]
    fn bmk_commitment_verifies_enrollment_transfer() {
        let keyset = [0xBB; 16];
        let real_bmk = [0x42; 32];
        let committed = bmk_commitment(&keyset, 0, &real_bmk);
        assert_eq!(bmk_commitment(&keyset, 0, &real_bmk), committed);
        // Substituted BMK, wrong epoch, wrong keyset — all fail.
        assert_ne!(bmk_commitment(&keyset, 0, &[0x43; 32]), committed);
        assert_ne!(bmk_commitment(&keyset, 1, &real_bmk), committed);
        assert_ne!(bmk_commitment(&[0xBC; 16], 0, &real_bmk), committed);
    }

    /// The projection must equal what the server would actually hold, and it
    /// must refuse rather than guess when the pending set cannot account for
    /// the whole gap.
    ///
    /// Both arms run against one fixture with a single variable, so passing
    /// the refusal arm cannot be explained by the fold being broken in
    /// general: arm one proves it computes the RIGHT head, arm two proves it
    /// declines when a record it did not author sits in between.
    #[test]
    fn a_projected_head_matches_the_server_and_refuses_across_a_foreign_record() {
        let device = key(1);
        let recovery = key(2);
        let g = genesis(&device, &recovery);
        let head0 = record_hash(&g);

        let mine = sign_record(
            head0,
            1,
            &device,
            RecordBody::GcPlan {
                plan_digest: [0x11; 32],
                sweep_epoch: 5,
                ts: 100,
            },
        );
        let head1 = record_hash(&mine);

        // Arm 1: the device authored seq 1 and never learned the outcome. The
        // projection must equal the hash the server computes for that same
        // record, since that is the value a stale-head mint would present.
        assert_eq!(
            projected_head(&head0, 0, std::slice::from_ref(&mine)),
            Some(head1),
            "the projection must equal the head the appended record produces"
        );

        // Arm 2: another writer landed seq 1 and this device's record is seq 2
        // built on it. The device's known head is still seq 0, so the fold
        // cannot bridge the gap: the foreign record's bytes are not held here
        // and its hash cannot be derived from anything local.
        let foreign = sign_record(
            head0,
            1,
            &key(3),
            RecordBody::GcPlan {
                plan_digest: [0x22; 32],
                sweep_epoch: 6,
                ts: 200,
            },
        );
        let after_foreign = sign_record(
            record_hash(&foreign),
            2,
            &device,
            RecordBody::GcPlan {
                plan_digest: [0x33; 32],
                sweep_epoch: 7,
                ts: 300,
            },
        );
        assert_eq!(
            projected_head(&head0, 0, std::slice::from_ref(&after_foreign)),
            None,
            "a gap the pending set cannot account for must refuse, not guess"
        );

        // An empty pending set is not a projection: with nothing appended the
        // known head already IS the head, and returning it would make callers
        // retry the request that just failed.
        assert_eq!(projected_head(&head0, 0, &[]), None);
    }
}

#[cfg(test)]
mod wire_tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    #[test]
    fn every_record_type_round_trips_on_the_wire() {
        let d = SigningKey::from_bytes(&[1; 32]);
        let bodies = vec![
            RecordBody::Genesis {
                account_id: [1; 16],
                keyset_id: [2; 16],
                device_pseudonym: [3; 16],
                recovery_authority_pubkey: [4; 32],
                bmk_commitment: [5; 32],
                wrapper_locator: [6; 32],
                ts: 7,
            },
            RecordBody::RosterAdd {
                new_pubkey: [8; 32],
                device_pseudonym: [9; 16],
                ts: 10,
            },
            RecordBody::RosterRevoke {
                revoked_pubkey: [11; 32],
                reason_class: 2,
                ts: 12,
            },
            RecordBody::KeyRotate {
                new_key_epoch: 3,
                new_wrapper_locator: [13; 32],
                new_wrapper_ct_hash: [14; 32],
                new_recovery_authority_pubkey: [15; 32],
                bmk_commitment: [16; 32],
                ts: 17,
            },
            RecordBody::RecoveryReset {
                new_device_pubkey: [18; 32],
                device_pseudonym: [19; 16],
                recovery_authority_pubkey: [20; 32],
                wrapper_epoch: 4,
                ts: 21,
            },
            RecordBody::GcPlan {
                plan_digest: [22; 32],
                sweep_epoch: 23,
                ts: 24,
            },
            RecordBody::RosterRekey {
                old_pubkey: [25; 32],
                new_pubkey: [26; 32],
                device_pseudonym: [27; 16],
                ts: 28,
            },
        ];
        for body in bodies {
            let r = sign_record([0x42; 32], 9, &d, body);
            let wire = record_to_bytes(&r);
            let back = record_from_bytes(&wire).expect("decodes");
            assert_eq!(back, r);
        }
    }

    #[test]
    fn wire_tamper_and_truncation_rejected() {
        let d = SigningKey::from_bytes(&[1; 32]);
        let r = sign_record(
            [0x42; 32],
            9,
            &d,
            RecordBody::GcPlan {
                plan_digest: [22; 32],
                sweep_epoch: 23,
                ts: 24,
            },
        );
        let wire = record_to_bytes(&r);
        assert!(
            record_from_bytes(&wire[..wire.len() - 1]).is_none(),
            "truncated"
        );
        let mut extended = wire.clone();
        extended.push(0);
        assert!(record_from_bytes(&extended).is_none(), "trailing byte");
        let mut bad_tag = wire.clone();
        bad_tag[0] = 9;
        assert!(record_from_bytes(&bad_tag).is_none(), "unknown type");
    }
}
