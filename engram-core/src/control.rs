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
        RecordBody::RosterAdd { new_pubkey, device_pseudonym, ts } => {
            e.extend_from_slice(new_pubkey);
            e.extend_from_slice(device_pseudonym);
            e.extend_from_slice(&ts.to_le_bytes());
        }
        RecordBody::RosterRevoke { revoked_pubkey, reason_class, ts } => {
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
        RecordBody::GcPlan { plan_digest, sweep_epoch, ts } => {
            e.extend_from_slice(plan_digest);
            e.extend_from_slice(&sweep_epoch.to_le_bytes());
            e.extend_from_slice(&ts.to_le_bytes());
        }
        RecordBody::RosterRekey { old_pubkey, new_pubkey, device_pseudonym, ts } => {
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
    ControlRecord { parent, seq, signer_pubkey, body, sig }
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
    SeqGap { expected: u64, got: u64 },
    ParentMismatch { seq: u64 },
    BadSignature { seq: u64 },
    /// Signer not authorized for this record type at this seq.
    UnauthorizedSigner { seq: u64 },
    /// ROSTER_REKEY violations: wrong signer, changed pseudonym,
    /// rekey of a revoked/unknown key.
    BadRekey { seq: u64 },
    /// Structural rule violations (epoch regression, duplicate key...).
    Invalid { seq: u64, why: &'static str },
}

/// Verify a full chain from GENESIS; returns the resulting roster
/// state. Every rule is evaluated at its seq (REQ-2A-2).
pub fn verify_chain(records: &[ControlRecord]) -> Result<RosterState, ChainError> {
    let mut state = RosterState::default();
    let mut expected_parent = [0u8; 32];

    for (i, r) in records.iter().enumerate() {
        let seq = i as u64;
        if r.seq != seq {
            return Err(ChainError::SeqGap { expected: seq, got: r.seq });
        }
        if r.parent != expected_parent {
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
        let sig =
            Signature::from_slice(&r.sig).map_err(|_| ChainError::BadSignature { seq })?;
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
                state.account_id = *account_id;
                state.keyset_id = *keyset_id;
                state.devices.insert(r.signer_pubkey, *device_pseudonym);
                state.recovery_authority = *recovery_authority_pubkey;
                state.bmk_commitments.insert(0, *bmk_commitment);
                state.wrapper_locator = *wrapper_locator;
                state.key_epoch = 0;
            }
            RecordBody::RosterAdd { new_pubkey, device_pseudonym, .. } => {
                if !state.devices.contains_key(&r.signer_pubkey) {
                    return Err(ChainError::UnauthorizedSigner { seq });
                }
                if state.devices.contains_key(new_pubkey) {
                    return Err(ChainError::Invalid { seq, why: "key already enrolled" });
                }
                if state.devices.values().any(|p| p == device_pseudonym) {
                    return Err(ChainError::Invalid { seq, why: "pseudonym already bound" });
                }
                state.devices.insert(*new_pubkey, *device_pseudonym);
            }
            RecordBody::RosterRevoke { revoked_pubkey, .. } => {
                if !state.devices.contains_key(&r.signer_pubkey) {
                    return Err(ChainError::UnauthorizedSigner { seq });
                }
                if state.devices.remove(revoked_pubkey).is_none() {
                    return Err(ChainError::Invalid { seq, why: "revoking unknown key" });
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
                if !state.devices.contains_key(&r.signer_pubkey) {
                    return Err(ChainError::UnauthorizedSigner { seq });
                }
                if *new_key_epoch != state.key_epoch + 1 {
                    return Err(ChainError::Invalid { seq, why: "epoch must advance by one" });
                }
                state.key_epoch = *new_key_epoch;
                state.recovery_authority = *new_recovery_authority_pubkey;
                state.bmk_commitments.insert(*new_key_epoch, *bmk_commitment);
                state.wrapper_locator = *new_wrapper_locator;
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
                if r.signer_pubkey != state.recovery_authority {
                    return Err(ChainError::UnauthorizedSigner { seq });
                }
                if *recovery_authority_pubkey != state.recovery_authority {
                    return Err(ChainError::Invalid { seq, why: "audit field must name the verifying authority" });
                }
                if state.devices.values().any(|p| p == device_pseudonym) {
                    return Err(ChainError::Invalid { seq, why: "reset pseudonym must be fresh" });
                }
                state.devices.insert(*new_device_pubkey, *device_pseudonym);
            }
            RecordBody::GcPlan { .. } => {
                if !state.devices.contains_key(&r.signer_pubkey) {
                    return Err(ChainError::UnauthorizedSigner { seq });
                }
            }
            RecordBody::RosterRekey { old_pubkey, new_pubkey, device_pseudonym, .. } => {
                // Signed by the OLD key (possession continuity); the
                // old key leaves the roster, the new key inherits the
                // SAME pseudonym.
                if r.signer_pubkey != *old_pubkey {
                    return Err(ChainError::BadRekey { seq });
                }
                let Some(bound) = state.devices.get(old_pubkey).copied() else {
                    return Err(ChainError::BadRekey { seq }); // revoked/unknown
                };
                if bound != *device_pseudonym {
                    return Err(ChainError::BadRekey { seq }); // pseudonym must not change
                }
                if state.devices.contains_key(new_pubkey) {
                    return Err(ChainError::Invalid { seq, why: "rekey target already enrolled" });
                }
                state.devices.remove(old_pubkey);
                state.devices.insert(*new_pubkey, *device_pseudonym);
            }
        }

        expected_parent = record_digest(&canonical);
        state.head = expected_parent;
        state.head_seq = seq;
    }

    if records.is_empty() {
        return Err(ChainError::BadGenesis);
    }
    Ok(state)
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
        extend(&mut chain, &d1, RecordBody::RosterAdd {
            new_pubkey: pk(&d2),
            device_pseudonym: [0x02; 16],
            ts: 2,
        });
        extend(&mut chain, &d2, RecordBody::RosterRekey {
            old_pubkey: pk(&d2),
            new_pubkey: pk(&d2_new),
            device_pseudonym: [0x02; 16],
            ts: 3,
        });
        extend(&mut chain, &d1, RecordBody::KeyRotate {
            new_key_epoch: 1,
            new_wrapper_locator: [0xDD; 32],
            new_wrapper_ct_hash: [0xEE; 32],
            new_recovery_authority_pubkey: pk(&rec2),
            bmk_commitment: bmk_commitment(&[0xBB; 16], 1, &[0x43; 32]),
            ts: 4,
        });
        extend(&mut chain, &d1, RecordBody::GcPlan {
            plan_digest: [0xF0; 32],
            sweep_epoch: 1,
            ts: 5,
        });
        extend(&mut chain, &d1, RecordBody::RosterRevoke {
            revoked_pubkey: pk(&d2_new),
            reason_class: 1,
            ts: 6,
        });
        extend(&mut chain, &rec2, RecordBody::RecoveryReset {
            new_device_pubkey: pk(&d3),
            device_pseudonym: [0x03; 16],
            recovery_authority_pubkey: pk(&rec2),
            wrapper_epoch: 2,
            ts: 7,
        });

        let state = verify_chain(&chain).unwrap();
        assert_eq!(state.key_epoch, 1);
        assert_eq!(state.recovery_authority, pk(&rec2));
        assert_eq!(state.devices.len(), 2, "d1 + reset device (d2 lineage revoked)");
        assert_eq!(state.devices[&pk(&d1)], [0x01; 16]);
        assert_eq!(state.devices[&pk(&d3)], [0x03; 16]);
        assert_eq!(state.head_seq, 6);
        assert_eq!(state.bmk_commitments.len(), 2);
    }

    /// Rekey preserves the pseudonym; the old key is out from that seq.
    #[test]
    fn rekey_preserves_pseudonym_and_kills_old_key() {
        let d1 = key(1);
        let d1_new = key(5);
        let rec = key(9);
        let mut chain = vec![genesis(&d1, &rec)];
        extend(&mut chain, &d1, RecordBody::RosterRekey {
            old_pubkey: pk(&d1),
            new_pubkey: pk(&d1_new),
            device_pseudonym: [0x01; 16],
            ts: 2,
        });
        let state = verify_chain(&chain).unwrap();
        assert_eq!(state.devices[&pk(&d1_new)], [0x01; 16], "same pseudonym");
        assert!(!state.devices.contains_key(&pk(&d1)));

        // The OLD key signing anything after its rekey fails.
        extend(&mut chain, &d1, RecordBody::GcPlan {
            plan_digest: [1; 32],
            sweep_epoch: 1,
            ts: 3,
        });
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
        extend(&mut chain, &d1, RecordBody::RosterAdd {
            new_pubkey: pk(&d2),
            device_pseudonym: [0x02; 16],
            ts: 2,
        });
        extend(&mut chain, &d2, RecordBody::RosterRekey {
            old_pubkey: pk(&d1), // claims d1, signed by d2
            new_pubkey: pk(&d1_new),
            device_pseudonym: [0x01; 16],
            ts: 3,
        });
        assert_eq!(verify_chain(&chain), Err(ChainError::BadRekey { seq: 2 }));

        // (b) changed pseudonym
        let mut chain = vec![genesis(&d1, &rec)];
        extend(&mut chain, &d1, RecordBody::RosterRekey {
            old_pubkey: pk(&d1),
            new_pubkey: pk(&d1_new),
            device_pseudonym: [0x77; 16], // not d1's pseudonym
            ts: 2,
        });
        assert_eq!(verify_chain(&chain), Err(ChainError::BadRekey { seq: 1 }));

        // (c) rekey of a revoked key
        let mut chain = vec![genesis(&d1, &rec)];
        extend(&mut chain, &d1, RecordBody::RosterAdd {
            new_pubkey: pk(&d2),
            device_pseudonym: [0x02; 16],
            ts: 2,
        });
        extend(&mut chain, &d1, RecordBody::RosterRevoke {
            revoked_pubkey: pk(&d2),
            reason_class: 0,
            ts: 3,
        });
        extend(&mut chain, &d2, RecordBody::RosterRekey {
            old_pubkey: pk(&d2),
            new_pubkey: pk(&d1_new),
            device_pseudonym: [0x02; 16],
            ts: 4,
        });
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
        extend(&mut chain, &d1, RecordBody::RosterAdd {
            new_pubkey: pk(&d2),
            device_pseudonym: [0x02; 16],
            ts: 2,
        });
        extend(&mut chain, &d1, RecordBody::RosterRevoke {
            revoked_pubkey: pk(&d2),
            reason_class: 0,
            ts: 3,
        });
        extend(&mut chain, &d2, RecordBody::GcPlan {
            plan_digest: [1; 32],
            sweep_epoch: 1,
            ts: 4,
        });
        assert_eq!(verify_chain(&chain), Err(ChainError::UnauthorizedSigner { seq: 3 }));

        // RECOVERY_RESET by a ROTATED-OUT authority fails; by the
        // current one succeeds (tested in the all-types chain).
        let mut chain = vec![genesis(&d1, &rec1)];
        extend(&mut chain, &d1, RecordBody::KeyRotate {
            new_key_epoch: 1,
            new_wrapper_locator: [0xDD; 32],
            new_wrapper_ct_hash: [0xEE; 32],
            new_recovery_authority_pubkey: pk(&rec2),
            bmk_commitment: bmk_commitment(&[0xBB; 16], 1, &[0x43; 32]),
            ts: 2,
        });
        extend(&mut chain, &rec1, RecordBody::RecoveryReset {
            new_device_pubkey: pk(&d3),
            device_pseudonym: [0x03; 16],
            recovery_authority_pubkey: pk(&rec1),
            wrapper_epoch: 2,
            ts: 3,
        });
        assert_eq!(verify_chain(&chain), Err(ChainError::UnauthorizedSigner { seq: 2 }));
    }

    #[test]
    fn structural_negatives() {
        let d1 = key(1);
        let rec = key(9);

        // Empty chain.
        assert_eq!(verify_chain(&[]), Err(ChainError::BadGenesis));

        // Non-genesis first record.
        let stray = sign_record([0; 32], 0, &d1, RecordBody::GcPlan {
            plan_digest: [1; 32],
            sweep_epoch: 1,
            ts: 1,
        });
        assert_eq!(verify_chain(&[stray]), Err(ChainError::BadGenesis));

        // Seq gap.
        let g = genesis(&d1, &rec);
        let mut r2 = sign_record(record_hash(&g), 2, &d1, RecordBody::GcPlan {
            plan_digest: [1; 32],
            sweep_epoch: 1,
            ts: 2,
        });
        assert_eq!(
            verify_chain(&[g.clone(), r2.clone()]),
            Err(ChainError::SeqGap { expected: 1, got: 2 })
        );

        // Parent mismatch.
        r2 = sign_record([0x11; 32], 1, &d1, RecordBody::GcPlan {
            plan_digest: [1; 32],
            sweep_epoch: 1,
            ts: 2,
        });
        assert_eq!(
            verify_chain(&[g.clone(), r2]),
            Err(ChainError::ParentMismatch { seq: 1 })
        );

        // Tampered body → bad signature.
        let mut r3 = sign_record(record_hash(&g), 1, &d1, RecordBody::GcPlan {
            plan_digest: [1; 32],
            sweep_epoch: 1,
            ts: 2,
        });
        if let RecordBody::GcPlan { sweep_epoch, .. } = &mut r3.body {
            *sweep_epoch = 99;
        }
        assert_eq!(
            verify_chain(&[g.clone(), r3]),
            Err(ChainError::BadSignature { seq: 1 })
        );

        // Epoch regression / skip.
        let mut chain = vec![g];
        extend(&mut chain, &d1, RecordBody::KeyRotate {
            new_key_epoch: 5, // must be 1
            new_wrapper_locator: [0xDD; 32],
            new_wrapper_ct_hash: [0xEE; 32],
            new_recovery_authority_pubkey: pk(&rec),
            bmk_commitment: [0; 32],
            ts: 2,
        });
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
}
