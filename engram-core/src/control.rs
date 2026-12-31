//! Control chain: the per-account signed hash chain holding account
//! governance — roster, key epochs, backup master key (BMK) commitments,
//! recovery authority, and garbage-collection visibility.
//!
//! Encoding follows the commit rules: fixed field order,
//! little-endian ints, no optionals, domain-separated signatures
//! ("engram/v1/control"). Records are deliberately NOT encrypted: the
//! Worker must read them to enforce device-signed mutations; contents
//! are structural only (pubkeys, pseudonyms, epochs, timestamps).
//!
//! The verifier is a roster state machine: replaying records from
//! GENESIS yields, at every seq, the set of authorized device keys,
//! the current recovery authority, the current key epoch, and each
//! pseudonym's binding history. Membership is evaluated at each sequence
//! number — a revoked key's later signatures fail, while its historical
//! ones verify.
//!
//! Pseudonym lifetime contract: ROSTER_REKEY (signed by the old key)
//! rebinds new_pubkey to the same pseudonym; the old key is invalid for
//! new signatures from that sequence number forward. Revocation breaks
//! the binding; re-enrollment mints a fresh pseudonym.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use std::collections::BTreeMap;

pub const CTX_CONTROL: &str = "engram/v1/control";
pub const CTX_BMK_COMMIT: &str = "engram/v1/bmk-commit";

/// Backup master key commitment (`bmk_commitment`): non-secret, bound to keyset id and key epoch.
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
    /// A destructive or protection-loosening account operation. The Worker
    /// applies the effect it derives from these typed fields, in the same
    /// transaction that appends the record, so what was signed is exactly
    /// what was done and every device replaying the chain can see it.
    Lifecycle(LifecycleAct),
    /// Replace the recovery authority and wrapper without rotating the backup master key.
    RecoveryRenew {
        new_recovery_authority_pubkey: [u8; 32],
        new_wrapper_locator: [u8; 32],
        new_wrapper_ct_hash: [u8; 32],
        wrapper_epoch: u32,
        ts: u64,
    },
    /// An opaque vault entry carrying public recovery key material, not a change of authority.
    RecoveryLock {
        number: u32,
        entry: Vec<u8>,
        ts: u64,
    },
}

const RECOVERY_LOCK_ENTRY_MAX: usize = 8_192;

/// Most entries one batched lifecycle act may carry. Every list in a
/// `LifecycleAct` is bounded by this, so the largest record (1,024 floors of
/// 40 bytes) stays around 40 KiB: far under the 1 MiB control-record cap even
/// after the lifecycle route's JSON byte-array encoding multiplies it.
pub const LIFECYCLE_BATCH_MAX: usize = 1_024;

/// Most ranks one `DeleteGenerations` act may name.
pub const DELETE_GENERATIONS_MAX: usize = 256;

/// One floor a `ReleaseEntryFloors` act releases: the device, the entry
/// pseudonym, and the rank the release acknowledges.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct EntryFloor {
    pub device: [u8; 16],
    pub entry: [u8; 16],
    pub rank: u64,
}

/// The operations that need an enrolled device's (or, for
/// `ReseedOverride`, the recovery authority's) signature on top of the
/// account login. Wire order: one act tag byte, then the fields below in
/// declaration order; lists are a u32 count followed by fixed-size entries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LifecycleAct {
    /// Start deleting the whole account.
    PurgeRequest,
    /// Set the retention window. `keep_days: None` means no age bound; it is
    /// encoded as a presence byte (0 or 1) followed by a u32 that is 0 when
    /// absent, so the encoding stays fixed-length.
    RetentionPolicySet {
        keep_generations: u64,
        keep_days: Option<u32>,
    },
    /// Release the "never retire the last object-complete copy" floor for
    /// each named entry.
    ReleaseEntryFloors { floors: Vec<EntryFloor> },
    /// Queue each named `ProtectedUnknown` object for deletion.
    ReclaimUnknown { objects: Vec<[u8; 16]> },
    /// Advance the account generation; every other device must confirm.
    Reseed { account_generation: u32 },
    /// The signing device confirms itself after a reseed.
    ReseedConfirm { account_generation: u32 },
    /// The recovery authority confirms the named devices without their
    /// signatures (for devices that will never come back).
    ReseedOverride {
        account_generation: u32,
        devices: Vec<[u8; 16]>,
    },
    /// Lower the account quota.
    QuotaLower { quota_bytes: u64 },
    /// Clear backup and session data while preserving the account identity.
    /// Wire tag 8, with no payload bytes.
    BackupWipe,
    /// Raise the account quota (or keep it). Wire tag 9, the same u64 field
    /// as `QuotaLower`. The account JWT may still raise the quota without a
    /// record; this act lets an enrolled device do it under its own worker
    /// token, with no account login.
    QuotaRaise { quota_bytes: u64 },
    /// Delete the named generations of one device. Pair each rank with the
    /// manifest ID the person approved so a changed restore point won't match.
    DeleteGenerations {
        device: [u8; 16],
        ranks: Vec<(u64, [u8; 16])>,
    },
}

impl LifecycleAct {
    fn tag(&self) -> u8 {
        match self {
            Self::PurgeRequest => 0,
            Self::RetentionPolicySet { .. } => 1,
            Self::ReleaseEntryFloors { .. } => 2,
            Self::ReclaimUnknown { .. } => 3,
            Self::Reseed { .. } => 4,
            Self::ReseedConfirm { .. } => 5,
            Self::ReseedOverride { .. } => 6,
            Self::QuotaLower { .. } => 7,
            Self::BackupWipe => 8,
            Self::QuotaRaise { .. } => 9,
            Self::DeleteGenerations { .. } => 10,
        }
    }

    fn encode(&self, e: &mut Vec<u8>) {
        e.push(self.tag());
        match self {
            Self::PurgeRequest | Self::BackupWipe => {}
            Self::RetentionPolicySet {
                keep_generations,
                keep_days,
            } => {
                e.extend_from_slice(&keep_generations.to_le_bytes());
                e.push(u8::from(keep_days.is_some()));
                e.extend_from_slice(&keep_days.unwrap_or(0).to_le_bytes());
            }
            Self::ReleaseEntryFloors { floors } => {
                e.extend_from_slice(&(floors.len() as u32).to_le_bytes());
                for floor in floors {
                    e.extend_from_slice(&floor.device);
                    e.extend_from_slice(&floor.entry);
                    e.extend_from_slice(&floor.rank.to_le_bytes());
                }
            }
            Self::ReclaimUnknown { objects } => {
                e.extend_from_slice(&(objects.len() as u32).to_le_bytes());
                for object in objects {
                    e.extend_from_slice(object);
                }
            }
            Self::Reseed { account_generation } | Self::ReseedConfirm { account_generation } => {
                e.extend_from_slice(&account_generation.to_le_bytes());
            }
            Self::ReseedOverride {
                account_generation,
                devices,
            } => {
                e.extend_from_slice(&account_generation.to_le_bytes());
                e.extend_from_slice(&(devices.len() as u32).to_le_bytes());
                for device in devices {
                    e.extend_from_slice(device);
                }
            }
            Self::QuotaLower { quota_bytes } | Self::QuotaRaise { quota_bytes } => {
                e.extend_from_slice(&quota_bytes.to_le_bytes());
            }
            Self::DeleteGenerations { device, ranks } => {
                e.extend_from_slice(device);
                e.extend_from_slice(&(ranks.len() as u32).to_le_bytes());
                for (rank, manifest_id) in ranks {
                    e.extend_from_slice(&rank.to_le_bytes());
                    e.extend_from_slice(manifest_id);
                }
            }
        }
    }

    /// Decode an act from exactly `b`; trailing bytes, an unknown tag, a
    /// presence byte other than 0/1, or a list over its cap all refuse.
    /// `DeleteGenerations` also refuses an empty list or a repeated rank.
    fn decode(b: &[u8]) -> Option<Self> {
        let (&tag, rest) = b.split_first()?;
        let u32_at = |at: usize| -> Option<u32> {
            Some(u32::from_le_bytes(rest.get(at..at + 4)?.try_into().ok()?))
        };
        let u64_at = |at: usize| -> Option<u64> {
            Some(u64::from_le_bytes(rest.get(at..at + 8)?.try_into().ok()?))
        };
        let b16_at = |at: usize| -> Option<[u8; 16]> { rest.get(at..at + 16)?.try_into().ok() };
        // A u32 count at `at`, bounded, followed by exactly `count` entries of
        // `width` bytes that end the act.
        let list = |at: usize, width: usize, cap: usize| -> Option<usize> {
            let count = u32_at(at)? as usize;
            (count <= cap && rest.len() == at + 4 + count * width).then_some(count)
        };
        let (act, len) = match tag {
            0 => (Self::PurgeRequest, 0),
            1 => {
                let keep_days = match (*rest.get(8)?, u32_at(9)?) {
                    (0, 0) => None,
                    (1, days) => Some(days),
                    _ => return None,
                };
                (
                    Self::RetentionPolicySet {
                        keep_generations: u64_at(0)?,
                        keep_days,
                    },
                    13,
                )
            }
            2 => {
                let count = list(0, 40, LIFECYCLE_BATCH_MAX)?;
                let floors = (0..count)
                    .map(|i| {
                        let at = 4 + i * 40;
                        Some(EntryFloor {
                            device: b16_at(at)?,
                            entry: b16_at(at + 16)?,
                            rank: u64_at(at + 32)?,
                        })
                    })
                    .collect::<Option<Vec<_>>>()?;
                (Self::ReleaseEntryFloors { floors }, 4 + count * 40)
            }
            3 => {
                let count = list(0, 16, LIFECYCLE_BATCH_MAX)?;
                let objects = (0..count)
                    .map(|i| b16_at(4 + i * 16))
                    .collect::<Option<Vec<_>>>()?;
                (Self::ReclaimUnknown { objects }, 4 + count * 16)
            }
            4 => (
                Self::Reseed {
                    account_generation: u32_at(0)?,
                },
                4,
            ),
            5 => (
                Self::ReseedConfirm {
                    account_generation: u32_at(0)?,
                },
                4,
            ),
            6 => {
                let count = list(4, 16, LIFECYCLE_BATCH_MAX)?;
                let devices = (0..count)
                    .map(|i| b16_at(8 + i * 16))
                    .collect::<Option<Vec<_>>>()?;
                (
                    Self::ReseedOverride {
                        account_generation: u32_at(0)?,
                        devices,
                    },
                    8 + count * 16,
                )
            }
            7 => (
                Self::QuotaLower {
                    quota_bytes: u64_at(0)?,
                },
                8,
            ),
            8 => (Self::BackupWipe, 0),
            9 => (
                Self::QuotaRaise {
                    quota_bytes: u64_at(0)?,
                },
                8,
            ),
            10 => {
                let device = b16_at(0)?;
                let count = list(16, 24, DELETE_GENERATIONS_MAX)?;
                let ranks = (0..count)
                    .map(|i| {
                        let at = 20 + i * 24;
                        Some((u64_at(at)?, b16_at(at + 8)?))
                    })
                    .collect::<Option<Vec<_>>>()?;
                if !Self::delete_ranks_are_valid(&ranks) {
                    return None;
                }
                (Self::DeleteGenerations { device, ranks }, 20 + count * 24)
            }
            _ => return None,
        };
        (rest.len() == len).then_some(act)
    }

    fn delete_ranks_are_valid(ranks: &[(u64, [u8; 16])]) -> bool {
        if ranks.is_empty() || ranks.len() > DELETE_GENERATIONS_MAX {
            return false;
        }
        let mut keys = [0; DELETE_GENERATIONS_MAX];
        let keys = &mut keys[..ranks.len()];
        for (key, (rank, _)) in keys.iter_mut().zip(ranks) {
            *key = *rank;
        }
        keys.sort_unstable();
        keys.windows(2).all(|pair| pair[0] != pair[1])
    }

    /// Check bounded lifecycle batches using fixed-width stack keys. This avoids
    /// allocating a vector and tree node for every entry in a signed batch.
    fn batch_is_valid(&self) -> Option<bool> {
        let mut keys = [[0u8; 32]; LIFECYCLE_BATCH_MAX];
        let count = match self {
            Self::ReleaseEntryFloors { floors } => {
                if floors.is_empty() || floors.len() > LIFECYCLE_BATCH_MAX {
                    return Some(false);
                }
                for (key, floor) in keys.iter_mut().zip(floors) {
                    key[..16].copy_from_slice(&floor.device);
                    key[16..].copy_from_slice(&floor.entry);
                }
                floors.len()
            }
            Self::ReclaimUnknown { objects } => {
                if objects.is_empty() || objects.len() > LIFECYCLE_BATCH_MAX {
                    return Some(false);
                }
                for (key, object) in keys.iter_mut().zip(objects) {
                    key[..16].copy_from_slice(object);
                }
                objects.len()
            }
            Self::ReseedOverride { devices, .. } => {
                if devices.is_empty() || devices.len() > LIFECYCLE_BATCH_MAX {
                    return Some(false);
                }
                for (key, device) in keys.iter_mut().zip(devices) {
                    key[..16].copy_from_slice(device);
                }
                devices.len()
            }
            Self::DeleteGenerations { ranks, .. } => {
                return Some(Self::delete_ranks_are_valid(ranks))
            }
            _ => return None,
        };
        keys[..count].sort_unstable();
        Some(keys[..count].windows(2).all(|pair| pair[0] != pair[1]))
    }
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
            Self::Lifecycle(_) => 7,
            Self::RecoveryRenew { .. } => 8,
            Self::RecoveryLock { .. } => 9,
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
        RecordBody::Lifecycle(act) => act.encode(&mut e),
        RecordBody::RecoveryRenew {
            new_recovery_authority_pubkey,
            new_wrapper_locator,
            new_wrapper_ct_hash,
            wrapper_epoch,
            ts,
        } => {
            e.extend_from_slice(new_recovery_authority_pubkey);
            e.extend_from_slice(new_wrapper_locator);
            e.extend_from_slice(new_wrapper_ct_hash);
            e.extend_from_slice(&wrapper_epoch.to_le_bytes());
            e.extend_from_slice(&ts.to_le_bytes());
        }
        RecordBody::RecoveryLock { number, entry, ts } => {
            e.extend_from_slice(&number.to_le_bytes());
            e.extend_from_slice(&ts.to_le_bytes());
            e.extend_from_slice(&(entry.len() as u32).to_le_bytes());
            e.extend_from_slice(entry);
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

/// Record wire form: canonical bytes || 64-byte signature.
pub fn record_to_bytes(r: &ControlRecord) -> Vec<u8> {
    let mut w = encode_record(&r.parent, r.seq, &r.signer_pubkey, &r.body);
    w.extend_from_slice(&r.sig);
    w
}

/// Decode one record from wire form (strict: exact length, known type;
/// the 1 MiB control-record cap applies at the transport layer).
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
        7 => (RecordBody::Lifecycle(LifecycleAct::decode(b)?), b.len()),
        8 => (
            RecordBody::RecoveryRenew {
                new_recovery_authority_pubkey: take32(b, 0)?,
                new_wrapper_locator: take32(b, 32)?,
                new_wrapper_ct_hash: take32(b, 64)?,
                wrapper_epoch: take_u32(b, 96)?,
                ts: take_u64(b, 100)?,
            },
            108,
        ),
        9 => {
            let len = take_u32(b, 12)? as usize;
            if !(1..=RECOVERY_LOCK_ENTRY_MAX).contains(&len) || b.len() != 16 + len {
                return None;
            }
            (
                RecordBody::RecoveryLock {
                    number: take_u32(b, 0)?,
                    entry: b[16..].to_vec(),
                    ts: take_u64(b, 4)?,
                },
                16 + len,
            )
        }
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
    pub last_recovery_lock_number: Option<u32>,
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
/// retain the current roster and historical pseudonyms instead of materializing
/// the whole chain; revoked pseudonyms cannot be rebound to new devices.
#[derive(Debug, Default, Clone)]
pub struct RosterFold {
    state: RosterState,
    next_seq: u64,
    expected_parent: [u8; 32],
    used_pseudonyms: std::collections::BTreeSet<[u8; 16]>,
}

impl RosterFold {
    /// Admit a newly submitted record. Historical replay deliberately omits
    /// the key-strength policy so old, accepted additions remain readable.
    pub fn push_new(&mut self, r: &ControlRecord) -> Result<(), ChainError> {
        let check = |bytes: &[u8; 32]| {
            VerifyingKey::from_bytes(bytes)
                .ok()
                .filter(|key| !key.is_weak())
                .ok_or(ChainError::Invalid {
                    seq: r.seq,
                    why: "new key must be a non-weak Ed25519 point",
                })
                .map(|_| ())
        };
        match &r.body {
            RecordBody::Genesis {
                recovery_authority_pubkey,
                ..
            } => {
                check(&r.signer_pubkey)?;
                check(recovery_authority_pubkey)?;
            }
            RecordBody::RosterAdd { new_pubkey, .. }
            | RecordBody::RosterRekey { new_pubkey, .. } => check(new_pubkey)?,
            RecordBody::RecoveryReset {
                new_device_pubkey, ..
            } => check(new_device_pubkey)?,
            RecordBody::KeyRotate {
                new_recovery_authority_pubkey,
                ..
            }
            | RecordBody::RecoveryRenew {
                new_recovery_authority_pubkey,
                ..
            } => check(new_recovery_authority_pubkey)?,
            _ => {}
        }
        self.push(r)
    }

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
        if vk.verify_strict(&digest, &sig).is_err() {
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
                // roster device. The step-up attestation that gates
                // genesis server-side is checked by the Worker.
                self.used_pseudonyms.insert(*device_pseudonym);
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
                if !self.used_pseudonyms.insert(*device_pseudonym) {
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
                if self.state.key_epoch.checked_add(1) != Some(*new_key_epoch) {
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
            RecordBody::RecoveryRenew {
                new_recovery_authority_pubkey,
                new_wrapper_locator,
                wrapper_epoch,
                ..
            } => {
                if !self.state.devices.contains_key(&r.signer_pubkey) {
                    return Err(ChainError::UnauthorizedSigner { seq });
                }
                if *wrapper_epoch != self.state.key_epoch {
                    return Err(ChainError::Invalid {
                        seq,
                        why: "renewal wrapper epoch must match current key epoch",
                    });
                }
                if *new_wrapper_locator == self.state.wrapper_locator {
                    return Err(ChainError::Invalid {
                        seq,
                        why: "renewal wrapper locator must change",
                    });
                }
                // The fold has only control records; the server checks the signed hash
                // against the wrapper bytes it stores.
                self.state.recovery_authority = *new_recovery_authority_pubkey;
                self.state.wrapper_locator = *new_wrapper_locator;
            }
            RecordBody::RecoveryReset {
                new_device_pubkey,
                device_pseudonym,
                recovery_authority_pubkey,
                ..
            } => {
                // A wrapper superseded by a rotation or renewal no longer
                // grants reset power. Only the current authority can sign.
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
                if !self.used_pseudonyms.insert(*device_pseudonym) {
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
            RecordBody::RecoveryLock { number, entry, .. } => {
                if !self.state.devices.contains_key(&r.signer_pubkey) {
                    return Err(ChainError::UnauthorizedSigner { seq });
                }
                if self
                    .state
                    .last_recovery_lock_number
                    .unwrap_or(0)
                    .checked_add(1)
                    != Some(*number)
                {
                    return Err(ChainError::Invalid {
                        seq,
                        why: "recovery lock number must be consecutive, starting at one",
                    });
                }
                if !(1..=RECOVERY_LOCK_ENTRY_MAX).contains(&entry.len()) {
                    return Err(ChainError::Invalid {
                        seq,
                        why: "recovery lock entry must be nonempty and bounded",
                    });
                }
                self.state.last_recovery_lock_number = Some(*number);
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
            RecordBody::Lifecycle(act) => {
                // `ReseedOverride` confirms devices WITHOUT their signatures,
                // so only the current recovery authority (the same key that
                // may sign `RecoveryReset`) can sign it. Every other act,
                // including `ReseedConfirm` (which confirms its own signer),
                // needs a key in the roster at this seq.
                let authorised = match act {
                    LifecycleAct::ReseedOverride { .. } => {
                        r.signer_pubkey == self.state.recovery_authority
                    }
                    _ => self.state.devices.contains_key(&r.signer_pubkey),
                };
                if !authorised {
                    return Err(ChainError::UnauthorizedSigner { seq });
                }
                if act.batch_is_valid() == Some(false) {
                    return Err(ChainError::Invalid {
                        seq,
                        why: "lifecycle batch must be bounded, nonempty and unique",
                    });
                }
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

/// Entries in history order. Verify the records before trusting the entries.
pub fn recovery_lock_entries(records: &[ControlRecord]) -> impl Iterator<Item = (u32, &[u8])> {
    records.iter().filter_map(|record| match &record.body {
        RecordBody::RecoveryLock { number, entry, .. } => Some((*number, entry.as_slice())),
        _ => None,
    })
}

/// Replay accepted history, then apply the stronger new-key admission policy
/// only to the proposed append.
pub fn verify_append(
    records: &[ControlRecord],
    proposed: &ControlRecord,
) -> Result<RosterState, ChainError> {
    let mut fold = RosterFold::default();
    for record in records {
        fold.push(record)?;
    }
    fold.push_new(proposed)?;
    fold.finish()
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

    #[test]
    fn security_regression_new_keys_reject_without_rewriting_history() {
        let d = key(1);
        let rec = key(9);
        let g = genesis(&d, &rec);
        let mut weak = [0; 32];
        weak[0] = 1;
        for (signer, body) in [
            (
                &d,
                RecordBody::RosterAdd {
                    new_pubkey: weak,
                    device_pseudonym: [2; 16],
                    ts: 1,
                },
            ),
            (
                &rec,
                RecordBody::RecoveryReset {
                    new_device_pubkey: weak,
                    device_pseudonym: [2; 16],
                    recovery_authority_pubkey: pk(&rec),
                    wrapper_epoch: 0,
                    ts: 1,
                },
            ),
            (
                &d,
                RecordBody::RosterRekey {
                    old_pubkey: pk(&d),
                    new_pubkey: weak,
                    device_pseudonym: [1; 16],
                    ts: 1,
                },
            ),
        ] {
            let proposed = sign_record(record_hash(&g), 1, signer, body);
            assert!(
                verify_chain(&[g.clone(), proposed.clone()]).is_ok(),
                "accepted additions remain readable"
            );
            assert!(
                verify_append(std::slice::from_ref(&g), &proposed).is_err(),
                "new weak keys must be refused"
            );
        }
    }

    #[test]
    fn security_regression_weak_control_signature_rejects() {
        let mut r = genesis(&key(1), &key(9));
        r.signer_pubkey = [0; 32];
        r.signer_pubkey[0] = 1;
        r.sig = [0; 64];
        r.sig[0] = 1;
        assert_eq!(verify_chain(&[r]), Err(ChainError::BadSignature { seq: 0 }));
    }

    #[test]
    fn security_regression_epoch_exhaustion_is_error() {
        let d = key(1);
        let mut fold = RosterFold::default();
        fold.push(&genesis(&d, &key(9))).unwrap();
        fold.state.key_epoch = u32::MAX;
        let r = sign_record(
            fold.state.head,
            1,
            &d,
            RecordBody::KeyRotate {
                new_key_epoch: 0,
                new_wrapper_locator: [0; 32],
                new_wrapper_ct_hash: [0; 32],
                new_recovery_authority_pubkey: pk(&key(9)),
                bmk_commitment: [7; 32],
                ts: 2,
            },
        );
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| fold.push(&r)));
        assert!(
            result.is_ok_and(|r| r.is_err()),
            "exhausted epochs must return an error, not wrap or panic"
        );
        assert_ne!(fold.state.bmk_commitments[&0], [7; 32]);
    }

    #[test]
    fn revoked_pseudonym_cannot_be_reenrolled() {
        let d1 = key(1);
        let d2 = key(2);
        let rec = key(9);
        for recovery in [false, true] {
            let mut chain = vec![genesis(&d1, &rec)];
            extend(
                &mut chain,
                &d1,
                RecordBody::RosterAdd {
                    new_pubkey: pk(&d2),
                    device_pseudonym: [2; 16],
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
            if recovery {
                extend(
                    &mut chain,
                    &rec,
                    RecordBody::RecoveryReset {
                        new_device_pubkey: pk(&key(3)),
                        device_pseudonym: [2; 16],
                        recovery_authority_pubkey: pk(&rec),
                        wrapper_epoch: 0,
                        ts: 4,
                    },
                );
            } else {
                extend(
                    &mut chain,
                    &d1,
                    RecordBody::RosterAdd {
                        new_pubkey: pk(&key(3)),
                        device_pseudonym: [2; 16],
                        ts: 4,
                    },
                );
            }
            assert!(matches!(
                verify_chain(&chain),
                Err(ChainError::Invalid { seq: 3, .. })
            ));
        }
    }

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

    fn recovery_renew_prefix(device: &SigningKey, recovery: &SigningKey) -> Vec<ControlRecord> {
        let mut chain = vec![genesis(device, recovery)];
        extend(
            &mut chain,
            device,
            RecordBody::RosterAdd {
                new_pubkey: pk(&key(2)),
                device_pseudonym: [2; 16],
                ts: 2,
            },
        );
        extend(
            &mut chain,
            device,
            RecordBody::KeyRotate {
                new_key_epoch: 1,
                new_wrapper_locator: [0xDD; 32],
                new_wrapper_ct_hash: [0xEE; 32],
                new_recovery_authority_pubkey: pk(recovery),
                bmk_commitment: bmk_commitment(&[0xBB; 16], 1, &[0x43; 32]),
                ts: 3,
            },
        );
        chain
    }

    fn renewal(authority: [u8; 32], locator: [u8; 32], wrapper_epoch: u32) -> RecordBody {
        RecordBody::RecoveryRenew {
            new_recovery_authority_pubkey: authority,
            new_wrapper_locator: locator,
            new_wrapper_ct_hash: [0x66; 32],
            wrapper_epoch,
            ts: 4,
        }
    }

    fn lock(number: u32) -> RecordBody {
        RecordBody::RecoveryLock {
            number,
            entry: vec![number as u8],
            ts: 4,
        }
    }

    #[test]
    fn recovery_lock_requires_consecutive_numbers_starting_at_one() {
        let device = key(1);
        let mut chain = recovery_renew_prefix(&device, &key(9));
        for (prefix, invalid_numbers) in [(0, [0, 2]), (1, [1, 3])] {
            for number in invalid_numbers {
                let seq = chain.len() as u64;
                let proposed = sign_record(
                    record_hash(chain.last().unwrap()),
                    seq,
                    &device,
                    lock(number),
                );
                assert!(
                    matches!(verify_append(&chain, &proposed), Err(ChainError::Invalid { seq: bad, .. }) if bad == seq)
                );
                let mut history = chain.clone();
                history.push(proposed);
                assert!(
                    matches!(verify_chain(&history), Err(ChainError::Invalid { seq: bad, .. }) if bad == seq)
                );
            }
            extend(&mut chain, &device, lock(prefix + 1));
        }
        assert_eq!(
            verify_chain(&chain).unwrap().last_recovery_lock_number,
            Some(2)
        );
    }

    #[test]
    fn recovery_lock_refuses_removed_device_and_recovery_authority() {
        let device = key(1);
        let removed = key(2);
        let authority = key(9);
        let mut chain = recovery_renew_prefix(&device, &authority);
        extend(&mut chain, &removed, lock(1));
        extend(
            &mut chain,
            &device,
            RecordBody::RosterRevoke {
                revoked_pubkey: pk(&removed),
                reason_class: 1,
                ts: 5,
            },
        );
        for signer in [&removed, &authority] {
            let seq = chain.len() as u64;
            let proposed = sign_record(record_hash(chain.last().unwrap()), seq, signer, lock(2));
            assert_eq!(
                verify_append(&chain, &proposed),
                Err(ChainError::UnauthorizedSigner { seq })
            );
        }
    }

    #[test]
    fn recovery_lock_entries_are_ordered_and_leave_governance_unchanged() {
        let device = key(1);
        let recovery = key(9);
        let mut original = recovery_renew_prefix(&device, &recovery);
        let mut with_locks = original[..1].to_vec();
        extend(&mut with_locks, &device, lock(1));
        extend(&mut with_locks, &device, original[1].body.clone());
        extend(&mut with_locks, &key(2), lock(2));
        extend(&mut with_locks, &device, original[2].body.clone());
        let renewal = renewal(pk(&key(10)), [0x55; 32], 1);
        extend(&mut original, &device, renewal.clone());
        extend(&mut with_locks, &device, renewal);

        // Compare immediately after each lock, before a rotation or renewal
        // could overwrite an unintended change to the authority or wrapper.
        for (prefix_len, lock_index, number) in [(1, 1, 1), (2, 3, 2)] {
            let before = verify_chain(&original[..prefix_len]).unwrap();
            let head = record_hash(&with_locks[lock_index]);
            assert_eq!(
                roster_at(&with_locks, head).unwrap(),
                RosterState {
                    head,
                    head_seq: lock_index as u64,
                    last_recovery_lock_number: Some(number),
                    ..before
                }
            );
        }
        let previous = verify_chain(&original).unwrap();
        let current = verify_chain(&with_locks).unwrap();
        assert_eq!(previous.last_recovery_lock_number, None);
        assert_eq!(current.last_recovery_lock_number, Some(2));
        assert_ne!(current.head, previous.head);
        // The extra records advance the head without changing any other governance fields.
        assert_eq!(
            current,
            RosterState {
                head: record_hash(with_locks.last().unwrap()),
                head_seq: previous.head_seq + 2,
                last_recovery_lock_number: Some(2),
                ..previous
            }
        );
        assert_eq!(recovery_lock_entries(&original).next(), None);
        assert_eq!(
            recovery_lock_entries(&with_locks).collect::<Vec<_>>(),
            vec![(1, &[1][..]), (2, &[2][..])]
        );
    }

    #[test]
    fn recovery_lock_rejects_bad_entry_sizes_in_typed_appends() {
        let device = key(1);
        let chain = vec![genesis(&device, &key(9))];
        for len in [0, 8193] {
            let mut candidate = chain.clone();
            extend(
                &mut candidate,
                &device,
                RecordBody::RecoveryLock {
                    number: 1,
                    entry: vec![0; len],
                    ts: 2,
                },
            );
            assert!(matches!(
                verify_chain(&candidate),
                Err(ChainError::Invalid { seq: 1, .. })
            ));
        }
    }

    #[test]
    fn recovery_renew_refuses_non_roster_signer() {
        let device = key(1);
        let authority = key(9);
        let mut chain = recovery_renew_prefix(&device, &authority);
        extend(&mut chain, &authority, renewal(pk(&key(10)), [0x55; 32], 1));
        assert_eq!(
            verify_chain(&chain),
            Err(ChainError::UnauthorizedSigner { seq: 3 })
        );
    }

    #[test]
    fn recovery_renew_refuses_wrong_epoch() {
        let device = key(1);
        let prefix = recovery_renew_prefix(&device, &key(9));
        for epoch in [0, 2] {
            let mut chain = prefix.clone();
            extend(
                &mut chain,
                &device,
                renewal(pk(&key(10)), [0x55; 32], epoch),
            );
            assert!(matches!(
                verify_chain(&chain),
                Err(ChainError::Invalid { seq: 3, .. })
            ));
        }
    }

    #[test]
    fn recovery_renew_refuses_current_locator() {
        let device = key(1);
        let mut chain = recovery_renew_prefix(&device, &key(9));
        let current = verify_chain(&chain).unwrap();
        extend(
            &mut chain,
            &device,
            renewal(pk(&key(10)), current.wrapper_locator, 1),
        );
        assert!(matches!(
            verify_chain(&chain),
            Err(ChainError::Invalid { seq: 3, .. })
        ));
    }

    #[test]
    fn recovery_renew_admission_rejects_weak_authority() {
        let device = key(1);
        let mut chain = recovery_renew_prefix(&device, &key(9));
        let mut weak = [0; 32];
        weak[0] = 1;
        let current = verify_chain(&chain).unwrap();
        let record = sign_record(current.head, 3, &device, renewal(weak, [0x55; 32], 1));
        assert!(matches!(
            verify_append(&chain, &record),
            Err(ChainError::Invalid { seq: 3, .. })
        ));
        chain.push(record);
        assert!(
            verify_chain(&chain).is_ok(),
            "replay omits the strength policy"
        );
    }

    #[test]
    fn recovery_renew_changes_only_recovery_authority_and_locator() {
        let device = key(1);
        let mut chain = recovery_renew_prefix(&device, &key(9));
        let before = verify_chain(&chain).unwrap();
        let renewed_authority = pk(&key(10));
        let new_locator = [0x55; 32];
        let record = sign_record(
            before.head,
            3,
            &device,
            renewal(renewed_authority, new_locator, 1),
        );
        let after = verify_append(&chain, &record).unwrap();
        let expected = RosterState {
            recovery_authority: renewed_authority,
            wrapper_locator: new_locator,
            head: record_hash(&record),
            head_seq: record.seq,
            ..before
        };
        assert_eq!(after, expected);
        chain.push(record);
        assert_eq!(verify_chain(&chain).unwrap(), expected);
    }

    #[test]
    fn recovery_renew_switches_reset_and_reseed_override_authorization() {
        let device = key(1);
        let old = key(9);
        let renewed = key(10);
        let mut chain = recovery_renew_prefix(&device, &old);
        extend(&mut chain, &device, renewal(pk(&renewed), [0x55; 32], 1));
        let head = record_hash(chain.last().unwrap());
        for body in [
            RecordBody::RecoveryReset {
                new_device_pubkey: pk(&key(3)),
                device_pseudonym: [3; 16],
                recovery_authority_pubkey: pk(&renewed),
                wrapper_epoch: 1,
                ts: 5,
            },
            RecordBody::Lifecycle(LifecycleAct::ReseedOverride {
                account_generation: 2,
                devices: vec![[2; 16]],
            }),
        ] {
            let stale = sign_record(head, 4, &old, body.clone());
            assert_eq!(
                verify_append(&chain, &stale),
                Err(ChainError::UnauthorizedSigner { seq: 4 })
            );
            let current = sign_record(head, 4, &renewed, body);
            assert!(verify_append(&chain, &current).is_ok());
        }
    }

    /// One valid chain exercising all seven record types,
    /// replayed to the expected roster state.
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

    /// Negative vectors for ROSTER_REKEY: signed by a key other than old_pubkey,
    /// carrying a changed pseudonym, or rekeying a revoked key.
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

    /// Lifecycle signer rules: every act needs a roster key at its seq,
    /// except `ReseedOverride`, which only the current recovery authority may
    /// sign (a roster device cannot, and a rotated-out authority cannot).
    #[test]
    fn lifecycle_signer_rules() {
        let d1 = key(1);
        let outsider = key(7);
        let rec1 = key(9);
        let rec2 = key(10);
        for act in super::wire_tests::every_lifecycle_act() {
            let override_act = matches!(act, LifecycleAct::ReseedOverride { .. });
            let mut chain = vec![genesis(&d1, &rec1)];
            extend(&mut chain, &d1, RecordBody::Lifecycle(act.clone()));
            assert_eq!(
                verify_chain(&chain).is_ok(),
                !override_act,
                "roster device signing {act:?}"
            );
            let mut chain = vec![genesis(&d1, &rec1)];
            extend(&mut chain, &outsider, RecordBody::Lifecycle(act.clone()));
            assert_eq!(
                verify_chain(&chain),
                Err(ChainError::UnauthorizedSigner { seq: 1 }),
                "non-roster key signing {act:?}"
            );
            let mut chain = vec![genesis(&d1, &rec1)];
            extend(&mut chain, &rec1, RecordBody::Lifecycle(act.clone()));
            assert_eq!(
                verify_chain(&chain).is_ok(),
                override_act,
                "recovery authority signing {act:?}"
            );
        }
        // After a key rotation the old recovery authority has no override
        // power; the new one does.
        let override_act = RecordBody::Lifecycle(LifecycleAct::ReseedOverride {
            account_generation: 2,
            devices: vec![[3; 16]],
        });
        let mut chain = vec![genesis(&d1, &rec1)];
        extend(
            &mut chain,
            &d1,
            RecordBody::KeyRotate {
                new_key_epoch: 1,
                new_wrapper_locator: [0xDD; 32],
                new_wrapper_ct_hash: [0xEE; 32],
                new_recovery_authority_pubkey: pk(&rec2),
                bmk_commitment: [0; 32],
                ts: 2,
            },
        );
        let mut stale = chain.clone();
        extend(&mut stale, &rec1, override_act.clone());
        assert_eq!(
            verify_chain(&stale),
            Err(ChainError::UnauthorizedSigner { seq: 2 })
        );
        extend(&mut chain, &rec2, override_act);
        assert!(verify_chain(&chain).is_ok());
    }

    /// Batched acts must name at least one entry and no entry twice.
    #[test]
    fn lifecycle_batches_refuse_empty_and_repeated_entries() {
        let d1 = key(1);
        let rec = key(9);
        for act in [
            LifecycleAct::ReclaimUnknown { objects: vec![] },
            LifecycleAct::ReclaimUnknown {
                objects: vec![[1; 16], [1; 16]],
            },
            LifecycleAct::ReleaseEntryFloors {
                floors: vec![
                    EntryFloor {
                        device: [1; 16],
                        entry: [2; 16],
                        rank: 1,
                    },
                    EntryFloor {
                        device: [1; 16],
                        entry: [2; 16],
                        rank: 2,
                    },
                ],
            },
        ] {
            let mut chain = vec![genesis(&d1, &rec)];
            extend(&mut chain, &d1, RecordBody::Lifecycle(act.clone()));
            assert!(
                matches!(
                    verify_chain(&chain),
                    Err(ChainError::Invalid { seq: 1, .. })
                ),
                "{act:?} was accepted"
            );
        }
        let mut chain = vec![genesis(&d1, &rec)];
        extend(
            &mut chain,
            &rec,
            RecordBody::Lifecycle(LifecycleAct::ReseedOverride {
                account_generation: 1,
                devices: vec![],
            }),
        );
        assert!(matches!(
            verify_chain(&chain),
            Err(ChainError::Invalid { seq: 1, .. })
        ));
    }

    /// Enrollment BMK check: a transferred BMK verifies against the
    /// chain's commitment; a MITM-substituted one fails.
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
            RecordBody::RecoveryRenew {
                new_recovery_authority_pubkey: [29; 32],
                new_wrapper_locator: [30; 32],
                new_wrapper_ct_hash: [31; 32],
                wrapper_epoch: 32,
                ts: 33,
            },
            RecordBody::RecoveryLock {
                number: 1,
                entry: vec![0xFF; 8192],
                ts: 34,
            },
        ];
        let bodies = bodies
            .into_iter()
            .chain(every_lifecycle_act().into_iter().map(RecordBody::Lifecycle));
        for body in bodies {
            let r = sign_record([0x42; 32], 9, &d, body);
            let wire = record_to_bytes(&r);
            let back = record_from_bytes(&wire).expect("decodes");
            assert_eq!(back, r);
        }
    }

    #[test]
    fn recovery_renew_has_strict_tag_8_wire_layout() {
        let device = SigningKey::from_bytes(&[1; 32]);
        let record = sign_record(
            [0x42; 32],
            9,
            &device,
            RecordBody::RecoveryRenew {
                new_recovery_authority_pubkey: [0xAA; 32],
                new_wrapper_locator: [0xBB; 32],
                new_wrapper_ct_hash: [0xCC; 32],
                wrapper_epoch: 0x1234_5678,
                ts: 0x0123_4567_89AB_CDEF,
            },
        );
        let wire = record_to_bytes(&record);
        assert_eq!(wire[0], 8);
        let expected_body = [
            [0xAA; 32].as_slice(),
            &[0xBB; 32],
            &[0xCC; 32],
            &[0x78, 0x56, 0x34, 0x12],
            &[0xEF, 0xCD, 0xAB, 0x89, 0x67, 0x45, 0x23, 0x01],
        ]
        .concat();
        assert_eq!(&wire[73..wire.len() - 64], expected_body);
        assert_eq!(record_from_bytes(&wire), Some(record));
        assert!(record_from_bytes(&wire[..wire.len() - 1]).is_none());
        let mut trailing = wire;
        trailing.push(0);
        assert!(record_from_bytes(&trailing).is_none());
    }

    #[test]
    fn recovery_lock_has_exact_tag_9_wire_layout_and_length() {
        let signer = SigningKey::from_bytes(&[1; 32]);
        let record = sign_record(
            [0x42; 32],
            9,
            &signer,
            RecordBody::RecoveryLock {
                number: 0x1234_5678,
                entry: vec![0xFF, 0x00, b' '],
                ts: 0x0123_4567_89AB_CDEF,
            },
        );
        let wire = record_to_bytes(&record);
        assert_eq!(wire[0], 9);
        assert_eq!(
            &wire[73..wire.len() - 64],
            b"\x78\x56\x34\x12\xef\xcd\xab\x89\x67\x45\x23\x01\x03\0\0\0\xff\0 "
        );
        assert_eq!(record_from_bytes(&wire), Some(record));
        assert!(record_from_bytes(&wire[..wire.len() - 1]).is_none());
        let mut trailing = wire;
        trailing.push(0);
        assert!(record_from_bytes(&trailing).is_none());
        for bad_len in [1_u32, 4, u32::MAX] {
            let mut mismatch = trailing[..trailing.len() - 1].to_vec();
            mismatch[85..89].copy_from_slice(&bad_len.to_le_bytes());
            assert!(record_from_bytes(&mismatch).is_none());
        }
    }

    #[test]
    fn recovery_lock_decode_enforces_entry_size_bounds() {
        let signer = SigningKey::from_bytes(&[1; 32]);
        for len in [0, 1, 8192, 8193] {
            let record = sign_record(
                [0x42; 32],
                9,
                &signer,
                RecordBody::RecoveryLock {
                    number: 1,
                    entry: vec![0; len],
                    ts: 2,
                },
            );
            let wire = record_to_bytes(&record);
            assert_eq!(
                record_from_bytes(&wire),
                (1..=8192).contains(&len).then_some(record)
            );
        }
    }

    #[test]
    fn recovery_lock_does_not_make_unknown_kind_10_readable() {
        let signer = SigningKey::from_bytes(&[1; 32]);
        let record = sign_record(
            [0x42; 32],
            9,
            &signer,
            RecordBody::RecoveryLock {
                number: 1,
                entry: vec![0],
                ts: 2,
            },
        );
        let mut wire = record_to_bytes(&record);
        wire[0] = 10;
        assert!(record_from_bytes(&wire).is_none());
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

    pub(super) fn every_lifecycle_act() -> Vec<LifecycleAct> {
        vec![
            LifecycleAct::PurgeRequest,
            LifecycleAct::RetentionPolicySet {
                keep_generations: 5,
                keep_days: Some(30),
            },
            LifecycleAct::RetentionPolicySet {
                keep_generations: 2,
                keep_days: None,
            },
            LifecycleAct::ReleaseEntryFloors {
                floors: vec![
                    EntryFloor {
                        device: [1; 16],
                        entry: [2; 16],
                        rank: 3,
                    },
                    EntryFloor {
                        device: [4; 16],
                        entry: [5; 16],
                        rank: 6,
                    },
                ],
            },
            LifecycleAct::ReclaimUnknown {
                objects: vec![[7; 16], [8; 16]],
            },
            LifecycleAct::Reseed {
                account_generation: 9,
            },
            LifecycleAct::ReseedConfirm {
                account_generation: 10,
            },
            LifecycleAct::ReseedOverride {
                account_generation: 11,
                devices: vec![[12; 16]],
            },
            LifecycleAct::QuotaLower { quota_bytes: 13 },
            LifecycleAct::BackupWipe,
            LifecycleAct::QuotaRaise { quota_bytes: 14 },
            LifecycleAct::DeleteGenerations {
                device: [15; 16],
                ranks: vec![(512, [16; 16]), (3, [17; 16])],
            },
        ]
    }

    /// The lifecycle encoding is exact: every field's bytes sit at a fixed,
    /// documented offset, so the Worker and every chain reader derive the same
    /// arguments from the signed bytes.
    #[test]
    fn lifecycle_encoding_is_fixed_order_little_endian() {
        let body = |act: LifecycleAct| {
            let canonical = encode_record(&[0; 32], 1, &[0; 32], &RecordBody::Lifecycle(act));
            canonical[73..].to_vec()
        };
        let canonical = encode_record(
            &[0; 32],
            1,
            &[0; 32],
            &RecordBody::Lifecycle(LifecycleAct::PurgeRequest),
        );
        assert_eq!(canonical[0], 7, "lifecycle record type tag");
        assert_eq!(body(LifecycleAct::PurgeRequest), vec![0]);
        let mut expected = vec![1];
        expected.extend_from_slice(&5u64.to_le_bytes());
        expected.push(1);
        expected.extend_from_slice(&30u32.to_le_bytes());
        assert_eq!(
            body(LifecycleAct::RetentionPolicySet {
                keep_generations: 5,
                keep_days: Some(30)
            }),
            expected
        );
        let mut expected = vec![6];
        expected.extend_from_slice(&11u32.to_le_bytes());
        expected.extend_from_slice(&1u32.to_le_bytes());
        expected.extend_from_slice(&[12; 16]);
        assert_eq!(
            body(LifecycleAct::ReseedOverride {
                account_generation: 11,
                devices: vec![[12; 16]]
            }),
            expected
        );
        let mut expected = vec![7];
        expected.extend_from_slice(&13u64.to_le_bytes());
        assert_eq!(body(LifecycleAct::QuotaLower { quota_bytes: 13 }), expected);
        let mut expected = vec![9];
        expected.extend_from_slice(&14u64.to_le_bytes());
        assert_eq!(body(LifecycleAct::QuotaRaise { quota_bytes: 14 }), expected);
        let mut expected = vec![10];
        expected.extend_from_slice(&[15; 16]);
        expected.extend_from_slice(&[2, 0, 0, 0]);
        expected.extend_from_slice(&[0, 2, 0, 0, 0, 0, 0, 0]);
        expected.extend_from_slice(&[16; 16]);
        expected.extend_from_slice(&[3, 0, 0, 0, 0, 0, 0, 0]);
        expected.extend_from_slice(&[17; 16]);
        assert_eq!(
            body(LifecycleAct::DeleteGenerations {
                device: [15; 16],
                ranks: vec![(512, [16; 16]), (3, [17; 16])],
            }),
            expected
        );
    }

    /// Malformed lifecycle bodies refuse to decode: a non-canonical
    /// `keep_days` presence byte, a list count that disagrees with the bytes
    /// present, a list longer than the batch cap, and an unknown act tag.
    #[test]
    fn lifecycle_decode_is_strict() {
        let d = SigningKey::from_bytes(&[1; 32]);
        let wire = |act: LifecycleAct| {
            record_to_bytes(&sign_record([0; 32], 1, &d, RecordBody::Lifecycle(act)))
        };
        // Body starts at 73; the signature is the last 64 bytes (never
        // re-verified by the decoder, so byte edits exercise decoding alone).
        let mut presence = wire(LifecycleAct::RetentionPolicySet {
            keep_generations: 1,
            keep_days: None,
        });
        presence[73 + 1 + 8] = 2;
        assert!(record_from_bytes(&presence).is_none(), "presence byte 2");
        let mut hidden_days = wire(LifecycleAct::RetentionPolicySet {
            keep_generations: 1,
            keep_days: None,
        });
        hidden_days[73 + 1 + 9] = 4;
        assert!(
            record_from_bytes(&hidden_days).is_none(),
            "absent keep_days must encode as zero"
        );
        let mut count = wire(LifecycleAct::ReclaimUnknown {
            objects: vec![[1; 16], [2; 16]],
        });
        count[73 + 1] = 3;
        assert!(record_from_bytes(&count).is_none(), "count past the bytes");
        let oversized = wire(LifecycleAct::ReclaimUnknown {
            objects: (0..=LIFECYCLE_BATCH_MAX as u32)
                .map(|i| {
                    let mut id = [0; 16];
                    id[..4].copy_from_slice(&i.to_le_bytes());
                    id
                })
                .collect(),
        });
        assert!(
            record_from_bytes(&oversized).is_none(),
            "batch over the cap"
        );
        let mut unknown = wire(LifecycleAct::PurgeRequest);
        unknown[73] = 0xff;
        assert!(record_from_bytes(&unknown).is_none(), "unknown act tag");
    }

    #[test]
    fn delete_generations_decode_enforces_rank_count() {
        let key = SigningKey::from_bytes(&[1; 32]);
        for (count, accepted) in [(0, false), (256, true), (257, false)] {
            let record = sign_record(
                [0; 32],
                1,
                &key,
                RecordBody::Lifecycle(LifecycleAct::DeleteGenerations {
                    device: [1; 16],
                    ranks: (1..=count).map(|rank| (rank, [2; 16])).collect(),
                }),
            );
            let decoded = record_from_bytes(&record_to_bytes(&record));
            assert_eq!(decoded, accepted.then_some(record), "{count} ranks");
        }
    }

    #[test]
    fn delete_generations_decode_refuses_duplicate_ranks_with_different_manifests() {
        let key = SigningKey::from_bytes(&[1; 32]);
        let record = sign_record(
            [0; 32],
            1,
            &key,
            RecordBody::Lifecycle(LifecycleAct::DeleteGenerations {
                device: [1; 16],
                ranks: vec![(3, [2; 16]), (5, [3; 16]), (3, [4; 16])],
            }),
        );
        assert!(record_from_bytes(&record_to_bytes(&record)).is_none());
    }

    #[test]
    fn backup_wipe_tag8_vector() {
        let mut b = Vec::new();
        LifecycleAct::BackupWipe.encode(&mut b);
        assert_eq!(b, [8]);
        assert_eq!(LifecycleAct::decode(&[8]), Some(LifecycleAct::BackupWipe));
        assert_eq!(LifecycleAct::decode(&[8, 0]), None);
        let d = SigningKey::from_bytes(&[1; 32]);
        let record = sign_record(
            [0; 32],
            1,
            &d,
            RecordBody::Lifecycle(LifecycleAct::BackupWipe),
        );
        assert_eq!(record_from_bytes(&record_to_bytes(&record)), Some(record));
    }
}
